#![allow(non_snake_case)]
use crate::{
    crs::CRS,
    math_utils::inner_product,
    transcript::{Transcript, TranscriptProtocol},
    IOResult, SerdeError,
};
use banderwagon::{
    batch_normalize, fold_bases_affine, multi_scalar_mul, multi_scalar_mul_affine,
    salt_committer::Committer, trait_defs::*, Element, Fr,
};
use salt_macros::join;
use std::{vec, vec::Vec};
#[derive(Debug, Clone, PartialEq)]
pub struct IPAProof {
    pub(crate) L_vec: Vec<Element>,
    pub(crate) R_vec: Vec<Element>,
    pub(crate) a: Fr,
}
impl IPAProof {
    pub(crate) fn serialized_size(&self) -> usize {
        (self.L_vec.len() * 2 + 1) * 32
    }
    pub fn from_bytes(bytes: &[u8], poly_degree: usize) -> IOResult<IPAProof> {
        Self::from_bytes_after(bytes, poly_degree, 0).map(|(_, p)| p)
    }
    pub(crate) fn from_bytes_after(
        bytes: &[u8],
        poly_degree: usize,
        leading: usize,
    ) -> IOResult<(Vec<Element>, IPAProof)> {
        let num_points = log2(poly_degree) as usize;
        let points = leading + 2 * num_points;
        if bytes.len() != (points + 1) * 32 {
            return Err(SerdeError::InvalidData);
        }
        let (pb, ab) = bytes.split_at(points * 32);
        let mut it = Element::from_bytes_batch_serial(pb.as_chunks::<32>().0)
            .map_err(|_| SerdeError::InvalidData)?
            .into_iter();
        let lead = it.by_ref().take(leading).collect();
        let L_vec = it.by_ref().take(num_points).collect();
        let a = CanonicalDeserialize::deserialize_compressed(ab)
            .map_err(|_| SerdeError::InvalidData)?;
        Ok((
            lead,
            IPAProof {
                L_vec,
                R_vec: it.collect(),
                a,
            },
        ))
    }
    pub fn to_bytes(&self) -> IOResult<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.serialized_size());
        for p in self.L_vec.iter().chain(&self.R_vec) {
            bytes.extend(p.to_bytes());
        }
        self.a
            .serialize_compressed(&mut bytes)
            .map_err(|_| SerdeError::InvalidData)?;
        Ok(bytes)
    }
    pub fn verify_multiexp(
        &self,
        tr: &mut Transcript,
        crs: &CRS,
        b_vec: Vec<Fr>,
        a_comm: Element,
        input_point: Fr,
        output_point: Fr,
    ) -> bool {
        self.verify_inner(tr, crs, None, &b_vec, a_comm, input_point, output_point)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn verify_multiexp_with_committer(
        &self,
        tr: &mut Transcript,
        crs: &CRS,
        committer: &Committer,
        b_vec: Vec<Fr>,
        a_comm: Element,
        input_point: Fr,
        output_point: Fr,
    ) -> bool {
        assert_eq!(
            committer.num_bases(),
            crs.n + 1,
            "the committer must hold the CRS `G` vector followed by `Q`"
        );
        self.verify_inner(
            tr,
            crs,
            Some(committer),
            &b_vec,
            a_comm,
            input_point,
            output_point,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn verify_inner(
        &self,
        tr: &mut Transcript,
        crs: &CRS,
        committer: Option<&Committer>,
        b_vec: &[Fr],
        a_comm: Element,
        input_point: Fr,
        output_point: Fr,
    ) -> bool {
        tr.domain_sep(b"ipa");
        if crs.n != (1 << self.L_vec.len()) {
            return false;
        }
        tr.append_point(b"C", &a_comm);
        tr.append_scalar(b"input point", &input_point);
        tr.append_scalar(b"output point", &output_point);
        let w = tr.challenge_scalar(b"w");
        let ch: Vec<Fr> = self
            .L_vec
            .iter()
            .zip(&self.R_vec)
            .map(|(L, R)| {
                tr.append_point(b"L", L);
                tr.append_point(b"R", R);
                tr.challenge_scalar(b"x")
            })
            .collect();
        let mut ch_inv = ch.clone();
        serial_batch_inversion_and_mul(&mut ch_inv, &Fr::one());
        let mut g_i = Vec::with_capacity(crs.n + 1);
        g_i.push(-self.a);
        for &xi in ch_inv.iter().rev() {
            for j in 0..g_i.len() {
                g_i.push(g_i[j] * xi);
            }
        }
        let q_i = w * (output_point + inner_product(b_vec, &g_i));
        g_i.push(q_i);
        let sum = match committer {
            Some(c) => {
                let (vs, vp) = (
                    [ch.as_slice(), ch_inv.as_slice()].concat(),
                    [self.L_vec.as_slice(), self.R_vec.as_slice()].concat(),
                );
                let (a, b) = join!(|| c.msm_dense(&g_i), || multi_scalar_mul(&vp, &vs));
                a + b
            }
            None => {
                let mut p = Vec::with_capacity(crs.G.len() + 1 + self.L_vec.len() * 2);
                p.extend_from_slice(&crs.G);
                p.push(crs.Q);
                p.extend_from_slice(&self.L_vec);
                p.extend_from_slice(&self.R_vec);
                g_i.extend_from_slice(&ch);
                g_i.extend_from_slice(&ch_inv);
                multi_scalar_mul(&p, &g_i)
            }
        };
        (sum + a_comm).is_zero()
    }
}
#[inline]
fn record_lr(
    tr: &mut Transcript,
    L_vec: &mut Vec<Element>,
    R_vec: &mut Vec<Element>,
    L: Element,
    R: Element,
) -> Fr {
    L_vec.push(L);
    R_vec.push(R);
    let lr = batch_normalize(&[L, R]);
    tr.append_raw(b"L");
    tr.append_raw(&lr[0].to_bytes());
    tr.append_raw(b"R");
    tr.append_raw(&lr[1].to_bytes());
    tr.challenge_scalar(b"x")
}
#[inline]
fn ipa_header(tr: &mut Transcript, a: &[Fr], b: &[Fr], a_comm: Element, input_point: Fr) -> Fr {
    assert!(b.len() == a.len() && a.len().is_power_of_two());
    tr.domain_sep(b"ipa");
    tr.append_point(b"C", &a_comm);
    tr.append_scalar(b"input point", &input_point);
    tr.append_scalar(b"output point", &inner_product(a, b));
    tr.challenge_scalar(b"w")
}
#[inline]
fn fold_ab(a_L: &mut [Fr], a_R: &[Fr], b_L: &mut [Fr], b_R: &[Fr], x: Fr, x_inv: Fr) {
    for i in 0..a_L.len() {
        a_L[i] += x * a_R[i];
        b_L[i] += x_inv * b_R[i];
    }
}
#[inline]
fn scale_coeff(coeff: &mut [Fr], half: usize, x_inv: Fr) {
    let mask = half * 2 - 1;
    for (m, cf) in coeff.iter_mut().enumerate() {
        if (m & mask) >= half {
            *cf *= x_inv;
        }
    }
}
pub fn create(
    tr: &mut Transcript,
    crs: CRS,
    mut a_vec: Vec<Fr>,
    a_comm: Element,
    mut b_vec: Vec<Fr>,
    input_point: Fr,
) -> IPAProof {
    let n = a_vec.len();
    assert_eq!(crs.G.len(), n);
    let w = ipa_header(tr, &a_vec, &b_vec, a_comm, input_point);
    let (q_w, mut g) = join!(|| crs.Q * w, || batch_normalize(&crs.G));
    let q_w_aff = q_w.into();
    let (mut a, mut b, num_rounds) = (&mut a_vec[..], &mut b_vec[..], log2(n));
    let (mut L_vec, mut R_vec) = (
        Vec::with_capacity(num_rounds as usize),
        Vec::with_capacity(num_rounds as usize),
    );
    let (mut coeff, mut lg, mut ls, mut rg, mut rs) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for k in 0..num_rounds {
        let (len, half) = (a.len(), a.len() / 2);
        let ((a_L, a_R), (b_L, b_R)) = (a.split_at_mut(half), b.split_at_mut(half));
        let (L, R) = if coeff.is_empty() {
            let (g_L, g_R) = g.split_at(half);
            let ((ml, ql), (mr, qr)) = join!(
                || join!(|| multi_scalar_mul_affine(g_L, a_R), || q_w
                    * inner_product(a_R, b_L)),
                || join!(|| multi_scalar_mul_affine(g_R, a_L), || q_w
                    * inner_product(a_L, b_R))
            );
            (ml + ql, mr + qr)
        } else {
            let mask = len - 1;
            lg.clear();
            ls.clear();
            rg.clear();
            rs.clear();
            for (m, &cf) in coeff.iter().enumerate() {
                let i = m & mask;
                if i < half {
                    lg.push(g[m]);
                    ls.push(a_R[i] * cf);
                } else {
                    rg.push(g[m]);
                    rs.push(a_L[i - half] * cf);
                }
            }
            lg.push(q_w_aff);
            ls.push(inner_product(a_R, b_L));
            rg.push(q_w_aff);
            rs.push(inner_product(a_L, b_R));
            join!(|| multi_scalar_mul_affine(&lg, &ls), || {
                multi_scalar_mul_affine(&rg, &rs)
            })
        };
        let x = record_lr(tr, &mut L_vec, &mut R_vec, L, R);
        if k + 1 < num_rounds {
            let x_inv = x.inverse().unwrap();
            if !coeff.is_empty() {
                scale_coeff(&mut coeff, half, x_inv);
                fold_ab(a_L, a_R, b_L, b_R, x, x_inv);
            } else if len <= 8 {
                coeff = vec![Fr::one(); len];
                coeff[half..].fill(x_inv);
                fold_ab(a_L, a_R, b_L, b_R, x, x_inv);
            } else {
                let (g_L, g_R) = g.split_at(half);
                let (new_g, ()) = join!(|| fold_bases_affine(g_L, g_R, x_inv), || fold_ab(
                    a_L, a_R, b_L, b_R, x, x_inv
                ));
                g = new_g;
            }
        } else {
            a_L[0] += x * a_R[0];
        }
        (a, b) = (a_L, b_L);
    }
    IPAProof {
        L_vec,
        R_vec,
        a: a[0],
    }
}
/// Byte-identical to [`create`], evaluating every `L`/`R` via fixed-base tables in `precomp`.
pub fn create_with_precomp(
    tr: &mut Transcript,
    precomp: &Committer,
    mut a_vec: Vec<Fr>,
    a_comm: Element,
    mut b_vec: Vec<Fr>,
    input_point: Fr,
) -> IPAProof {
    let n = a_vec.len();
    assert_eq!(
        precomp.num_bases(),
        n + 1,
        "committer must hold CRS G followed by Q"
    );
    let w = ipa_header(tr, &a_vec, &b_vec, a_comm, input_point);
    let (mut a, mut b, num_rounds) = (&mut a_vec[..], &mut b_vec[..], log2(n));
    let (mut coeff, mut lt, mut rt) = (
        vec![Fr::one(); n],
        Vec::with_capacity(n / 2 + 1),
        Vec::with_capacity(n / 2 + 1),
    );
    let (mut L_vec, mut R_vec) = (
        Vec::with_capacity(num_rounds as usize),
        Vec::with_capacity(num_rounds as usize),
    );
    for k in 0..num_rounds {
        let (half, mask) = (a.len() / 2, a.len() - 1);
        let ((a_L, a_R), (b_L, b_R)) = (a.split_at_mut(half), b.split_at_mut(half));
        lt.clear();
        rt.clear();
        for (m, &cf) in coeff.iter().enumerate() {
            let i = m & mask;
            if i < half {
                lt.push((m, a_R[i] * cf));
            } else {
                rt.push((m, a_L[i - half] * cf));
            }
        }
        lt.push((n, w * inner_product(a_R, b_L)));
        rt.push((n, w * inner_product(a_L, b_R)));
        let (L, R) = precomp.msm_pair(&lt, &rt);
        let x = record_lr(tr, &mut L_vec, &mut R_vec, L, R);
        if k + 1 < num_rounds {
            let x_inv = x.inverse().unwrap();
            scale_coeff(&mut coeff, half, x_inv);
            fold_ab(a_L, a_R, b_L, b_R, x, x_inv);
        } else {
            a_L[0] += x * a_R[0];
        }
        (a, b) = (a_L, b_L);
    }
    IPAProof {
        L_vec,
        R_vec,
        a: a[0],
    }
}
fn log2(n: usize) -> u32 {
    n.next_power_of_two().trailing_zeros()
}
pub fn slow_vartime_multiscalar_mul<'a>(
    scalars: impl Iterator<Item = &'a Fr>,
    points: impl Iterator<Item = &'a Element>,
) -> Element {
    let (s, p): (Vec<_>, Vec<_>) = (scalars.copied().collect(), points.copied().collect());
    multi_scalar_mul(&p, &s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::math_utils::powers_of;
    use ark_std::{rand::SeedableRng, UniformRand};
    use rand_chacha::ChaCha20Rng;
    #[test]
    fn create_precomp_and_verify() {
        for n in [8usize, 256] {
            let (crs, mut rng) = (CRS::new(n, b"random seed"), ChaCha20Rng::from_seed([7; 32]));
            let (c, a, z) = (
                crs.committer(6),
                (0..n).map(|_| Fr::rand(&mut rng)).collect::<Vec<_>>(),
                Fr::rand(&mut rng),
            );
            let b = powers_of(z, n);
            let (ac, y) = (multi_scalar_mul(&crs.G, &a), inner_product(&a, &b));
            let tr = || Transcript::new(b"ip");
            let f = create(&mut tr(), crs.clone(), a.clone(), ac, b.clone(), z);
            let p = create_with_precomp(&mut tr(), &c, a, ac, b.clone(), z);
            assert_eq!(f.to_bytes().unwrap(), p.to_bytes().unwrap());
            assert!(p.verify_multiexp(&mut tr(), &crs, b.clone(), ac, z, y));
            assert!(p.verify_multiexp_with_committer(&mut tr(), &crs, &c, b, ac, z, y));
        }
    }
}
