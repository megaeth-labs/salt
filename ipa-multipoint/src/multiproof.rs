#![allow(non_snake_case)]
use crate::{
    crs::CRS,
    ipa::IPAProof,
    lagrange_basis::{LagrangeBasis, PrecomputedWeights},
    math_utils::powers_of_par,
    transcript::{Transcript, TranscriptProtocol},
};
use banderwagon::{
    fr_lincomb_into, multi_scalar_mul, multi_scalar_mul_affine, salt_committer::Committer,
    trait_defs::*, AffineElement, Element, Fr,
};
use salt_macros::{chunks, chunks_mut, join, num_threads, prelude::*, thread_chunk_size};
use std::{borrow::Cow, sync::Arc, vec, vec::Vec};
pub struct MultiPoint;
#[derive(Clone, Debug)]
pub struct ProverQuery {
    pub commitment: Element,
    pub poly: Arc<LagrangeBasis>,
    pub point: usize,
    pub result: Fr,
}
impl From<ProverQuery> for VerifierQuery {
    fn from(pq: ProverQuery) -> Self {
        VerifierQuery {
            commitment: pq.commitment,
            point: Fr::from(pq.point as u128),
            result: pq.result,
        }
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct VerifierQuery {
    pub commitment: Element,
    pub point: Fr,
    pub result: Fr,
}
#[derive(Clone, Debug, PartialEq)]
pub struct IndexedQuery {
    pub commitment: u32,
    pub point: u32,
    pub result: Fr,
}
fn sum_vecs(n: usize, parts: impl IntoIterator<Item = Vec<Fr>>) -> Vec<Fr> {
    let mut acc = vec![Fr::zero(); n];
    for p in parts {
        for (d, s) in acc.iter_mut().zip(p) {
            *d += s;
        }
    }
    acc
}
impl MultiPoint {
    pub fn open(
        crs: CRS,
        precomp: &PrecomputedWeights,
        tr: &mut Transcript,
        queries: Vec<ProverQuery>,
    ) -> MultiPointProof {
        Self::open_inner(Cow::Owned(crs), None, precomp, tr, queries)
    }
    pub fn open_with_committer(
        crs: &CRS,
        committer: &Committer,
        precomp: &PrecomputedWeights,
        tr: &mut Transcript,
        queries: Vec<ProverQuery>,
    ) -> MultiPointProof {
        assert_eq!(
            committer.num_bases(),
            crs.n + 1,
            "the committer must hold the CRS `G` vector followed by `Q`"
        );
        Self::open_inner(Cow::Borrowed(crs), Some(committer), precomp, tr, queries)
    }
    fn open_inner(
        crs: Cow<'_, CRS>,
        committer: Option<&Committer>,
        precomp: &PrecomputedWeights,
        tr: &mut Transcript,
        queries: Vec<ProverQuery>,
    ) -> MultiPointProof {
        let n = crs.n;
        tr.domain_sep(b"multiproof");
        let build_grouped = || {
            let mut buckets: Vec<Vec<u32>> = vec![Vec::new(); n];
            for (i, q) in queries.iter().enumerate() {
                buckets[q.point].push(i as u32);
            }
            buckets
                .into_iter()
                .enumerate()
                .filter(|(_, v)| !v.is_empty())
                .collect::<Vec<_>>()
        };
        let mut do_record = || {
            record_queries(
                tr,
                &queries,
                |q| q.commitment,
                |c| c.to_bytes(),
                |sub, out| {
                    for (q, d) in sub.iter().zip(out) {
                        *d = domain_point_bytes(q.point as u32);
                    }
                },
                |q| q.result,
            )
        };
        // Overlap query-index bucketing with SHA-256 only when large enough to amortize `join!`.
        let grouped = if queries.len() >= PAR_TRANSCRIPT_QUERIES {
            join!(do_record, build_grouped).1
        } else {
            do_record();
            build_grouped()
        };
        let powers_of_r = powers_of_par(tr.challenge_scalar(b"r"), queries.len());
        let agg_chunk = |chunk: &[(usize, Vec<u32>)]| {
            let (mut lg, mut list) = (vec![Fr::zero(); n], Vec::with_capacity(chunk.len()));
            let mut terms = Vec::new();
            for (pt, idxs) in chunk {
                let mut agg = vec![Fr::zero(); n];
                terms.clear();
                terms.extend(idxs.iter().map(|&idx| {
                    let q = &queries[idx as usize];
                    assert_eq!(q.poly.len(), n, "query polynomial length must match CRS");
                    (powers_of_r[idx as usize], q.poly.values())
                }));
                fr_lincomb_into(&mut agg, &terms);
                let poly = LagrangeBasis::new(agg);
                poly.divide_by_linear_vanishing_into(precomp, *pt, &mut lg);
                list.push((*pt, poly));
            }
            (list, lg)
        };
        let (aggregated, g_x_vals) = if grouped.len() < 16 {
            agg_chunk(&grouped)
        } else {
            let cs = if queries.len() < 512 {
                grouped
                    .len()
                    .div_ceil((num_threads!() / 2).clamp(1, 16))
                    .max(4)
            } else {
                thread_chunk_size!(grouped.len())
            };
            let (ls, gs): (Vec<_>, Vec<_>) = chunks!(grouped, cs)
                .map(agg_chunk)
                .collect::<Vec<_>>()
                .into_iter()
                .unzip();
            (ls.into_iter().flatten().collect(), sum_vecs(n, gs))
        };
        let g_x = LagrangeBasis::new(g_x_vals);
        let commit = |poly: &LagrangeBasis| match committer {
            Some(c) => poly.commit_with(c),
            None => crs.commit_lagrange_poly(poly),
        };
        let g_x_comm = commit(&g_x);
        tr.append_point(b"D", &g_x_comm);
        let t = tr.challenge_scalar(b"t");
        let mut g1_den: Vec<_> = aggregated
            .iter()
            .map(|(z, _)| t - Fr::from(*z as u128))
            .collect();
        serial_batch_inversion_and_mul(&mut g1_den, &Fr::one());
        let accum = |ac: &[(usize, LagrangeBasis)], dc: &[Fr]| {
            let mut acc = vec![Fr::zero(); n];
            let terms: Vec<(Fr, &[Fr])> = ac
                .iter()
                .zip(dc)
                .map(|((_, f), &d)| (d, f.values()))
                .collect();
            fr_lincomb_into(&mut acc, &terms);
            acc
        };
        let g1_x = LagrangeBasis::new(if aggregated.len() < 32 {
            accum(&aggregated, &g1_den)
        } else {
            let cs = thread_chunk_size!(aggregated.len()).max(8);
            sum_vecs(
                n,
                chunks!(aggregated, cs)
                    .zip(chunks!(g1_den, cs))
                    .map(|(ac, dc)| accum(ac, dc))
                    .collect::<Vec<_>>(),
            )
        });
        let g1_comm = commit(&g1_x);
        tr.append_point(b"E", &g1_comm);
        let (a, g3, b) = (
            (g1_x - g_x).into_values(),
            g1_comm - g_x_comm,
            LagrangeBasis::evaluate_lagrange_coefficients(precomp, n, t),
        );
        let open_proof = match committer {
            Some(c) => crate::ipa::create_with_precomp(tr, c, a, g3, b, t),
            None => crate::ipa::create(tr, crs.into_owned(), a, g3, b, t),
        };
        MultiPointProof {
            open_proof,
            g_x_comm,
        }
    }
}
const BYTES_PER_QUERY: usize = 99;
const TRANSCRIPT_CHUNK_QUERIES: usize = 4096;
const PAR_TRANSCRIPT_QUERIES: usize = 512;
const SERIAL_BUFFER_QUERIES: usize = 64;
#[inline(always)]
fn write_query_bytes(dst: &mut [u8], commitment: &[u8; 32], point: &[u8; 32], result: &[u8; 32]) {
    (dst[0], dst[33], dst[66]) = (b'C', b'z', b'y');
    dst[1..33].copy_from_slice(commitment);
    dst[34..66].copy_from_slice(point);
    dst[67..99].copy_from_slice(result);
}

#[cfg(test)]
#[inline(always)]
fn fr_bytes(f: &Fr) -> [u8; 32] {
    let mut b = [0u8; 32];
    f.serialize_compressed(&mut b[..])
        .expect("Failed to serialize point");
    b
}
#[inline(always)]
fn domain_point_bytes(point: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&point.to_le_bytes());
    b
}
fn domain_inverses(precomp: &PrecomputedWeights, n: usize, t: Fr) -> (Vec<Fr>, Vec<Fr>) {
    let (mut inv, mut tmj, mut a_t) = (Vec::with_capacity(n), t, Fr::one());
    for _ in 0..n {
        inv.push(tmj);
        a_t *= tmj;
        tmj -= Fr::one();
    }
    serial_batch_inversion_and_mul(&mut inv, &Fr::one());
    let b = inv
        .iter()
        .enumerate()
        .map(|(j, iv)| a_t * precomp.get_inverse_barycentric_weight(j) * iv)
        .collect();
    (inv, b)
}
fn push_run(cs: &mut Vec<Element>, sc: &mut Vec<Fr>, c: Element, h: Fr) {
    match (cs.last(), sc.last_mut()) {
        (Some(last), Some(acc)) if *last == c => *acc += h,
        _ => {
            cs.push(c);
            sc.push(h);
        }
    }
}
fn record_queries<T: Sync, K: Copy + PartialEq>(
    tr: &mut Transcript,
    queries: &[T],
    key_of: impl Fn(&T) -> K + Sync,
    bytes_of: impl Fn(K) -> [u8; 32] + Sync,
    pt_fill: impl Fn(&[T], &mut [[u8; 32]]) + Sync,
    res_of: impl Fn(&T) -> Fr + Sync,
) {
    let fill_slice = |qc: &[T], out: &mut [u8], prev: &mut Option<(K, [u8; 32])>| {
        let mut fr_buf = [Fr::zero(); SERIAL_BUFFER_QUERIES];
        let mut fr_b = [[0u8; 32]; SERIAL_BUFFER_QUERIES];
        let mut pt_b = [[0u8; 32]; SERIAL_BUFFER_QUERIES];
        for (sub, dst_sub) in qc
            .chunks(SERIAL_BUFFER_QUERIES)
            .zip(out.chunks_mut(SERIAL_BUFFER_QUERIES * BYTES_PER_QUERY))
        {
            let k = sub.len();
            for i in 0..k {
                fr_buf[i] = res_of(&sub[i]);
            }
            banderwagon::fr_to_le_bytes_batch(&fr_buf[..k], &mut fr_b[..k]);
            pt_fill(sub, &mut pt_b[..k]);
            for (i, (q, dst)) in sub
                .iter()
                .zip(dst_sub.chunks_exact_mut(BYTES_PER_QUERY))
                .enumerate()
            {
                let key = key_of(q);
                let comm = match *prev {
                    Some((pk, b)) if pk == key => b,
                    _ => {
                        let b = bytes_of(key);
                        *prev = Some((key, b));
                        b
                    }
                };
                write_query_bytes(dst, &comm, &pt_b[i], &fr_b[i]);
            }
        }
    };
    if queries.len() >= PAR_TRANSCRIPT_QUERIES {
        let fill_chunk = |chunk: &[T], slice: &mut [u8]| {
            let stripe = thread_chunk_size!(chunk.len());
            chunks!(chunk, stripe)
                .zip(chunks_mut!(slice, stripe * BYTES_PER_QUERY))
                .for_each(|(qc, out)| fill_slice(qc, out, &mut None));
        };
        let cap = queries.len().min(TRANSCRIPT_CHUNK_QUERIES) * BYTES_PER_QUERY;
        let mut it = queries.chunks(TRANSCRIPT_CHUNK_QUERIES);
        let first = it.next().unwrap();
        let (mut cur, mut cur_len) = (vec![0u8; cap], first.len() * BYTES_PER_QUERY);
        fill_chunk(first, &mut cur[..cur_len]);
        let mut next = if queries.len() > TRANSCRIPT_CHUNK_QUERIES {
            vec![0u8; cap]
        } else {
            Vec::new()
        };
        for chunk in it {
            let nlen = chunk.len() * BYTES_PER_QUERY;
            let (hs, fs) = (&cur[..cur_len], &mut next[..nlen]);
            join!(|| tr.append_raw(hs), || fill_chunk(chunk, fs));
            core::mem::swap(&mut cur, &mut next);
            cur_len = nlen;
        }
        tr.append_raw(&cur[..cur_len]);
        return;
    }
    let (mut buf, mut prev) = ([0u8; SERIAL_BUFFER_QUERIES * BYTES_PER_QUERY], None);
    for batch in queries.chunks(SERIAL_BUFFER_QUERIES) {
        let len = batch.len() * BYTES_PER_QUERY;
        fill_slice(batch, &mut buf[..len], &mut prev);
        tr.append_raw(&buf[..len]);
    }
}
#[derive(Debug, Clone, PartialEq)]
pub struct MultiPointProof {
    open_proof: IPAProof,
    g_x_comm: Element,
}
impl MultiPointProof {
    pub fn from_bytes(bytes: &[u8], poly_degree: usize) -> crate::IOResult<MultiPointProof> {
        let (mut leading, open_proof) = IPAProof::from_bytes_after(bytes, poly_degree, 1)?;
        Ok(MultiPointProof {
            open_proof,
            g_x_comm: leading.pop().unwrap(),
        })
    }
    pub fn to_bytes(&self) -> crate::IOResult<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.open_proof.serialized_size() + 32);
        bytes.extend(self.g_x_comm.to_bytes());
        bytes.extend(self.open_proof.to_bytes()?);
        Ok(bytes)
    }
    #[allow(clippy::too_many_arguments)]
    fn finish_check(
        &self,
        crs: &CRS,
        committer: Option<&Committer>,
        tr: &mut Transcript,
        g1: Element,
        b: Vec<Fr>,
        t: Fr,
        g2_t: Fr,
    ) -> bool {
        tr.append_point(b"E", &g1);
        let g3 = g1 - self.g_x_comm;
        match committer {
            Some(c) => self
                .open_proof
                .verify_multiexp_with_committer(tr, crs, c, b, g3, t, g2_t),
            None => self.open_proof.verify_multiexp(tr, crs, b, g3, t, g2_t),
        }
    }
    fn verify_challenges<T: Sync, K: Copy + PartialEq>(
        &self,
        tr: &mut Transcript,
        queries: &[T],
        key_of: impl Fn(&T) -> K + Sync,
        bytes_of: impl Fn(K) -> [u8; 32] + Sync,
        pt_fill: impl Fn(&[T], &mut [[u8; 32]]) + Sync,
        res_of: impl Fn(&T) -> Fr + Sync,
    ) -> (Fr, Fr) {
        tr.domain_sep(b"multiproof");
        record_queries(tr, queries, key_of, bytes_of, pt_fill, res_of);
        let r = tr.challenge_scalar(b"r");
        tr.append_point(b"D", &self.g_x_comm);
        (r, tr.challenge_scalar(b"t"))
    }
    pub fn check(
        &self,
        crs: &CRS,
        precomp: &PrecomputedWeights,
        queries: &[VerifierQuery],
        tr: &mut Transcript,
    ) -> bool {
        let n = crs.n;
        // Overlap domain-point classification with SHA-256 only for large batches.
        let classify_pts = || {
            let mut idx = vec![u16::MAX; queries.len()];
            let classify = |qc: &[VerifierQuery], dst: &mut [u16]| {
                let (mut pts, mut pb) = ([Fr::zero(); 64], [[0u8; 32]; 64]);
                for (sub, d) in qc.chunks(64).zip(dst.chunks_mut(64)) {
                    let k = sub.len();
                    for j in 0..k {
                        pts[j] = sub[j].point;
                    }
                    banderwagon::fr_to_le_bytes_batch(&pts[..k], &mut pb[..k]);
                    for j in 0..k {
                        let w = |o| u64::from_le_bytes(pb[j][o..o + 8].try_into().unwrap());
                        let (lo, hi) = (w(0) as usize, w(8) | w(16) | w(24));
                        d[j] = if hi == 0 && lo < n.min(u16::MAX as usize) {
                            lo as u16
                        } else {
                            u16::MAX
                        };
                    }
                }
            };
            if queries.len() >= 1024 {
                let cs = thread_chunk_size!(queries.len());
                chunks!(queries, cs)
                    .zip(chunks_mut!(idx, cs))
                    .for_each(|(qc, d)| classify(qc, d));
            } else {
                classify(queries, &mut idx);
            }
            idx
        };
        let mut do_ch = || {
            self.verify_challenges(
                tr,
                queries,
                |q| q.commitment,
                |c| c.to_bytes(),
                |sub, out| {
                    let mut pts = [Fr::zero(); SERIAL_BUFFER_QUERIES];
                    for (i, q) in sub.iter().enumerate() {
                        pts[i] = q.point;
                    }
                    banderwagon::fr_to_le_bytes_batch(&pts[..sub.len()], out);
                },
                |q| q.result,
            )
        };
        let ((r, t), pt_idx) = if queries.len() >= PAR_TRANSCRIPT_QUERIES {
            join!(do_ch, classify_pts)
        } else {
            (do_ch(), classify_pts())
        };
        let (inv, b) = domain_inverses(precomp, n, t);
        let eval_chunk = |qc: &[VerifierQuery], ic: &[u16], mut r_i: Fr| {
            let (mut g2, mut cs, mut sc, mut ood) =
                (Fr::zero(), Vec::new(), Vec::new(), Vec::new());
            for (i, (q, &pi)) in qc.iter().zip(ic).enumerate() {
                if pi != u16::MAX {
                    let h = inv[pi as usize] * r_i;
                    g2 += h * q.result;
                    push_run(&mut cs, &mut sc, q.commitment, h);
                } else {
                    ood.push((i, t - q.point, r_i));
                }
                r_i *= r;
            }
            if !ood.is_empty() {
                let mut ood_d: Vec<Fr> = ood.iter().map(|&(_, d, _)| d).collect();
                serial_batch_inversion_and_mul(&mut ood_d, &Fr::one());
                for ((i, _, ri), iv) in ood.into_iter().zip(ood_d) {
                    let (q, h) = (&qc[i], iv * ri);
                    g2 += h * q.result;
                    push_run(&mut cs, &mut sc, q.commitment, h);
                }
            }
            (g2, cs, sc)
        };
        let (g2_t, comms, scalars) = if queries.len() < 1024 {
            eval_chunk(queries, &pt_idx, Fr::one())
        } else {
            let csz = thread_chunk_size!(queries.len());
            let parts: Vec<_> = chunks!(queries, csz)
                .zip(chunks!(pt_idx, csz))
                .enumerate()
                .map(|(ci, (qc, ic))| eval_chunk(qc, ic, r.pow([(ci * csz) as u64])))
                .collect();
            let (mut g2, mut ac, mut asc) = (Fr::zero(), Vec::new(), Vec::new());
            for (pg, pc, ps) in parts {
                g2 += pg;
                for (c, s) in pc.into_iter().zip(ps) {
                    push_run(&mut ac, &mut asc, c, s);
                }
            }
            (g2, ac, asc)
        };
        self.finish_check(
            crs,
            None,
            tr,
            multi_scalar_mul(&comms, &scalars),
            b,
            t,
            g2_t,
        )
    }
    pub fn check_indexed(
        &self,
        crs: &CRS,
        precomp: &PrecomputedWeights,
        commitments: &[AffineElement],
        queries: &[IndexedQuery],
        tr: &mut Transcript,
    ) -> bool {
        self.check_indexed_inner(crs, None, precomp, commitments, None, queries, tr)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn check_indexed_with_committer(
        &self,
        crs: &CRS,
        committer: &Committer,
        precomp: &PrecomputedWeights,
        commitments: &[AffineElement],
        queries: &[IndexedQuery],
        tr: &mut Transcript,
    ) -> bool {
        self.check_indexed_inner(
            crs,
            Some(committer),
            precomp,
            commitments,
            None,
            queries,
            tr,
        )
    }
    /// Like [`Self::check_indexed_with_committer`], reusing caller-serialized commitment bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn check_indexed_with_committer_and_bytes(
        &self,
        crs: &CRS,
        committer: &Committer,
        precomp: &PrecomputedWeights,
        commitments: &[AffineElement],
        commitment_bytes: &[[u8; 32]],
        queries: &[IndexedQuery],
        tr: &mut Transcript,
    ) -> bool {
        let cb = Some(commitment_bytes);
        self.check_indexed_inner(crs, Some(committer), precomp, commitments, cb, queries, tr)
    }
    #[allow(clippy::too_many_arguments)]
    fn check_indexed_inner(
        &self,
        crs: &CRS,
        committer: Option<&Committer>,
        precomp: &PrecomputedWeights,
        commitments: &[AffineElement],
        precomputed_bytes: Option<&[[u8; 32]]>,
        queries: &[IndexedQuery],
        tr: &mut Transcript,
    ) -> bool {
        let n = crs.n;
        if queries
            .iter()
            .any(|q| q.commitment as usize >= commitments.len() || q.point as usize >= n)
        {
            return false;
        }
        let owned_cb: Vec<_>;
        let cb: &[[u8; 32]] = match precomputed_bytes {
            Some(b) if b.len() == commitments.len() => b,
            _ if commitments.len() >= 64 => {
                owned_cb = AffineElement::batch_to_bytes(commitments);
                &owned_cb
            }
            _ => &[],
        };
        let (r, t) = self.verify_challenges(
            tr,
            queries,
            |q| q.commitment,
            |i| {
                if cb.is_empty() {
                    commitments[i as usize].to_bytes()
                } else {
                    cb[i as usize]
                }
            },
            |sub, out| {
                for (q, d) in sub.iter().zip(out) {
                    *d = domain_point_bytes(q.point);
                }
            },
            |q| q.result,
        );
        let (inv, b) = domain_inverses(precomp, n, t);
        let mut cs = vec![Fr::zero(); commitments.len()];
        let g2_t = if queries.len() < 1024 {
            let (mut g2, mut r_i) = (Fr::zero(), Fr::one());
            for q in queries {
                let h = inv[q.point as usize] * r_i;
                (g2, cs[q.commitment as usize], r_i) =
                    (g2 + h * q.result, cs[q.commitment as usize] + h, r_i * r);
            }
            g2
        } else {
            let csz = thread_chunk_size!(queries.len());
            let parts: Vec<(Fr, Vec<(u32, Fr)>)> = chunks!(queries, csz)
                .enumerate()
                .map(|(ci, qc)| {
                    let (mut g2, mut r_i, mut runs) = (
                        Fr::zero(),
                        r.pow([(ci * csz) as u64]),
                        Vec::<(u32, Fr)>::new(),
                    );
                    for q in qc {
                        let h = inv[q.point as usize] * r_i;
                        g2 += h * q.result;
                        match runs.last_mut() {
                            Some((c, acc)) if *c == q.commitment => *acc += h,
                            _ => runs.push((q.commitment, h)),
                        }
                        r_i *= r;
                    }
                    (g2, runs)
                })
                .collect();
            let mut g2 = Fr::zero();
            for (pg, runs) in parts {
                g2 += pg;
                runs.into_iter().for_each(|(c, s)| cs[c as usize] += s);
            }
            g2
        };
        let agg = multi_scalar_mul_affine(commitments, &cs);
        self.finish_check(crs, committer, tr, agg, b, t, g2_t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::math_utils::inner_product;
    use ark_std::{test_rng, UniformRand};
    #[test]
    fn consistency_vectors_and_serde_validation() {
        let (n, crs, pre) = (
            256,
            CRS::new(256, b"eth_verkle_oct_2021"),
            PrecomputedWeights::new(256),
        );
        let poly: Vec<Fr> = (0..n).map(|i| Fr::from(((i % 32) + 1) as u128)).collect();
        let poly_a = LagrangeBasis::new(poly.clone());
        let comm_a = crs.commit_lagrange_poly(&poly_a);
        assert_eq!(
            hex::encode(comm_a.to_bytes()),
            "1b9dff8f5ebbac250d291dfe90e36283a227c64b113c37f1bfb9e7a743cdb128"
        );
        let (z, mut pt) = (Fr::from(2101_u128), Transcript::new(b"test"));
        let b = LagrangeBasis::evaluate_lagrange_coefficients(&pre, n, z);
        let ipa = crate::ipa::create(&mut pt, crs.clone(), poly.clone(), comm_a, b.clone(), z);
        let (pc, y) = (pt.challenge_scalar(b"state"), inner_product(&poly, &b));
        assert_eq!(
            hex::encode(fr_bytes(&pc)),
            "6332c17c4534a52d4d8c44ab22d143bd071050e7f25238137b18675c9953850c"
        );
        assert_eq!(
            hex::encode(fr_bytes(&y)),
            "4a353e70b03c89f161de002e8713beec0d740a5e20722fd5bd68b30540a33208"
        );
        let mut vt = Transcript::new(b"test");
        assert!(
            ipa.verify_multiexp(&mut vt, &crs, b, comm_a, z, y)
                && pc == vt.challenge_scalar(b"state")
        );
        let ipa_b = ipa.to_bytes().unwrap();
        assert_eq!(IPAProof::from_bytes(&ipa_b, n).unwrap(), ipa);
        assert_eq!(hex::encode(&ipa_b), "2827a99a1c4af64086fc4e0abdb723b4ab2884b95313dcacd9f3d9f145da769666734f5bd65bf868a15cd436df1cc545156e825ae96342bc815c40f2a65c661d51793eb547a4e7d2539ca28a0b404bb8c7d7be4b4f266db0e917ef4535f2432c3a4eeff260fe989738f5d5fd92f32ba57cdf1ccfce348989f63b527605ac03c355ad804584867bb3acc583a3de86f19cec757ab64f64260d0094bc0661b969bf46db6f9f262a65cc416aa3cb6e71f39fcb0743b6e26c60a6a50b285ae296620159c9ebb7136e72708a37323e88d3e41e0950f91402665d0464fae7ffb8de0bbf6b83e8b5ea4e8b5256b96664d6efd627ce66e64db4928514a592992c6b682aac564665b67e62b9af40d6b5794295345417f2c0394e16342135823bae31685596155a2c8bfb7b27c5aa6c460fe712a6b0610b5fa887dca0894bf13456129ff5a9019ad363a6a9c5a7459d44d974c14837104ce17619ecb2679a05ab811608ad9729a4344a698d3baf40d9a4bdac8e23a06f5009219c3f88b1331bb107e9313afe1e0219e32ccdd31a48d4c023f8ee6b6e42a71756136abbb01af78a0c6881f0da4a4a1b34e9955f4c3e8eb8822f693d74052f830243804f5e3e6e576a8ed47ceb0524f2fac4e6067021d7042880852d2094c31d5202b7ea7b2bcf2c32f1069f0f462057f909ddd6e251377a067f5bde437bae7faa183777cd253aa6f32392c70b012552b98261341d4ba6d2e58bd7c7ef4c2374df4d01b55fa6f1b12bbc689c00");
        let poly_b = LagrangeBasis::new(
            (0..n)
                .rev()
                .map(|i| Fr::from(((i % 32) + 1) as u128))
                .collect(),
        );
        let qa = ProverQuery {
            commitment: comm_a,
            poly: poly_a.into(),
            point: 0,
            result: Fr::one(),
        };
        let cb = crs.commit_lagrange_poly(&poly_b);
        let qb = ProverQuery {
            commitment: cb,
            poly: poly_b.into(),
            point: 0,
            result: Fr::from(32_u128),
        };
        let mut pt = Transcript::new(b"test");
        let mp = MultiPoint::open(crs.clone(), &pre, &mut pt, vec![qa.clone(), qb.clone()]);
        assert_eq!(
            hex::encode(fr_bytes(&pt.challenge_scalar(b"state"))),
            "91e9dc7ca3c84957ec97b482ba45c298301f55f1373dcfe99a22a08482862311"
        );
        assert!(mp.check(
            &crs,
            &pre,
            &[qa.into(), qb.into()],
            &mut Transcript::new(b"test")
        ));
        let b_mp = mp.to_bytes().unwrap();
        assert!(
            b_mp.len() == 18 * 32
                && MultiPointProof::from_bytes(&b_mp, n).unwrap() == mp
                && IPAProof::from_bytes(&b_mp[32..], n).unwrap() == mp.open_proof
        );
        assert_eq!(hex::encode(&b_mp), "4f53588244efaf07a370ee3f9c467f933eed360d4fbf7a19dfc8bc49b67df47152d70c8ce788b897b4c7abc5dd8be1eeb658cc4f253501f2e0ee5c838ed5da6f397dc09a7a6624295fd10e174c5656b5c0e6ad9ca29a091019b1b2c9668869530e8b13a2358e4133feb463cfe86329fea452ca64965c31b7ec9538ad7f2fdd3f598b3add61473baa75951d0f58495be972283a2aee3c4c6e3655c4fce9a691d3719e7ec68e927e6ff6038f144820137f1aaba908daae8997abc1fda957f942703dd0e2b36facd51f62a16e5d6271f06cddf69766f525a3ba5c6ed7f0b8fa22d663e9b22a8c55c224115de6066e5cb497c16cfdf37757ebf22aa407f80b3cadf23cc3bd8f29b6c7ea4ae92167aecc02f9ab4421f7d8791bccb92a1c8c5e58373845f5ae0f83ec83311cc3e9a28a9b92d71a8238bd0bd21bd860ba4820e0f1bbc0387950897024ab43c09ba7a92c8522d165043e5da894d838db9f7a93ff7f98135faf4d94a84c0250bef4bfa4c7105c623da148b8fa5a674830839307d2f6bc2d4dfdc0a099347e37c64601bda2cfd456f7a5579d4d2cd0a102c0427bcb90d52b146d9cb14e30a39ea92e0461feb48d02874f5a37d930f026be83f5437e92b595340f4f2e4e1e308ca89fb02fc02e433f4b07949b1f3a6512045b92549096f6d60010d3d357dfeaf035d577e3c9b8715bd6feab808a3d392663159ef7c17c8a1c3c85d960bbb8581bbc344674b2d1e8c34293fdb8a39c53a4727b5637c5b4e69a83a34d1540c031ed38b50a6fc8717f0138136ef8661b38ceda6250053a08ba05");
        assert!((0..18).all(|pos| {
            let mut bad = b_mp.clone();
            bad[pos * 32..(pos + 1) * 32].fill(0xff);
            MultiPointProof::from_bytes(&bad, n).is_err()
        }));
        let longer = [b_mp.as_slice(), &b_mp[..32]].concat();
        let bad_lens = [
            0,
            1,
            31,
            32,
            b_mp.len() - 32,
            b_mp.len() - 1,
            b_mp.len() + 1,
            b_mp.len() + 32,
        ];
        assert!(bad_lens
            .into_iter()
            .all(|w| MultiPointProof::from_bytes(&longer[..w], n).is_err()));
        assert!(
            IPAProof::from_bytes(&b_mp, n).is_err()
                && IPAProof::from_bytes(&b_mp[33..], n).is_err()
        );
    }
    #[test]
    fn committer_indexed_and_transcript_consistency() {
        let (mut rng, crs, pre) = (
            test_rng(),
            CRS::new(32, b"random seed"),
            PrecomputedWeights::new(32),
        );
        let committer = crs.committer(6);
        let polys: Vec<_> = (0..5)
            .map(|_| {
                Arc::new(LagrangeBasis::new(
                    (0..32).map(|_| Fr::rand(&mut rng)).collect(),
                ))
            })
            .collect();
        let comms: Vec<_> = polys.iter().map(|p| crs.commit_lagrange_poly(p)).collect();
        let affine: Vec<AffineElement> = comms.iter().map(|&c| c.into()).collect();
        let grouped: Vec<_> = (0..5)
            .flat_map(|i| (0..32).step_by(1 + i).map(move |pt| (i, pt)))
            .collect();
        let mut inter = grouped.clone();
        inter.sort_by_key(|&(i, pt)| (pt, i));
        for pairs in [grouped, inter] {
            let pqs: Vec<_> = pairs
                .iter()
                .map(|&(i, pt)| ProverQuery {
                    commitment: comms[i],
                    poly: Arc::clone(&polys[i]),
                    point: pt,
                    result: polys[i].evaluate_in_domain(pt),
                })
                .collect();
            let idx: Vec<_> = pairs
                .iter()
                .map(|&(i, pt)| IndexedQuery {
                    commitment: i as u32,
                    point: pt as u32,
                    result: polys[i].evaluate_in_domain(pt),
                })
                .collect();
            let vqs: Vec<VerifierQuery> = pqs.iter().cloned().map(Into::into).collect();
            let tr = || Transcript::new(b"st");
            let p1 = MultiPoint::open(crs.clone(), &pre, &mut tr(), pqs.clone());
            let p2 = MultiPoint::open_with_committer(&crs, &committer, &pre, &mut tr(), pqs);
            assert_eq!(p1.to_bytes().unwrap(), p2.to_bytes().unwrap());
            let (mut t1, mut t2, mut t3) = (tr(), tr(), tr());
            assert!(
                p2.check(&crs, &pre, &vqs, &mut t1)
                    && p2.check_indexed(&crs, &pre, &affine, &idx, &mut t2)
                    && p2.check_indexed_with_committer(
                        &crs, &committer, &pre, &affine, &idx, &mut t3
                    )
            );
            assert_eq!(
                (t1.pending_digest(), t1.pending_digest()),
                (t2.pending_digest(), t3.pending_digest())
            );
            let mutates: [fn(&mut IndexedQuery); 3] = [
                |q| q.result += Fr::one(),
                |q| q.commitment = 5,
                |q| q.point = 32,
            ];
            for mutate in mutates {
                let mut bad = idx.clone();
                mutate(&mut bad[0]);
                assert!(!p2.check_indexed(&crs, &pre, &affine, &bad, &mut tr()));
            }
        }
        let big_c: Vec<_> = (0..97)
            .map(|_| Element::prime_subgroup_generator() * Fr::rand(&mut rng))
            .collect();
        let big_a: Vec<AffineElement> = big_c.iter().map(|&c| c.into()).collect();
        let big_i: Vec<_> = (0..3 * TRANSCRIPT_CHUNK_QUERIES + 17)
            .map(|i| IndexedQuery {
                commitment: ((i / 3) % 97) as u32,
                point: (i % 256) as u32,
                result: Fr::rand(&mut rng),
            })
            .collect();
        let big_v: Vec<_> = big_i
            .iter()
            .map(|q| VerifierQuery {
                commitment: big_c[q.commitment as usize],
                point: Fr::from(q.point),
                result: q.result,
            })
            .collect();
        let rec_v = |s: &[VerifierQuery]| {
            let mut t = Transcript::new(b"");
            record_queries(
                &mut t,
                s,
                |q| q.commitment,
                |c| c.to_bytes(),
                |sub, out| {
                    sub.iter()
                        .zip(out)
                        .for_each(|(q, d)| *d = fr_bytes(&q.point));
                },
                |q| q.result,
            );
            t.pending_digest()
        };
        let mut exp = Transcript::new(b"");
        for q in &big_v[..100] {
            exp.append_point(b"C", &q.commitment);
            exp.append_scalar(b"z", &q.point);
            exp.append_scalar(b"y", &q.result);
        }
        assert_eq!(rec_v(&big_v[..100]), exp.pending_digest());
        for n in [
            0,
            1,
            SERIAL_BUFFER_QUERIES,
            SERIAL_BUFFER_QUERIES + 1,
            TRANSCRIPT_CHUNK_QUERIES - 1,
            TRANSCRIPT_CHUNK_QUERIES,
            big_i.len(),
        ] {
            let mut t1 = Transcript::new(b"");
            record_queries(
                &mut t1,
                &big_i[..n],
                |q| q.commitment,
                |i| big_a[i as usize].to_bytes(),
                |sub, out| {
                    sub.iter()
                        .zip(out)
                        .for_each(|(q, d)| *d = domain_point_bytes(q.point));
                },
                |q| q.result,
            );
            assert_eq!(t1.pending_digest(), rec_v(&big_v[..n]), "{n}");
        }
    }
}
