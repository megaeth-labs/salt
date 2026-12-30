#![allow(non_snake_case)]
use crate::crs::CRS;
use crate::math_utils::inner_product;
use crate::transcript::{Transcript, TranscriptProtocol};

use crate::{IOResult, SerdeError};
use banderwagon::{multi_scalar_mul, salt_committer::Committer, trait_defs::*, Element, Fr};
use core::iter;
#[cfg(test)]
use itertools::Itertools;

use salt_macros::prelude::*;
use salt_macros::{chunks, chunks_mut, join, thread_chunk_size};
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
        Self::from_bytes_after(bytes, poly_degree, 0).map(|(_, proof)| proof)
    }

    /// The proof that follows `leading` compressed points in `bytes`, and those points. All of
    /// them, the proof's `L` and `R` too, are decoded in one batch on the calling thread
    /// ([`Element::from_bytes_batch_serial`]) instead of one [`Element::from_bytes`] each: on a
    /// host with AVX-512 IFMA the points of a proof over 256 values (with `D`, seventeen) fit one
    /// chunk of the vector lanes, and elsewhere they share one inversion. They are not handed to
    /// the thread pool, which a verifier outside it would wait for, the longer the busier the pool
    /// is.
    ///
    /// # Errors
    ///
    /// [`SerdeError::InvalidData`] if `bytes` is not `leading` points, `2·log2(poly_degree)`
    /// points and a scalar long, if any of the points does not decode, or if the scalar is not
    /// canonical. The bytes come from the wire, so a wrong length is refused, not asserted.
    pub(crate) fn from_bytes_after(
        bytes: &[u8],
        poly_degree: usize,
        leading: usize,
    ) -> IOResult<(Vec<Element>, IPAProof)> {
        // Given the polynomial degree, we will have log2 * 2 points
        let num_points = log2(poly_degree) as usize;
        let points = leading + 2 * num_points;
        if bytes.len() != (points + 1) * 32 {
            return Err(SerdeError::InvalidData);
        }

        let (point_bytes, a_bytes) = bytes.split_at(points * 32);
        let (point_bytes, _) = point_bytes.as_chunks::<32>();
        let mut decoded = Element::from_bytes_batch_serial(point_bytes)
            .map_err(|_| SerdeError::InvalidData)?
            .into_iter();
        let lead = decoded.by_ref().take(leading).collect();
        let L_vec = decoded.by_ref().take(num_points).collect();
        let R_vec = decoded.collect();

        let a: Fr = CanonicalDeserialize::deserialize_compressed(a_bytes)
            .map_err(|_| SerdeError::InvalidData)?;

        Ok((lead, IPAProof { L_vec, R_vec, a }))
    }
    pub fn to_bytes(&self) -> IOResult<Vec<u8>> {
        // We do not serialize the length. We assume that the deserializer knows this.
        let mut bytes = Vec::with_capacity(self.serialized_size());

        for L in &self.L_vec {
            bytes.extend(L.to_bytes());
        }

        for R in &self.R_vec {
            bytes.extend(R.to_bytes());
        }

        self.a
            .serialize_compressed(&mut bytes)
            .map_err(|_| SerdeError::InvalidData)?;
        Ok(bytes)
    }
}

pub fn create(
    transcript: &mut Transcript,
    mut crs: CRS,
    mut a_vec: Vec<Fr>,
    a_comm: Element,
    mut b_vec: Vec<Fr>,
    // This is the z in f(z)
    input_point: Fr,
) -> IPAProof {
    transcript.domain_sep(b"ipa");

    let mut a = &mut a_vec[..];
    let mut b = &mut b_vec[..];
    let mut G = &mut crs.G[..];

    let n = G.len();

    // All of the input vectors must have the same length.
    assert_eq!(G.len(), n);
    assert_eq!(a.len(), n);
    assert_eq!(b.len(), n);

    // All of the input vectors must have a length that is a power of two.
    assert!(n.is_power_of_two());

    // transcript.append_u64(b"n", n as u64);
    let output_point = inner_product(a, b);
    transcript.append_point(b"C", &a_comm);
    transcript.append_scalar(b"input point", &input_point);
    transcript.append_scalar(b"output point", &output_point);

    let w = transcript.challenge_scalar(b"w");
    let Q = crs.Q * w; // XXX: It would not hurt to add this augmented point into the transcript

    let num_rounds = log2(n);

    let mut L_vec: Vec<Element> = Vec::with_capacity(num_rounds as usize);
    let mut R_vec: Vec<Element> = Vec::with_capacity(num_rounds as usize);

    for _k in 0..num_rounds {
        let (a_L, a_R) = halve(a);
        let (b_L, b_R) = halve(b);
        let (G_L, G_R) = halve(G);

        let left_compute = || -> Element {
            let z_L = inner_product(a_R, b_L);

            let L = slow_vartime_multiscalar_mul(
                a_R.iter().chain(iter::once(&z_L)),
                G_L.iter().chain(iter::once(&Q)),
            );

            L_vec.push(L);
            L
        };

        let right_compute = || -> Element {
            let z_R = inner_product(a_L, b_R);

            let R = slow_vartime_multiscalar_mul(
                a_L.iter().chain(iter::once(&z_R)),
                G_R.iter().chain(iter::once(&Q)),
            );

            R_vec.push(R);
            R
        };

        let (L, R) = join!(left_compute, right_compute);

        transcript.append_point(b"L", &L);

        transcript.append_point(b"R", &R);

        let x = transcript.challenge_scalar(b"x");
        let x_inv = x.inverse().unwrap();

        let chunk_size = thread_chunk_size!(G_L.len());
        chunks_mut!(G_L, chunk_size)
            .zip(chunks!(G_R, chunk_size))
            .for_each(|(g_l_chunk, g_r_chunk)| {
                for (g_l, g_r) in g_l_chunk.iter_mut().zip(g_r_chunk.iter()) {
                    *g_l += *g_r * x_inv;
                }
            });
        for i in 0..a_L.len() {
            a_L[i] += x * a_R[i];
            b_L[i] += x_inv * b_R[i];
        }

        a = a_L;
        b = b_L;
        G = G_L;
    }

    IPAProof {
        L_vec,
        R_vec,
        a: a[0],
    }
}

/// Creates the same IPA proof as [`create`], but computes every `L`/`R` point
/// as a fixed-base multi-scalar multiplication over the *original* CRS
/// generators using precomputed wNAF tables, instead of folding the generator
/// vector with one variable-base scalar multiplication per element.
///
/// # How it works
///
/// After `k` folding rounds, each folded generator is a known linear
/// combination of the original generators:
///
/// ```text
/// G_k[i] = Σ_m coeff[m] · G[m]     over m with m mod len == i
/// ```
///
/// where `coeff[m]` is the product of the inverse challenges of every past
/// round in which index `m` sat in the right half. Substituting this into
/// `L_k = <a_R, G_L> + z_L·Q` (and symmetrically for `R_k`) turns each round's
/// two MSMs into MSMs over the fixed generator set, where each original index
/// contributes to exactly one of `L`/`R` per round. The scalars fold exactly
/// as before, so the resulting proof is byte-identical to [`create`]'s.
///
/// # Arguments
///
/// * `precomp` - The CRS's fixed-base tables ([`CRS::committer`](crate::crs::CRS::committer)):
///   `G` in order, then `Q` as base `a_vec.len()`, so the blinding terms are fixed-base too
pub fn create_with_precomp(
    transcript: &mut Transcript,
    precomp: &Committer,
    mut a_vec: Vec<Fr>,
    a_comm: Element,
    mut b_vec: Vec<Fr>,
    // This is the z in f(z)
    input_point: Fr,
) -> IPAProof {
    transcript.domain_sep(b"ipa");

    let mut a = &mut a_vec[..];
    let mut b = &mut b_vec[..];

    let n = a.len();
    assert_eq!(b.len(), n);
    assert!(n.is_power_of_two());
    assert_eq!(
        precomp.num_bases(),
        n + 1,
        "the committer must hold the CRS `G` vector followed by `Q`"
    );

    let output_point = inner_product(a, b);
    transcript.append_point(b"C", &a_comm);
    transcript.append_scalar(b"input point", &input_point);
    transcript.append_scalar(b"output point", &output_point);

    let w = transcript.challenge_scalar(b"w");
    // `Q` is base `n` of the tables, so the blinding term `z·(w·Q) = (w·z)·Q` is fixed-base too:
    // one more term of the round's sum, batched with the others where the committer batches.
    let blind = |z: Fr| (n, w * z);

    let num_rounds = log2(n);

    let mut L_vec: Vec<Element> = Vec::with_capacity(num_rounds as usize);
    let mut R_vec: Vec<Element> = Vec::with_capacity(num_rounds as usize);

    // coeff[m] tracks the coefficient of original generator G[m] inside the
    // implicitly folded generator vector.
    let mut coeff = vec![Fr::one(); n];
    let mut len = n;
    // This round's L/R terms over the original generators; each index lands in one of them.
    let mut l_terms: Vec<(usize, Fr)> = Vec::with_capacity(n / 2 + 1);
    let mut r_terms: Vec<(usize, Fr)> = Vec::with_capacity(n / 2 + 1);

    for _ in 0..num_rounds {
        let half = len / 2;
        let (a_L, a_R) = halve(a);
        let (b_L, b_R) = halve(b);

        // Express this round's L/R in terms of the original generators. Every
        // original index lands in exactly one of the two point sets.
        l_terms.clear();
        r_terms.clear();
        for (m, c) in coeff.iter().enumerate() {
            let i = m % len;
            if i < half {
                l_terms.push((m, a_R[i] * c));
            } else {
                r_terms.push((m, a_L[i - half] * c));
            }
        }

        let left_compute = || -> Element {
            let z_L = inner_product(a_R, b_L);
            l_terms.push(blind(z_L));
            precomp.msm(&l_terms)
        };
        let right_compute = || -> Element {
            let z_R = inner_product(a_L, b_R);
            r_terms.push(blind(z_R));
            precomp.msm(&r_terms)
        };

        let (L, R) = join!(left_compute, right_compute);
        L_vec.push(L);
        R_vec.push(R);

        transcript.append_point(b"L", &L);
        transcript.append_point(b"R", &R);

        let x = transcript.challenge_scalar(b"x");
        let x_inv = x.inverse().unwrap();

        for i in 0..a_L.len() {
            a_L[i] += x * a_R[i];
            b_L[i] += x_inv * b_R[i];
        }
        // Indices in the right half of the current fold pick up the inverse
        // challenge, mirroring `G_L += G_R * x_inv` on the original bases.
        for (m, c) in coeff.iter_mut().enumerate() {
            if m % len >= half {
                *c *= x_inv;
            }
        }

        a = a_L;
        b = b_L;
        len = half;
    }

    IPAProof {
        L_vec,
        R_vec,
        a: a[0],
    }
}

// Halves the slice that is passed in
// Assumes that the slice has an even length
fn halve<T>(scalars: &mut [T]) -> (&mut [T], &mut [T]) {
    let len = scalars.len();
    scalars.split_at_mut(len / 2)
}
fn log2(n: usize) -> u32 {
    n.next_power_of_two().trailing_zeros()
}

impl IPAProof {
    pub fn verify_multiexp(
        &self,
        transcript: &mut Transcript,
        crs: &CRS,
        b_vec: Vec<Fr>,
        a_comm: Element,
        input_point: Fr,
        output_point: Fr,
    ) -> bool {
        transcript.domain_sep(b"ipa");

        let logn = self.L_vec.len();
        let n = crs.n;
        // Check that the prover computed an inner proof over a vector of size n
        if self.R_vec.len() != logn || n != (1 << logn) || b_vec.len() != n {
            return false;
        }

        // transcript.append_u64(b"n", n as u64);
        transcript.append_point(b"C", &a_comm);
        transcript.append_scalar(b"input point", &input_point);
        transcript.append_scalar(b"output point", &output_point);

        // Compute the scalar which will augment the point corresponding
        // to the inner product
        let w = transcript.challenge_scalar(b"w");

        // Generate all of the necessary challenges and their inverses
        // (log n elements — invert serially)
        let challenges = generate_challenges(self, transcript);
        let mut challenges_inv = challenges.clone();
        serial_batch_inversion_and_mul(&mut challenges_inv, &Fr::one());

        // Generate `b_i` via O(n) iterative doubling (identical to bit-by-bit product over
        // `to_bits(index, logn)` zipped with `challenges_inv`, using `n - 1` Fr muls instead
        // of `(n/2) * logn`), then scale by `self.a` to get `g_i`.
        let mut b_i: Vec<Fr> = vec![Fr::zero(); n];
        b_i[0] = -Fr::one();
        let mut span = 1usize;
        for round in 0..logn {
            let x_inv = challenges_inv[logn - 1 - round];
            for j in 0..span {
                b_i[span + j] = b_i[j] * x_inv;
            }
            span <<= 1;
        }

        let mut fixed_scalars: Vec<Fr> = Vec::with_capacity(n + 1);
        for &b in &b_i {
            fixed_scalars.push(self.a * b);
        }

        let b_0 = inner_product(&b_vec, &b_i);
        let q_i = w * (output_point + self.a * b_0);
        fixed_scalars.push(q_i);

        let mut dyn_points = Vec::with_capacity(2 * logn);
        dyn_points.extend_from_slice(&self.L_vec);
        dyn_points.extend_from_slice(&self.R_vec);

        let mut dyn_scalars = Vec::with_capacity(2 * logn);
        dyn_scalars.extend_from_slice(&challenges);
        dyn_scalars.extend_from_slice(&challenges_inv);

        let fixed = crs.bgmw_msm_g_and_q(&fixed_scalars);
        let dynamic = multi_scalar_mul(&dyn_points, &dyn_scalars);
        (fixed + dynamic + a_comm).is_zero()
    }

    /// Reference variable-base `verify_multiexp` (exact upstream implementation)
    /// retained under `#[cfg(test)]` for differential parity testing against BGMW.
    #[cfg(test)]
    pub(crate) fn verify_multiexp_variable_base_ref(
        &self,
        transcript: &mut Transcript,
        crs: &CRS,
        b_vec: Vec<Fr>,
        a_comm: Element,
        input_point: Fr,
        output_point: Fr,
    ) -> bool {
        transcript.domain_sep(b"ipa");

        let logn = self.L_vec.len();
        let n = crs.n;
        if n != (1 << logn) {
            return false;
        }

        transcript.append_point(b"C", &a_comm);
        transcript.append_scalar(b"input point", &input_point);
        transcript.append_scalar(b"output point", &output_point);

        let w = transcript.challenge_scalar(b"w");
        let challenges = generate_challenges(self, transcript);
        let mut challenges_inv = challenges.clone();
        serial_batch_inversion_and_mul(&mut challenges_inv, &Fr::one());

        let mut g_i: Vec<Fr> = Vec::with_capacity(1 << logn);
        let mut b_i: Vec<Fr> = Vec::with_capacity(1 << logn);

        for index in 0..n {
            let mut b = -Fr::one();
            for (bit, x_inv) in to_bits(index, logn).zip_eq(&challenges_inv) {
                if bit == 1 {
                    b *= x_inv;
                }
            }
            b_i.push(b);
            g_i.push(self.a * b);
        }

        let b_0 = inner_product(&b_vec, &b_i);
        let q_i = w * (output_point + self.a * b_0);

        slow_vartime_multiscalar_mul(
            challenges
                .iter()
                .chain(challenges_inv.iter())
                .chain(iter::once(&Fr::one()))
                .chain(iter::once(&q_i))
                .chain(g_i.iter()),
            self.L_vec
                .iter()
                .chain(self.R_vec.iter())
                .chain(iter::once(&a_comm))
                .chain(iter::once(&crs.Q))
                .chain(crs.G.iter()),
        )
        .is_zero()
    }
}

#[cfg(test)]
fn to_bits(n: usize, bits_needed: usize) -> impl Iterator<Item = u8> {
    (0..bits_needed).map(move |i| ((n >> i) & 1) as u8).rev()
}

pub fn slow_vartime_multiscalar_mul<'a>(
    scalars: impl Iterator<Item = &'a Fr>,
    points: impl Iterator<Item = &'a Element>,
) -> Element {
    let scalars: Vec<_> = scalars.into_iter().copied().collect();
    let points: Vec<_> = points.into_iter().copied().collect();
    multi_scalar_mul(&points, &scalars)
}

fn generate_challenges(proof: &IPAProof, transcript: &mut Transcript) -> Vec<Fr> {
    let mut challenges: Vec<Fr> = Vec::with_capacity(proof.L_vec.len());

    for (L, R) in proof.L_vec.iter().zip(proof.R_vec.iter()) {
        transcript.append_point(b"L", L);
        transcript.append_point(b"R", R);

        let x_i = transcript.challenge_scalar(b"x");
        challenges.push(x_i);
    }

    challenges
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crs::CRS;
    use crate::math_utils::{inner_product, powers_of};
    use ark_std::{rand::SeedableRng, UniformRand};
    use rand_chacha::ChaCha20Rng;

    /// `create_with_precomp` must produce exactly the proof `create` does —
    /// same transcript interaction, same L/R points, same final scalar.
    #[test]
    fn create_with_precomp_matches_create() {
        let n = 256;
        let crs = CRS::new(n, b"random seed");
        let committer = crs.committer(6);

        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let a: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        let input_point = Fr::rand(&mut rng);
        let b = powers_of(input_point, n);
        let a_comm = slow_vartime_multiscalar_mul(a.iter(), crs.G.iter());

        let folded = create(
            &mut Transcript::new(b"ip_no_zk"),
            crs.clone(),
            a.clone(),
            a_comm,
            b.clone(),
            input_point,
        );
        let precomputed = create_with_precomp(
            &mut Transcript::new(b"ip_no_zk"),
            &committer,
            a.clone(),
            a_comm,
            b.clone(),
            input_point,
        );

        assert_eq!(folded.to_bytes().unwrap(), precomputed.to_bytes().unwrap());

        let output_point = inner_product(&a, &b);
        assert!(precomputed.verify_multiexp(
            &mut Transcript::new(b"ip_no_zk"),
            &crs,
            b,
            a_comm,
            input_point,
            output_point
        ));
    }

    #[test]
    fn test_create_IPAProof_proof() {
        let n = 8;
        let crs = CRS::new(n, b"random seed");

        let mut rng = ChaCha20Rng::from_seed([0u8; 32]);
        let a: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        let input_point = Fr::rand(&mut rng);

        let b = powers_of(input_point, n);
        let output_point = inner_product(&a, &b);

        let mut prover_transcript = Transcript::new(b"ip_no_zk");

        let P = slow_vartime_multiscalar_mul(a.iter(), crs.G.iter());

        let proof = create(
            &mut prover_transcript,
            crs.clone(),
            a,
            P,
            b.clone(),
            input_point,
        );

        let mut verifier_transcript = Transcript::new(b"ip_no_zk");
        assert!(proof.verify_multiexp(
            &mut verifier_transcript,
            &crs,
            b,
            P,
            input_point,
            output_point
        ));
    }

    /// Differential test: BGMW `verify_multiexp` vs original upstream variable-base
    /// `verify_multiexp_variable_base_ref` across valid & tampered proofs and boundary scalars
    /// (`0`, `1`, `r - 1`, `2^127`, random) for both `n = 8` and SALT's `n = 256`.
    #[test]
    fn bgmw_verify_multiexp_matches_variable_base_ref_valid_and_tampered() {
        let mut rng = ChaCha20Rng::from_seed([0x5Au8; 32]);
        for n in [8usize, 256] {
            let crs = CRS::new(n, b"bgmw_diff_seed");
            let committer = crs.committer(6);

            let mut a: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
            a[0] = Fr::zero();
            a[1] = Fr::one();
            a[2] = -Fr::one(); // r - 1
            a[3] = Fr::from(1u128 << 127);
            a[n - 1] = -Fr::one();

            for &input_point in &[Fr::from(1u64), Fr::from(1u128 << 127), Fr::rand(&mut rng)] {
                let b = powers_of(input_point, n);
                let output_point = inner_product(&a, &b);
                let a_comm = committer.msm_dense(&a);

                let proof = create_with_precomp(
                    &mut Transcript::new(b"diff"),
                    &committer,
                    a.clone(),
                    a_comm,
                    b.clone(),
                    input_point,
                );

                // Valid proof: BOTH must accept and leave identical transcript state!
                let mut t_bgmw = Transcript::new(b"diff");
                let mut t_ref = Transcript::new(b"diff");
                let ok_bgmw = proof.verify_multiexp(
                    &mut t_bgmw,
                    &crs,
                    b.clone(),
                    a_comm,
                    input_point,
                    output_point,
                );
                let ok_ref = proof.verify_multiexp_variable_base_ref(
                    &mut t_ref,
                    &crs,
                    b.clone(),
                    a_comm,
                    input_point,
                    output_point,
                );
                assert!(ok_bgmw && ok_ref, "valid proof must pass for n={n}");
                assert_eq!(
                    t_bgmw.challenge_scalar(b"end"),
                    t_ref.challenge_scalar(b"end")
                );

                // Tampered cases: BOTH must reject identically!
                let mut bad_a = proof.clone();
                bad_a.a += Fr::one();
                let mut bad_l = proof.clone();
                bad_l.L_vec[0] += Element::prime_subgroup_generator();
                let mut bad_r = proof.clone();
                let last = bad_r.R_vec.len() - 1;
                bad_r.R_vec[last] += Element::prime_subgroup_generator();

                for (label, tampered_proof, bad_comm, bad_out) in [
                    ("tampered a", bad_a, a_comm, output_point),
                    ("tampered L[0]", bad_l, a_comm, output_point),
                    ("tampered R[last]", bad_r, a_comm, output_point),
                    (
                        "tampered C",
                        proof.clone(),
                        a_comm + Element::prime_subgroup_generator(),
                        output_point,
                    ),
                    (
                        "tampered output",
                        proof.clone(),
                        a_comm,
                        output_point + Fr::one(),
                    ),
                ] {
                    let got_bgmw = tampered_proof.verify_multiexp(
                        &mut Transcript::new(b"diff"),
                        &crs,
                        b.clone(),
                        bad_comm,
                        input_point,
                        bad_out,
                    );
                    let got_ref = tampered_proof.verify_multiexp_variable_base_ref(
                        &mut Transcript::new(b"diff"),
                        &crs,
                        b.clone(),
                        bad_comm,
                        input_point,
                        bad_out,
                    );
                    assert!(
                        !got_bgmw && !got_ref,
                        "tampered case `{label}` must fail for n={n}"
                    );
                }
            }
        }
    }
}
