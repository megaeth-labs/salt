// We get given multiple polynomials evaluated at different points
#![allow(non_snake_case)]

use crate::crs::CRS;
use crate::ipa::IPAProof;
use crate::lagrange_basis::{LagrangeBasis, PrecomputedWeights};

use crate::math_utils::powers_of_par;
use crate::transcript::Transcript;
use crate::transcript::TranscriptProtocol;

use banderwagon::{
    fr_simd, multi_scalar_mul, multi_scalar_mul_affine, salt_committer::Committer, trait_defs::*,
    AffineElement, Element, Fr,
};
use salt_macros::prelude::*;
use salt_macros::{chunks, chunks_mut, iter, reduce, thread_chunk_size};
use std::{borrow::Cow, sync::Arc, vec, vec::Vec};

pub struct MultiPoint;

#[derive(Clone, Debug)]
pub struct ProverQuery {
    pub commitment: Element,
    /// Shared so that opening one polynomial at several points does not clone
    /// its 256 coefficients per point. A caller that owns a `LagrangeBasis`
    /// passes `poly.into()`.
    pub poly: Arc<LagrangeBasis>,
    // Given a function f, we use z_i to denote the input point and y_i to denote the output, ie f(z_i) = y_i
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

/// A verifier query whose commitment is an index into a shared slice of commitments
/// (`MultiPointProof::check_indexed`), for callers whose queries open a small set of
/// polynomials at many points each: a trie witness opens each node's polynomial at every
/// child or slot the proof touches, so a `VerifierQuery` per opening carries the node's
/// 128-byte commitment once per opening — the same point copied into every query, then copied
/// again into the multiexp's point vector. Here the node's commitment is stored once, the
/// query is 40 bytes, and the multiexp runs over the commitment slice itself.
#[derive(Clone, Debug, PartialEq)]
pub struct IndexedQuery {
    /// Index into the `commitments` slice handed to `check_indexed`.
    pub commitment: u32,
    /// The evaluation point: a point of the domain, the integer `point` itself, below the CRS's
    /// size. Held as the integer, the verifier takes `1 / (t − point)` from one inversion per
    /// domain point instead of one per query.
    pub point: u32,
    pub result: Fr,
}

// Groups all prover queries evaluated at the same domain point into dense pre-sized buckets
// (zero HashMap hashing or resizing churn).
#[inline(always)]
fn group_prover_queries<'a>(
    prover_queries: &'a [ProverQuery],
    challenges: &'a [Fr],
    domain_size: usize,
) -> Vec<(usize, Vec<(&'a ProverQuery, Fr)>)> {
    let mut counts = vec![0usize; domain_size];
    for q in prover_queries {
        counts[q.point] += 1;
    }
    let mut buckets: Vec<Vec<(&'a ProverQuery, Fr)>> =
        counts.iter().map(|&c| Vec::with_capacity(c)).collect();
    for (q, &ch) in prover_queries.iter().zip(challenges.iter()) {
        buckets[q.point].push((q, ch));
    }
    let non_empty = counts.iter().filter(|&&c| c > 0).count();
    let mut grouped = Vec::with_capacity(non_empty);
    for (point, items) in buckets.into_iter().enumerate() {
        if !items.is_empty() {
            grouped.push((point, items));
        }
    }
    grouped
}

impl MultiPoint {
    pub fn open(
        crs: CRS,
        precomp: &PrecomputedWeights,
        transcript: &mut Transcript,
        queries: Vec<ProverQuery>,
    ) -> MultiPointProof {
        Self::open_inner(Cow::Owned(crs), None, precomp, transcript, queries)
    }

    /// Same proof as [`MultiPoint::open`] (byte-identical output), but every
    /// multi-scalar multiplication over the CRS generators — the two
    /// polynomial commitments and all IPA `L`/`R` points — is computed with
    /// the given precomputed fixed-base tables. This removes both the
    /// per-round generator folding and the small variable-base MSMs, which
    /// dominate proving time.
    ///
    /// `committer` is `crs`'s fixed-base tables, [`CRS::committer`]: `G` in order, then `Q`.
    pub fn open_with_committer(
        crs: &CRS,
        committer: &Committer,
        precomp: &PrecomputedWeights,
        transcript: &mut Transcript,
        queries: Vec<ProverQuery>,
    ) -> MultiPointProof {
        assert_eq!(
            committer.num_bases(),
            crs.n + 1,
            "the committer must hold the CRS `G` vector followed by `Q`"
        );
        Self::open_inner(
            Cow::Borrowed(crs),
            Some(committer),
            precomp,
            transcript,
            queries,
        )
    }

    /// `crs` is owned on the path without a committer, whose IPA folds the generators in
    /// place and so takes the CRS by value; borrowed, that path would have to clone it.
    fn open_inner(
        crs: Cow<'_, CRS>,
        committer: Option<&Committer>,
        precomp: &PrecomputedWeights,
        transcript: &mut Transcript,
        queries: Vec<ProverQuery>,
    ) -> MultiPointProof {
        transcript.domain_sep(b"multiproof");

        // 1. Compute `r`
        //
        // Add points and evaluations
        record_query_transcript(transcript, &queries);

        let r = transcript.challenge_scalar(b"r");
        let powers_of_r = powers_of_par(r, queries.len());

        let grouped_queries = group_prover_queries(&queries, &powers_of_r, crs.n);

        let chunk_size = thread_chunk_size!(grouped_queries.len());

        // Aggregate all queries evaluated at the same point in place using 16-wide AVX-512 IFMA
        // `add_scaled_into` and flatten into a single pre-sized Vec (zero `finish_grow` churn).
        let agg_chunks: Vec<Vec<(usize, LagrangeBasis)>> = chunks!(grouped_queries, chunk_size)
            .map(|chunk| {
                let mut local = Vec::with_capacity(chunk.len());
                for (point, queries_challenges) in chunk {
                    let mut aggregated = vec![Fr::zero(); crs.n];
                    for (query, challenge) in queries_challenges.iter() {
                        assert_eq!(
                            query.poly.len(),
                            crs.n,
                            "a query polynomial must have one coefficient per CRS generator"
                        );
                        query.poly.add_scaled_into(*challenge, &mut aggregated);
                    }
                    local.push((*point, LagrangeBasis::new(aggregated)));
                }
                local
            })
            .collect();
        let mut aggregated_queries = Vec::with_capacity(grouped_queries.len());
        for chunk in agg_chunks {
            aggregated_queries.extend(chunk);
        }

        // Compute g(X): chunked per thread reusing a single scratch buffer per thread
        // (eliminates per-point heap allocations and Rayon per-element iterator overhead).
        let agg_chunk = thread_chunk_size!(aggregated_queries.len());
        let g_x_vals: Vec<Fr> = reduce!(
            chunks!(aggregated_queries, agg_chunk).map(|chunk| {
                let mut acc = vec![Fr::zero(); crs.n];
                let mut scratch = vec![Fr::zero(); crs.n];
                for (point, agg_f_x) in chunk {
                    agg_f_x.divide_by_linear_vanishing_into(precomp, *point, &mut scratch);
                    fr_simd::add_assign(&mut acc, &scratch);
                }
                acc
            }),
            || vec![Fr::zero(); crs.n],
            |mut a, b| {
                fr_simd::add_assign(&mut a, &b);
                a
            }
        );
        let g_x = LagrangeBasis::new(g_x_vals);

        let g_x_comm = commit_dense(&crs, committer, &g_x);

        transcript.append_point(b"D", &g_x_comm);

        // 2. Compute g_1(t)
        let t = transcript.challenge_scalar(b"t");

        let mut g1_den: Vec<_> = aggregated_queries
            .iter()
            .map(|(z_i, _)| t - Fr::from(*z_i as u128))
            .collect();

        serial_batch_inversion_and_mul(&mut g1_den, &Fr::one());

        // Fuse `agg_f_x * den_inv` and polynomial sum via `add_scaled_into` (eliminates separate
        // scaling pass, intermediate allocations, and `ZipProducer<DrainProducer>` churn).
        let g1_x_vals: Vec<Fr> = reduce!(
            chunks!(aggregated_queries, agg_chunk)
                .zip(chunks!(g1_den, agg_chunk))
                .map(|(chunk, dens)| {
                    let mut acc = vec![Fr::zero(); crs.n];
                    for ((_, agg_f_x), &den_inv) in chunk.iter().zip(dens) {
                        agg_f_x.add_scaled_into(den_inv, &mut acc);
                    }
                    acc
                }),
            || vec![Fr::zero(); crs.n],
            |mut a, b| {
                fr_simd::add_assign(&mut a, &b);
                a
            }
        );
        let g1_x = LagrangeBasis::new(g1_x_vals);

        let g1_comm = commit_dense(&crs, committer, &g1_x);

        transcript.append_point(b"E", &g1_comm);

        //3. Compute g_1(X) - g(X)
        // This is the polynomial, we will create an opening for
        let g_3_x = g1_x - g_x;
        let g_3_x_comm = g1_comm - g_x_comm;

        // 4. Compute the IPA for g_3
        let a = g_3_x.into_values();
        let b = LagrangeBasis::evaluate_lagrange_coefficients(precomp, crs.n, t);
        let g_3_ipa = match committer {
            Some(committer) => {
                crate::ipa::create_with_precomp(transcript, committer, a, g_3_x_comm, b, t)
            }
            None => crate::ipa::create(transcript, crs.into_owned(), a, g_3_x_comm, b, t),
        };

        MultiPointProof {
            open_proof: g_3_ipa,
            g_x_comm,
        }
    }
}

/// Commits to a dense polynomial in Lagrange basis: with precomputed tables
/// when available, otherwise via the generic variable-base MSM.
fn commit_dense(crs: &CRS, committer: Option<&Committer>, poly: &LagrangeBasis) -> Element {
    match committer {
        Some(committer) => poly.commit_with(committer),
        None => crs.commit_lagrange_poly(poly),
    }
}

/// This trait is used to abstract over the query data that is used to record the transcript
/// in the prover and verifier.
///
/// It is mainly used to solve the problem that the point field types of ProverQuery and VerifierQuery are different.
/// The trait is implemented for both the prover and verifier query types.
trait QueryData {
    fn commitment(&self) -> &Element;
    fn point_as_fr(&self) -> Fr;
    fn result(&self) -> &Fr;
}

impl QueryData for ProverQuery {
    fn commitment(&self) -> &Element {
        &self.commitment
    }
    fn point_as_fr(&self) -> Fr {
        Fr::from(self.point as u128)
    }
    fn result(&self) -> &Fr {
        &self.result
    }
}

impl QueryData for VerifierQuery {
    fn commitment(&self) -> &Element {
        &self.commitment
    }
    fn point_as_fr(&self) -> Fr {
        self.point
    }
    fn result(&self) -> &Fr {
        &self.result
    }
}

const BYTES_PER_QUERY: usize = 99; // 32 + 1 + 32 + 1 + 32 + 1

/// Queries per transcript chunk: the chunk is serialized in parallel into one buffer and the
/// buffer fed to the transcript's hash, so the transcript never holds more than this many
/// queries' bytes (≈ 1.6 MB) however many queries a proof has. A 16K chunk halves the
/// serialization-and-hash handoffs for large proofs while keeping memory bounded.
const TRANSCRIPT_CHUNK_QUERIES: usize = 16384;

/// Queries the serial transcript writer buffers between two updates of the hash (6.3 KB).
const SERIAL_BUFFER_QUERIES: usize = 64;

/// One query's 99 transcript bytes: `C` and the commitment, `z` and the point, `y` and the
/// result, each a 32-byte compressed encoding.
#[inline(always)]
fn write_query_bytes(chunk_res: &mut [u8], commitment: &[u8; 32], point: &[u8; 32], result: &Fr) {
    // Commitment
    chunk_res[0] = b'C';
    chunk_res[1..33].copy_from_slice(commitment);

    // Point
    chunk_res[33] = b'z';
    chunk_res[34..66].copy_from_slice(point);

    // Result
    chunk_res[66] = b'y';
    result
        .serialize_compressed(&mut chunk_res[67..99])
        .expect("Failed to serialize result");
}

/// The compressed encoding of a field element.
#[inline(always)]
fn fr_bytes(f: &Fr) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    f.serialize_compressed(&mut bytes[..])
        .expect("Failed to serialize point");
    bytes
}

/// The compressed encoding of the domain point `point`: the integer, little-endian.
#[inline(always)]
fn domain_point_bytes(point: u32) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&point.to_le_bytes());
    bytes
}

/// Appends `n` queries' bytes to the transcript, `write(i, bytes)` producing query `i`'s
/// 99 bytes, chunk by chunk: each chunk is written in parallel, then hashed in order.
#[inline(always)]
fn record_query_bytes(
    transcript: &mut Transcript,
    n: usize,
    write: impl Fn(usize, &mut [u8]) + Sync,
) {
    let mut buffer = vec![0u8; n.min(TRANSCRIPT_CHUNK_QUERIES) * BYTES_PER_QUERY];
    let mut base = 0;
    while base < n {
        let len = (n - base).min(TRANSCRIPT_CHUNK_QUERIES);
        let slice = &mut buffer[..len * BYTES_PER_QUERY];
        chunks_mut!(slice, BYTES_PER_QUERY)
            .enumerate()
            .for_each(|(j, chunk_res)| write(base + j, chunk_res));
        transcript.append_raw(slice);
        base += len;
    }
}

#[inline(always)]
fn record_query_transcript<T: QueryData + Sync>(transcript: &mut Transcript, queries: &[T]) {
    record_query_bytes(transcript, queries.len(), |i, chunk_res| {
        let p = &queries[i];
        write_query_bytes(
            chunk_res,
            &p.commitment().to_bytes(),
            &fr_bytes(&p.point_as_fr()),
            p.result(),
        )
    });
}

/// The same transcript bytes as [`record_query_transcript`] for indexed queries.
///
/// A proof of fewer than [`TRANSCRIPT_CHUNK_QUERIES`] queries (every witness of an ordinary
/// block) is written on the calling thread, a few queries at a time into a small buffer that
/// is hashed as it fills: its bytes take less time to write than a hand-off to the thread pool
/// and back, which a verifier called from outside the pool waits for, and which waits longer
/// still while other verifications keep the pool busy. Each commitment is serialized once per
/// run of consecutive queries that open it (a proof's queries come grouped by node).
///
/// A larger proof is written in parallel, a chunk at a time, each commitment serialized once.
#[inline(always)]
fn record_indexed_query_transcript(
    transcript: &mut Transcript,
    commitments: &[AffineElement],
    queries: &[IndexedQuery],
) {
    if queries.len() >= TRANSCRIPT_CHUNK_QUERIES {
        let commitment_bytes: Vec<[u8; 32]> = iter!(commitments).map(|c| c.to_bytes()).collect();
        record_query_bytes(transcript, queries.len(), |i, chunk_res| {
            let q = &queries[i];
            write_query_bytes(
                chunk_res,
                &commitment_bytes[q.commitment as usize],
                &domain_point_bytes(q.point),
                &q.result,
            )
        });
        return;
    }
    let mut buffer = [0u8; SERIAL_BUFFER_QUERIES * BYTES_PER_QUERY];
    let mut previous: Option<(u32, [u8; 32])> = None;
    for batch in queries.chunks(SERIAL_BUFFER_QUERIES) {
        for (q, chunk_res) in batch.iter().zip(buffer.chunks_exact_mut(BYTES_PER_QUERY)) {
            let commitment = match previous {
                Some((index, bytes)) if index == q.commitment => bytes,
                _ => {
                    let bytes = commitments[q.commitment as usize].to_bytes();
                    previous = Some((q.commitment, bytes));
                    bytes
                }
            };
            write_query_bytes(
                chunk_res,
                &commitment,
                &domain_point_bytes(q.point),
                &q.result,
            );
        }
        transcript.append_raw(&buffer[..batch.len() * BYTES_PER_QUERY]);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MultiPointProof {
    open_proof: IPAProof,
    g_x_comm: Element,
}

impl MultiPointProof {
    /// `D`, then the IPA proof; `D` is decoded in the same batch as the proof's points.
    ///
    /// # Errors
    ///
    /// [`SerdeError::InvalidData`](crate::SerdeError::InvalidData) if `bytes` is not as long as
    /// a proof for `poly_degree`, if a point does not decode, or if `a` is not canonical.
    pub fn from_bytes(bytes: &[u8], poly_degree: usize) -> crate::IOResult<MultiPointProof> {
        let (mut leading, open_proof) = IPAProof::from_bytes_after(bytes, poly_degree, 1)?;
        let g_x_comm = leading.pop().expect("one leading point");
        Ok(MultiPointProof {
            open_proof,
            g_x_comm,
        })
    }
    pub fn to_bytes(&self) -> crate::IOResult<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.open_proof.serialized_size() + 32);
        bytes.extend(self.g_x_comm.to_bytes());

        bytes.extend(self.open_proof.to_bytes()?);
        Ok(bytes)
    }
}

impl MultiPointProof {
    pub fn check(
        &self,
        crs: &CRS,
        precomp: &PrecomputedWeights,
        queries: &[VerifierQuery],
        transcript: &mut Transcript,
    ) -> bool {
        transcript.domain_sep(b"multiproof");
        // 1. Compute `r`
        //
        // Add points and evaluations
        record_query_transcript(transcript, queries);

        let r = transcript.challenge_scalar(b"r");
        let powers_of_r = powers_of_par(r, queries.len());

        // 2. Compute `t`
        transcript.append_point(b"D", &self.g_x_comm);
        let t = transcript.challenge_scalar(b"t");

        // 3. Compute g_2(t)
        //
        // A handful of field operations per query: serial execution beats
        // waking the thread pool even for tens of thousands of queries.
        let mut g2_den: Vec<_> = queries.iter().map(|query| t - query.point).collect();

        serial_batch_inversion_and_mul(&mut g2_den, &Fr::one());

        let helper_scalars: Vec<_> = powers_of_r
            .into_iter()
            .zip(g2_den)
            .map(|(r_i, den_inv)| den_inv * r_i)
            .collect();

        let g2_t: Fr = helper_scalars
            .iter()
            .zip(queries.iter())
            .map(|(r_i_den_inv, query)| *r_i_den_inv * query.result)
            .sum();

        //4. Compute [g_1(X)] = E
        //
        // Queries arrive grouped per trie node, so runs of consecutive queries
        // share one commitment. Summing the scalars of each run first shrinks
        // the multiexp from one point per query to one point per node, which
        // is where verification time is spent for large witnesses.
        let mut comms: Vec<Element> = Vec::with_capacity(queries.len());
        let mut comm_scalars: Vec<Fr> = Vec::with_capacity(queries.len());
        for (query, scalar) in queries.iter().zip(helper_scalars.iter()) {
            match (comms.last(), comm_scalars.last_mut()) {
                (Some(last), Some(acc)) if *last == query.commitment => *acc += scalar,
                _ => {
                    comms.push(query.commitment);
                    comm_scalars.push(*scalar);
                }
            }
        }

        let g1_comm = multi_scalar_mul(&comms, &comm_scalars);

        transcript.append_point(b"E", &g1_comm);

        // E - D
        let g3_comm = g1_comm - self.g_x_comm;

        // Check IPA
        let b = LagrangeBasis::evaluate_lagrange_coefficients(precomp, crs.n, t); // TODO: we could put this as a method on PrecomputedWeights

        self.open_proof
            .verify_multiexp(transcript, crs, b, g3_comm, t, g2_t)
    }

    /// [`Self::check`] over indexed queries: the same transcript, the same challenges and the
    /// same acceptance for the queries `(commitments[q.commitment], q.point, q.result)`, with
    /// the multiexp over `commitments` itself — each commitment's scalar the sum of its
    /// queries' `r^i / (t − z_i)` — instead of over one copied point per query. Returns
    /// `false` for an index outside `commitments` or a point outside the domain.
    ///
    /// Every query's point is one of the domain's `n` points, so the `1 / (t − z_i)` of its
    /// helper is one of the `n` inverses `1 / (t − j)`: those are computed once, by one batch
    /// inversion, and they are also what the Lagrange coefficients at `t` are made of
    /// (`A(t) / (A'(j) · (t − j))`), where [`Self::check`] inverts one denominator per query and
    /// the `n` of the coefficients again. The field arithmetic runs on the calling thread: a
    /// few products per query, less than a hand-off to the thread pool and back costs.
    ///
    /// # Panics
    ///
    /// If `precomp` holds the weights of a domain smaller than the CRS's `n` points: they are
    /// read for every point of the domain. `precomp` and `crs` are meant to be built for the same
    /// domain, as SALT's are.
    pub fn check_indexed(
        &self,
        crs: &CRS,
        precomp: &PrecomputedWeights,
        commitments: &[AffineElement],
        queries: &[IndexedQuery],
        transcript: &mut Transcript,
    ) -> bool {
        let n = crs.n;
        if queries
            .iter()
            .any(|q| q.commitment as usize >= commitments.len() || q.point as usize >= n)
        {
            return false;
        }

        transcript.domain_sep(b"multiproof");
        // 1. Compute `r`
        //
        // Add points and evaluations
        record_indexed_query_transcript(transcript, commitments, queries);

        let r = transcript.challenge_scalar(b"r");

        // 2. Compute `t`
        transcript.append_point(b"D", &self.g_x_comm);
        let t = transcript.challenge_scalar(b"t");

        // 3. 1 / (t − j) for every domain point j, and A(t) = Π (t − j). A zero t − j (t a
        // domain point) stays zero, as in the per-query inversion and the Lagrange coefficients
        // it replaces, and so does A(t).
        let mut inverses = Vec::with_capacity(n);
        let mut t_minus_j = t;
        let mut a_t = Fr::one();
        for _ in 0..n {
            inverses.push(t_minus_j);
            a_t *= t_minus_j;
            t_minus_j -= Fr::one();
        }
        serial_batch_inversion_and_mul(&mut inverses, &Fr::one());

        // 4. g_2(t), and each commitment's scalar for [g_1(X)]
        //
        // helper_i = r^i / (t − z_i); g_2(t) = Σ helper_i · y_i; the multiexp scalar of a
        // commitment is the sum of the helpers of the queries that open it.
        let mut comm_scalars = vec![Fr::zero(); commitments.len()];
        let mut g2_t = Fr::zero();
        let mut r_i = Fr::one();
        for query in queries {
            let helper = inverses[query.point as usize] * r_i;
            g2_t += helper * query.result;
            comm_scalars[query.commitment as usize] += helper;
            r_i *= r;
        }

        // 5. Compute [g_1(X)] = E
        let g1_comm = multi_scalar_mul_affine(commitments, &comm_scalars);

        transcript.append_point(b"E", &g1_comm);

        // E - D
        let g3_comm = g1_comm - self.g_x_comm;

        // Check IPA, with the Lagrange coefficients at t: A(t) / (A'(j) · (t − j))
        let b: Vec<Fr> = inverses
            .iter()
            .enumerate()
            .map(|(j, inverse)| a_t * precomp.get_inverse_barycentric_weight(j) * inverse)
            .collect();

        self.open_proof
            .verify_multiexp(transcript, crs, b, g3_comm, t, g2_t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::{test_rng, UniformRand};
    use std::vec;

    #[test]
    fn open_multiproof_lagrange() {
        use ark_std::One;

        let poly = LagrangeBasis::new(vec![
            Fr::one(),
            Fr::from(10u128),
            Fr::from(200u128),
            Fr::from(78u128),
        ]);
        let n = poly.values().len();

        let point = 1;
        let y_i = poly.evaluate_in_domain(point);

        let crs = CRS::new(n, b"random seed");
        let poly_comm = crs.commit_lagrange_poly(&poly);

        let prover_query = ProverQuery {
            commitment: poly_comm,
            poly: poly.into(),
            point,
            result: y_i,
        };

        let precomp = PrecomputedWeights::new(n);

        let mut transcript = Transcript::new(b"foo");
        let multiproof = MultiPoint::open(
            crs.clone(),
            &precomp,
            &mut transcript,
            vec![prover_query.clone()],
        );

        let mut transcript = Transcript::new(b"foo");
        let verifier_query: VerifierQuery = prover_query.into();
        assert!(multiproof.check(&crs, &precomp, &[verifier_query], &mut transcript));
    }

    #[test]
    fn open_multiproof_lagrange_2_polys() {
        use ark_std::One;

        let poly = LagrangeBasis::new(vec![
            Fr::one(),
            Fr::from(10u128),
            Fr::from(200u128),
            Fr::from(78u128),
        ]);
        let n = poly.values().len();

        let z_i = 1;
        let y_i = poly.evaluate_in_domain(z_i);
        let x_j = 2;
        let y_j = poly.evaluate_in_domain(x_j);

        let crs = CRS::new(n, b"random seed");
        let poly_comm = crs.commit_lagrange_poly(&poly);

        let prover_query_i = ProverQuery {
            commitment: poly_comm,
            poly: poly.clone().into(),
            point: z_i,
            result: y_i,
        };
        let prover_query_j = ProverQuery {
            commitment: poly_comm,
            poly: poly.into(),
            point: x_j,
            result: y_j,
        };

        let precomp = PrecomputedWeights::new(n);

        let mut transcript = Transcript::new(b"foo");
        let multiproof = MultiPoint::open(
            crs.clone(),
            &precomp,
            &mut transcript,
            vec![prover_query_i.clone(), prover_query_j.clone()],
        );

        let mut transcript = Transcript::new(b"foo");
        let verifier_query_i: VerifierQuery = prover_query_i.into();
        let verifier_query_j: VerifierQuery = prover_query_j.into();
        assert!(multiproof.check(
            &crs,
            &precomp,
            &[verifier_query_i, verifier_query_j],
            &mut transcript,
        ));
    }
    #[test]
    fn test_ipa_consistency() {
        use crate::math_utils::inner_product;
        use banderwagon::trait_defs::*;
        let n = 256;
        let crs = CRS::new(n, b"eth_verkle_oct_2021");
        let precomp = PrecomputedWeights::new(n);
        let input_point = Fr::from(2101_u128);

        let poly: Vec<Fr> = (0..n).map(|i| Fr::from(((i % 32) + 1) as u128)).collect();
        let polynomial = LagrangeBasis::new(poly.clone());
        let commitment = crs.commit_lagrange_poly(&polynomial);
        assert_eq!(
            hex::encode(commitment.to_bytes()),
            "1b9dff8f5ebbac250d291dfe90e36283a227c64b113c37f1bfb9e7a743cdb128"
        );

        let mut prover_transcript = Transcript::new(b"test");
        let b = LagrangeBasis::evaluate_lagrange_coefficients(&precomp, crs.n, input_point);
        let proof = crate::ipa::create(
            &mut prover_transcript,
            crs.clone(),
            poly.clone(),
            commitment,
            b.clone(),
            input_point,
        );

        let p_challenge = prover_transcript.challenge_scalar(b"state");
        let mut bytes = [0u8; 32];
        p_challenge.serialize_compressed(&mut bytes[..]).unwrap();
        assert_eq!(
            hex::encode(bytes),
            "6332c17c4534a52d4d8c44ab22d143bd071050e7f25238137b18675c9953850c"
        );

        let mut verifier_transcript = Transcript::new(b"test");
        let output_point = inner_product(&poly, &b);
        let mut bytes = [0u8; 32];
        output_point.serialize_compressed(&mut bytes[..]).unwrap();
        assert_eq!(
            hex::encode(bytes),
            "4a353e70b03c89f161de002e8713beec0d740a5e20722fd5bd68b30540a33208"
        );

        assert!(proof.verify_multiexp(
            &mut verifier_transcript,
            &crs,
            b,
            commitment,
            input_point,
            output_point,
        ));

        let v_challenge = verifier_transcript.challenge_scalar(b"state");
        assert_eq!(p_challenge, v_challenge);

        // Check that serialization and deserialization is consistent
        let bytes = proof.to_bytes().unwrap();
        let deserialized_proof = IPAProof::from_bytes(&bytes, crs.n).unwrap();
        assert_eq!(deserialized_proof, proof);

        // Check that serialization is consistent with other implementations
        let got = hex::encode(&bytes);
        let expected = "2827a99a1c4af64086fc4e0abdb723b4ab2884b95313dcacd9f3d9f145da769666734f5bd65bf868a15cd436df1cc545156e825ae96342bc815c40f2a65c661d51793eb547a4e7d2539ca28a0b404bb8c7d7be4b4f266db0e917ef4535f2432c3a4eeff260fe989738f5d5fd92f32ba57cdf1ccfce348989f63b527605ac03c355ad804584867bb3acc583a3de86f19cec757ab64f64260d0094bc0661b969bf46db6f9f262a65cc416aa3cb6e71f39fcb0743b6e26c60a6a50b285ae296620159c9ebb7136e72708a37323e88d3e41e0950f91402665d0464fae7ffb8de0bbf6b83e8b5ea4e8b5256b96664d6efd627ce66e64db4928514a592992c6b682aac564665b67e62b9af40d6b5794295345417f2c0394e16342135823bae31685596155a2c8bfb7b27c5aa6c460fe712a6b0610b5fa887dca0894bf13456129ff5a9019ad363a6a9c5a7459d44d974c14837104ce17619ecb2679a05ab811608ad9729a4344a698d3baf40d9a4bdac8e23a06f5009219c3f88b1331bb107e9313afe1e0219e32ccdd31a48d4c023f8ee6b6e42a71756136abbb01af78a0c6881f0da4a4a1b34e9955f4c3e8eb8822f693d74052f830243804f5e3e6e576a8ed47ceb0524f2fac4e6067021d7042880852d2094c31d5202b7ea7b2bcf2c32f1069f0f462057f909ddd6e251377a067f5bde437bae7faa183777cd253aa6f32392c70b012552b98261341d4ba6d2e58bd7c7ef4c2374df4d01b55fa6f1b12bbc689c00";
        assert_eq!(got, expected)
    }

    #[test]
    fn multiproof_consistency() {
        use banderwagon::trait_defs::*;
        let n = 256;
        let crs = CRS::new(n, b"eth_verkle_oct_2021");
        let precomp = PrecomputedWeights::new(n);

        // 1 to 32 repeated 8 times
        let poly_a: Vec<Fr> = (0..n).map(|i| Fr::from(((i % 32) + 1) as u128)).collect();
        let polynomial_a = LagrangeBasis::new(poly_a.clone());
        // 32 to 1 repeated 8 times
        let poly_b: Vec<Fr> = (0..n)
            .rev()
            .map(|i| Fr::from(((i % 32) + 1) as u128))
            .collect();
        let polynomial_b = LagrangeBasis::new(poly_b.clone());

        let point_a = 0;
        let y_a = Fr::one();

        let point_b = 0;
        let y_b = Fr::from(32_u128);

        let poly_comm_a = crs.commit_lagrange_poly(&polynomial_a);
        let poly_comm_b = crs.commit_lagrange_poly(&polynomial_b);

        let prover_query_a = ProverQuery {
            commitment: poly_comm_a,
            poly: polynomial_a.into(),
            point: point_a,
            result: y_a,
        };
        let prover_query_b = ProverQuery {
            commitment: poly_comm_b,
            poly: polynomial_b.into(),
            point: point_b,
            result: y_b,
        };

        let mut prover_transcript = Transcript::new(b"test");
        let multiproof = MultiPoint::open(
            crs.clone(),
            &precomp,
            &mut prover_transcript,
            vec![prover_query_a.clone(), prover_query_b.clone()],
        );

        let p_challenge = prover_transcript.challenge_scalar(b"state");
        let mut bytes = [0u8; 32];
        p_challenge.serialize_compressed(&mut bytes[..]).unwrap();
        assert_eq!(
            hex::encode(bytes),
            "91e9dc7ca3c84957ec97b482ba45c298301f55f1373dcfe99a22a08482862311"
        );

        let mut verifier_transcript = Transcript::new(b"test");
        let verifier_query_a: VerifierQuery = prover_query_a.into();
        let verifier_query_b: VerifierQuery = prover_query_b.into();
        assert!(multiproof.check(
            &crs,
            &precomp,
            &[verifier_query_a, verifier_query_b],
            &mut verifier_transcript
        ));

        // Check that serialization and deserialization is consistent
        let bytes = multiproof.to_bytes().unwrap();
        let deserialized_proof = MultiPointProof::from_bytes(&bytes, crs.n).unwrap();
        assert_eq!(deserialized_proof, multiproof);

        // Check that serialization is consistent with other implementations
        let got = hex::encode(bytes);
        let expected = "4f53588244efaf07a370ee3f9c467f933eed360d4fbf7a19dfc8bc49b67df47152d70c8ce788b897b4c7abc5dd8be1eeb658cc4f253501f2e0ee5c838ed5da6f397dc09a7a6624295fd10e174c5656b5c0e6ad9ca29a091019b1b2c9668869530e8b13a2358e4133feb463cfe86329fea452ca64965c31b7ec9538ad7f2fdd3f598b3add61473baa75951d0f58495be972283a2aee3c4c6e3655c4fce9a691d3719e7ec68e927e6ff6038f144820137f1aaba908daae8997abc1fda957f942703dd0e2b36facd51f62a16e5d6271f06cddf69766f525a3ba5c6ed7f0b8fa22d663e9b22a8c55c224115de6066e5cb497c16cfdf37757ebf22aa407f80b3cadf23cc3bd8f29b6c7ea4ae92167aecc02f9ab4421f7d8791bccb92a1c8c5e58373845f5ae0f83ec83311cc3e9a28a9b92d71a8238bd0bd21bd860ba4820e0f1bbc0387950897024ab43c09ba7a92c8522d165043e5da894d838db9f7a93ff7f98135faf4d94a84c0250bef4bfa4c7105c623da148b8fa5a674830839307d2f6bc2d4dfdc0a099347e37c64601bda2cfd456f7a5579d4d2cd0a102c0427bcb90d52b146d9cb14e30a39ea92e0461feb48d02874f5a37d930f026be83f5437e92b595340f4f2e4e1e308ca89fb02fc02e433f4b07949b1f3a6512045b92549096f6d60010d3d357dfeaf035d577e3c9b8715bd6feab808a3d392663159ef7c17c8a1c3c85d960bbb8581bbc344674b2d1e8c34293fdb8a39c53a4727b5637c5b4e69a83a34d1540c031ed38b50a6fc8717f0138136ef8661b38ceda6250053a08ba05";
        assert_eq!(got, expected)
    }

    /// The proof's points, `D` then the IPA's `L` and `R`, are decoded in one batch: a proof
    /// decodes to the one it was encoded from, and bytes that are not a point in any of the
    /// seventeen positions, or a scalar `a` that is not canonical, fail the whole proof.
    #[test]
    fn from_bytes_rejects_any_invalid_point() {
        let n = 256;
        let proof = one_query_proof(n);
        let bytes = proof.to_bytes().unwrap();
        assert_eq!(bytes.len(), (1 + 2 * 8 + 1) * 32);
        assert_eq!(MultiPointProof::from_bytes(&bytes, n).unwrap(), proof);
        for position in 0..18 {
            let mut bad = bytes.clone();
            bad[position * 32..(position + 1) * 32].copy_from_slice(&[0xff; 32]);
            assert!(
                MultiPointProof::from_bytes(&bad, n).is_err(),
                "position {position}"
            );
        }
    }

    /// A proof's bytes come from the wire: any length but `D`, the IPA's `L` and `R` and `a` is
    /// refused with an error, not a panic, and the IPA proof alone is the same bytes without `D`.
    #[test]
    fn from_bytes_rejects_a_wrong_length() {
        let n = 256;
        let proof = one_query_proof(n);
        let bytes = proof.to_bytes().unwrap();
        let len = bytes.len();
        assert_eq!(MultiPointProof::from_bytes(&bytes, n).unwrap(), proof);
        assert_eq!(
            IPAProof::from_bytes(&bytes[32..], n).unwrap(),
            proof.open_proof
        );

        let mut longer = bytes.clone();
        longer.extend_from_slice(&bytes[..32]);
        for wrong in [0, 1, 31, 32, len - 32, len - 1] {
            assert!(
                MultiPointProof::from_bytes(&bytes[..wrong], n).is_err(),
                "{wrong} bytes"
            );
        }
        for wrong in [len + 1, len + 32] {
            assert!(
                MultiPointProof::from_bytes(&longer[..wrong], n).is_err(),
                "{wrong} bytes"
            );
        }
        assert!(IPAProof::from_bytes(&bytes, n).is_err());
        assert!(IPAProof::from_bytes(&bytes[33..], n).is_err());
    }

    /// A proof that the polynomial `i + 1` over a domain of `n` evaluates to 4 at 3.
    fn one_query_proof(n: usize) -> MultiPointProof {
        let crs = CRS::new(n, b"random seed");
        let precomp = PrecomputedWeights::new(n);
        let poly = LagrangeBasis::new((0..n).map(|i| Fr::from(i as u128 + 1)).collect());
        let query = ProverQuery {
            commitment: crs.commit_lagrange_poly(&poly),
            poly: poly.into(),
            point: 3,
            result: Fr::from(4u128),
        };
        MultiPoint::open(crs, &precomp, &mut Transcript::new(b"t"), vec![query])
    }

    /// The committer-accelerated prover must emit byte-identical proofs to
    /// the generic prover: it computes the same group elements, only through
    /// fixed-base precomputation instead of generator folding.
    #[test]
    fn open_with_committer_matches_open() {
        let n = 256;
        let crs = CRS::new(n, b"random seed");
        let committer = crs.committer(6);
        let precomp = PrecomputedWeights::new(n);

        let mut rng = test_rng();
        let queries: Vec<ProverQuery> = (0..7)
            .map(|i| {
                let poly = LagrangeBasis::new((0..n).map(|_| Fr::rand(&mut rng)).collect());
                let commitment = crs.commit_lagrange_poly(&poly);
                let point = (i * 41) % n;
                ProverQuery {
                    commitment,
                    result: poly.evaluate_in_domain(point),
                    poly: poly.into(),
                    point,
                }
            })
            .collect();

        let generic = MultiPoint::open(
            crs.clone(),
            &precomp,
            &mut Transcript::new(b"st"),
            queries.clone(),
        );
        let accelerated = MultiPoint::open_with_committer(
            &crs,
            &committer,
            &precomp,
            &mut Transcript::new(b"st"),
            queries.clone(),
        );

        assert_eq!(
            generic.to_bytes().unwrap(),
            accelerated.to_bytes().unwrap(),
            "committer-accelerated proof must be byte-identical"
        );

        let verifier_queries: Vec<VerifierQuery> = queries.into_iter().map(Into::into).collect();
        assert!(accelerated.check(
            &crs,
            &precomp,
            &verifier_queries,
            &mut Transcript::new(b"st")
        ));
    }

    #[test]
    fn record_query_transcript_consistency() {
        let (prover_queries, verifier_queries) = generate_test_queries(100);

        let prover_state = prover_query_transcript(&prover_queries);
        let verifier_state = verifier_query_transcript(&verifier_queries);

        let mut transcript = Transcript::new(b"");
        record_query_transcript(&mut transcript, &prover_queries);
        let prover_state2 = transcript.pending_digest();

        assert_eq!(prover_state, prover_state2);

        let mut transcript = Transcript::new(b"");
        record_query_transcript(&mut transcript, &verifier_queries);
        let verifier_state2 = transcript.pending_digest();

        assert_eq!(verifier_state, verifier_state2);

        // Indexed queries over a shared commitment slice: the same bytes again, across chunk
        // boundaries (more queries than one transcript chunk) and below one chunk, where the
        // indexed form writes on the calling thread. Each commitment is opened by a run of
        // consecutive queries, at different points, and again by runs further on, in every chunk.
        let mut rng = test_rng();
        let commitments: Vec<Element> = (0..97)
            .map(|_| Element::prime_subgroup_generator() * Fr::rand(&mut rng))
            .collect();
        let indexed: Vec<IndexedQuery> = (0..3 * TRANSCRIPT_CHUNK_QUERIES + 17)
            .map(|i| IndexedQuery {
                commitment: ((i / 3) % commitments.len()) as u32,
                point: (i % 256) as u32,
                result: Fr::rand(&mut rng),
            })
            .collect();
        let verifier_queries: Vec<VerifierQuery> = indexed
            .iter()
            .map(|q| VerifierQuery {
                commitment: commitments[q.commitment as usize],
                point: Fr::from(q.point),
                result: q.result,
            })
            .collect();
        let affine: Vec<AffineElement> = commitments.iter().map(|c| (*c).into()).collect();
        for n in [
            0,
            1,
            SERIAL_BUFFER_QUERIES,
            SERIAL_BUFFER_QUERIES + 1,
            TRANSCRIPT_CHUNK_QUERIES - 1,
            TRANSCRIPT_CHUNK_QUERIES,
            indexed.len(),
        ] {
            let mut transcript = Transcript::new(b"");
            record_indexed_query_transcript(&mut transcript, &affine, &indexed[..n]);
            let mut expected = Transcript::new(b"");
            record_query_transcript(&mut expected, &verifier_queries[..n]);
            assert_eq!(
                transcript.pending_digest(),
                expected.pending_digest(),
                "{n} queries"
            );
        }
    }

    /// `check_indexed` accepts exactly what `check` accepts, on a proof whose queries open a
    /// few polynomials at many points (the trie witness shape), with the queries grouped by
    /// polynomial and interleaved across them, and refuses a tampered result, a commitment index
    /// outside the slice and a point outside the domain.
    #[test]
    fn check_indexed_matches_check() {
        let mut rng = test_rng();
        let crs = CRS::new(32, b"random seed");
        let precomp = PrecomputedWeights::new(32);

        let polys: Vec<LagrangeBasis> = (0..5)
            .map(|_| LagrangeBasis::new((0..32).map(|_| Fr::rand(&mut rng)).collect()))
            .collect();
        let comms: Vec<Element> = polys.iter().map(|p| crs.commit_lagrange_poly(p)).collect();
        let affine: Vec<AffineElement> = comms.iter().map(|c| AffineElement::from(*c)).collect();

        // (polynomial, point) pairs: grouped by polynomial, then interleaved across them
        let mut grouped = Vec::new();
        for i in 0..polys.len() {
            for point in (0..32).step_by(1 + i) {
                grouped.push((i, point));
            }
        }
        let mut interleaved = grouped.clone();
        interleaved.sort_by_key(|&(i, point)| (point, i));

        for pairs in [grouped, interleaved] {
            let mut prover_queries = Vec::new();
            let mut indexed = Vec::new();
            for &(i, point) in &pairs {
                let result = polys[i].evaluate_in_domain(point);
                prover_queries.push(ProverQuery {
                    commitment: comms[i],
                    poly: polys[i].clone().into(),
                    point,
                    result,
                });
                indexed.push(IndexedQuery {
                    commitment: i as u32,
                    point: point as u32,
                    result,
                });
            }
            let verifier_queries: Vec<VerifierQuery> =
                prover_queries.iter().cloned().map(Into::into).collect();

            let mut prover_transcript = Transcript::new(b"test");
            let proof = MultiPoint::open(
                crs.clone(),
                &precomp,
                &mut prover_transcript,
                prover_queries,
            );

            let mut t1 = Transcript::new(b"test");
            assert!(proof.check(&crs, &precomp, &verifier_queries, &mut t1));
            let mut t2 = Transcript::new(b"test");
            assert!(proof.check_indexed(&crs, &precomp, &affine, &indexed, &mut t2));
            assert_eq!(t1.pending_digest(), t2.pending_digest());

            let mut tampered = indexed.clone();
            tampered[3].result += Fr::one();
            let mut t3 = Transcript::new(b"test");
            assert!(!proof.check_indexed(&crs, &precomp, &affine, &tampered, &mut t3));

            let mut out_of_range = indexed.clone();
            out_of_range[0].commitment = comms.len() as u32;
            let mut t4 = Transcript::new(b"test");
            assert!(!proof.check_indexed(&crs, &precomp, &affine, &out_of_range, &mut t4));

            let mut off_domain = indexed.clone();
            off_domain[0].point = crs.n as u32;
            let mut t5 = Transcript::new(b"test");
            assert!(!proof.check_indexed(&crs, &precomp, &affine, &off_domain, &mut t5));
        }
    }

    fn generate_test_queries(size: usize) -> (Vec<ProverQuery>, Vec<VerifierQuery>) {
        let mut rng = test_rng();

        let poly = LagrangeBasis::new(vec![
            Fr::one(),
            Fr::from(10u128),
            Fr::from(200u128),
            Fr::from(78u128),
            Fr::from(400u128),
            Fr::from(34u128),
            Fr::from(10u128),
        ]);

        let prover_queries: Vec<_> = (0..size)
            .map(|i| {
                let random_scalar = Fr::rand(&mut rng);
                let random_element = Element::prime_subgroup_generator() * random_scalar;

                ProverQuery {
                    commitment: random_element,
                    poly: poly.clone().into(),
                    point: i % 7,
                    result: random_scalar,
                }
            })
            .collect();

        let verifier_queries: Vec<VerifierQuery> = prover_queries
            .iter()
            .map(|query| VerifierQuery {
                commitment: query.commitment,
                point: Fr::from(query.point as u128),
                result: query.result,
            })
            .collect();

        (prover_queries, verifier_queries)
    }

    fn prover_query_transcript(queries: &[ProverQuery]) -> [u8; 32] {
        let mut transcript = Transcript::new(b"");

        for query in queries.iter() {
            transcript.append_point(b"C", &query.commitment);
            transcript.append_scalar(b"z", &Fr::from(query.point as u128));
            // XXX: note that since we are always opening on the domain
            // the prover does not need to pass y_i explicitly
            // It's just an index operation on the lagrange basis
            transcript.append_scalar(b"y", &query.result)
        }
        transcript.pending_digest()
    }

    fn verifier_query_transcript(queries: &[VerifierQuery]) -> [u8; 32] {
        let mut transcript = Transcript::new(b"");

        for query in queries.iter() {
            transcript.append_point(b"C", &query.commitment);
            transcript.append_scalar(b"z", &query.point);
            transcript.append_scalar(b"y", &query.result);
        }
        transcript.pending_digest()
    }
}
