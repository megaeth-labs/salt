use crate::decoder_arithmetic::{
    decode_uncompressed_unchecked, denominator, numerator, subgroup_check,
};
use crate::lanes::{ChunkDecode, LaneDecoder, LaneMsm, CHUNK, TASK_CHUNKS};
use ark_ec::{CurveGroup, PrimeGroup};
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq};
use ark_ff::{serial_batch_inversion_and_mul, Field, One, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, SerializationError};

use core::{
    hash::{Hash, Hasher},
    iter::Sum,
    ops::{Add, AddAssign, Mul, Neg, Sub},
};
use salt_macros::prelude::*;
use salt_macros::{chunks, chunks_mut, num_threads};
use std::vec::Vec;

pub use ark_ed_on_bls12_381_bandersnatch::Fr;

#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct Element(pub(crate) EdwardsProjective);

impl PartialEq for Element {
    /// Checks equality in the banderwagon quotient group.
    ///
    /// This implements the banderwagon equality check where points `(x, y)` and `(-x, -y)`
    /// are considered equivalent. Instead of checking exact point equality, this verifies
    /// whether `x₁/y₁ == x₂/y₂` by computing `x₁ * y₂ == x₂ * y₁` (avoiding division).
    ///
    /// This quotient group construction reduces the Bandersnatch curve to prime order by
    /// identifying point pairs that differ only in sign, effectively merging `(x, y)` with
    /// `(-x, -y)` as the same group element.
    ///
    /// # Preconditions
    ///
    /// Both `self` and `other` must be valid banderwagon elements that have passed the
    /// subgroup check (verifying that `1 - ax²` is a quadratic residue). This ensures:
    /// - The points lie in the correct prime-order subgroup
    /// - Points at infinity (with `y = 0`) are excluded
    fn eq(&self, other: &Self) -> bool {
        quotient_eq((self.0.x, self.0.y), (other.0.x, other.0.y))
    }
}

/// The quotient group's equality on `(x, y)` (projective `X`, `Y` or affine `x`, `y`: only their
/// ratio matters): `x₁ · y₂ == x₂ · y₁`, the invalid but dangerous `(0, 0)` equal to nothing.
fn quotient_eq((x1, y1): (Fq, Fq), (x2, y2): (Fq, Fq)) -> bool {
    if x1.is_zero() & y1.is_zero() {
        return false;
    }
    if x2.is_zero() & y2.is_zero() {
        return false;
    }
    (x1 * y2) == (x2 * y1)
}

impl Element {
    /// Serializes this element to a 32-byte compressed representation.
    ///
    /// This implements the banderwagon serialization strategy: `sign(y) × x`.
    /// The serialized form ensures that equivalent points `(x, y)` and `(-x, -y)`
    /// produce identical byte arrays, maintaining the quotient group structure.
    ///
    /// # Serialization Strategy
    ///
    /// - If `y` is positive (lexicographically larger): serialize `x`
    /// - If `y` is negative (lexicographically smaller): serialize `-x`
    ///
    /// This works because `sign(-y) × (-x) = sign(y) × x`, ensuring equivalent
    /// points map to the same representation.
    ///
    /// # Returns
    ///
    /// A 32-byte array in big-endian format for interoperability.
    ///
    /// # Panics
    ///
    /// Panics if serialization fails (should never occur for valid elements).
    pub fn to_bytes(&self) -> [u8; 32] {
        AffineElement::from(*self).to_bytes()
    }

    /// Deserializes a banderwagon element from a 32-byte compressed representation.
    ///
    /// # Deserialization Process
    ///
    /// 1. Interpret the input bytes as the field element `x`
    /// 2. Reconstruct the curve point from `x` (choosing positive y-coordinate)
    /// 3. Perform subgroup check
    ///
    /// # Returns
    ///
    /// - `Ok(Element)` if deserialization succeeds and passes validation
    /// - `Err(SerializationError)` if the bytes are invalid, the point doesn't exist,
    ///   or the subgroup check fails
    ///
    /// # Security
    ///
    /// This is the **safe** deserialization path. Always use this for untrusted input.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Element, SerializationError> {
        Self::decode(bytes).map(|point| Element(point.into()))
    }

    /// The point [`Element::from_bytes`] decodes, in the affine form the decode computes it in.
    fn decode(bytes: [u8; 32]) -> Result<EdwardsAffine, SerializationError> {
        let x = x_from_bytes(bytes)?;
        let x_sq = x.square();
        Self::from_x(x, x_sq, || {
            // `d` is not a square, so `d·x² − 1` is never zero; were it zero, this panics
            denominator(x_sq)
                .inverse()
                .expect("d·x² − 1 is nonzero: d is not a square")
        })
    }

    /// The decode [`Element::from_bytes`] runs on a parsed `x`, given `x_sq = x²`: the affine point
    /// with positive `y` if one exists and lies in the prime subgroup. `den_inv` yields
    /// `1 / (d·x² − 1)`, so that a batch can share the inversion.
    ///
    /// The subgroup check runs first: it needs neither the inverse nor the square root and costs
    /// less than the two of them, so an `x` off the subgroup is rejected without them (`den_inv`
    /// is not called for it).
    fn from_x(
        x: Fq,
        x_sq: Fq,
        den_inv: impl FnOnce() -> Fq,
    ) -> Result<EdwardsAffine, SerializationError> {
        // Verify the point `x` belongs to is in the correct subgroup
        if !subgroup_check(x_sq) {
            return Err(SerializationError::InvalidData);
        }

        // Construct a point that is on the curve
        Self::get_point_from_x(x, x_sq, den_inv()).ok_or(SerializationError::InvalidData)
    }

    /// Deserializes many 32-byte compressed elements: all of them, in input order, where
    /// [`Element::from_bytes`] accepts every input, and otherwise the error it returns for an input
    /// it rejects.
    ///
    /// The inputs are split into tasks decoded in parallel with the `parallel` feature: about four
    /// per thread, at most 128 points each, and on the vector path whole chunks of 32 points. Within
    /// a task the denominators of `y² = n/d` share one inversion.
    ///
    /// On an `x86_64` host with AVX-512 IFMA (and the `std` feature) the subgroup check, the inversion
    /// and the square root run eight points per vector register, 32 points per chunk, a short last
    /// chunk padded unless the scalar path decodes its few points for less. A point the vector path
    /// returns no root for is decoded by [`Element::from_bytes`] itself, so every rejection is the
    /// scalar decoder's and the vector path cannot reject an input the scalar path accepts. A point
    /// it does return a root for is accepted as the vector path decoded it.
    ///
    /// The decode stops at the first input it rejects: its task ends there, and no task starts
    /// after one has failed (a task already running on another thread ends at its own first
    /// rejection, or completes). A batch with an invalid input is therefore not decoded to its end.
    ///
    /// The elements come back as an iterator over the tasks' outputs rather than one `Vec`, so that
    /// a caller collecting them (into a map, say) copies each element once: gathering them into a
    /// single vector first is a serial copy, 0.14 ms for 20,000 points on an EPYC 9B45, where the
    /// vector lanes decode them into a map in 1.8 ms on 32 threads.
    pub fn from_bytes_batch(
        bytes: &[[u8; 32]],
    ) -> Result<impl Iterator<Item = Element>, SerializationError> {
        // collecting into a `Result` is what stops the decode: rayon schedules no further task
        // once one has returned an error, and a serial iterator stops at it
        let tasks: Vec<Vec<Element>> = chunks!(bytes, decode_task_len(bytes.len()))
            .map(|task| Self::decode_task(task).map(to_elements))
            .collect::<Result<_, _>>()?;
        Ok(tasks.into_iter().flatten())
    }

    /// [`Element::from_bytes_batch`] as one task on the calling thread: on the vector lanes where
    /// this host has them, otherwise the scalar decode with the inversions shared by the batch. It
    /// is for a handful of points, such as a proof's: where the lanes are missing,
    /// `from_bytes_batch` cuts a batch that small into one-point tasks for the thread pool, and a
    /// caller outside the pool waits for that hand-off, the longer the busier the pool is.
    pub fn from_bytes_batch_serial(bytes: &[[u8; 32]]) -> Result<Vec<Element>, SerializationError> {
        Self::decode_task(bytes).map(to_elements)
    }

    /// One task of [`AffineElement::from_bytes_batch`] (and of [`Element::from_bytes_batch`]), on
    /// the vector lanes where this host has them: the points in the affine form the decode computes
    /// them in.
    fn decode_task(bytes: &[[u8; 32]]) -> Result<Vec<AffineElement>, SerializationError> {
        match lane_decoder() {
            Some(lanes) => Self::decode_task_lanes(bytes, lanes),
            None => Self::decode_task_scalar(bytes),
        }
    }

    /// [`Element::from_bytes`] on every input up to the first it rejects, with the inversions of
    /// `y² = n/d` shared by the task: one inversion and three products per point instead of an
    /// inversion each. Bytes that are not a canonical `x` end the task with `from_bytes`'s error
    /// before anything is inverted.
    ///
    /// # Panics
    ///
    /// On a zero denominator `d·x² − 1`, which no `x` has: `d` is not a square.
    fn decode_task_scalar(bytes: &[[u8; 32]]) -> Result<Vec<AffineElement>, SerializationError> {
        // (x, x²) per input, and its denominator d·x² − 1, inverted in place below
        let mut xs: Vec<(Fq, Fq)> = Vec::with_capacity(bytes.len());
        let mut den_inv: Vec<Fq> = Vec::with_capacity(bytes.len());
        for b in bytes {
            let x = x_from_bytes(*b)?;
            let x_sq = x.square();
            let den = denominator(x_sq);
            // the batch inversion leaves a zero as it is, where `from_bytes` panics on one
            assert!(!den.is_zero(), "d·x² − 1 is nonzero: d is not a square");
            xs.push((x, x_sq));
            den_inv.push(den);
        }
        serial_batch_inversion_and_mul(&mut den_inv, &Fq::one());
        xs.into_iter()
            .zip(den_inv)
            .map(|((x, x_sq), den_inv)| Self::from_x(x, x_sq, || den_inv).map(AffineElement))
            .collect()
    }

    /// [`Element::from_bytes`] on every input up to the first it rejects, the inputs decoded by
    /// `decode_chunks` (the vector lanes, a stand-in in tests) in chunks of [`CHUNK`], at most
    /// [`TASK_CHUNKS`] chunks per call. Bytes that are not a canonical `x` end the task with
    /// `from_bytes`'s error before the lanes run. A short last chunk is padded with `x = 0` (the
    /// identity, whose lane settles first; the padding lanes' answers are discarded), unless it
    /// holds fewer than [`MIN_PADDED_CHUNK`] points, which the scalar task decodes instead.
    ///
    /// The lanes only accept. An input they return no root for is decoded by `from_bytes` itself,
    /// so every rejection is the scalar decoder's and no fault in the lanes can turn an input the
    /// scalar path accepts into an error. A root they do return is taken as they computed it, with
    /// the positive `y` chosen here as `from_bytes` chooses it: it is not decoded again, and the
    /// lane tests are what compare it with the scalar decoder's.
    fn decode_task_lanes(
        bytes: &[[u8; 32]],
        mut decode_chunks: impl FnMut(&[[Fq; CHUNK]]) -> Vec<ChunkDecode>,
    ) -> Result<Vec<AffineElement>, SerializationError> {
        let mut out = Vec::with_capacity(bytes.len());
        for group in bytes.chunks(CHUNK * TASK_CHUNKS) {
            let tail = group.len() % CHUNK;
            let scalar_tail = if tail < MIN_PADDED_CHUNK { tail } else { 0 };
            let (group, scalar_tail) = group.split_at(group.len() - scalar_tail);
            if !group.is_empty() {
                let mut lanes = std::vec![[Fq::zero(); CHUNK]; group.len().div_ceil(CHUNK)];
                for (x, b) in lanes.as_flattened_mut().iter_mut().zip(group) {
                    *x = x_from_bytes(*b)?;
                }
                let decoded = decode_chunks(&lanes);
                assert_eq!(decoded.len(), lanes.len(), "one decode per lane chunk");
                // the group is the shortest of the three: the padding lanes are not read
                let points = group
                    .iter()
                    .zip(lanes.as_flattened())
                    .zip(decoded.as_flattened());
                for ((b, x), y) in points {
                    out.push(AffineElement(match y {
                        Some(y) => point_with_positive_y(*x, *y),
                        None => Self::decode(*b)?,
                    }));
                }
            }
            // a group of whole chunks has no such tail, and a scalar task costs an inversion even
            // when it is given nothing to decode
            if !scalar_tail.is_empty() {
                out.extend(Self::decode_task_scalar(scalar_tail)?);
            }
        }
        Ok(out)
    }

    /// Serializes this element to a 64-byte uncompressed representation.
    ///
    /// This format stores both x and y coordinates, enabling faster deserialization.
    /// This method canonicalizes with respect to the banderwagon quotient group by
    /// always choosing the point with a positive y-coordinate. Equivalent elements
    /// `(x, y)` and `(-x, -y)` will serialize to the same byte array.
    ///
    /// # Returns
    ///
    /// A 64-byte array in little-endian format containing uncompressed point coordinates,
    /// normalized to have a positive y-coordinate.
    ///
    /// # Panics
    ///
    /// Panics if serialization fails. This should never occur for valid `Element` instances.
    pub fn to_bytes_uncompressed(&self) -> [u8; 64] {
        affine_to_canonical_bytes(self.0.into())
    }

    /// Deserializes from 64-byte uncompressed format WITHOUT subgroup validation.
    ///
    /// This method provides significant performance benefits by skipping both point
    /// reconstruction from x-coordinate (solving the curve equation) and the subgroup
    /// check (quadratic residue test). However, it bypasses the validation required
    /// for valid banderwagon elements.
    ///
    /// # Security Warning
    ///
    /// Using this on untrusted input can create invalid elements and break cryptographic
    /// security. The performance optimization is only safe when operating on already-validated
    /// data.
    ///
    /// # Safety Contract
    ///
    /// Only use on data that was:
    /// 1. Previously validated via [`from_bytes()`], or
    /// 2. Produced by [`to_bytes_uncompressed()`] on a valid `Element`, or
    /// 3. Retrieved from trusted storage with validation at the entry point
    ///
    /// # Usage
    ///
    /// **Safe:** Deserializing from your database after validating on insertion, or internal
    /// operations where validation occurred at the API boundary.
    ///
    /// **Unsafe:** User input, network data, or any untrusted source.
    ///
    /// # Panics
    ///
    /// Panics on invalid bytes, indicating the upper protocol layers (IPA commitment scheme
    /// and ultimately authenticated key-value store) violated the safety contract.
    ///
    /// [`from_bytes()`]: Element::from_bytes
    /// [`to_bytes_uncompressed()`]: Element::to_bytes_uncompressed
    pub fn from_bytes_unchecked_uncompressed(bytes: [u8; 64]) -> Self {
        Self(decode_uncompressed_unchecked(&bytes))
    }

    /// Batch-decodes trusted 64-byte uncompressed commitments into [`Element`]s, running 8-wide
    /// AVX-512 IFMA Montgomery conversion + `T = X·Y` on `x86_64` hosts when available.
    pub fn batch_from_bytes_unchecked_uncompressed(records: &[[u8; 64]]) -> Vec<Self> {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if let Some(out) = on_lanes(
            records,
            Element::zero(),
            Self::batch_from_bytes_unchecked_uncompressed_lanes,
            Self::batch_from_bytes_unchecked_uncompressed_scalar,
        ) {
            return out;
        }
        Self::batch_from_bytes_unchecked_uncompressed_scalar(records)
    }

    pub(crate) fn batch_from_bytes_unchecked_uncompressed_scalar(
        records: &[[u8; 64]],
    ) -> Vec<Self> {
        records
            .iter()
            .map(|&b| Self::from_bytes_unchecked_uncompressed(b))
            .collect()
    }

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    unsafe fn batch_from_bytes_unchecked_uncompressed_lanes(
        records: &[[u8; 64]],
        out: &mut [Element],
    ) {
        let points = projective_points_mut(out);
        // SAFETY: caller (`on_lanes`) verified `crate::ifma::available()`.
        unsafe { crate::ifma::normalize::batch_from_bytes_unchecked_uncompressed(records, points) };
    }

    pub fn prime_subgroup_generator() -> Element {
        Element(EdwardsProjective::generator())
    }

    /// Reconstructs a twisted Edwards curve point from an x-coordinate.
    ///
    /// Given an x-coordinate on the Bandersnatch curve, this computes the corresponding
    /// y-coordinate using the twisted Edwards curve equation and returns the point with
    /// the positive (lexicographically larger) y-coordinate.
    ///
    /// # Curve Equation
    ///
    /// The Bandersnatch curve equation is: `ax² + y² = 1 + dx²y²`
    ///
    /// Solving for y² gives: `y² = (1 - ax²) / (1 - dx²)`
    ///
    /// where `a` and `d` are the curve parameters from
    /// [`BandersnatchConfig`](ark_ed_on_bls12_381_bandersnatch::BandersnatchConfig).
    ///
    /// # Parameters
    ///
    /// - `x`: The x-coordinate of the point
    /// - `x_sq`: `x²`
    /// - `den_inv`: `1 / (d·x² − 1)`, the inverse of the denominator
    ///
    /// # Returns
    ///
    /// - `Some(EdwardsProjective)` if a valid curve point exists for the given x,
    ///   with the positive y-coordinate
    /// - `None` if `y²` has no square root (x-coordinate not on the curve)
    ///
    /// # Note
    ///
    /// This function does **not** perform subgroup validation. The caller is responsible
    /// for ensuring the resulting point is in the correct subgroup if needed.
    fn get_point_from_x(x: Fq, x_sq: Fq, den_inv: Fq) -> Option<EdwardsAffine> {
        let y_squared = numerator(x_sq) * den_inv;
        crate::decoder_arithmetic::sqrt(y_squared).map(|y| point_with_positive_y(x, y))
    }

    /// Maps an elliptic curve point to a scalar field element.
    ///
    /// This is a critical operation in verkle trees, enabling commitments (curve points)
    /// to be used as values in parent node vectors.
    ///
    /// # Algorithm
    ///
    /// 1. Compute `x/y` where `(x, y)` are the point coordinates → yields a base field element (Fq)
    /// 2. Serialize the Fq element to bytes
    /// 3. Reinterpret those bytes as a scalar field element (Fr)
    ///
    /// # Non-Injectivity Properties
    ///
    /// This mapping is **not injective** in two ways:
    ///
    /// 1. **Banderwagon quotient group (2-to-1)**: Points `(x, y)` and `(-x, -y)` both map
    ///    to the same Fr value. This is by design - banderwagon identifies these as the same
    ///    element, so this property is harmless.
    ///
    /// 2. **Field size wrapping (Fq → Fr)**: Since the scalar field Fr is ~4x smaller than
    ///    the base field Fq, the byte reinterpretation can wrap. This means multiple distinct
    ///    points could theoretically map to the same Fr value.
    ///
    /// # Security Note
    ///
    /// While the Fq→Fr non-injectivity means a malicious prover could craft points that
    /// map to the same scalar, this doesn't compromise security in verkle tree proofs.
    /// The IPA vector opening forces the prover to know the actual committed vector,
    /// preventing exploitation of colliding commitments.
    ///
    /// **Warning**: If using this mapping in other protocols, ensure you require vector
    /// openings to prevent commitment substitution attacks.
    ///
    /// # References
    ///
    /// - [Non-injective mapping between Point→Fr](https://ihagopian.com/posts/anatomy-of-a-verkle-proof)
    pub fn map_to_scalar_field(&self) -> Fr {
        base_to_scalar(self.0.x / self.0.y)
    }

    /// Batch-optimized version of [`map_to_scalar_field()`](Element::map_to_scalar_field).
    ///
    /// Uses batch inversion to amortize the cost of computing `x/y` across all elements.
    ///
    /// This is intentionally a single-threaded implementation to avoid parallelization
    /// overhead on small batches.
    ///
    /// # Arguments
    ///
    /// * `elements` - Slice of Elements to convert
    ///
    /// # Returns
    ///
    /// Vector of scalar field elements, one for each input Element
    ///
    /// On an `x86_64` host with AVX-512 IFMA the inversions and products run eight elements per vector
    /// register (`ifma::normalize`) for every full group of eight, the tail through the scalar
    /// path; the values are the same.
    pub fn batch_map_to_scalar_field(elements: &[Element]) -> Vec<Fr> {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if let Some(out) = on_lanes(
            elements,
            Fr::zero(),
            Self::batch_map_to_scalar_field_lanes,
            Self::batch_map_to_scalar_field_scalar,
        ) {
            return out;
        }
        Self::batch_map_to_scalar_field_scalar(elements)
    }

    /// Takes uncompressed element bytes (64 bytes each) and returns scalar field elements.
    /// See [`map_to_scalar_field()`](Element::map_to_scalar_field) for mapping semantics.
    ///
    /// On an `x86_64` host with AVX-512 IFMA the bytes are read straight into the lanes
    /// (`ifma::normalize`) for every full group of eight, the tail through the scalar path.
    pub fn hash_commitments(elements: &[[u8; 64]]) -> Vec<Fr> {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if let Some(out) = on_lanes(
            elements,
            Fr::zero(),
            crate::ifma::normalize::hash_commitments,
            Self::hash_commitments_scalar,
        ) {
            return out;
        }
        Self::hash_commitments_scalar(elements)
    }

    /// Converts banderwagon elements to their 64-byte commitment representations.
    ///
    /// This method canonicalizes with respect to the banderwagon quotient group by
    /// always choosing the point with a positive y-coordinate. Equivalent elements
    /// `(x, y)` and `(-x, -y)` will serialize to the same byte array.
    ///
    /// # Arguments
    ///
    /// * `elements` - Slice of elements to convert
    ///
    /// # Returns
    ///
    /// Vector of 64-byte arrays, each containing canonicalized uncompressed coordinates:
    /// - Bytes 0-31: X-coordinate (little-endian)
    /// - Bytes 32-63: Y-coordinate (little-endian, always positive)
    ///
    /// On an `x86_64` host with AVX-512 IFMA the normalization runs eight points per vector register
    /// (`ifma::normalize`) for every full group of eight, the tail through the scalar path; the
    /// bytes are the same.
    pub fn batch_to_commitments(elements: &[Element]) -> Vec<[u8; 64]> {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if let Some(out) = on_lanes(
            elements,
            [0u8; 64],
            Self::batch_to_commitments_lanes,
            Self::batch_to_commitments_tail,
        ) {
            return out;
        }
        Self::batch_to_commitments_scalar(elements)
    }

    /// [`Element::batch_map_to_scalar_field`] on the scalar field arithmetic: one batch inversion
    /// of the `y` coordinates, then `x · y⁻¹` reinterpreted. Single-threaded on purpose (small batches).
    pub(crate) fn batch_map_to_scalar_field_scalar(elements: &[Element]) -> Vec<Fr> {
        ratios_to_scalars(elements.iter().map(|e| (e.0.x, e.0.y)))
    }

    /// [`Element::hash_commitments`] on the scalar field arithmetic.
    pub(crate) fn hash_commitments_scalar(elements: &[[u8; 64]]) -> Vec<Fr> {
        ratios_to_scalars(elements.iter().map(|&bytes| {
            let point = Element::from_bytes_unchecked_uncompressed(bytes).0;
            (point.x, point.y)
        }))
    }

    /// [`Element::batch_to_commitments`] on the scalar field arithmetic: ark's batch normalization,
    /// then the canonical bytes of each affine point.
    pub(crate) fn batch_to_commitments_scalar(elements: &[Element]) -> Vec<[u8; 64]> {
        EdwardsProjective::normalize_batch(projective_points(elements))
            .into_iter()
            .map(affine_to_canonical_bytes)
            .collect()
    }

    /// [`Element::batch_to_commitments`] for the one to seven elements after the lanes' groups of
    /// eight: their `Z` inverted in one serial batch ([`to_affine_bases`]), where ark's batch
    /// normalization ([`Element::batch_to_commitments_scalar`]) would invert each in a parallel
    /// task of its own.
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    fn batch_to_commitments_tail(elements: &[Element]) -> Vec<[u8; 64]> {
        to_affine_bases(elements)
            .into_iter()
            .map(affine_to_canonical_bytes)
            .collect()
    }

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    unsafe fn batch_map_to_scalar_field_lanes(elements: &[Element], out: &mut [Fr]) {
        let points = projective_points(elements);
        // SAFETY: caller (`on_lanes`) verified `crate::ifma::available()`.
        unsafe { crate::ifma::normalize::batch_map_to_scalar_field(points, out) };
    }

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    unsafe fn batch_to_commitments_lanes(elements: &[Element], out: &mut [[u8; 64]]) {
        let points = projective_points(elements);
        // SAFETY: caller (`on_lanes`) verified `crate::ifma::available()`.
        unsafe { crate::ifma::normalize::batch_to_commitments(points, out) };
    }

    pub fn zero() -> Element {
        Element(EdwardsProjective::zero())
    }

    /// Returns the canonical 64-byte representation of the banderwagon identity element.
    ///
    /// The identity element in the banderwagon quotient group is represented by the
    /// equivalence class `{(0, 1), (0, -1)}`. This function returns the canonical form
    /// with coordinates `(0, -1)`, chosen because `-1` is the lexicographically larger
    /// value in the field ordering.
    ///
    /// This is a compile-time constant that produces the same output as
    /// `Element::zero().to_bytes_uncompressed()`, but without any runtime computation.
    ///
    /// # Returns
    ///
    /// A 64-byte array in little-endian format containing the uncompressed coordinates:
    /// - Bytes 0-31: X-coordinate (0)
    /// - Bytes 32-63: Y-coordinate (-1 in the field)
    pub const fn zero_commitment() -> [u8; 64] {
        [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 254, 91, 254, 255, 2, 164, 189, 83, 5, 216,
            161, 9, 8, 216, 57, 51, 72, 125, 157, 41, 83, 167, 237, 115,
        ]
    }

    pub fn is_zero(&self) -> bool {
        *self == Element::zero()
    }
}

/// Whether `coordinate` is the positive one of `±coordinate`: the larger of the two as canonical
/// integers, which is the one above `(p − 1) / 2` (zero is not positive). The comparison of field
/// elements this replaces, `coordinate > −coordinate`, converts both out of Montgomery form; this
/// converts one.
pub(crate) fn is_positive(coordinate: Fq) -> bool {
    use ark_ff::PrimeField;
    coordinate.into_bigint() > Fq::MODULUS_MINUS_ONE_DIV_TWO
}

/// `x / y` reinterpreted in the scalar field for every `(x, y)`, the `y` inverted in one serial
/// batch (zero where `y` is zero): the scalar path of the three maps to the scalar field.
fn ratios_to_scalars(xys: impl Iterator<Item = (Fq, Fq)>) -> Vec<Fr> {
    let (xs, mut ys): (Vec<Fq>, Vec<Fq>) = xys.unzip();
    serial_batch_inversion_and_mul(&mut ys, &Fq::ONE);
    xs.into_iter()
        .zip(ys)
        .map(|(x, y_inv)| base_to_scalar(x * y_inv))
        .collect()
}

/// The lane conversions' dispatch: on an `x86_64` host with AVX-512 IFMA and at least eight
/// inputs, `lanes` takes every full group of eight and `scalar` the rest, if there is any;
/// `None` elsewhere, where the caller takes the scalar path.
#[cfg(all(feature = "std", target_arch = "x86_64"))]
fn on_lanes<T, O: Copy>(
    input: &[T],
    fill: O,
    lanes: unsafe fn(&[T], &mut [O]),
    scalar: fn(&[T]) -> Vec<O>,
) -> Option<Vec<O>> {
    if input.len() < 8 || !crate::ifma::available() {
        return None;
    }
    let head = input.len() / 8 * 8;
    let mut out = vec![fill; input.len()];
    // SAFETY: `available()` was checked; `head` is a multiple of eight within both slices.
    unsafe { lanes(&input[..head], &mut out[..head]) };
    if head < input.len() {
        out[head..].copy_from_slice(&scalar(&input[head..]));
    }
    Some(out)
}

/// A banderwagon element in affine coordinates: the 64 bytes `(x, y)` (Montgomery words) instead of the
/// 128-byte projective `(X, Y, T, Z)` an [`Element`] carries. The form a witness holds its commitments in:
/// every decoded point is affine already (`Z = 1`), the verifier's multi-scalar multiplication takes
/// affine bases, the transcript and the scalar-field map read `x` and `y` only, and the one consumer that
/// adds to a commitment (the trie update) re-enters projective form with a single multiplication
/// (`T = x · y`, [`AffineElement::to_element`]). Equality is the quotient group's, as [`Element`]'s.
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct AffineElement(pub(crate) EdwardsAffine);

impl PartialEq for AffineElement {
    /// [`Element`]'s equality: `x₁ · y₂ == x₂ · y₁`, `(0, 0)` equal to nothing.
    fn eq(&self, other: &Self) -> bool {
        quotient_eq((self.0.x, self.0.y), (other.0.x, other.0.y))
    }
}

impl From<Element> for AffineElement {
    /// `Z = 1` (every decoded or normalized point) costs nothing; otherwise one inversion.
    fn from(e: Element) -> Self {
        AffineElement(e.0.into())
    }
}

impl From<AffineElement> for Element {
    fn from(a: AffineElement) -> Self {
        a.to_element()
    }
}

impl AffineElement {
    /// The projective element: `(x, y, x · y, 1)`.
    pub fn to_element(&self) -> Element {
        Element(self.0.into())
    }

    /// The identity, `(0, 1)`.
    pub fn zero() -> Self {
        AffineElement(EdwardsAffine::zero())
    }

    pub fn is_zero(&self) -> bool {
        *self == Self::zero()
    }

    /// [`Element::to_bytes`]: `sign(y) · x`, big-endian.
    pub fn to_bytes(&self) -> [u8; 32] {
        let x = if is_positive(self.0.y) {
            self.0.x
        } else {
            -self.0.x
        };
        let mut bytes = [0u8; 32];
        x.serialize_compressed(&mut bytes[..])
            .expect("serialization failed");
        // arkworks uses little endian, reverse bytes to big endian
        bytes.reverse();
        bytes
    }

    /// [`Element::to_bytes_uncompressed`]: the representative with positive `y`, little-endian `x` then `y`.
    pub fn to_bytes_uncompressed(&self) -> [u8; 64] {
        affine_to_canonical_bytes(self.0)
    }

    /// [`Element::from_bytes`], affine: the point in the form the decode computes it in.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, SerializationError> {
        Element::decode(bytes).map(AffineElement)
    }

    /// [`Element::from_bytes_batch`], affine: the same decode (in parallel tasks, on the vector
    /// lanes where the host has them, stopping at the first input it rejects), each task copying
    /// its points, in the affine form they are decoded in, into its range of the returned vector.
    /// Nothing is gathered afterwards: besides the tasks, the one pass is the vector's allocation.
    pub fn from_bytes_batch(bytes: &[[u8; 32]]) -> Result<Vec<AffineElement>, SerializationError> {
        let mut points = std::vec![AffineElement::zero(); bytes.len()];
        let len = decode_task_len(bytes.len());
        // `try_for_each` stops the decode as collecting into a `Result` does: rayon schedules no
        // further task once one has returned an error, and a serial iterator stops at it
        chunks!(bytes, len)
            .zip(chunks_mut!(points, len))
            .try_for_each(|(task, out): (&[[u8; 32]], &mut [AffineElement])| {
                out.copy_from_slice(&Element::decode_task(task)?);
                Ok::<_, SerializationError>(())
            })?;
        Ok(points)
    }

    /// [`Element::map_to_scalar_field`] on an affine point: `x / y` reinterpreted.
    ///
    /// # Panics
    ///
    /// If `y` is zero, as [`Element::map_to_scalar_field`] does. No element of the group has a zero
    /// `y`, so only a point that was never validated can, such as one read by
    /// [`Element::from_bytes_unchecked_uncompressed`] in a release build.
    /// [`AffineElement::batch_map_to_scalar_field`] maps such a point to zero instead.
    pub fn map_to_scalar_field(&self) -> Fr {
        base_to_scalar(self.0.x / self.0.y)
    }

    /// [`Element::batch_map_to_scalar_field`] on affine points: the same values, the lanes reading the
    /// 64-byte records where the host has AVX-512 IFMA.
    pub fn batch_map_to_scalar_field(elements: &[AffineElement]) -> Vec<Fr> {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if let Some(out) = on_lanes(
            elements,
            Fr::zero(),
            Self::batch_map_to_scalar_field_lanes,
            Self::batch_map_to_scalar_field_scalar,
        ) {
            return out;
        }
        Self::batch_map_to_scalar_field_scalar(elements)
    }

    /// [`AffineElement::batch_map_to_scalar_field`] on the scalar field arithmetic.
    pub(crate) fn batch_map_to_scalar_field_scalar(elements: &[AffineElement]) -> Vec<Fr> {
        ratios_to_scalars(elements.iter().map(|e| (e.0.x, e.0.y)))
    }

    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    unsafe fn batch_map_to_scalar_field_lanes(elements: &[AffineElement], out: &mut [Fr]) {
        let points = affine_points(elements);
        // SAFETY: caller (`on_lanes`) verified `crate::ifma::available()`.
        unsafe { crate::ifma::normalize::batch_map_to_scalar_field_affine(points, out) };
    }
}

/// The curve points `elements` wrap, in place.
fn projective_points(elements: &[Element]) -> &[EdwardsProjective] {
    // SAFETY: `Element` is `#[repr(transparent)]` over `EdwardsProjective`.
    unsafe { core::slice::from_raw_parts(elements.as_ptr().cast(), elements.len()) }
}

/// Mutable view of the curve points `elements` wrap, in place.
#[cfg(all(feature = "std", target_arch = "x86_64"))]
fn projective_points_mut(elements: &mut [Element]) -> &mut [EdwardsProjective] {
    // SAFETY: `Element` is `#[repr(transparent)]` over `EdwardsProjective`.
    unsafe { core::slice::from_raw_parts_mut(elements.as_mut_ptr().cast(), elements.len()) }
}

/// The affine curve points `elements` wrap, in place.
fn affine_points(elements: &[AffineElement]) -> &[EdwardsAffine] {
    // SAFETY: `AffineElement` is `#[repr(transparent)]` over `EdwardsAffine`.
    unsafe { core::slice::from_raw_parts(elements.as_ptr().cast(), elements.len()) }
}

/// [`multi_scalar_mul`] on affine bases: no conversion, the bases as they are.
pub fn multi_scalar_mul_affine(bases: &[AffineElement], scalars: &[Fr]) -> Element {
    Element(msm(affine_points(bases), scalars))
}

/// Canonicalizes an affine point and serializes it to 64 bytes.
///
/// Chooses the banderwagon representative with positive y-coordinate,
/// ensuring that equivalent points `(x, y)` and `(-x, -y)` produce
/// identical byte arrays.
fn affine_to_canonical_bytes(affine: EdwardsAffine) -> [u8; 64] {
    let canonical = if is_positive(affine.y) {
        affine
    } else {
        EdwardsAffine::new_unchecked(-affine.x, -affine.y)
    };

    let mut bytes = [0u8; 64];
    canonical
        .serialize_uncompressed(&mut bytes[..])
        .expect("serialization should not fail for valid affine points");
    bytes
}

/// Converts a base field element (Fq) to a scalar field element (Fr).
///
/// This is used to map banderwagon elements to scalars by serializing the
/// base field element and reinterpreting the bytes as a scalar field element.
fn base_to_scalar(base_field: Fq) -> Fr {
    use ark_ff::PrimeField;
    let mut bytes = [0u8; 32];
    base_field
        .serialize_compressed(&mut bytes[..])
        .expect("could not serialize point into a 32 byte array");
    Fr::from_le_bytes_mod_order(&bytes)
}

/// The `x` a 32-byte big-endian compressed element encodes, or the error for bytes that are not a
/// canonical field element.
fn x_from_bytes(mut bytes: [u8; 32]) -> Result<Fq, SerializationError> {
    // Switch from big endian to little endian for arkworks
    bytes.reverse();
    Fq::deserialize_compressed(&bytes[..])
}

/// The point at `x` with the positive one of `±y`: the choice [`Element::from_bytes`] makes for the
/// root it computes, and the batch decode for a root of the vector lanes.
fn point_with_positive_y(x: Fq, y: Fq) -> EdwardsAffine {
    let y = if is_positive(y) { y } else { -y };
    EdwardsAffine::new_unchecked(x, y)
}

/// Decoded points in projective form, `T = x · y` and `Z = 1`: what [`Element`]'s batch decodes
/// return.
fn to_elements(points: Vec<AffineElement>) -> Vec<Element> {
    points.iter().map(AffineElement::to_element).collect()
}

/// The fewest points a short last chunk is padded to a whole chunk for. A padded chunk costs what
/// 32 points cost in the lanes, whatever it holds, and fewer points than this cost less on the
/// scalar task. Timed on one thread of an EPYC 9B45, a padded chunk takes 41 µs whatever it holds,
/// and the scalar task 40 µs for four points and 49 µs for five.
const MIN_PADDED_CHUNK: usize = 5;

/// The AVX-512 IFMA lanes [`Element::from_bytes_batch`] decodes on, where this host has them: the
/// lane module is compiled (`x86_64` with `std`) and the CPU reports the extension. The batch
/// decode dispatches on this, and so does the test that requires the lanes in CI.
fn lane_decoder() -> Option<LaneDecoder> {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    {
        crate::ifma::decoder()
    }
    #[cfg(not(all(feature = "std", target_arch = "x86_64")))]
    {
        None
    }
}

/// Tasks per thread [`Element::from_bytes_batch`] aims for, so that work stealing evens out threads
/// that run at different speeds (performance and efficiency cores, a thread busy elsewhere): with one
/// task per thread the slowest thread sets the decode's time.
const TASKS_PER_THREAD: usize = 4;

/// The length of the tasks [`Element::from_bytes_batch`] splits `total` points into, on this
/// host: see [`task_len`].
fn decode_task_len(total: usize) -> usize {
    task_len(total, num_threads!(), lane_decoder().is_some())
}

/// The length of the tasks a batch of `total` points is split into for `threads` threads: about
/// [`TASKS_PER_THREAD`] per thread, so that a small batch still spreads over every thread, and at
/// most `CHUNK * TASK_CHUNKS` (128) points, past which sharing the inversion saves nothing measurable
/// and a large batch is left with few tasks to balance. On the vector lanes (`lanes`) it is rounded
/// up to whole [`CHUNK`]s.
///
/// One thread has nothing to balance, and every task it is given costs an inversion, so it takes
/// the batch in tasks as long as they go.
///
/// With several threads a small batch is cut down to tasks of a single point, which share no
/// inversion. A longer task saves up to a third of a point's decode (on one thread of an EPYC
/// 9B45: 13.3 µs alone, 10.1 µs in a task of four, 9.0 µs in one of 128; a one-point task costs
/// 1% more than `from_bytes`), but it leaves a thread that is slow or busy elsewhere holding a
/// whole task. Which of the two weighs more depends on the host and on whether the pool is awake.
/// On that EPYC (16 cores, 32 threads, nothing else running), with the scalar tasks: decoding
/// batch after batch, the finer split was not the faster one (50 points took 72 µs in one-point
/// tasks, 67 µs in two-point tasks and 93 µs in four-point ones; 100 points 138 µs in one-point
/// tasks and 95 µs in four-point ones); with the pool's threads asleep when the batch arrives,
/// waking them adds about 110 µs and the splits are close (50 points 180 µs, 183 µs and 193 µs;
/// 100 points 245 µs and 216 µs). That host has the lanes, so its own batches are split into
/// whole chunks.
fn task_len(total: usize, threads: usize, lanes: bool) -> usize {
    let tasks = if threads == 1 {
        1
    } else {
        TASKS_PER_THREAD * threads
    };
    let len = total.div_ceil(tasks).clamp(1, CHUNK * TASK_CHUNKS);
    if lanes {
        len.next_multiple_of(CHUNK)
    } else {
        len
    }
}

/// The smallest multi-scalar multiplication the vector path (`ifma::msm`) takes. Below it
/// [`crate::windowed::msm_windowed`] runs. The cutoff is the same for every thread count.
///
/// The scalar path spreads its windows over every thread of the pool. A vector task runs on one
/// thread, and on up to four when its MSM is the only one in flight (`LANE_MSMS` there). On one
/// thread the lanes are the faster path from 128 points up, the smallest size timed. The cutoff is
/// under the 274 points of the MSM every proof check ends with. A check's other MSM has a point
/// per trie node, and is over the cutoff for all but the smallest witnesses.
///
/// On an EPYC 9B45 (a 32-thread KVM guest, 16 cores), at 274 points: one thread takes 0.48 ms in
/// lanes and 3.2 ms on the scalar path. In a pool of 32 threads that was asleep the lanes take
/// 0.23 ms with 0.89 ms of thread time, and the scalar path 0.36 ms with 9.6 ms. With 64 of them
/// at once in that pool the batch takes 0.03 ms per MSM in lanes and 0.17 ms on the scalar path.
/// At 2,047 points, the largest MSM that is not split into tasks, those are 2.0 ms and 14 ms, 0.78
/// ms (2.5 ms) and 1.1 ms (25 ms), 0.11 ms and 0.72 ms.
///
/// Verifying the witnesses of 62 mainnet blocks (MSMs of 67 to 3,127 points, and the 274-point one
/// in each) with the vector path from here instead of from 8,192 points: 16 threads verifying at
/// once do 3,090 a second instead of 1,320, and one verification in an idle pool takes 1.9 ms
/// instead of 2.2 ms. With 16 at once, cutoffs of 64, 128 and 256 points timed alike, and one of
/// 512, which leaves the 274-point MSM on the scalar path, gave about a quarter of the gain.
///
/// The size compared is the MSM's own input, after a proof check has coalesced repeated
/// commitments, not the number of proof queries.
const LANE_MSM_MIN_POINTS: usize = 256;

/// The vector MSM where this host has it: the lane module is compiled (`x86_64` with `std`) and
/// the CPU reports AVX-512 IFMA.
fn lane_msm() -> Option<LaneMsm> {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    {
        crate::ifma::msm::lane_msm()
    }
    #[cfg(not(all(feature = "std", target_arch = "x86_64")))]
    {
        None
    }
}

/// The multi-scalar multiplication: eight windows per vector register on a host with AVX-512
/// IFMA from [`LANE_MSM_MIN_POINTS`] points up, and [`crate::windowed::msm_windowed`] everywhere else.
fn msm(bases: &[EdwardsAffine], scalars: &[Fr]) -> EdwardsProjective {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "number of bases should equal number of scalars"
    );
    if bases.len() >= LANE_MSM_MIN_POINTS {
        if let Some(lanes) = lane_msm() {
            return lanes(bases, scalars);
        }
    }
    crate::windowed::msm_windowed(bases, scalars)
}

pub fn multi_scalar_mul(bases: &[Element], scalars: &[Fr]) -> Element {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "number of bases should equal number of scalars"
    );

    Element(msm(&to_affine_bases(bases), scalars))
}

/// The affine form of `bases`. A point loaded from storage or decoded from a proof has `Z = 1`
/// and is its own affine form; the others (a sum, such as the one point of the IPA check's
/// 274 that is computed rather than decoded) share one inversion, on this thread, and none is
/// made when there are none. Converting
/// every point because one needs it, through ark's batch normalization, cost a parallel
/// inversion and a parallel map over all of them: two hand-offs to the thread pool, which a
/// verifier called from outside the pool waits for.
fn to_affine_bases(bases: &[Element]) -> Vec<EdwardsAffine> {
    let mut z_inverses: Vec<Fq> = bases
        .iter()
        .filter(|element| !element.0.z.is_one())
        .map(|element| element.0.z)
        .collect();
    // the batch inversion inverts once even when it is given nothing
    if !z_inverses.is_empty() {
        serial_batch_inversion_and_mul(&mut z_inverses, &Fq::one());
    }
    let mut z_inverses = z_inverses.into_iter();
    bases
        .iter()
        .map(|element| {
            let p = element.0;
            if p.z.is_one() {
                EdwardsAffine::new_unchecked(p.x, p.y)
            } else {
                // `Z` is never zero on a twisted Edwards curve in extended coordinates
                let z_inv = z_inverses.next().expect("one inverse per point with Z ≠ 1");
                EdwardsAffine::new_unchecked(p.x * z_inv, p.y * z_inv)
            }
        })
        .collect()
}

/// Multiplies an `Element` by a scalar field element.
///
/// This performs scalar multiplication in the banderwagon group: `k * P` where
/// `k` is a scalar (Fr) and `P` is a group element. This operation is fundamental
/// to elliptic curve cryptography and is used in commitment schemes and signatures.
impl Mul<Fr> for Element {
    type Output = Element;

    fn mul(self, rhs: Fr) -> Self::Output {
        Element(self.0.mul(rhs))
    }
}

/// Multiplies an `Element` reference by a scalar field element reference.
///
/// This is the borrowed version of scalar multiplication, avoiding clones when
/// both operands are references.
impl Mul<&Fr> for &Element {
    type Output = Element;

    fn mul(self, rhs: &Fr) -> Self::Output {
        Element(self.0.mul(rhs))
    }
}

/// Adds two `Element`s together using banderwagon group addition.
///
/// This implements the group operation for the banderwagon elliptic curve group.
/// Addition is commutative and associative: `P + Q == Q + P` and `(P + Q) + R == P + (Q + R)`.
impl Add<Element> for Element {
    type Output = Element;

    fn add(self, rhs: Element) -> Self::Output {
        Element(self.0 + rhs.0)
    }
}

/// Adds another `Element` to this element in-place.
///
/// Mutates `self` to hold the sum, avoiding allocation of a new `Element`.
impl AddAssign<Element> for Element {
    fn add_assign(&mut self, rhs: Element) {
        self.0 += rhs.0
    }
}

/// Subtracts one `Element` from another using banderwagon group subtraction.
///
/// Equivalent to `self + (-rhs)`, where `-rhs` is the group inverse of `rhs`.
impl Sub<Element> for Element {
    type Output = Element;

    fn sub(self, rhs: Element) -> Self::Output {
        Element(self.0 - rhs.0)
    }
}

/// Returns the additive inverse (negation) of an `Element`.
///
/// For any element `P`, `-P` satisfies `P + (-P) = identity`.
impl Neg for Element {
    type Output = Element;

    fn neg(self) -> Self::Output {
        Element(-self.0)
    }
}

/// Sums an iterator of `Element`s into a single element.
///
/// Enables using `.sum()` on iterators: `elements.iter().copied().sum()`.
/// Returns the group identity element for an empty iterator.
impl Sum for Element {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        Element(iter.map(|element| element.0).sum())
    }
}

/// Hashes an `Element` by serializing it to bytes first.
///
/// Uses the canonical byte representation via `to_bytes()` to ensure consistent
/// hashing. This allows `Element` to be used as a key in `HashMap` and `HashSet`.
impl Hash for Element {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.to_bytes().hash(state)
    }
}

#[cfg(test)]
#[path = "element_tests.rs"]
pub(crate) mod tests;
