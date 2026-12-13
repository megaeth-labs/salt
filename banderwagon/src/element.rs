//! Banderwagon quotient-group elements (`Element`, `AffineElement`) and batch operations.
use crate::decoder_arithmetic::{
    decode_uncompressed_unchecked, denominator, fr_from_le_bytes, numerator, sqrt_ratio,
    subgroup_check,
};
use crate::lanes::{ChunkDecode, LaneDecoder, LaneMsm, CHUNK, TASK_CHUNKS, ZERO_COMMITMENT};
use ark_ec::{CurveGroup, PrimeGroup, VariableBaseMSM};
pub use ark_ed_on_bls12_381_bandersnatch::Fr;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq};
use ark_ff::{serial_batch_inversion_and_mul, BigInt, Field, PrimeField, Zero};
use ark_serialize::{CanonicalSerialize, SerializationError};
use core::{
    hash::{Hash, Hasher},
    iter::Sum,
    ops::{Add, AddAssign, Mul, Neg, Sub},
};
use salt_macros::{chunks, chunks_mut, num_threads, prelude::*};
use std::vec::Vec;
const MIN_PADDED_CHUNK: usize = 5;
const TASKS_PER_THREAD: usize = 4;
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct Element(pub(crate) EdwardsProjective);
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct AffineElement(pub(crate) EdwardsAffine);
fn qeq((x1, y1): (Fq, Fq), (x2, y2): (Fq, Fq)) -> bool {
    !(x1.is_zero() & y1.is_zero()) && !(x2.is_zero() & y2.is_zero()) && x1 * y2 == x2 * y1
}
impl PartialEq for Element {
    fn eq(&self, o: &Self) -> bool {
        qeq((self.0.x, self.0.y), (o.0.x, o.0.y))
    }
}
impl PartialEq for AffineElement {
    fn eq(&self, o: &Self) -> bool {
        qeq((self.0.x, self.0.y), (o.0.x, o.0.y))
    }
}
impl From<Element> for AffineElement {
    fn from(e: Element) -> Self {
        Self(e.0.into())
    }
}
impl From<AffineElement> for Element {
    fn from(a: AffineElement) -> Self {
        a.to_element()
    }
}
#[cfg(all(feature = "std", target_arch = "x86_64"))]
mod x86 {
    use super::*;
    pub(super) fn decoder() -> Option<LaneDecoder> {
        crate::ifma::decoder()
    }
    pub(super) fn msm() -> Option<LaneMsm> {
        crate::ifma_msm::lane_msm()
    }
    pub(super) fn on_lanes<T, O: Copy>(
        input: &[T],
        fill: O,
        lanes: unsafe fn(&[T], &mut [O]),
        scalar: fn(&[T]) -> Vec<O>,
    ) -> Option<Vec<O>> {
        if input.len() < 8 || !crate::ifma::available() {
            return None;
        }
        let head = input.len() & !7;
        let mut out = std::vec![fill; input.len()];
        // SAFETY: `available()` verified and `head` is a multiple of 8 within both slices.
        unsafe { lanes(&input[..head], &mut out[..head]) };
        if head < input.len() {
            out[head..].copy_from_slice(&scalar(&input[head..]));
        }
        Some(out)
    }
}
#[cfg(not(all(feature = "std", target_arch = "x86_64")))]
mod x86 {
    use super::*;
    pub(super) fn decoder() -> Option<LaneDecoder> {
        None
    }
    pub(super) fn msm() -> Option<LaneMsm> {
        None
    }
}
macro_rules! lanes_or {
    ($in:expr, $fill:expr, $l:expr, $s:expr) => {{
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if let Some(out) = x86::on_lanes($in, $fill, $l, $s) {
            return out;
        }
        $s($in)
    }};
}
impl Element {
    pub fn to_bytes(&self) -> [u8; 32] {
        AffineElement::from(*self).to_bytes()
    }
    pub fn from_bytes(b: [u8; 32]) -> Result<Self, SerializationError> {
        Self::decode(b).map(|p| Self(p.into()))
    }
    pub fn to_bytes_uncompressed(&self) -> [u8; 64] {
        affine_to_canonical_bytes(self.0.into())
    }
    pub fn from_bytes_unchecked_uncompressed(b: [u8; 64]) -> Self {
        Self(decode_uncompressed_unchecked(&b))
    }
    pub fn prime_subgroup_generator() -> Self {
        Self(EdwardsProjective::generator())
    }
    pub fn map_to_scalar_field(&self) -> Fr {
        base_to_scalar(self.0.x / self.0.y)
    }
    pub fn zero() -> Self {
        Self(EdwardsProjective::zero())
    }
    pub fn is_zero(&self) -> bool {
        *self == Self::zero()
    }
    pub const fn zero_commitment() -> [u8; 64] {
        ZERO_COMMITMENT
    }
    fn decode(bytes: [u8; 32]) -> Result<EdwardsAffine, SerializationError> {
        let x = Fq::from_bigint(BigInt(x_words(bytes)?)).ok_or(SerializationError::InvalidData)?;
        let x2 = x.square();
        if !subgroup_check(x2) {
            return Err(SerializationError::InvalidData);
        }
        let y =
            sqrt_ratio(numerator(x2), denominator(x2)).ok_or(SerializationError::InvalidData)?;
        Ok(EdwardsAffine::new_unchecked(
            x,
            if is_positive(y) { y } else { -y },
        ))
    }
    pub fn from_bytes_batch(
        b: &[[u8; 32]],
    ) -> Result<impl Iterator<Item = Self>, SerializationError> {
        Ok(AffineElement::from_bytes_batch(b)?
            .into_iter()
            .map(|a| a.to_element()))
    }
    pub fn from_bytes_batch_serial(b: &[[u8; 32]]) -> Result<Vec<Self>, SerializationError> {
        Ok(AffineElement::from_bytes_batch_serial(b)?
            .into_iter()
            .map(|a| a.to_element())
            .collect())
    }
    fn decode_task_into(
        bytes: &[[u8; 32]],
        out: &mut [core::mem::MaybeUninit<AffineElement>],
    ) -> Result<(), SerializationError> {
        let Some(decode_chunks) = x86::decoder() else {
            for (dst, b) in out.iter_mut().zip(bytes) {
                dst.write(AffineElement(Self::decode(*b)?));
            }
            return Ok(());
        };
        let mut lanes = [[[0u64; 4]; CHUNK]; TASK_CHUNKS];
        for (grp, out_grp) in bytes
            .chunks(CHUNK * TASK_CHUNKS)
            .zip(out.chunks_mut(CHUNK * TASK_CHUNKS))
        {
            let tail = grp.len() % CHUNK;
            let split = grp.len() - if tail < MIN_PADDED_CHUNK { tail } else { 0 };
            let ((grp, rem), (out_g, out_r)) = (grp.split_at(split), out_grp.split_at_mut(split));
            if !grp.is_empty() {
                let nchunks = grp.len().div_ceil(CHUNK);
                for (dst, b) in lanes[..nchunks].as_flattened_mut().iter_mut().zip(grp) {
                    *dst = x_words(*b)?;
                }
                let dec: Vec<ChunkDecode> = decode_chunks(&lanes[..nchunks]);
                for ((dst, b), pt) in out_g.iter_mut().zip(grp).zip(dec.as_flattened()) {
                    dst.write(AffineElement(match pt {
                        Some(p) => *p,
                        None => Self::decode(*b)?,
                    }));
                }
            }
            for (dst, b) in out_r.iter_mut().zip(rem) {
                dst.write(AffineElement(Self::decode(*b)?));
            }
        }
        Ok(())
    }
    pub fn batch_map_to_scalar_field(e: &[Self]) -> Vec<Fr> {
        lanes_or!(
            e,
            Fr::zero(),
            |x, o| {
                // SAFETY: `on_lanes` verifies `available()` and 8-element alignment.
                unsafe { crate::ifma_normalize::batch_map_to_scalar_field(proj(x), o) }
            },
            Self::batch_map_to_scalar_field_scalar
        )
    }
    pub fn hash_commitments(e: &[[u8; 64]]) -> Vec<Fr> {
        lanes_or!(
            e,
            Fr::zero(),
            crate::ifma_normalize::hash_commitments,
            Self::hash_commitments_scalar
        )
    }
    pub fn batch_to_commitments(e: &[Self]) -> Vec<[u8; 64]> {
        lanes_or!(
            e,
            [0u8; 64],
            |x, o| {
                // SAFETY: `on_lanes` verifies `available()` and 8-element alignment.
                unsafe { crate::ifma_normalize::batch_to_commitments(proj(x), o) }
            },
            Self::batch_to_commitments_scalar
        )
    }
    pub(crate) fn batch_map_to_scalar_field_scalar(e: &[Self]) -> Vec<Fr> {
        ratios_to_scalars(e.iter().map(|p| (p.0.x, p.0.y)))
    }
    pub(crate) fn hash_commitments_scalar(e: &[[u8; 64]]) -> Vec<Fr> {
        ratios_to_scalars(e.iter().map(|&b| {
            let p = Self::from_bytes_unchecked_uncompressed(b).0;
            (p.x, p.y)
        }))
    }
    pub(crate) fn batch_to_commitments_scalar(e: &[Self]) -> Vec<[u8; 64]> {
        EdwardsProjective::normalize_batch(proj(e))
            .into_iter()
            .map(affine_to_canonical_bytes)
            .collect()
    }
}
impl AffineElement {
    pub fn to_element(&self) -> Element {
        Element(self.0.into())
    }
    pub fn zero() -> Self {
        Self(EdwardsAffine::zero())
    }
    pub fn is_zero(&self) -> bool {
        *self == Self::zero()
    }
    pub fn to_bytes_uncompressed(&self) -> [u8; 64] {
        affine_to_canonical_bytes(self.0)
    }
    pub fn from_bytes(b: [u8; 32]) -> Result<Self, SerializationError> {
        Element::decode(b).map(Self)
    }
    pub fn map_to_scalar_field(&self) -> Fr {
        base_to_scalar(self.0.x / self.0.y)
    }
    pub fn to_bytes(&self) -> [u8; 32] {
        let x = if is_positive(self.0.y) {
            self.0.x
        } else {
            -self.0.x
        };
        let mut b = [0u8; 32];
        x.serialize_compressed(&mut b[..]).expect("serialize x");
        b.reverse();
        b
    }
    /// Decodes compressed points on the calling thread directly into uninitialized output slots.
    #[doc(hidden)]
    pub fn decode_batch_serial_into(
        bytes: &[[u8; 32]],
        out: &mut [core::mem::MaybeUninit<Self>],
    ) -> Result<(), SerializationError> {
        assert_eq!(bytes.len(), out.len());
        Element::decode_task_into(bytes, out)
    }
    /// Decodes compressed points on the calling thread using IFMA lanes without spawning Rayon tasks.
    pub fn from_bytes_batch_serial(bytes: &[[u8; 32]]) -> Result<Vec<Self>, SerializationError> {
        let mut pts = Vec::<Self>::with_capacity(bytes.len());
        let spare = &mut pts.spare_capacity_mut()[..bytes.len()];
        Element::decode_task_into(bytes, spare)?;
        // SAFETY: `decode_task_into` returned `Ok`, so every element of `spare` was written.
        unsafe { pts.set_len(bytes.len()) };
        Ok(pts)
    }
    pub fn from_bytes_batch(bytes: &[[u8; 32]]) -> Result<Vec<Self>, SerializationError> {
        let t = num_threads!();
        let raw = bytes
            .len()
            .div_ceil(if t == 1 { 1 } else { TASKS_PER_THREAD * t })
            .clamp(1, CHUNK * TASK_CHUNKS);
        let len = if x86::decoder().is_some() {
            raw.next_multiple_of(CHUNK)
        } else {
            raw
        };
        let mut pts = Vec::<Self>::with_capacity(bytes.len());
        let spare = &mut pts.spare_capacity_mut()[..bytes.len()];
        chunks!(bytes, len)
            .zip(chunks_mut!(spare, len))
            .try_for_each(|(task, out)| Element::decode_task_into(task, out))?;
        // SAFETY: `try_for_each` returned `Ok`, so every element of `spare` was written.
        unsafe { pts.set_len(bytes.len()) };
        Ok(pts)
    }
    pub fn batch_map_to_scalar_field(e: &[Self]) -> Vec<Fr> {
        lanes_or!(
            e,
            Fr::zero(),
            |x, o| {
                // SAFETY: `on_lanes` verifies `available()` and 8-element alignment.
                unsafe { crate::ifma_normalize::batch_map_to_scalar_field_affine(aff(x), o) }
            },
            Self::batch_map_to_scalar_field_scalar
        )
    }
    pub fn batch_to_bytes(e: &[Self]) -> Vec<[u8; 32]> {
        let mut out = std::vec![[0u8; 32]; e.len()];
        if e.len() >= 256 {
            let chunk = salt_macros::thread_chunk_size!(e.len()).next_multiple_of(8);
            chunks!(e, chunk)
                .zip(chunks_mut!(out, chunk))
                .for_each(|(src, dst)| Self::batch_to_bytes_into(src, dst));
        } else {
            Self::batch_to_bytes_into(e, &mut out);
        }
        out
    }
    fn batch_to_bytes_into(e: &[Self], out: &mut [[u8; 32]]) {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        if e.len() >= 8 && crate::ifma::available() {
            let head = e.len() & !7;
            // SAFETY: `available()` verified and `head` is a multiple of 8 within both slices.
            unsafe { crate::ifma_normalize::batch_to_bytes(aff(&e[..head]), &mut out[..head]) };
            for (dst, p) in out[head..].iter_mut().zip(&e[head..]) {
                *dst = p.to_bytes();
            }
            return;
        }
        for (dst, p) in out.iter_mut().zip(e) {
            *dst = p.to_bytes();
        }
    }
    pub(crate) fn batch_map_to_scalar_field_scalar(e: &[Self]) -> Vec<Fr> {
        ratios_to_scalars(e.iter().map(|p| (p.0.x, p.0.y)))
    }
}
pub(crate) fn is_positive(c: Fq) -> bool {
    c.into_bigint() > Fq::MODULUS_MINUS_ONE_DIV_TWO
}
fn ratios_to_scalars(xys: impl Iterator<Item = (Fq, Fq)>) -> Vec<Fr> {
    let (xs, mut ys): (Vec<_>, Vec<_>) = xys.unzip();
    serial_batch_inversion_and_mul(&mut ys, &Fq::ONE);
    xs.into_iter()
        .zip(ys)
        .map(|(x, yi)| base_to_scalar(x * yi))
        .collect()
}
fn proj(e: &[Element]) -> &[EdwardsProjective] {
    // SAFETY: `Element` is `#[repr(transparent)]` over `EdwardsProjective`.
    unsafe { core::slice::from_raw_parts(e.as_ptr().cast(), e.len()) }
}
fn aff(e: &[AffineElement]) -> &[EdwardsAffine] {
    // SAFETY: `AffineElement` is `#[repr(transparent)]` over `EdwardsAffine`.
    unsafe { core::slice::from_raw_parts(e.as_ptr().cast(), e.len()) }
}
/// Normalizes projective elements to affine, skipping `z == 1` and using 8-lane IFMA for large batches.
pub fn batch_normalize(bases: &[Element]) -> Vec<AffineElement> {
    let (mut non_one, mut out) = (Vec::new(), Vec::with_capacity(bases.len()));
    for (i, p) in bases.iter().enumerate() {
        if p.0.z == Fq::ONE {
            out.push(AffineElement(EdwardsAffine::new_unchecked(p.0.x, p.0.y)));
        } else {
            out.push(AffineElement::zero());
            non_one.push(i);
        }
    }
    if non_one.is_empty() {
        return out;
    }
    if non_one.len() <= 24 {
        let mut zs: Vec<Fq> = non_one.iter().map(|&i| bases[i].0.z).collect();
        batch_inv_fq(&mut zs);
        for (&i, zi) in non_one.iter().zip(zs) {
            if !zi.is_zero() {
                out[i] = AffineElement(EdwardsAffine::new_unchecked(
                    bases[i].0.x * zi,
                    bases[i].0.y * zi,
                ));
            }
        }
        return out;
    }
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    if let Some(aff) = x86::on_lanes(
        proj(bases),
        EdwardsAffine::zero(),
        crate::ifma_normalize::batch_normalize_affine,
        EdwardsProjective::normalize_batch,
    ) {
        return aff.into_iter().map(AffineElement).collect();
    }
    EdwardsProjective::normalize_batch(proj(bases))
        .into_iter()
        .map(AffineElement)
        .collect()
}
/// Folds `out[i] = (g_l[i] + scalar * g_r[i]).into_affine()`, accelerated via 8-lane IFMA.
pub fn fold_bases_affine(
    g_l: &[AffineElement],
    g_r: &[AffineElement],
    scalar: Fr,
) -> Vec<AffineElement> {
    assert_eq!(g_l.len(), g_r.len());
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    if let Some(out) = crate::ifma_msm::fold_bases_affine(aff(g_l), aff(g_r), scalar) {
        return out.into_iter().map(AffineElement).collect();
    }
    let folded: Vec<Element> = g_l
        .iter()
        .zip(g_r)
        .map(|(l, r)| {
            Element(EdwardsProjective::from(l.0) + crate::glv::mul_glv(r.0.into(), scalar))
        })
        .collect();
    batch_normalize(&folded)
}
pub fn multi_scalar_mul_affine(bases: &[AffineElement], scalars: &[Fr]) -> Element {
    Element(msm(aff(bases), scalars))
}
pub fn multi_scalar_mul(bases: &[Element], scalars: &[Fr]) -> Element {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "number of bases should equal number of scalars"
    );
    match bases.len() {
        0 => Element::zero(),
        1 => Element(crate::glv::mul_glv(bases[0].0, scalars[0])),
        _ => multi_scalar_mul_affine(&batch_normalize(bases), scalars),
    }
}
/// Computes `acc[j] += sum_k terms[k].0 * terms[k].1[j]` across all `j`.
pub fn fr_lincomb_into(acc: &mut [Fr], terms: &[(Fr, &[Fr])]) {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    if acc.len() >= 8 && !terms.is_empty() && crate::ifma::available() {
        // SAFETY: `available()` verified above.
        unsafe { crate::ifma_normalize::fr_lincomb_into(acc, terms) };
        return;
    }
    for &(s, poly) in terms {
        assert_eq!(poly.len(), acc.len());
        if !s.is_zero() {
            for (d, c) in acc.iter_mut().zip(poly) {
                *d += s * c;
            }
        }
    }
}
/// Batch reduction of 32-byte little-endian unsigned integers to `Fr`, 8-lane IFMA accelerated.
pub fn fr_from_le_bytes_batch(bytes: &[[u8; 32]], out: &mut [Fr]) {
    assert_eq!(bytes.len(), out.len());
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    if bytes.len() >= 8 && crate::ifma::available() {
        // SAFETY: `available()` verified above.
        unsafe { crate::ifma_normalize::fr_from_le_bytes_batch(bytes, out) };
        return;
    }
    bytes
        .iter()
        .zip(out)
        .for_each(|(b, d)| *d = fr_from_le_bytes(b));
}
/// Batch serialization of `Fr` elements to 32-byte little-endian canonical bytes, 8-lane IFMA accelerated.
pub fn fr_to_le_bytes_batch(scalars: &[Fr], out: &mut [[u8; 32]]) {
    assert_eq!(scalars.len(), out.len());
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    if scalars.len() >= 8 && crate::ifma::available() {
        // SAFETY: `available()` verified above.
        unsafe { crate::ifma_normalize::fr_to_le_bytes_batch(scalars, out) };
        return;
    }
    for (s, dst) in scalars.iter().zip(out) {
        let w = s.into_bigint().0;
        (0..4).for_each(|i| dst[i * 8..i * 8 + 8].copy_from_slice(&w[i].to_le_bytes()));
    }
}
fn affine_to_canonical_bytes(a: EdwardsAffine) -> [u8; 64] {
    let c = if is_positive(a.y) {
        a
    } else {
        EdwardsAffine::new_unchecked(-a.x, -a.y)
    };
    let mut b = [0u8; 64];
    c.serialize_uncompressed(&mut b[..])
        .expect("serialize affine");
    b
}
fn batch_inv_fq(v: &mut [Fq]) {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    {
        let (mut prod, mut pr) = (Fq::ONE, Vec::with_capacity(v.len()));
        for &x in v.iter() {
            pr.push(prod);
            if !x.is_zero() {
                prod *= x;
            }
        }
        let mut inv = crate::ifma::fq_inv_pornin(prod);
        for (x, p) in v.iter_mut().rev().zip(pr.into_iter().rev()) {
            if !x.is_zero() {
                let old = *x;
                *x = inv * p;
                inv *= old;
            }
        }
    }
    #[cfg(not(all(feature = "std", target_arch = "x86_64")))]
    serial_batch_inversion_and_mul(v, &Fq::ONE);
}
fn base_to_scalar(fq: Fq) -> Fr {
    let mut b = [0u8; 32];
    fq.serialize_compressed(&mut b[..]).expect("serialize Fq");
    fr_from_le_bytes(&b)
}
#[inline]
fn x_words(b: [u8; 32]) -> Result<[u64; 4], SerializationError> {
    let w = core::array::from_fn(|i| {
        u64::from_be_bytes(b[(3 - i) * 8..(4 - i) * 8].try_into().unwrap())
    });
    (BigInt(w) < Fq::MODULUS)
        .then_some(w)
        .ok_or(SerializationError::InvalidData)
}
fn msm(bases: &[EdwardsAffine], scalars: &[Fr]) -> EdwardsProjective {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "number of bases should equal number of scalars"
    );
    match bases.len() {
        0 => EdwardsProjective::zero(),
        1 => crate::glv::mul_glv(bases[0].into(), scalars[0]),
        _ => x86::msm().map_or_else(
            || EdwardsProjective::msm(bases, scalars).unwrap(),
            |f| f(bases, scalars),
        ),
    }
}
macro_rules! impl_el_op {
    ($tr:ident::$f:ident, $lhs:ty, $rhs:ty, |$a:ident, $b:ident| $e:expr) => {
        impl $tr<$rhs> for $lhs {
            type Output = Element;
            fn $f(self, $b: $rhs) -> Element {
                let $a = self;
                Element($e)
            }
        }
    };
}
impl_el_op!(Mul::mul, Element, Fr, |a, b| crate::glv::mul_glv(a.0, b));
impl_el_op!(Mul::mul, &Element, &Fr, |a, b| crate::glv::mul_glv(a.0, *b));
impl_el_op!(Add::add, Element, Element, |a, b| a.0 + b.0);
impl_el_op!(Sub::sub, Element, Element, |a, b| a.0 - b.0);
impl AddAssign for Element {
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}
impl Neg for Element {
    type Output = Self;
    fn neg(self) -> Self {
        Self(-self.0)
    }
}
impl Sum for Element {
    fn sum<I: Iterator<Item = Self>>(it: I) -> Self {
        Self(it.map(|e| e.0).sum())
    }
}
impl Hash for Element {
    fn hash<H: Hasher>(&self, s: &mut H) {
        self.to_bytes().hash(s);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;
    use super::*;
    use ark_ec::twisted_edwards::TECurveConfig;
    use ark_ed_on_bls12_381_bandersnatch::BandersnatchConfig;
    use ark_ff::{AdditiveGroup, BigInteger, One, UniformRand};
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    use std::vec;
    pub(crate) fn lanes_under_test() -> bool {
        let ok = x86::decoder().is_some();
        assert!(
            ok || std::env::var_os("BANDERWAGON_REQUIRE_IFMA").is_none(),
            "IFMA lanes are not active"
        );
        ok
    }
    fn x_to_bytes(x: Fq) -> [u8; 32] {
        let mut b = [0u8; 32];
        x.serialize_compressed(&mut b[..]).unwrap();
        b.reverse();
        b
    }
    fn outcome<P: Into<Element>>(
        r: Result<Vec<P>, SerializationError>,
    ) -> Result<Vec<(Fq, Fq)>, std::string::String> {
        r.map(|pts| {
            pts.into_iter()
                .map(|p| {
                    let a = p.into().0.into_affine();
                    (a.x, a.y)
                })
                .collect()
        })
        .map_err(|e| std::format!("{e:?}"))
    }
    #[test]
    fn from_bytes_batch_and_group_invariants() {
        lanes_under_test();
        let (mut rng, mut xs, mut p) = (
            ChaCha20Rng::seed_from_u64(41),
            vec![Fq::zero(), Fq::one(), -Fq::one()],
            Fq::one(),
        );
        for k in 2..=255u64 {
            p.double_in_place();
            xs.extend([p - Fq::one(), p, p + Fq::one()]);
            if k <= 32 {
                xs.extend([Fq::from(k), -Fq::from(k)]);
            }
        }
        xs.extend((0..512).map(|_| Fq::rand(&mut rng)));
        let g = Element::prime_subgroup_generator();
        for _ in 0..64 {
            let x = (g * Fr::rand(&mut rng)).0.into_affine().x;
            xs.extend([x, -x]);
        }
        let mut acc_n = 0;
        for &x in &xs {
            let x2 = x.square();
            let (ca, cd) = (BandersnatchConfig::COEFF_A, BandersnatchConfig::COEFF_D);
            let want = ((ca * x2 - Fq::one()) / (cd * x2 - Fq::one()))
                .sqrt()
                .filter(|_| (Fq::one() - ca * x2).legendre().is_qr())
                .map(|y| (x, if is_positive(y) { y } else { -y }));
            let got = Element::from_bytes(x_to_bytes(x)).ok().map(|e| {
                let a = e.0.into_affine();
                (a.x, a.y)
            });
            assert_eq!(got, want);
            acc_n += usize::from(want.is_some());
        }
        assert!(acc_n > 200 && xs.len() - acc_n > 200);
        let mod_b: [u8; 32] = Fq::MODULUS.to_bytes_be().try_into().unwrap();
        let inputs: Vec<[u8; 32]> = (0..600)
            .map(|i| match i % 12 {
                3 => [0xff; 32],
                7 => mod_b,
                k if k % 3 == 1 => x_to_bytes(xs[i % xs.len()]),
                k if k % 3 == 2 => x_to_bytes(Fq::rand(&mut rng)),
                _ => (g * Fr::rand(&mut rng)).to_bytes(),
            })
            .collect();
        let (acc, rej): (Vec<_>, Vec<_>) = inputs
            .iter()
            .copied()
            .partition(|b| Element::from_bytes(*b).is_ok());
        let exp = |s: &[[u8; 32]]| outcome(s.iter().map(|b| Element::from_bytes(*b)).collect());
        assert_eq!(
            outcome(Element::from_bytes_batch(&acc).map(|i| i.collect())),
            exp(&acc)
        );
        assert_eq!(outcome(Element::from_bytes_batch_serial(&acc)), exp(&acc));
        assert_eq!(outcome(AffineElement::from_bytes_batch(&acc)), exp(&acc));
        assert!(Element::from_bytes_batch(&inputs).is_err());
        for &len in &[0usize, 1, 4, 5, 31, 32, 33, 128, 133] {
            let sub = &acc[..len];
            assert_eq!(
                outcome(Element::from_bytes_batch(sub).map(|i| i.collect())),
                exp(sub)
            );
            if len > 0 {
                let mut bad = sub.to_vec();
                bad[len / 2] = rej[len % rej.len()];
                assert!(Element::from_bytes_batch(&bad).is_err());
            }
        }
        let (valid, modulus) = (g.to_bytes_uncompressed(), Fq::MODULUS.to_bytes_le());
        for n in [1, 7, 8, 9] {
            for off in [0, 32] {
                for bad in [modulus.as_slice(), &[0xff; 32]] {
                    let mut bytes = vec![valid; n];
                    bytes[n - 1][off..off + 32].copy_from_slice(bad);
                    assert!(
                        std::panic::catch_unwind(|| Element::hash_commitments(&bytes)).is_err()
                    );
                }
            }
        }
        let mut b = [0u8; 32];
        g.map_to_scalar_field()
            .serialize_compressed(&mut b[..])
            .unwrap();
        assert_eq!(
            hex::encode(b),
            "d1e7de2aaea9603d5bc6c208d319596376556ecd8336671ba7670c2139772d14"
        );
        assert_eq!(
            Element::zero_commitment(),
            Element::zero().to_bytes_uncompressed()
        );
        let bad00 = Element(EdwardsAffine::new_unchecked(Fq::ZERO, Fq::ZERO).into());
        let t2 = EdwardsProjective::new_unchecked(Fq::zero(), -Fq::one(), Fq::zero(), Fq::one());
        let (e1, e2) = (
            Element(EdwardsProjective::generator()),
            Element(EdwardsProjective::generator() + t2),
        );
        assert!(!bad00.is_zero() && bad00 != bad00 && t2.double().is_zero());
        assert!(
            e1.to_bytes() == e2.to_bytes() && Element::from_bytes(e1.to_bytes()).unwrap() == e1
        );
        let sq = (BandersnatchConfig::COEFF_D / BandersnatchConfig::COEFF_A)
            .sqrt()
            .unwrap();
        let inf = EdwardsProjective::new_unchecked(sq, Fq::zero(), Fq::one(), Fq::zero());
        assert!(
            Element::from_bytes(Element(inf + e1.0 + e1.0.double().double()).to_bytes()).is_err()
        );
        let pts: Vec<_> = (0..35).map(|_| g * Fr::rand(&mut rng) + g).collect();
        let aff: Vec<AffineElement> = pts.iter().map(|&p| p.into()).collect();
        let recs: Vec<_> = pts.iter().map(|p| p.to_bytes_uncompressed()).collect();
        let scs: Vec<_> = pts.iter().map(|p| p.map_to_scalar_field()).collect();
        for n in [0, 1, 7, 8, 9, 17, 35] {
            assert_eq!(Element::batch_map_to_scalar_field(&pts[..n]), scs[..n]);
            assert_eq!(
                AffineElement::batch_map_to_scalar_field(&aff[..n]),
                scs[..n]
            );
            assert_eq!(Element::hash_commitments(&recs[..n]), scs[..n]);
            assert_eq!(Element::batch_to_commitments(&pts[..n]), recs[..n]);
        }
        assert_eq!(batch_normalize(&pts), aff);
        assert_eq!(
            fold_bases_affine(&aff[..16], &aff[16..32], Fr::rand(&mut rng)).len(),
            16
        );
        assert_eq!(
            AffineElement::batch_to_bytes(&aff),
            aff.iter().map(AffineElement::to_bytes).collect::<Vec<_>>()
        );
        let mut raw_fr: Vec<[u8; 32]> = (0..19)
            .map(|i| core::array::from_fn(|j| (i * 37 + j * 13) as u8))
            .collect();
        (raw_fr[0], raw_fr[1], raw_fr[2]) = (
            [0; 32],
            [0xff; 32],
            Fr::MODULUS.to_bytes_le().try_into().unwrap(),
        );
        let (mut fr_out, mut back) = (
            vec![Fr::zero(); raw_fr.len()],
            vec![[0u8; 32]; raw_fr.len()],
        );
        fr_from_le_bytes_batch(&raw_fr, &mut fr_out);
        fr_to_le_bytes_batch(&fr_out, &mut back);
        for ((b, &got), bk) in raw_fr.iter().zip(&fr_out).zip(&back) {
            let (exp, mut eb) = (Fr::from_le_bytes_mod_order(b), [0u8; 32]);
            exp.serialize_compressed(&mut eb[..]).unwrap();
            assert_eq!((got, fr_from_le_bytes(b), *bk), (exp, exp, eb));
        }
    }
    #[cfg(feature = "parallel")]
    #[test]
    fn msm_pool_crossover_preserves_group_result() {
        lanes_under_test();
        let mut rng = ChaCha20Rng::seed_from_u64(0xf21);
        let (mut bases, mut scalars): (Vec<_>, Vec<_>) = (0..4097)
            .map(|_| (EdwardsAffine::rand(&mut rng), Fr::rand(&mut rng)))
            .unzip();
        (bases[1], scalars[2], scalars[3]) = (EdwardsAffine::zero(), Fr::zero(), -Fr::one());
        let pools = [1, 2, 8].map(|t| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(t)
                .build()
                .unwrap()
        });
        for n in [0, 1, 16, 48, 49, 256, 1024, 4097] {
            let want = EdwardsProjective::msm(&bases[..n], &scalars[..n]).unwrap();
            let p: Vec<_> = bases[..n].iter().map(|b| Element((*b).into())).collect();
            for pool in &pools {
                pool.install(|| {
                    assert_eq!(msm(&bases[..n], &scalars[..n]), want);
                    assert_eq!(multi_scalar_mul(&p, &scalars[..n]), Element(want));
                });
            }
        }
    }
}
