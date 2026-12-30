//! The trie update's commitment conversions eight per vector register on AVX-512 IFMA, in the lane field
//! arithmetic of [`crate::ifma`]: projective points to canonical 64-byte commitments
//! ([`crate::Element::batch_to_commitments`]), and commitments to the scalar field by `x / y`
//! ([`crate::Element::batch_map_to_scalar_field`], [`crate::Element::hash_commitments`]).
//!
//! Each is one batch inversion (Montgomery's trick: three products per element and one exponentiation
//! per block of [`BLOCK`] elements, the chain split four ways so the products overlap) and a few products
//! per element, all on eight elements per register. Ark's Montgomery words (`R = 2^256`) are read as the
//! lane form (`R = 2^260`) of `v / 16` without conversion, as the lane committer does: `X/Z`, `X/Y` are
//! ratios, so the common factor cancels and the affine coordinates come out exact; the canonical bytes
//! are the plain integers (one product by 1) with the sign rule of the scalar path (`y` positive), and
//! the scalar-field image is the scalar path's `Fr::from_le_bytes_mod_order` of those bytes. A zero
//! denominator (which ark's batch inversion leaves at zero) is masked out of the chain and yields zero,
//! as the scalar path's does. The tests check every output byte and scalar against the scalar path on
//! random points, the identity, points with a negative `y`, and batches of every length modulo eight.
#![allow(clippy::needless_range_loop)]
use super::fr::{canon_r, fr_ctx, mont_mul_r, mont_mul_r_x2};
use super::*;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ff::{BigInt, Field, PrimeField};
use core::arch::x86_64::*;

/// Elements per exponentiation: 256 lane groups, four interleaved product chains of 64 steps.
const BLOCK: usize = 2048;
const GROUPS: usize = BLOCK / 8;
const CHAINS: usize = 4;

/// Byte offsets of the projective coordinates inside an [`EdwardsProjective`] (ark's
/// `Projective { x, y, t, z }`, 32-byte `Fq` each; the layout is read, not assumed).
const OX: usize = core::mem::offset_of!(EdwardsProjective, x);
const OY: usize = core::mem::offset_of!(EdwardsProjective, y);
const OZ: usize = core::mem::offset_of!(EdwardsProjective, z);
const _: () = assert!(
    core::mem::size_of::<EdwardsProjective>() == 128
        && core::mem::size_of::<Fq>() == 32
        && OX.is_multiple_of(8)
        && OY.is_multiple_of(8)
        && OZ.is_multiple_of(8)
);
/// An [`EdwardsAffine`] is the 64-byte record `x` then `y` (ark's `Affine { x, y }`; the layout is
/// read, not assumed): the lanes load it as they load a 64-byte commitment.
const _: () = assert!(
    core::mem::size_of::<EdwardsAffine>() == 64
        && core::mem::offset_of!(EdwardsAffine, x) == 0
        && core::mem::offset_of!(EdwardsAffine, y) == 32
);

/// Word `w` (0..16) of every point after the two transposes of eight 128-byte points.
#[inline]
fn word(a: &[__m512i; 8], b: &[__m512i; 8], w: usize) -> __m512i {
    if w < 8 {
        a[w]
    } else {
        b[w - 8]
    }
}

/// Loads eight consecutive points' `x`, `y`, `z` words as lane limbs of `x/16`, `y/16`, `z/16`.
///
/// # Safety
/// `pts` must point to eight consecutive [`EdwardsProjective`]s that are valid to read.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn load_xyz(c: &Ctx, pts: *const EdwardsProjective) -> (L5, L5, L5) {
    let base = pts as *const u8;
    let mut lo = [_mm512_setzero_si512(); 8];
    let mut hi = [_mm512_setzero_si512(); 8];
    for i in 0..8 {
        // SAFETY: an `EdwardsProjective` is 128 bytes (asserted above), so these are the two
        // halves of point `i` of the eight the caller vouches for.
        unsafe {
            lo[i] = _mm512_loadu_si512(base.add(128 * i) as *const _);
            hi[i] = _mm512_loadu_si512(base.add(128 * i + 64) as *const _);
        }
    }
    let a = transpose8(&lo); // words 0..8 of every point
    let b = transpose8(&hi); // words 8..16
    let coord = |o: usize| {
        let w = o / 8;
        [
            word(&a, &b, w),
            word(&a, &b, w + 1),
            word(&a, &b, w + 2),
            word(&a, &b, w + 3),
        ]
    };
    let x = words_to_limbs(c, &coord(OX));
    let y = words_to_limbs(c, &coord(OY));
    let z = words_to_limbs(c, &coord(OZ));
    (x, y, z)
}

/// Loads eight consecutive 64-byte commitments (`x` then `y`, little-endian canonical integers) as plain
/// lane limbs.
///
/// # Safety
/// `recs` must point to eight consecutive records that are valid to read.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn load_xy_bytes(c: &Ctx, recs: *const [u8; 64]) -> (L5, L5) {
    let base = recs as *const u8;
    let mut r = [_mm512_setzero_si512(); 8];
    for i in 0..8 {
        // SAFETY: record `i` of the eight the caller vouches for, 64 bytes each.
        r[i] = unsafe { _mm512_loadu_si512(base.add(64 * i) as *const _) };
    }
    let a = transpose8(&r);
    let x = words_to_limbs(c, &[a[0], a[1], a[2], a[3]]);
    let y = words_to_limbs(c, &[a[4], a[5], a[6], a[7]]);
    (x, y)
}

/// Stores eight points' canonical `(x, y)` plain limbs as 64-byte commitments.
///
/// # Safety
/// `out` must point to eight consecutive records that are valid to write.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn store_xy_bytes(x: &L5, y: &L5, out: *mut [u8; 64]) {
    let xw = limbs_to_words(x);
    let yw = limbs_to_words(y);
    let r = transpose8(&[xw[0], xw[1], xw[2], xw[3], yw[0], yw[1], yw[2], yw[3]]);
    let base = out as *mut u8;
    for i in 0..8 {
        // SAFETY: record `i` of the eight the caller vouches for, 64 bytes each.
        unsafe { _mm512_storeu_si512(base.add(64 * i) as *mut _, r[i]) };
    }
}

/// Shifts a canonical `< p` 5-limb `Fq` value left by 4 bits (`16 * a < 16p < 2^259`),
/// preserving normalized 52-bit limbs (`a[4] < 2^47`, so `(a[4] << 4) < 2^51 < 2^52`).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn shl4_fq(c: &Ctx, a: &L5) -> L5 {
    [
        _mm512_and_si512(_mm512_slli_epi64(a[0], 4), c.mask),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_slli_epi64(a[1], 4), _mm512_srli_epi64(a[0], 48)),
            c.mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_slli_epi64(a[2], 4), _mm512_srli_epi64(a[1], 48)),
            c.mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_slli_epi64(a[3], 4), _mm512_srli_epi64(a[2], 48)),
            c.mask,
        ),
        _mm512_or_si512(_mm512_slli_epi64(a[4], 4), _mm512_srli_epi64(a[3], 48)),
    ]
}

/// Decodes `records.len()` (multiple of 8) canonical 64-byte uncompressed commitments directly
/// into arkworks [`EdwardsProjective`]s in 8-lane AVX-512 IFMA, eliminating scalar `Fq::from_bigint`
/// Montgomery conversions and scalar `t = x * y` multiplications.
///
/// # Panics
/// If `records.len()` is not a multiple of 8, `out.len() != records.len()`, or any coordinate is
/// not `< Fq::MODULUS`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_from_bytes_unchecked_uncompressed(
    records: &[[u8; 64]],
    out: &mut [EdwardsProjective],
) {
    assert!(records.len().is_multiple_of(8) && out.len() == records.len());
    for bytes in records {
        for coordinate in [&bytes[0..32], &bytes[32..64]] {
            let words = [
                u64::from_le_bytes(coordinate[0..8].try_into().unwrap()),
                u64::from_le_bytes(coordinate[8..16].try_into().unwrap()),
                u64::from_le_bytes(coordinate[16..24].try_into().unwrap()),
                u64::from_le_bytes(coordinate[24..32].try_into().unwrap()),
            ];
            assert!(
                BigInt::<4>(words) < Fq::MODULUS,
                "could not deserialize byte array into a point"
            );
        }
        #[cfg(debug_assertions)]
        let _ = crate::decoder_arithmetic::decode_uncompressed_unchecked(bytes);
    }

    let c = context();
    let groups = records.len() / 8;
    let mut g = 0;
    while g + 1 < groups {
        // SAFETY: `g + 1 < records.len() / 8`, so 16 consecutive 64-byte records exist.
        let (x0p, y0p) = unsafe { load_xy_bytes(c, records.as_ptr().add(8 * g)) };
        // SAFETY: same as above.
        let (x1p, y1p) = unsafe { load_xy_bytes(c, records.as_ptr().add(8 * (g + 1))) };
        let (x0a, y0a) = mont_mul_x2(c, &x0p, &c.k516, &y0p, &c.k516);
        let (x1a, y1a) = mont_mul_x2(c, &x1p, &c.k516, &y1p, &c.k516);
        let x0c = canon(c, &x0a);
        let y0c = canon(c, &y0a);
        let x1c = canon(c, &x1a);
        let y1c = canon(c, &y1a);
        // `t_ark = (16 · x_ark) · y_ark · 2^-260 mod p = x · y · 2^256 mod p < 1.46p < 2p`.
        let x0_16 = shl4_fq(c, &x0c);
        let x1_16 = shl4_fq(c, &x1c);
        let (t0a, t1a) = mont_mul_x2(c, &x0_16, &y0c, &x1_16, &y1c);
        let t0c = canon(c, &t0a);
        let t1c = canon(c, &t1a);
        store_proj_group(&x0c, &y0c, &t0c, &mut out[8 * g..8 * g + 8]);
        store_proj_group(&x1c, &y1c, &t1c, &mut out[8 * (g + 1)..8 * (g + 1) + 8]);
        g += 2;
    }
    if g < groups {
        // SAFETY: `g < records.len() / 8`, so 8 consecutive 64-byte records exist.
        let (xp, yp) = unsafe { load_xy_bytes(c, records.as_ptr().add(8 * g)) };
        let (xa, ya) = mont_mul_x2(c, &xp, &c.k516, &yp, &c.k516);
        let xc = canon(c, &xa);
        let yc = canon(c, &ya);
        let x16 = shl4_fq(c, &xc);
        let tc = canon(c, &mont_mul(c, &x16, &yc));
        store_proj_group(&xc, &yc, &tc, &mut out[8 * g..8 * g + 8]);
    }
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn store_proj_group(x: &L5, y: &L5, t: &L5, out: &mut [EdwardsProjective]) {
    let xw = limbs_to_words(x);
    let yw = limbs_to_words(y);
    let tw = limbs_to_words(t);
    let mut xs = [[0u64; 8]; 4];
    let mut ys = [[0u64; 8]; 4];
    let mut ts = [[0u64; 8]; 4];
    for j in 0..4 {
        store_words(&mut xs[j], xw[j]);
        store_words(&mut ys[j], yw[j]);
        store_words(&mut ts[j], tw[j]);
    }
    for l in 0..8 {
        out[l] = EdwardsProjective::new_unchecked(
            Fq::new_unchecked(BigInt([xs[0][l], xs[1][l], xs[2][l], xs[3][l]])),
            Fq::new_unchecked(BigInt([ys[0][l], ys[1][l], ys[2][l], ys[3][l]])),
            Fq::new_unchecked(BigInt([ts[0][l], ts[1][l], ts[2][l], ts[3][l]])),
            Fq::ONE,
        );
    }
}

/// Per-call scratch: a block's denominators (zero lanes replaced by one), the prefix products, the
/// inverses, and the zero masks.
struct Scratch {
    dd: Vec<L5>,
    prefix: Vec<L5>,
    inv: Vec<L5>,
    zero: Vec<u8>,
}

impl Scratch {
    /// Sized to the call's largest block: `groups` lane groups (≤ [`GROUPS`]).
    fn new(c: &Ctx, groups: usize) -> Self {
        let g = groups.min(GROUPS);
        Scratch {
            dd: vec![c.one; g],
            prefix: vec![c.one; g],
            inv: vec![c.one; g],
            zero: vec![0; g],
        }
    }
}

/// The lane groups of a call: eight elements each, at most a block's worth live at once.
fn groups_of(n: usize) -> usize {
    (n / 8).min(GROUPS)
}

/// The plain (non-Montgomery) inverses of every group's lanes in `d` (zero lanes give zero) into
/// `s.inv`, one exponentiation for the block: `mont_mul(v, inv_plain)` of a lane value `v` is then the
/// plain quotient `v / d` directly.
#[target_feature(enable = "avx512f,avx512ifma")]
fn invert_block(c: &Ctx, d: &[L5], s: &mut Scratch) {
    let n = d.len();
    debug_assert!(n <= GROUPS);
    for g in 0..n {
        let cd = canon(c, &d[g]);
        s.zero[g] = is_zero(&cd);
        s.dd[g] = sel(s.zero[g], &cd, &c.one);
    }
    // four interleaved prefix-product chains: chain k holds the groups g ≡ k (mod 4),
    // paired via 2× interleaved `mont_mul_x2` to saturate Zen 5's dual 512-bit IFMA ports.
    for g in 0..CHAINS.min(n) {
        s.prefix[g] = s.dd[g];
    }
    let mut g = CHAINS;
    while g + 1 < n {
        let (p0, p1) = mont_mul_x2(
            c,
            &s.prefix[g - CHAINS],
            &s.dd[g],
            &s.prefix[g + 1 - CHAINS],
            &s.dd[g + 1],
        );
        s.prefix[g] = p0;
        s.prefix[g + 1] = p1;
        g += 2;
    }
    if g < n {
        s.prefix[g] = mont_mul(c, &s.prefix[g - CHAINS], &s.dd[g]);
    }
    let mut ends = [c.one; CHAINS];
    for k in 0..CHAINS.min(n) {
        let last = (n - 1 - k) / CHAINS * CHAINS + k; // the largest g ≡ k (mod 4) below n
        ends[k] = s.prefix[last];
    }
    let mut inv = ends;
    batch_inverse(c, &mut inv);
    let zero = [_mm512_setzero_si512(); 5];
    for g in (0..n).rev() {
        let k = g % CHAINS;
        let o = if g < CHAINS {
            inv[k]
        } else {
            let (o, next_inv) = mont_mul_x2(c, &inv[k], &s.prefix[g - CHAINS], &inv[k], &s.dd[g]);
            inv[k] = next_inv;
            o
        };
        s.inv[g] = sel(s.zero[g], &to_plain(c, &o), &zero);
    }
}

/// `Element::batch_to_commitments` on the lanes.
///
/// # Panics
///
/// If `elements.len()` is not a multiple of eight or `out` is not as long: the stores write whole
/// groups of eight records through raw pointers.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_to_commitments(elements: &[EdwardsProjective], out: &mut [[u8; 64]]) {
    assert!(elements.len().is_multiple_of(8) && out.len() == elements.len());
    let c = context();
    let g = groups_of(elements.len());
    let mut s = Scratch::new(c, g);
    let mut xs = vec![c.one; g];
    let mut ys = vec![c.one; g];
    let mut zs = vec![c.one; g];
    for (blk, out_blk) in elements.chunks(BLOCK).zip(out.chunks_mut(BLOCK)) {
        let n = blk.len() / 8;
        for g in 0..n {
            // SAFETY: `g` is below `blk.len() / 8`, so the eight points from `8 * g` are in `blk`.
            let (x, y, z) = unsafe { load_xyz(c, blk.as_ptr().add(8 * g)) };
            xs[g] = x;
            ys[g] = y;
            zs[g] = z;
        }
        invert_block(c, &zs[..n], &mut s);
        for g in 0..n {
            // (X/16)·(16/Z) = X/Z: the affine coordinates exactly, as plain canonical integers
            let (x_raw, y_raw) = mont_mul_x2(c, &xs[g], &s.inv[g], &ys[g], &s.inv[g]);
            let x = canon(c, &x_raw);
            let y = canon(c, &y_raw);
            // the representative with positive y: negate both where y is not
            let flip = !is_positive(c, &y);
            let x = sel(flip, &x, &neg_canon(c, &x));
            let y = sel(flip, &y, &neg_canon(c, &y));
            // SAFETY: `out` is as long as `elements` (asserted above) and chunked alike, so
            // `out_blk` is as long as `blk` and holds the eight records from `8 * g`.
            unsafe { store_xy_bytes(&x, &y, out_blk.as_mut_ptr().add(8 * g)) };
        }
    }
}

/// The plain integers of `num / den` for every group (zero where `den` is zero), reinterpreted into the scalar
/// field as the scalar path does (`Fr::from_le_bytes_mod_order` of the little-endian bytes: `u mod r`, in
/// Montgomery form), on the lanes.
#[target_feature(enable = "avx512f,avx512ifma")]
fn ratios_to_scalars(c: &Ctx, nums: &[L5], dens: &[L5], s: &mut Scratch, out: &mut [Fr]) {
    let m = fr_ctx();
    let n = nums.len();
    invert_block(c, dens, s);
    let mut g = 0;
    while g + 1 < n {
        let (u0_raw, u1_raw) = mont_mul_x2(c, &nums[g], &s.inv[g], &nums[g + 1], &s.inv[g + 1]);
        let u0 = canon(c, &u0_raw);
        let u1 = canon(c, &u1_raw);
        let (f0_raw, f1_raw) = mont_mul_r_x2(m, &u0, &m.k516, &u1, &m.k516);
        let f0 = canon_r(m, &f0_raw);
        let f1 = canon_r(m, &f1_raw);
        store_fr_group(&f0, &mut out[8 * g..8 * g + 8]);
        store_fr_group(&f1, &mut out[8 * (g + 1)..8 * (g + 1) + 8]);
        g += 2;
    }
    if g < n {
        let u = canon(c, &mont_mul(c, &nums[g], &s.inv[g])); // plain, < p < 2^255
        let f = canon_r(m, &mont_mul_r(m, &u, &m.k516)); // u · 2^256 mod r: Fr's representation
        store_fr_group(&f, &mut out[8 * g..8 * g + 8]);
    }
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn store_fr_group(f: &L5, out: &mut [Fr]) {
    let w = limbs_to_words(f);
    let mut words = [[0u64; 8]; 4];
    for j in 0..4 {
        store_words(&mut words[j], w[j]);
    }
    for l in 0..8 {
        out[l] = Fr::new_unchecked(BigInt([words[0][l], words[1][l], words[2][l], words[3][l]]));
    }
}

/// `Element::batch_map_to_scalar_field` on the lanes.
///
/// # Panics
///
/// If `elements.len()` is not a multiple of eight or `out` is not as long.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_map_to_scalar_field(elements: &[EdwardsProjective], out: &mut [Fr]) {
    assert!(elements.len().is_multiple_of(8) && out.len() == elements.len());
    let c = context();
    let g = groups_of(elements.len());
    let mut s = Scratch::new(c, g);
    let mut xs = vec![c.one; g];
    let mut ys = vec![c.one; g];
    for (blk, out_blk) in elements.chunks(BLOCK).zip(out.chunks_mut(BLOCK)) {
        let n = blk.len() / 8;
        for g in 0..n {
            // x/y = (X/Z)/(Y/Z) = X/Y: the projective coordinates directly, Z unused
            // SAFETY: `g` is below `blk.len() / 8`, so the eight points from `8 * g` are in `blk`.
            let (x, y, _) = unsafe { load_xyz(c, blk.as_ptr().add(8 * g)) };
            xs[g] = x;
            ys[g] = y;
        }
        ratios_to_scalars(c, &xs[..n], &ys[..n], &mut s, out_blk);
    }
}

/// `AffineElement::batch_map_to_scalar_field` on the lanes: [`records_to_scalars`] on the points'
/// 64-byte records (`x` then `y`, Montgomery words), read as `hash_commitments` reads plain bytes:
/// `x/y` is a ratio, the common factor cancels. They are not checked: every word is below the
/// modulus, and the records are points already.
///
/// # Panics
///
/// If `elements.len()` is not a multiple of eight or `out` is not as long.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_map_to_scalar_field_affine(elements: &[EdwardsAffine], out: &mut [Fr]) {
    // SAFETY: an `EdwardsAffine` is the 64-byte record `x` then `y` (asserted above), and a
    // `[u8; 64]` has no alignment to keep.
    let records = unsafe {
        core::slice::from_raw_parts(elements.as_ptr().cast::<[u8; 64]>(), elements.len())
    };
    records_to_scalars::<false>(records, out)
}

/// `Element::hash_commitments` on the lanes: [`records_to_scalars`] on the commitments, each
/// coordinate checked to be canonical first, as the scalar path's unchecked decoding checks it.
///
/// # Panics
///
/// If `commitments.len()` is not a multiple of eight or `out` is not as long, or a coordinate is
/// not below the modulus.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn hash_commitments(commitments: &[[u8; 64]], out: &mut [Fr]) {
    records_to_scalars::<true>(commitments, out)
}

/// `x/y` in the scalar field for every 64-byte record (`x` then `y`, little-endian), the plain
/// words read as the lane form of `x/R` and `y/R`: the ratio is `x/y` all the same. With `CHECKED`,
/// each record's coordinates are checked to be canonical before its block is loaded (and, in
/// debug builds, the record decoded as a point, as the scalar path does).
#[target_feature(enable = "avx512f,avx512ifma")]
fn records_to_scalars<const CHECKED: bool>(records: &[[u8; 64]], out: &mut [Fr]) {
    assert!(records.len().is_multiple_of(8) && out.len() == records.len());
    let c = context();
    let g = groups_of(records.len());
    let mut s = Scratch::new(c, g);
    let mut xs = vec![c.one; g];
    let mut ys = vec![c.one; g];
    for (blk, out_blk) in records.chunks(BLOCK).zip(out.chunks_mut(BLOCK)) {
        if CHECKED {
            for bytes in blk {
                // Unchecked point decoding still rejects noncanonical field coordinates.
                // Validate before raw lane loads, without a Montgomery conversion.
                for coordinate in bytes.chunks_exact(32) {
                    let words = core::array::from_fn(|i| {
                        u64::from_le_bytes(coordinate[i * 8..i * 8 + 8].try_into().unwrap())
                    });
                    assert!(
                        BigInt::<4>(words) < Fq::MODULUS,
                        "noncanonical commitment coordinate"
                    );
                }
                #[cfg(debug_assertions)]
                let _ = crate::decoder_arithmetic::decode_uncompressed_unchecked(bytes);
            }
        }
        let n = blk.len() / 8;
        for g in 0..n {
            // SAFETY: `g` is below `blk.len() / 8`, so the eight records from `8 * g` are in `blk`.
            let (x, y) = unsafe { load_xy_bytes(c, blk.as_ptr().add(8 * g)) };
            xs[g] = x;
            ys[g] = y;
        }
        ratios_to_scalars(c, &xs[..n], &ys[..n], &mut s, out_blk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::element::tests::lanes_under_test;
    use crate::{AffineElement, Element};
    use ark_ec::CurveGroup;
    use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq};
    use ark_ff::{One, UniformRand, Zero};
    use rand_chacha::rand_core::SeedableRng;

    /// The canonical little-endian bytes of a base field element: one coordinate of a 64-byte
    /// commitment record.
    fn fq_to_le_bytes(x: Fq) -> [u8; 32] {
        use ark_serialize::CanonicalSerialize;
        let mut bytes = [0u8; 32];
        x.serialize_compressed(&mut bytes[..])
            .expect("32 bytes hold a field element");
        bytes
    }

    fn points(n: usize, seed: u64) -> Vec<Element> {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
        let mut v: Vec<Element> = (0..n)
            .map(|_| Element(EdwardsProjective::rand(&mut rng)))
            .collect();
        if n > 0 {
            v[0] = Element::zero();
        }
        if n > 1 {
            // a point with negative y, projective with z ≠ 1 (a sum keeps z generic)
            let g = Element::prime_subgroup_generator();
            let a = EdwardsAffine::from(v[1].0);
            let neg_y = if crate::element::is_positive(a.y) {
                EdwardsAffine::new_unchecked(-a.x, -a.y)
            } else {
                a
            };
            v[1] = Element(EdwardsProjective::from(neg_y) + g.0 - g.0);
        }
        if n > 2 {
            // an ark-projective with z = 0 (not a valid point; ark's batch inversion leaves its inverse 0)
            v[2] = Element(EdwardsProjective::new_unchecked(
                Fq::from(7u64),
                Fq::from(9u64),
                Fq::zero(),
                Fq::zero(),
            ));
        }
        v
    }

    #[test]
    fn lane_batch_to_commitments_matches_scalar() {
        if !lanes_under_test() {
            return;
        }
        for n in [8usize, 16, 64, 2048, 2056, 4096 + 24] {
            let pts = points(n, n as u64);
            let want = Element::batch_to_commitments_scalar(&pts);
            let mut got = vec![[0u8; 64]; n];
            let raw: Vec<EdwardsProjective> = pts.iter().map(|e| e.0).collect();
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { batch_to_commitments(&raw, &mut got) };
            assert_eq!(got, want, "n = {n}");
        }
    }

    /// The affine kernel reads the 64-byte Montgomery records and gives the projective kernel's and
    /// the scalar path's values: the identity, a point with negative `y`, `y = 0` (masked, zero), random
    /// points, at every batch length modulo the block.
    #[test]
    fn lane_batch_map_to_scalar_field_affine_matches_scalar() {
        if !lanes_under_test() {
            return;
        }
        for n in [8usize, 16, 64, 2048, 2056, 4096 + 24] {
            let mut pts = points(n, n as u64 + 1);
            if n > 2 {
                pts[2] = Element(EdwardsProjective::new_unchecked(
                    Fq::from(7u64),
                    Fq::zero(),
                    Fq::zero(),
                    Fq::one(),
                ));
            }
            let affine: Vec<AffineElement> = pts
                .iter()
                .map(|p| AffineElement(EdwardsAffine::new_unchecked(p.0.x / p.0.z, p.0.y / p.0.z)))
                .collect();
            let want = AffineElement::batch_map_to_scalar_field_scalar(&affine);
            let mut got = vec![Fr::zero(); n];
            let raw_affine: Vec<EdwardsAffine> = affine.iter().map(|a| a.0).collect();
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { batch_map_to_scalar_field_affine(&raw_affine, &mut got) };
            assert_eq!(got, want, "n = {n}");
            // and the projective kernel on the same points
            let mut proj = vec![Fr::zero(); n];
            let as_elements: Vec<EdwardsProjective> =
                affine.iter().map(|a| a.to_element().0).collect();
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { batch_map_to_scalar_field(&as_elements, &mut proj) };
            assert_eq!(proj, want, "n = {n} (projective)");
        }
    }

    #[test]
    fn lane_batch_map_to_scalar_field_matches_scalar() {
        if !lanes_under_test() {
            return;
        }
        for n in [8usize, 24, 2048, 2056, 4096 + 8] {
            let pts = points(n, 100 + n as u64);
            let want = Element::batch_map_to_scalar_field_scalar(&pts);
            let mut got = vec![Fr::zero(); n];
            let raw: Vec<EdwardsProjective> = pts.iter().map(|e| e.0).collect();
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { batch_map_to_scalar_field(&raw, &mut got) };
            assert_eq!(got, want, "n = {n}");
        }
    }

    #[test]
    fn lane_hash_commitments_matches_scalar() {
        if !lanes_under_test() {
            return;
        }
        for n in [8usize, 40, 2048, 2064] {
            let mut pts = points(n, 200 + n as u64);
            pts[2] = pts[3]; // the z = 0 record has no affine form; a zero `y` is tested below
            let bytes: Vec<[u8; 64]> = pts
                .iter()
                .map(|e| {
                    let a = e.0.into_affine();
                    let mut b = [0u8; 64];
                    b[..32].copy_from_slice(&fq_to_le_bytes(a.x));
                    b[32..].copy_from_slice(&fq_to_le_bytes(a.y));
                    b
                })
                .collect();
            let want = Element::hash_commitments_scalar(&bytes);
            let mut got = vec![Fr::zero(); n];
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { hash_commitments(&bytes, &mut got) };
            assert_eq!(got, want, "n = {n}");
        }
        // Unchecked release-mode parsing accepts canonical off-curve records; debug
        // parsing rejects them, exactly as the scalar reference does. So this case, a zero `y`
        // among valid records, runs only without debug assertions (`cargo test --release`), and
        // the test profile keeps them on. The masking of a zero denominator it checks is
        // `ratios_to_scalars`', which the affine kernel shares, and
        // `lane_batch_map_to_scalar_field_affine_matches_scalar` feeds that a zero `y` in every
        // profile.
        #[cfg(not(debug_assertions))]
        {
            let mut recs = vec![[0u8; 64]; 8];
            let g = Element::prime_subgroup_generator().0.into_affine();
            for r in recs.iter_mut() {
                r[..32].copy_from_slice(&fq_to_le_bytes(g.x));
                r[32..].copy_from_slice(&fq_to_le_bytes(g.y));
            }
            recs[5][..32].copy_from_slice(&fq_to_le_bytes(Fq::from(7u64)));
            recs[5][32..].fill(0);
            let mut got = vec![Fr::zero(); 8];
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { hash_commitments(&recs, &mut got) };
            let g_scalar = Element::prime_subgroup_generator().map_to_scalar_field();
            for (i, v) in got.iter().enumerate() {
                assert_eq!(*v, if i == 5 { Fr::zero() } else { g_scalar }, "lane {i}");
            }
        }
    }

    #[test]
    fn lane_batch_from_bytes_unchecked_uncompressed_matches_scalar() {
        if !lanes_under_test() {
            return;
        }
        for n in [8usize, 16, 24, 64] {
            let mut pts = points(n, 300 + n as u64);
            pts[2] = pts[3];
            let raw = Element::batch_to_commitments(&pts);
            let want = Element::batch_from_bytes_unchecked_uncompressed_scalar(&raw);
            let mut got = vec![EdwardsProjective::zero(); n];
            // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
            unsafe { batch_from_bytes_unchecked_uncompressed(&raw, &mut got) };
            for (i, (g, w)) in got.iter().zip(&want).enumerate() {
                assert_eq!(g.x, w.0.x, "n={n} i={i} x");
                assert_eq!(g.y, w.0.y, "n={n} i={i} y");
                assert_eq!(g.t, w.0.t, "n={n} i={i} t");
                assert_eq!(g.z, w.0.z, "n={n} i={i} z");
            }
        }
    }
    /// The scalar path against the lanes on the trie update's shapes (a level's changed nodes).
    /// `cargo test --release -p banderwagon bench_normalize -- --ignored --nocapture`
    #[test]
    #[ignore]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bench_normalize() {
        if !available() {
            return;
        }
        for n in [64usize, 512, 4096, 32768] {
            let pts = points(n, 7);
            let bytes = Element::batch_to_commitments_scalar(&pts);
            let reps = (1 << 18) / n;
            let time = |f: &dyn Fn()| {
                f();
                let t0 = std::time::Instant::now();
                for _ in 0..reps {
                    f();
                }
                t0.elapsed().as_nanos() as f64 / (reps * n) as f64
            };
            let s1 = time(&|| {
                std::hint::black_box(Element::batch_to_commitments_scalar(&pts));
            });
            let l1 = time(&|| {
                std::hint::black_box(Element::batch_to_commitments(&pts));
            });
            let s2 = time(&|| {
                std::hint::black_box(Element::batch_map_to_scalar_field_scalar(&pts));
            });
            let l2 = time(&|| {
                std::hint::black_box(Element::batch_map_to_scalar_field(&pts));
            });
            let s3 = time(&|| {
                std::hint::black_box(Element::hash_commitments_scalar(&bytes));
            });
            let l3 = time(&|| {
                std::hint::black_box(Element::hash_commitments(&bytes));
            });
            println!(
                "n={n}: to_commitments scalar {s1:.0} lanes {l1:.0} ns/pt x{:.1}; map_to_scalar scalar {s2:.0} lanes {l2:.0} x{:.1}; hash_commitments scalar {s3:.0} lanes {l3:.0} x{:.1}",
                s1 / l1,
                s2 / l2,
                s3 / l3
            );
        }
    }
}
