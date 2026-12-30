//! 8-lane (2× interleaved = 16-wide) AVX-512 IFMA arithmetic over the Bandersnatch scalar
//! field `Fr` (253-bit prime, 5 × 52-bit limbs, `R_lane = 2^260`).
//!
//! Invoked by [`crate::fr_simd`] and [`super::normalize`] on `x86_64` hosts with `avx512f` +
//! `avx512ifma`.
#![allow(clippy::needless_range_loop)]
use super::{available, bcast, limbs_to_words, store_words, to_limbs52, transpose8, L5};
use ark_ed_on_bls12_381_bandersnatch::Fr;
use ark_ff::{BigInt, Field, PrimeField, Zero};
use core::arch::x86_64::*;
use std::sync::OnceLock;

const MASK52: u64 = (1u64 << 52) - 1;

/// Compile-time verification of `Fr`'s 32-byte 4-limb canonical Montgomery layout on `x86_64`.
const _: () = assert!(core::mem::size_of::<Fr>() == 32 && core::mem::align_of::<Fr>() >= 8);

/// Precomputed 8-lane AVX-512 IFMA constants for Bandersnatch scalar field `Fr` (253-bit).
pub(crate) struct FrCtx {
    r: L5,
    n0: __m512i,
    mask: __m512i,
    /// Plain integer `16 = [16, 0, 0, 0, 0]`: `mont_mul_r(v_ark, 16) = v · 2^256 · 16 · 2^-260 = v mod r`.
    sixteen: L5,
    /// `2^516 mod r` (plain): `mont_mul_r(u_plain, k516) = u · 2^256 mod r` (ark Montgomery form).
    pub(crate) k516: L5,
}

pub(crate) fn fr_ctx() -> &'static FrCtx {
    static CTX: OnceLock<FrCtx> = OnceLock::new();
    CTX.get_or_init(|| {
        assert!(available(), "FrCtx requires AVX-512 IFMA");
        // SAFETY: `available()` returned true just above.
        unsafe { build_fr_ctx() }
    })
}

#[target_feature(enable = "avx512f,avx512ifma")]
fn build_fr_ctx() -> FrCtx {
    let r_limbs = to_limbs52(&Fr::MODULUS);
    let mut inv = r_limbs[0];
    for _ in 0..7 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(r_limbs[0].wrapping_mul(inv)));
    }
    let n0 = (0u64.wrapping_sub(inv)) & MASK52;
    let k516 = Fr::from(2u64).pow([516u64]).into_bigint();
    FrCtx {
        r: bcast(&r_limbs),
        n0: _mm512_set1_epi64(n0 as i64),
        mask: _mm512_set1_epi64(MASK52 as i64),
        sixteen: bcast(&[16, 0, 0, 0, 0]),
        k516: bcast(&to_limbs52(&k516)),
    }
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn words_to_limbs_m(mask: __m512i, w: &[__m512i; 4]) -> L5 {
    [
        _mm512_and_si512(w[0], mask),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64(w[0], 52), _mm512_slli_epi64(w[1], 12)),
            mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64(w[1], 40), _mm512_slli_epi64(w[2], 24)),
            mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64(w[2], 28), _mm512_slli_epi64(w[3], 36)),
            mask,
        ),
        _mm512_srli_epi64(w[3], 16),
    ]
}

/// Loads 16 consecutive [`Fr`] values (512 bytes) as two 8-lane limb groups `(even, odd)`.
///
/// # Safety
/// `ptr` must be valid for reads of 16 consecutive [`Fr`] elements (512 bytes).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn load_fr16(m: &FrCtx, ptr: *const Fr) -> (L5, L5) {
    let base = ptr as *const u8;
    let mut rows = [_mm512_setzero_si512(); 8];
    for i in 0..8 {
        // SAFETY: caller guarantees 16 × 32 = 512 bytes readable at `ptr`.
        rows[i] = unsafe { _mm512_loadu_si512(base.add(64 * i) as *const _) };
    }
    let t = transpose8(&rows);
    let ev = words_to_limbs_m(m.mask, &[t[0], t[1], t[2], t[3]]);
    let od = words_to_limbs_m(m.mask, &[t[4], t[5], t[6], t[7]]);
    (ev, od)
}

/// Stores two 8-lane canonical (`< r`) limb groups `(even, odd)` into 16 consecutive [`Fr`]s.
///
/// # Safety
/// `ptr` must be valid for writes of 16 consecutive [`Fr`] elements (512 bytes), and every
/// lane in `ev` and `od` must be strictly canonical (`< Fr::MODULUS`).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn store_fr16(ptr: *mut Fr, ev: &L5, od: &L5) {
    let ew = limbs_to_words(ev);
    let ow = limbs_to_words(od);
    let rows = transpose8(&[ew[0], ew[1], ew[2], ew[3], ow[0], ow[1], ow[2], ow[3]]);
    let base = ptr as *mut u8;
    for i in 0..8 {
        // SAFETY: caller guarantees 16 × 32 = 512 bytes writable at `ptr`.
        unsafe { _mm512_storeu_si512(base.add(64 * i) as *mut _, rows[i]) };
    }
}

/// Shifts a canonical `< 2r` 5-limb `Fr` value left by 4 bits (`16 * a < 32 r < 2^258`),
/// preserving normalized 52-bit limbs with zero overflow.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn shl4(m: &FrCtx, a: &L5) -> L5 {
    [
        _mm512_and_si512(_mm512_slli_epi64(a[0], 4), m.mask),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_slli_epi64(a[1], 4), _mm512_srli_epi64(a[0], 48)),
            m.mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_slli_epi64(a[2], 4), _mm512_srli_epi64(a[1], 48)),
            m.mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_slli_epi64(a[3], 4), _mm512_srli_epi64(a[2], 48)),
            m.mask,
        ),
        _mm512_or_si512(_mm512_slli_epi64(a[4], 4), _mm512_srli_epi64(a[3], 48)),
    ]
}

/// 8-lane CIOS Montgomery multiplication modulo `Fr::MODULUS`: `a · b · 2^-260 mod r`,
/// with early `q` hoisting after `j = 0`. Output `< 2r` whenever `a · b < r · 2^260`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul_r(m: &FrCtx, a: &L5, b: &L5) -> L5 {
    let zero = _mm512_setzero_si512();
    let mut t = [zero; 6];
    for i in 0..5 {
        let bi = b[i];
        t[0] = _mm512_madd52lo_epu64(t[0], a[0], bi);
        t[1] = _mm512_madd52hi_epu64(t[1], a[0], bi);
        let q = _mm512_madd52lo_epu64(zero, t[0], m.n0);
        for j in 1..5 {
            t[j] = _mm512_madd52lo_epu64(t[j], a[j], bi);
            t[j + 1] = _mm512_madd52hi_epu64(t[j + 1], a[j], bi);
        }
        for j in 0..5 {
            t[j] = _mm512_madd52lo_epu64(t[j], q, m.r[j]);
            t[j + 1] = _mm512_madd52hi_epu64(t[j + 1], q, m.r[j]);
        }
        let carry = _mm512_srli_epi64(t[0], 52);
        t[1] = _mm512_add_epi64(t[1], carry);
        t[0] = t[1];
        t[1] = t[2];
        t[2] = t[3];
        t[3] = t[4];
        t[4] = t[5];
        t[5] = zero;
    }
    let mut out = [zero; 5];
    let mut carry = zero;
    for j in 0..5 {
        let v = _mm512_add_epi64(t[j], carry);
        out[j] = _mm512_and_si512(v, m.mask);
        carry = _mm512_srli_epi64(v, 52);
    }
    out
}

/// 2× lock-step interleaved 8-lane CIOS Montgomery multiplication modulo `Fr::MODULUS`
/// saturating Zen 5's dual 512-bit IFMA execution ports (P0/P1).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul_r_x2(m: &FrCtx, a0: &L5, b0: &L5, a1: &L5, b1: &L5) -> (L5, L5) {
    let zero = _mm512_setzero_si512();
    let mut t0 = [zero; 6];
    let mut t1 = [zero; 6];
    for i in 0..5 {
        let bi0 = b0[i];
        let bi1 = b1[i];
        t0[0] = _mm512_madd52lo_epu64(t0[0], a0[0], bi0);
        t1[0] = _mm512_madd52lo_epu64(t1[0], a1[0], bi1);
        t0[1] = _mm512_madd52hi_epu64(t0[1], a0[0], bi0);
        t1[1] = _mm512_madd52hi_epu64(t1[1], a1[0], bi1);
        let q0 = _mm512_madd52lo_epu64(zero, t0[0], m.n0);
        let q1 = _mm512_madd52lo_epu64(zero, t1[0], m.n0);
        for j in 1..5 {
            t0[j] = _mm512_madd52lo_epu64(t0[j], a0[j], bi0);
            t1[j] = _mm512_madd52lo_epu64(t1[j], a1[j], bi1);
            t0[j + 1] = _mm512_madd52hi_epu64(t0[j + 1], a0[j], bi0);
            t1[j + 1] = _mm512_madd52hi_epu64(t1[j + 1], a1[j], bi1);
        }
        for j in 0..5 {
            let rj = m.r[j];
            t0[j] = _mm512_madd52lo_epu64(t0[j], q0, rj);
            t1[j] = _mm512_madd52lo_epu64(t1[j], q1, rj);
            t0[j + 1] = _mm512_madd52hi_epu64(t0[j + 1], q0, rj);
            t1[j + 1] = _mm512_madd52hi_epu64(t1[j + 1], q1, rj);
        }
        let c0 = _mm512_srli_epi64(t0[0], 52);
        let c1 = _mm512_srli_epi64(t1[0], 52);
        t0[1] = _mm512_add_epi64(t0[1], c0);
        t1[1] = _mm512_add_epi64(t1[1], c1);
        t0[0] = t0[1];
        t0[1] = t0[2];
        t0[2] = t0[3];
        t0[3] = t0[4];
        t0[4] = t0[5];
        t0[5] = zero;
        t1[0] = t1[1];
        t1[1] = t1[2];
        t1[2] = t1[3];
        t1[3] = t1[4];
        t1[4] = t1[5];
        t1[5] = zero;
    }
    let mut r0 = [zero; 5];
    let mut r1 = [zero; 5];
    let mut c0 = zero;
    let mut c1 = zero;
    for j in 0..5 {
        let v0 = _mm512_add_epi64(t0[j], c0);
        let v1 = _mm512_add_epi64(t1[j], c1);
        r0[j] = _mm512_and_si512(v0, m.mask);
        r1[j] = _mm512_and_si512(v1, m.mask);
        c0 = _mm512_srli_epi64(v0, 52);
        c1 = _mm512_srli_epi64(v1, 52);
    }
    (r0, r1)
}

/// Canonical representative (`< r`) of a value `< 2r`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn canon_r(m: &FrCtx, a: &L5) -> L5 {
    let mut ge: __mmask8 = 0;
    let mut decided: __mmask8 = 0;
    for j in (0..5).rev() {
        let gt = _mm512_cmpgt_epu64_mask(a[j], m.r[j]);
        let lt = _mm512_cmplt_epu64_mask(a[j], m.r[j]);
        ge |= gt & !decided;
        decided |= gt | lt;
    }
    ge |= !decided;
    let mut out = *a;
    let mut borrow = _mm512_setzero_si512();
    for j in 0..5 {
        let d = _mm512_sub_epi64(_mm512_sub_epi64(a[j], m.r[j]), borrow);
        borrow = _mm512_srli_epi64(d, 63);
        let fixed = _mm512_and_si512(d, m.mask);
        out[j] = _mm512_mask_blend_epi64(ge, a[j], fixed);
    }
    out
}

/// Canonical addition `(a + b) mod r` for canonical `a, b < r`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn add_r_canon(m: &FrCtx, a: &L5, b: &L5) -> L5 {
    let mut sum = [_mm512_setzero_si512(); 5];
    let mut carry = _mm512_setzero_si512();
    for j in 0..5 {
        let v = _mm512_add_epi64(_mm512_add_epi64(a[j], b[j]), carry);
        sum[j] = _mm512_and_si512(v, m.mask);
        carry = _mm512_srli_epi64(v, 52);
    }
    canon_r(m, &sum)
}

/// Canonical subtraction `(a - b) mod r` for canonical `a, b < r`: computes `a + r - b`
/// (`∈ [1, 2r)`) with signed 52-bit borrow propagation, then reduces via [`canon_r`].
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn sub_r_canon(m: &FrCtx, a: &L5, b: &L5) -> L5 {
    let mut diff = [_mm512_setzero_si512(); 5];
    let mut carry = _mm512_setzero_si512();
    for j in 0..5 {
        let v = _mm512_add_epi64(
            _mm512_sub_epi64(_mm512_add_epi64(a[j], m.r[j]), b[j]),
            carry,
        );
        diff[j] = _mm512_and_si512(v, m.mask);
        carry = _mm512_srai_epi64(v, 52);
    }
    canon_r(m, &diff)
}

/// 16-wide AVX-512 IFMA `acc[i] += scalar * values[i]`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn add_scaled_into(acc: &mut [Fr], values: &[Fr], scalar: Fr) {
    let m = fr_ctx();
    let s_lane = bcast(&to_limbs52(&(scalar * Fr::from(16u64)).0));
    let n = acc.len();
    let full = n & !15;
    let acc_ptr = acc.as_mut_ptr();
    let val_ptr = values.as_ptr();
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= n == acc.len() == values.len()`.
        let (ve, vo) = unsafe { load_fr16(m, val_ptr.add(i)) };
        let (pe, po) = mont_mul_r_x2(m, &ve, &s_lane, &vo, &s_lane);
        let pe = canon_r(m, &pe);
        let po = canon_r(m, &po);
        // SAFETY: `i + 16 <= full <= acc.len()`.
        let (ae, ao) = unsafe { load_fr16(m, acc_ptr.add(i)) };
        let re = add_r_canon(m, &ae, &pe);
        let ro = add_r_canon(m, &ao, &po);
        // SAFETY: `i + 16 <= full <= acc.len()`, and `re`, `ro` are canonical `< r`.
        unsafe { store_fr16(acc_ptr.add(i), &re, &ro) };
        i += 16;
    }
    for k in full..n {
        acc[k] += scalar * values[k];
    }
}

/// 16-wide AVX-512 IFMA `lhs[i] += rhs[i]`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn add_assign(lhs: &mut [Fr], rhs: &[Fr]) {
    let m = fr_ctx();
    let n = lhs.len();
    let full = n & !15;
    let l_ptr = lhs.as_mut_ptr();
    let r_ptr = rhs.as_ptr();
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= n == lhs.len() == rhs.len()`.
        let (le, lo) = unsafe { load_fr16(m, l_ptr.add(i)) };
        // SAFETY: same as above.
        let (re, ro) = unsafe { load_fr16(m, r_ptr.add(i)) };
        let se = add_r_canon(m, &le, &re);
        let so = add_r_canon(m, &lo, &ro);
        // SAFETY: `se`, `so` are canonical `< r`.
        unsafe { store_fr16(l_ptr.add(i), &se, &so) };
        i += 16;
    }
    for k in full..n {
        lhs[k] += rhs[k];
    }
}

/// 16-wide AVX-512 IFMA `lhs[i] -= rhs[i]`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn sub_assign(lhs: &mut [Fr], rhs: &[Fr]) {
    let m = fr_ctx();
    let n = lhs.len();
    let full = n & !15;
    let l_ptr = lhs.as_mut_ptr();
    let r_ptr = rhs.as_ptr();
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= n == lhs.len() == rhs.len()`.
        let (le, lo) = unsafe { load_fr16(m, l_ptr.add(i)) };
        // SAFETY: same as above.
        let (re, ro) = unsafe { load_fr16(m, r_ptr.add(i)) };
        let de = sub_r_canon(m, &le, &re);
        let d_o = sub_r_canon(m, &lo, &ro);
        // SAFETY: `de`, `d_o` are canonical `< r`.
        unsafe { store_fr16(l_ptr.add(i), &de, &d_o) };
        i += 16;
    }
    for k in full..n {
        lhs[k] -= rhs[k];
    }
}

/// 16-wide AVX-512 IFMA `values[i] *= scalar`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mul_assign_scalar(values: &mut [Fr], scalar: Fr) {
    let m = fr_ctx();
    let s_lane = bcast(&to_limbs52(&(scalar * Fr::from(16u64)).0));
    let n = values.len();
    let full = n & !15;
    let ptr = values.as_mut_ptr();
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= values.len()`.
        let (ve, vo) = unsafe { load_fr16(m, ptr.add(i)) };
        let (pe, po) = mont_mul_r_x2(m, &ve, &s_lane, &vo, &s_lane);
        let re = canon_r(m, &pe);
        let ro = canon_r(m, &po);
        // SAFETY: `re`, `ro` are canonical `< r`.
        unsafe { store_fr16(ptr.add(i), &re, &ro) };
        i += 16;
    }
    for k in full..n {
        values[k] *= scalar;
    }
}

/// 16-wide AVX-512 IFMA `out[i] = (values[i] - shift) * multipliers[i]`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn sub_scalar_mul_slice(out: &mut [Fr], values: &[Fr], shift: Fr, multipliers: &[Fr]) {
    let m = fr_ctx();
    let shift_l = bcast(&to_limbs52(&shift.0));
    let n = out.len();
    let full = n & !15;
    let out_ptr = out.as_mut_ptr();
    let val_ptr = values.as_ptr();
    let mul_ptr = multipliers.as_ptr();
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= n == out.len() == values.len() == multipliers.len()`.
        let (ve, vo) = unsafe { load_fr16(m, val_ptr.add(i)) };
        // SAFETY: same as above.
        let (me, mo) = unsafe { load_fr16(m, mul_ptr.add(i)) };
        let de = shl4(m, &sub_r_canon(m, &ve, &shift_l));
        let d_o = shl4(m, &sub_r_canon(m, &vo, &shift_l));
        let (pe, po) = mont_mul_r_x2(m, &de, &me, &d_o, &mo);
        let re = canon_r(m, &pe);
        let ro = canon_r(m, &po);
        // SAFETY: `re`, `ro` are canonical `< r`.
        unsafe { store_fr16(out_ptr.add(i), &re, &ro) };
        i += 16;
    }
    for k in full..n {
        out[k] = (values[k] - shift) * multipliers[k];
    }
}

/// 16-wide AVX-512 IFMA inner product `Σ a[i] * b[i]`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn inner_product(a: &[Fr], b: &[Fr]) -> Fr {
    let m = fr_ctx();
    let n = a.len();
    let full = n & !15;
    let a_ptr = a.as_ptr();
    let b_ptr = b.as_ptr();
    let zero = [_mm512_setzero_si512(); 5];
    let mut acc_e = zero;
    let mut acc_o = zero;
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= n == a.len() == b.len()`.
        let (ae, ao) = unsafe { load_fr16(m, a_ptr.add(i)) };
        // SAFETY: same as above.
        let (be, bo) = unsafe { load_fr16(m, b_ptr.add(i)) };
        let ae16 = shl4(m, &ae);
        let ao16 = shl4(m, &ao);
        let (pe, po) = mont_mul_r_x2(m, &ae16, &be, &ao16, &bo);
        let pe = canon_r(m, &pe);
        let po = canon_r(m, &po);
        acc_e = add_r_canon(m, &acc_e, &pe);
        acc_o = add_r_canon(m, &acc_o, &po);
        i += 16;
    }
    let sum_lanes = add_r_canon(m, &acc_e, &acc_o);
    let w = limbs_to_words(&sum_lanes);
    let mut words = [[0u64; 8]; 4];
    for j in 0..4 {
        store_words(&mut words[j], w[j]);
    }
    let mut total = Fr::zero();
    for l in 0..8 {
        total += Fr::new_unchecked(BigInt([words[0][l], words[1][l], words[2][l], words[3][l]]));
    }
    for k in full..n {
        total += a[k] * b[k];
    }
    total
}

/// 16-wide AVX-512 IFMA canonical little-endian byte serialization (`mont_mul_r(v, 16)`).
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn write_le_bytes(values: &[Fr], out: &mut [u8]) {
    let m = fr_ctx();
    let n = values.len();
    let full = n & !15;
    let val_ptr = values.as_ptr();
    let out_ptr = out.as_mut_ptr();
    let mut i = 0;
    while i < full {
        // SAFETY: `i + 16 <= full <= values.len()`.
        let (ve, vo) = unsafe { load_fr16(m, val_ptr.add(i)) };
        let (pe, po) = mont_mul_r_x2(m, &ve, &m.sixteen, &vo, &m.sixteen);
        let pe = canon_r(m, &pe);
        let po = canon_r(m, &po);
        let ew = limbs_to_words(&pe);
        let ow = limbs_to_words(&po);
        let rows = transpose8(&[ew[0], ew[1], ew[2], ew[3], ow[0], ow[1], ow[2], ow[3]]);
        let dst = out_ptr.wrapping_add(i * 32);
        for r in 0..8 {
            // SAFETY: `(i + 16) * 32 <= out.len()`, so 512 bytes starting at `dst` are valid.
            unsafe { _mm512_storeu_si512(dst.add(64 * r) as *mut _, rows[r]) };
        }
        i += 16;
    }
    for k in full..n {
        let limbs = values[k].into_bigint().0;
        let dst = &mut out[k * 32..(k + 1) * 32];
        for (chunk, limb) in dst.chunks_exact_mut(8).zip(limbs) {
            chunk.copy_from_slice(&limb.to_le_bytes());
        }
    }
}
