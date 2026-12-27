//! Eight-lane AVX-512 IFMA arithmetic in the Bandersnatch base field `Fq` (= BLS12-381 `Fr`, 255 bits) for
//! the witness decode's per-point work in [`crate::Element::from_bytes_batch`]: the Legendre symbol of the
//! subgroup check, the inversion in `y² = n / d`, and the square root. Eight points share one vector
//! register: radix 2^52, five limbs, Montgomery form with `R = 2^260` (> 4p, so every product of inputs
//! < 2p is again < 2p without a final subtraction; values are canonicalized on store).
//!
//! The subgroup check's Legendre symbol is the binary Jacobi algorithm in lanes ([`jacobi_multi`]): a
//! fixed number of positive divsteps (the form libsecp256k1's `jacobi64_maybe_var` runs, one bit per
//! step) on the low 64-bit words, the batch's 2×2 transition applied to the full values by IFMA, and
//! the symbol's sign tracked from `f mod 8` at each halving and from `f, g mod 4` at each swap — about
//! a thousand lane operations per point where Euler's criterion costs 315 lane products. The chunk's
//! 32 inversions share one exponentiation (Montgomery's batch trick across the four lane groups), and
//! the square root is the 2-adic discrete-logarithm formulation: with `p − 1 = 2^32 · t`,
//! `w = a^((t−1)/2)` puts `b = w²·a = a^t` in the order-2^32 subgroup; `k = log_g(b)` is read eight bits
//! at a time from a 256-entry table (`a` is a residue iff `k` is even), and `√a = w·a·g^(−k/2)` from a
//! fixed-base table. Every lane runs the same instruction stream (select instead of branch), so a
//! chunk's cost does not depend on the points beyond the batch at which its last lane's Jacobi symbol
//! settles. The result on every input is the scalar path's (`legendre()` for the subgroup check, one
//! `d^(p-2)` per chunk, a root that squares back to `n/d`), which the tests check on accepted points,
//! off-curve `x` and out-of-subgroup points; a lane whose Jacobi symbol has not settled after the fixed
//! batches (none in 40,000 sampled inputs) takes its group's Euler exponentiation. A lane that yields no
//! root (none exists, off the subgroup, or a table lookup that misses, which never happens on a residue
//! of a field element) is decoded again on the scalar path by the caller
//! ([`crate::Element::from_bytes_batch`]), so these lanes only ever accept.
//!
//! Compiled only for `x86_64` with `std` (runtime detection of `avx512ifma`); every other target and a host
//! without the extension take the scalar path through [`crate::Element::from_bytes`].
#![allow(clippy::needless_range_loop)]
pub(crate) mod committer;
pub(crate) mod fr;
pub(crate) mod msm;
pub(crate) mod normalize;

use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::BandersnatchConfig;
use ark_ff::{BigInt, BigInteger, FftField, Field, One, PrimeField, Zero};
use core::arch::x86_64::*;
use std::sync::OnceLock;

use crate::lanes::{ChunkDecode, LaneDecoder, CHUNK, TASK_CHUNKS};
use crate::Fq;

const _: () = assert!(core::mem::size_of::<Fq>() == 32 && core::mem::align_of::<Fq>() >= 8);

const MASK52: u64 = (1u64 << 52) - 1;
pub(crate) type L5 = [__m512i; 5];

/// Groups of eight lanes per chunk.
const GROUPS: usize = CHUNK / 8;

/// Whether this host executes the lane path (`avx512f` + `avx512ifma`); the detection macro caches
/// what the CPU reports.
pub(crate) fn available() -> bool {
    std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512ifma")
}

/// The lane decode ([`decode_chunks`]) where this host executes it, `None` where it does not.
pub(crate) fn decoder() -> Option<LaneDecoder> {
    fn checked(xs: &[[Fq; CHUNK]]) -> Vec<ChunkDecode> {
        // SAFETY: `decoder` hands this function out only where `available()` returned true.
        unsafe { decode_chunks(xs) }
    }
    available().then_some(checked as LaneDecoder)
}

/// The lane constants, built on first use.
///
/// # Panics
/// On a host without AVX-512 IFMA ([`available`] false), where building them would execute
/// instructions the CPU does not have.
pub(crate) fn context() -> &'static Ctx {
    static CTX: OnceLock<Ctx> = OnceLock::new();
    CTX.get_or_init(|| {
        assert!(available(), "the lane context needs AVX-512 IFMA");
        // SAFETY: `available()` returned true just above.
        unsafe { ctx() }
    })
}

/// Decodes up to [`TASK_CHUNKS`] chunks of `CHUNK` canonical `x` coordinates into a root `y` of
/// `y² = n/d` (of either sign; the caller takes the positive one), exactly where the scalar path
/// accepts: `None` where no square root exists or the subgroup check fails; the caller sends every
/// `None` to the scalar path. The chunks' inversions share one exponentiation.
///
/// # Panics
/// On a zero denominator `d·x² − 1`, which no canonical `x` has on Bandersnatch (`d` is a
/// non-residue, so `1/d` has no root).
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn decode_chunks(xs: &[[Fq; CHUNK]]) -> Vec<ChunkDecode> {
    decode_chunks_with(xs, JACOBI_BATCHES)
}

/// Loads 16 consecutive ark [`Fq`] elements (512 bytes, raw `R = 2^256` Montgomery words) as two
/// 8-lane limb groups `(even, odd)` without scalar `into_bigint()` Montgomery reductions.
///
/// # Safety
/// `ptr` must be valid for reads of 16 consecutive [`Fq`] elements (512 bytes).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn load_ark_16(c: &Ctx, ptr: *const Fq) -> (L5, L5) {
    let base = ptr as *const u8;
    let mut rows = [_mm512_setzero_si512(); 8];
    for i in 0..8 {
        // SAFETY: caller guarantees 16 × 32 = 512 bytes readable at `ptr`.
        rows[i] = unsafe { _mm512_loadu_si512(base.add(64 * i) as *const _) };
    }
    let t = transpose8(&rows);
    let ev = words_to_limbs(c, &[t[0], t[1], t[2], t[3]]);
    let od = words_to_limbs(c, &[t[4], t[5], t[6], t[7]]);
    (ev, od)
}

/// Converts two 8-lane Montgomery (`R = 2^260`, `< 2p`) groups directly into arkworks [`Fq`]
/// elements (`R = 2^256`, canonical `< p`) without scalar `Fq::from_bigint` Montgomery conversions.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn store_ark_x2(c: &Ctx, v0: &L5, v1: &L5) -> ([Fq; 8], [Fq; 8]) {
    let (a0, a1) = mont_mul_x2(c, v0, &c.k_to_ark, v1, &c.k_to_ark);
    let c0 = canon(c, &a0);
    let c1 = canon(c, &a1);
    let w0 = limbs_to_words(&c0);
    let w1 = limbs_to_words(&c1);
    let mut s0 = [[0u64; 8]; 4];
    let mut s1 = [[0u64; 8]; 4];
    for j in 0..4 {
        store_words(&mut s0[j], w0[j]);
        store_words(&mut s1[j], w1[j]);
    }
    let mut out0 = [Fq::zero(); 8];
    let mut out1 = [Fq::zero(); 8];
    for l in 0..8 {
        out0[l] = Fq::new_unchecked(BigInt([s0[0][l], s0[1][l], s0[2][l], s0[3][l]]));
        out1[l] = Fq::new_unchecked(BigInt([s1[0][l], s1[1][l], s1[2][l], s1[3][l]]));
    }
    (out0, out1)
}

/// [`decode_chunks`] with the Jacobi batch count a parameter, so a test can force lanes through the
/// exponentiation fallback.
#[target_feature(enable = "avx512f,avx512ifma")]
fn decode_chunks_with(xs: &[[Fq; CHUNK]], jacobi_batches: usize) -> Vec<ChunkDecode> {
    assert!(!xs.is_empty() && xs.len() <= TASK_CHUNKS);
    const { assert!(CHUNK == 32 && GROUPS == 4) };
    let c = context();
    let n = xs.len();
    let mut nv = [[c.one; GROUPS]; TASK_CHUNKS];
    let mut dv = [c.one; GROUPS * TASK_CHUNKS];
    let mut qr_mask = [[0u8; GROUPS]; TASK_CHUNKS];
    for (k, chunk) in xs.iter().enumerate() {
        // Load all 32 `x` coordinates directly in ark Montgomery form (2 × 16 via `transpose8`),
        // scale into lane Montgomery form (`R = 2^260`), compute `x²`, `n = a·x² − 1`, and
        // `d = COEFF_D·x² − 1` completely in 8-lane IFMA — zero scalar `Fq` math or `into_bigint()`.
        // Group `2*pair` holds even indices `16*pair + 2*j`; group `2*pair + 1` holds odd indices.
        for pair in 0..GROUPS / 2 {
            let g0 = 2 * pair;
            let g1 = g0 + 1;
            // SAFETY: `pair ∈ 0..2` and `chunk.len() == 32`, so 16 elements exist at `pair * 16`.
            let (xa0, xa1) = unsafe { load_ark_16(c, chunk.as_ptr().add(pair * 16)) };
            let (x0, x1) = mont_mul_x2(c, &xa0, &c.k264, &xa1, &c.k264);
            let (x2_0, x2_1) = mont_sqr_x2(c, &x0, &x1);
            let (ax2_0, dx2_0) = mont_mul_x2(c, &x2_0, &c.neg_five_lane, &x2_0, &c.d_lane);
            let (ax2_1, dx2_1) = mont_mul_x2(c, &x2_1, &c.neg_five_lane, &x2_1, &c.d_lane);
            // Canonicalizing before adding `c.neg_one` (< p) guarantees `nv, dv < 2p`.
            let n0 = add(c, &canon(c, &ax2_0), &c.neg_one);
            let d0 = add(c, &canon(c, &dx2_0), &c.neg_one);
            let n1 = add(c, &canon(c, &ax2_1), &c.neg_one);
            let d1 = add(c, &canon(c, &dx2_1), &c.neg_one);
            assert_eq!(
                is_zero(&canon(c, &d0)) | is_zero(&canon(c, &d1)),
                0,
                "d·x² − 1 is nonzero: d is not a square"
            );
            nv[k][g0] = n0;
            nv[k][g1] = n1;
            dv[k * GROUPS + g0] = d0;
            dv[k * GROUPS + g1] = d1;

            // Subgroup check: `1 − a·x² = −n` is a nonzero QR iff `n` is a nonzero QR (since −1 is QR).
            let (res, dec) = jacobi_multi::<2>(c, &[n0, n1], jacobi_batches);
            for j in 0..2 {
                let g = g0 + j;
                qr_mask[k][g] = res[j];
                if dec[j] != 0xff {
                    let leg = pow_multi::<1>(c, &[nv[k][g]], &c.modulus_minus_one_div_two);
                    qr_mask[k][g] = (res[j] & dec[j]) | (eq_one(c, &leg[0]) & !dec[j]);
                }
            }
        }
    }
    // y² = n / d: the inversions of the task's `n` chunks share one 2-chain `d^(p-2)` (`pow_multi::<2>`).
    let dinv = &mut dv[..n * GROUPS];
    batch_inverse(c, dinv);
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let base = k * GROUPS;
        let (y2_0, y2_1) = mont_mul_x2(c, &nv[k][0], &dinv[base], &nv[k][1], &dinv[base + 1]);
        let (y2_2, y2_3) = mont_mul_x2(c, &nv[k][2], &dinv[base + 2], &nv[k][3], &dinv[base + 3]);
        let y2 = [y2_0, y2_1, y2_2, y2_3];
        let (y, ok) = sqrt_dlog::<GROUPS>(c, &y2);
        let mut roots = [None; CHUNK];
        for pair in 0..GROUPS / 2 {
            let g0 = 2 * pair;
            let g1 = g0 + 1;
            let (ys0, ys1) = store_ark_x2(c, &y[g0], &y[g1]);
            let qr0 = qr_mask[k][g0] & ok[g0];
            let qr1 = qr_mask[k][g1] & ok[g1];
            let base_idx = pair * 16;
            for j in 0..8 {
                let bit = 1u8 << j;
                if qr0 & bit != 0 {
                    roots[base_idx + 2 * j] = Some(ys0[j]);
                }
                if qr1 & bit != 0 {
                    roots[base_idx + 2 * j + 1] = Some(ys1[j]);
                }
            }
        }
        out.push(roots);
    }
    out
}

pub(crate) fn to_limbs52(b: &BigInt<4>) -> [u64; 5] {
    let w = b.0;
    let mut out = [0u64; 5];
    for i in 0..5 {
        let bit = 52 * i;
        let wi = bit / 64;
        let off = bit % 64;
        let mut v = w[wi] >> off;
        if off > 12 && wi + 1 < 4 {
            v |= w[wi + 1] << (64 - off);
        }
        out[i] = v & MASK52;
    }
    out
}
fn from_limbs52(l: &[u64; 5]) -> BigInt<4> {
    let mut w = [0u64; 4];
    for i in 0..5 {
        let bit = 52 * i;
        let wi = bit / 64;
        let off = bit % 64;
        w[wi] |= l[i] << off;
        if off > 12 && wi + 1 < 4 {
            w[wi + 1] |= l[i] >> (64 - off);
        }
    }
    BigInt(w)
}

pub(crate) struct Ctx {
    p: L5,
    two_p: L5,
    pub(crate) three_p: L5,
    n0: __m512i,
    pub(crate) mask: __m512i,
    pub(crate) one: L5,
    one_p: L5,   // one + p: the other representative of 1 below 2p
    neg_one: L5, // −1, canonical (< p)
    /// `2^516 mod p` (plain): `mont_mul(x_plain, k516) = x · 2^256 mod p` (ark Montgomery form).
    pub(crate) k516: L5,
    /// `2^264 mod p` (plain): `mont_mul(x_ark, k264) = x · 2^260 mod p` (lane Montgomery form).
    k264: L5,
    /// `2^256 mod p` (plain): `mont_mul(y_lane, k_to_ark) = y · 2^256 mod p` (ark Montgomery form).
    k_to_ark: L5,
    /// `COEFF_A = -5` in lane Montgomery form (`(-5) · 2^260 mod p`).
    neg_five_lane: L5,
    /// `COEFF_D` in lane Montgomery form (`d · 2^260 mod p`).
    d_lane: L5,
    r2: [u64; 5],
    trace_minus_one_div_two: [u64; 4],
    modulus_minus_one_div_two: [u64; 4],
    pub(crate) modulus_minus_two: [u64; 4],
    /// `(p − 1) / 2` as lane limbs: a canonical `y` is positive (`y > −y`) iff `y` exceeds it.
    half_p: L5,
    /// The order-256 subgroup `⟨g^(2^24)⟩` (g the 2^32-th root of unity): the canonical Montgomery low
    /// limb of each element, sorted, and the exponent it belongs to.
    dlog_keys: [u64; 256],
    dlog_vals: [u64; 256],
    /// `g^(−j·2^(8i))` for window `i` in 0..4 and `j` in 0..256, lane limbs, entry `(i·256 + j)·5`.
    neg_pow: Vec<u64>,
}

#[target_feature(enable = "avx512f,avx512ifma")]
fn ctx() -> Ctx {
    let p_scalar = to_limbs52(&Fq::MODULUS);
    let mut inv = p_scalar[0];
    for _ in 0..7 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(p_scalar[0].wrapping_mul(inv)));
    }
    let n0 = (0u64.wrapping_sub(inv)) & MASK52;
    let two = Fq::from(2u64);
    let r = two.pow([260u64]).into_bigint();
    let r2 = two.pow([520u64]).into_bigint();
    let one_l = to_limbs52(&r);
    let neg_one_l = to_limbs52(&(-two.pow([260u64])).into_bigint());
    // one + p as 52-bit limbs
    let mut one_p_l = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let s = one_l[i] + p_scalar[i] + carry;
        one_p_l[i] = s & MASK52;
        carry = s >> 52;
    }
    // 2p and 3p as 52-bit limbs: p has 255 bits, so both fit five 52-bit limbs with zero carry out
    let mut two_p_big = Fq::MODULUS;
    assert!(!two_p_big.mul2());
    let two_p_l = to_limbs52(&two_p_big);
    let mut three_p_l = [0u64; 5];
    let mut three_carry = 0u64;
    for i in 0..5 {
        let s = 3 * p_scalar[i] + three_carry;
        three_p_l[i] = s & MASK52;
        three_carry = s >> 52;
    }
    assert_eq!(three_carry, 0, "3p fits five limbs");
    let mut p = [_mm512_setzero_si512(); 5];
    let mut two_p = [_mm512_setzero_si512(); 5];
    let mut three_p = [_mm512_setzero_si512(); 5];
    let mut one = [_mm512_setzero_si512(); 5];
    let mut one_p = [_mm512_setzero_si512(); 5];
    let mut neg_one = [_mm512_setzero_si512(); 5];
    for i in 0..5 {
        p[i] = _mm512_set1_epi64(p_scalar[i] as i64);
        two_p[i] = _mm512_set1_epi64(two_p_l[i] as i64);
        three_p[i] = _mm512_set1_epi64(three_p_l[i] as i64);
        one[i] = _mm512_set1_epi64(one_l[i] as i64);
        one_p[i] = _mm512_set1_epi64(one_p_l[i] as i64);
        neg_one[i] = _mm512_set1_epi64(neg_one_l[i] as i64);
    }
    let mut c = Ctx {
        p,
        two_p,
        three_p,
        n0: _mm512_set1_epi64(n0 as i64),
        mask: _mm512_set1_epi64(MASK52 as i64),
        one,
        one_p,
        neg_one,
        k516: bcast(&to_limbs52(&two.pow([516u64]).into_bigint())),
        k264: bcast(&to_limbs52(&two.pow([264u64]).into_bigint())),
        k_to_ark: bcast(&to_limbs52(&two.pow([256u64]).into_bigint())),
        neg_five_lane: bcast(&bcast_limbs(&BandersnatchConfig::COEFF_A)),
        d_lane: bcast(&bcast_limbs(&BandersnatchConfig::COEFF_D)),
        r2: to_limbs52(&r2),
        trace_minus_one_div_two: Fq::TRACE_MINUS_ONE_DIV_TWO.0,
        modulus_minus_one_div_two: Fq::MODULUS_MINUS_ONE_DIV_TWO.0,
        modulus_minus_two: [0; 4],
        half_p: bcast(&to_limbs52(&Fq::MODULUS_MINUS_ONE_DIV_TWO)),
        dlog_keys: [0; 256],
        dlog_vals: [0; 256],
        neg_pow: Vec::new(),
    };
    let mut pm2 = Fq::MODULUS;
    pm2.0[0] -= 2; // MODULUS is odd and > 2: no borrow
    c.modulus_minus_two = pm2.0;
    assert_eq!(
        Fq::TWO_ADICITY,
        32,
        "the 8-bit dlog windows assume p - 1 = 2^32 * t"
    );
    // the dlog table: g^(2^24) generates the order-256 subgroup
    let g = Fq::TWO_ADIC_ROOT_OF_UNITY;
    let g24 = g.pow([1u64 << 24]);
    let mut keyed: Vec<(u64, u64)> = Vec::with_capacity(256);
    let mut e = Fq::one();
    for j in 0..256u64 {
        keyed.push((canon_limb0(&c, &e), j));
        e *= g24;
    }
    keyed.sort_unstable();
    for w in keyed.windows(2) {
        assert!(w[0].0 != w[1].0, "two subgroup elements share a low limb");
    }
    for (i, (k, v)) in keyed.into_iter().enumerate() {
        c.dlog_keys[i] = k;
        c.dlog_vals[i] = v;
    }
    // g^(-j * 2^(8i))
    let g_inv = g.inverse().expect("root of unity is nonzero");
    let mut neg_pow = vec![0u64; 4 * 256 * 5];
    for i in 0..4 {
        let base = g_inv.pow([1u64 << (8 * i)]);
        let mut e = Fq::one();
        for j in 0..256 {
            let l = bcast_limbs(&e);
            neg_pow[(i * 256 + j) * 5..(i * 256 + j) * 5 + 5].copy_from_slice(&l);
            e *= base;
        }
    }
    c.neg_pow = neg_pow;
    c
}

/// The canonical Montgomery-form low limb of one element (the dlog table's key), through the lanes.
#[target_feature(enable = "avx512f,avx512ifma")]
fn canon_limb0(c: &Ctx, x: &Fq) -> u64 {
    let v = canon(c, &load(c, &[*x; 8]));
    let mut w = [0u64; 8];
    store_words(&mut w, v[0]);
    w[0]
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul(c: &Ctx, a: &L5, b: &L5) -> L5 {
    let zero = _mm512_setzero_si512();
    let mut t = [zero; 6];
    for i in 0..5 {
        let bi = b[i];
        t[0] = _mm512_madd52lo_epu64(t[0], a[0], bi);
        t[1] = _mm512_madd52hi_epu64(t[1], a[0], bi);
        // `t[0]` is final after `j = 0`; compute `m` early to hide its 4-cycle IFMA latency
        // behind `j = 1..5`.
        let m = _mm512_madd52lo_epu64(zero, t[0], c.n0);
        for j in 1..5 {
            t[j] = _mm512_madd52lo_epu64(t[j], a[j], bi);
            t[j + 1] = _mm512_madd52hi_epu64(t[j + 1], a[j], bi);
        }
        for j in 0..5 {
            t[j] = _mm512_madd52lo_epu64(t[j], m, c.p[j]);
            t[j + 1] = _mm512_madd52hi_epu64(t[j + 1], m, c.p[j]);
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
    let mut r = [zero; 5];
    let mut carry = zero;
    for j in 0..5 {
        let v = _mm512_add_epi64(t[j], carry);
        r[j] = _mm512_and_si512(v, c.mask);
        carry = _mm512_srli_epi64(v, 52);
    }
    r
}

/// Two independent 8-lane Montgomery multiplications interleaved in lock-step so Zen 5's
/// dual 512-bit IFMA execution ports (P0/P1) issue 2 `vpmadd52`/cycle instead of stalling on
/// a single chain's 4-cycle latency. Bit-for-bit identical to `(mont_mul(c, a0, b0), mont_mul(c, a1, b1))`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul_x2(c: &Ctx, a0: &L5, b0: &L5, a1: &L5, b1: &L5) -> (L5, L5) {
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
        let m0 = _mm512_madd52lo_epu64(zero, t0[0], c.n0);
        let m1 = _mm512_madd52lo_epu64(zero, t1[0], c.n0);
        for j in 1..5 {
            t0[j] = _mm512_madd52lo_epu64(t0[j], a0[j], bi0);
            t1[j] = _mm512_madd52lo_epu64(t1[j], a1[j], bi1);
            t0[j + 1] = _mm512_madd52hi_epu64(t0[j + 1], a0[j], bi0);
            t1[j + 1] = _mm512_madd52hi_epu64(t1[j + 1], a1[j], bi1);
        }
        for j in 0..5 {
            let pj = c.p[j];
            t0[j] = _mm512_madd52lo_epu64(t0[j], m0, pj);
            t1[j] = _mm512_madd52lo_epu64(t1[j], m1, pj);
            t0[j + 1] = _mm512_madd52hi_epu64(t0[j + 1], m0, pj);
            t1[j + 1] = _mm512_madd52hi_epu64(t1[j + 1], m1, pj);
        }
        let carry0 = _mm512_srli_epi64(t0[0], 52);
        let carry1 = _mm512_srli_epi64(t1[0], 52);
        t0[1] = _mm512_add_epi64(t0[1], carry0);
        t1[1] = _mm512_add_epi64(t1[1], carry1);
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
    let mut carry0 = zero;
    let mut carry1 = zero;
    for j in 0..5 {
        let v0 = _mm512_add_epi64(t0[j], carry0);
        let v1 = _mm512_add_epi64(t1[j], carry1);
        r0[j] = _mm512_and_si512(v0, c.mask);
        r1[j] = _mm512_and_si512(v1, c.mask);
        carry0 = _mm512_srli_epi64(v0, 52);
        carry1 = _mm512_srli_epi64(v1, 52);
    }
    (r0, r1)
}

/// Dedicated 8-lane Montgomery squaring `a² · R⁻¹ mod p` exploiting `a_i · a_j` symmetry:
/// 85 `vpmadd52` instructions vs 105 in [`mont_mul`] (−19%).
///
/// Off-diagonal products are accumulated with unmodified 52-bit limbs (preventing 53-bit
/// truncation in `vpmadd52`), doubled in place (`<= 8 · 2^52 << 2^64`), then combined with
/// the 5 diagonal squares before 5-round Montgomery reduction. Bit-for-bit identical to
/// `mont_mul(c, a, a)` for every input with `a² < p · 2^260`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_sqr(c: &Ctx, a: &L5) -> L5 {
    let zero = _mm512_setzero_si512();
    let mut d = [zero; 10];
    for i in 0..4 {
        let ai = a[i];
        for j in (i + 1)..5 {
            let k = i + j;
            d[k] = _mm512_madd52lo_epu64(d[k], ai, a[j]);
            d[k + 1] = _mm512_madd52hi_epu64(d[k + 1], ai, a[j]);
        }
    }
    for k in 1..9 {
        d[k] = _mm512_add_epi64(d[k], d[k]);
    }
    for i in 0..5 {
        let ai = a[i];
        let k = 2 * i;
        d[k] = _mm512_madd52lo_epu64(d[k], ai, ai);
        d[k + 1] = _mm512_madd52hi_epu64(d[k + 1], ai, ai);
    }
    for i in 0..5 {
        let m = _mm512_madd52lo_epu64(zero, d[i], c.n0);
        for j in 0..5 {
            d[i + j] = _mm512_madd52lo_epu64(d[i + j], m, c.p[j]);
            d[i + j + 1] = _mm512_madd52hi_epu64(d[i + j + 1], m, c.p[j]);
        }
        d[i + 1] = _mm512_add_epi64(d[i + 1], _mm512_srli_epi64(d[i], 52));
    }
    let mut r = [zero; 5];
    let mut carry = zero;
    for j in 0..5 {
        let v = _mm512_add_epi64(d[5 + j], carry);
        r[j] = _mm512_and_si512(v, c.mask);
        carry = _mm512_srli_epi64(v, 52);
    }
    r
}

/// Two independent 8-lane Montgomery squarings interleaved in lock-step (`85 × 2` `vpmadd52`),
/// saturating Zen 5's dual 512-bit IFMA execution ports during `pow_multi` and `sqrt_dlog`.
/// Bit-for-bit identical to `(mont_sqr(c, a0), mont_sqr(c, a1))`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_sqr_x2(c: &Ctx, a0: &L5, a1: &L5) -> (L5, L5) {
    let zero = _mm512_setzero_si512();
    let mut d0 = [zero; 10];
    let mut d1 = [zero; 10];
    for i in 0..4 {
        let ai0 = a0[i];
        let ai1 = a1[i];
        for j in (i + 1)..5 {
            let k = i + j;
            d0[k] = _mm512_madd52lo_epu64(d0[k], ai0, a0[j]);
            d1[k] = _mm512_madd52lo_epu64(d1[k], ai1, a1[j]);
            d0[k + 1] = _mm512_madd52hi_epu64(d0[k + 1], ai0, a0[j]);
            d1[k + 1] = _mm512_madd52hi_epu64(d1[k + 1], ai1, a1[j]);
        }
    }
    for k in 1..9 {
        d0[k] = _mm512_add_epi64(d0[k], d0[k]);
        d1[k] = _mm512_add_epi64(d1[k], d1[k]);
    }
    for i in 0..5 {
        let ai0 = a0[i];
        let ai1 = a1[i];
        let k = 2 * i;
        d0[k] = _mm512_madd52lo_epu64(d0[k], ai0, ai0);
        d1[k] = _mm512_madd52lo_epu64(d1[k], ai1, ai1);
        d0[k + 1] = _mm512_madd52hi_epu64(d0[k + 1], ai0, ai0);
        d1[k + 1] = _mm512_madd52hi_epu64(d1[k + 1], ai1, ai1);
    }
    for i in 0..5 {
        let m0 = _mm512_madd52lo_epu64(zero, d0[i], c.n0);
        let m1 = _mm512_madd52lo_epu64(zero, d1[i], c.n0);
        for j in 0..5 {
            let pj = c.p[j];
            d0[i + j] = _mm512_madd52lo_epu64(d0[i + j], m0, pj);
            d1[i + j] = _mm512_madd52lo_epu64(d1[i + j], m1, pj);
            d0[i + j + 1] = _mm512_madd52hi_epu64(d0[i + j + 1], m0, pj);
            d1[i + j + 1] = _mm512_madd52hi_epu64(d1[i + j + 1], m1, pj);
        }
        d0[i + 1] = _mm512_add_epi64(d0[i + 1], _mm512_srli_epi64(d0[i], 52));
        d1[i + 1] = _mm512_add_epi64(d1[i + 1], _mm512_srli_epi64(d1[i], 52));
    }
    let mut r0 = [zero; 5];
    let mut r1 = [zero; 5];
    let mut carry0 = zero;
    let mut carry1 = zero;
    for j in 0..5 {
        let v0 = _mm512_add_epi64(d0[5 + j], carry0);
        let v1 = _mm512_add_epi64(d1[5 + j], carry1);
        r0[j] = _mm512_and_si512(v0, c.mask);
        r1[j] = _mm512_and_si512(v1, c.mask);
        carry0 = _mm512_srli_epi64(v0, 52);
        carry1 = _mm512_srli_epi64(v1, 52);
    }
    (r0, r1)
}

/// Lane mask: which lanes of `a` (< 2p, normalized limbs) equal the field element one.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn eq_one(c: &Ctx, a: &L5) -> __mmask8 {
    let mut m1: __mmask8 = 0xff;
    let mut m2: __mmask8 = 0xff;
    for j in 0..5 {
        m1 &= _mm512_cmpeq_epi64_mask(a[j], c.one[j]);
        m2 &= _mm512_cmpeq_epi64_mask(a[j], c.one_p[j]);
    }
    m1 | m2
}

/// Lane mask: which lanes of `a` and `b` (both < 2p) are equal as field elements.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn eq_lanes(c: &Ctx, a: &L5, b: &L5) -> __mmask8 {
    // a - b ∈ (-2p, 2p); equal iff a == b or a == b ± p as integers. Compare the three cases limbwise
    // after canonicalizing both (subtract p where >= p): cheaper to canonicalize.
    eq_canon(&canon(c, a), &canon(c, b))
}

/// Lane mask: which lanes of canonical `a` and `b` (< p, normalized limbs) are equal.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn eq_canon(a: &L5, b: &L5) -> __mmask8 {
    let mut m: __mmask8 = 0xff;
    for j in 0..5 {
        m &= _mm512_cmpeq_epi64_mask(a[j], b[j]);
    }
    m
}

/// Canonical representative (< p) of a value < 2p.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn canon(c: &Ctx, a: &L5) -> L5 {
    // ge = a >= p, lexicographic from the top limb
    let mut ge: __mmask8 = 0;
    let mut decided: __mmask8 = 0;
    for j in (0..5).rev() {
        let gt = _mm512_cmpgt_epu64_mask(a[j], c.p[j]);
        let lt = _mm512_cmplt_epu64_mask(a[j], c.p[j]);
        ge |= gt & !decided;
        decided |= gt | lt;
    }
    ge |= !decided; // equal to p in every limb: a == p >= p
                    // subtract p with 52-bit borrows on the ge lanes
    let mut r = *a;
    let mut borrow = _mm512_setzero_si512();
    for j in 0..5 {
        let d = _mm512_sub_epi64(_mm512_sub_epi64(a[j], c.p[j]), borrow); // may wrap below zero
        borrow = _mm512_srli_epi64(d, 63); // 1 where the subtraction wrapped
        let fixed = _mm512_and_si512(d, c.mask); // wrapped values: d + 2^64 ≡ d + 2^52 mod 2^52 in the low 52 bits
        r[j] = _mm512_mask_blend_epi64(ge, a[j], fixed);
    }
    r
}

/// Lane select: the lanes with their mask bit set take `b`, the others `a`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn sel(m: __mmask8, a: &L5, b: &L5) -> L5 {
    let mut r = *a;
    for j in 0..5 {
        r[j] = _mm512_mask_blend_epi64(m, a[j], b[j]);
    }
    r
}

/// Divsteps per Jacobi batch: a batch's transition entries are at most 2^JACOBI_K, and the IFMA
/// multiplier takes 52-bit inputs.
const JACOBI_K: u32 = 51;
/// Batches the lane Jacobi runs before an unsettled lane is handed to the exponentiation: 22 × 51 =
/// 1,122 positive divsteps. On uniformly random inputs the symbol settles after 750 steps on average
/// and within 867 (17 batches) on every one of 40,000 sampled; small integers and powers of two, as
/// Montgomery representatives, take up to 21 batches. The batch loop leaves early once every lane
/// has settled, so the cap is paid only by a chunk carrying such an input.
const JACOBI_BATCHES: usize = 22;

/// The Legendre symbol of `G` groups of eight lanes (Montgomery form, < 2p): the lanes whose value is
/// a nonzero quadratic residue, and the lanes the algorithm settled (a zero input settles as a
/// non-residue, the scalar path's `legendre().is_qr()`).
///
/// Positive divsteps on `(f, g)` from `(p, x)`, as libsecp256k1's `jacobi64_maybe_var` runs them, one
/// bit per step so that every lane executes the same stream: with `g` odd and `η < 0`, `(f, g)` are
/// swapped and `η` negated (the symbol flips when both are 3 mod 4); with `g` odd, `g += f`; then
/// `g /= 2` and `η −= 1` (the symbol flips when `f` is 3 or 5 mod 8). `JACOBI_K` steps are taken on the
/// low 64-bit words alone, accumulating the 2×2 transition `(u, v; q, r)`, and the batch is applied to
/// the full values as `(u·f + v·g, q·f + r·g) / 2^K` (exact; the values never grow, so they stay
/// below `p` and non-negative). A lane whose `f` reached 1 at a batch boundary has its symbol
/// `(g | 1) = 1` times the tracked sign; the Montgomery factor `R = 2^260` is an even power of two and
/// does not move the symbol.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn jacobi_multi<const G: usize>(
    c: &Ctx,
    x: &[L5; G],
    batches: usize,
) -> ([__mmask8; G], [__mmask8; G]) {
    let zero = _mm512_setzero_si512();
    let one = _mm512_set1_epi64(1);
    let ones = _mm512_set1_epi64(-1);
    let mut f = [c.p; G];
    let mut g = [c.one; G];
    let mut zero_in = [0u8; G];
    for i in 0..G {
        g[i] = canon(c, &x[i]);
        zero_in[i] = is_zero(&g[i]);
    }
    let mut eta = [ones; G];
    let mut jac = [zero; G];
    let mut decided = zero_in;
    let mut residue = [0u8; G];
    // one and −1 are residues outright (−1 because p ≡ 1 mod 4: `ctx()` asserts p − 1 = 2^32·t).
    // The decode passes n = a·x² − 1, which is −1 at x = 0: the identity commitment, common in a
    // witness, and the padding of a short chunk. As Montgomery representatives both are among the
    // slowest inputs to settle
    for i in 0..G {
        let unit_in = eq_one(c, &x[i]) | eq_canon(&g[i], &c.neg_one);
        residue[i] |= unit_in;
        decided[i] |= unit_in;
    }
    for _ in 0..batches {
        let mut f0 = [zero; G];
        let mut g0 = [zero; G];
        let mut u = [one; G];
        let mut v = [zero; G];
        let mut q = [zero; G];
        let mut r = [one; G];
        for i in 0..G {
            f0[i] = _mm512_or_si512(f[i][0], _mm512_slli_epi64(f[i][1], 52));
            g0[i] = _mm512_or_si512(g[i][0], _mm512_slli_epi64(g[i][1], 52));
        }
        for _ in 0..JACOBI_K {
            for i in 0..G {
                let odd = _mm512_test_epi64_mask(g0[i], one);
                let neg = _mm512_cmplt_epi64_mask(eta[i], zero);
                let swap = odd & neg;
                // the swap's reciprocity sign: both f and g are 3 mod 4
                let t = _mm512_srli_epi64(_mm512_and_si512(f0[i], g0[i]), 1);
                jac[i] = _mm512_mask_xor_epi64(jac[i], swap, jac[i], t);
                // g += f where g is odd (with the transition's row)
                g0[i] = _mm512_mask_add_epi64(g0[i], odd, g0[i], f0[i]);
                q[i] = _mm512_mask_add_epi64(q[i], odd, q[i], u[i]);
                r[i] = _mm512_mask_add_epi64(r[i], odd, r[i], v[i]);
                // the swap: the new f is the old g, i.e. the summed g minus the old f (rows likewise)
                f0[i] = _mm512_mask_sub_epi64(f0[i], swap, g0[i], f0[i]);
                u[i] = _mm512_mask_sub_epi64(u[i], swap, q[i], u[i]);
                v[i] = _mm512_mask_sub_epi64(v[i], swap, r[i], v[i]);
                // η: −η − 1 = !η on a swap, η − 1 otherwise
                let e1 = _mm512_sub_epi64(eta[i], one);
                eta[i] = _mm512_mask_xor_epi64(e1, swap, eta[i], ones);
                // the halving's sign: f is 3 or 5 mod 8
                let h = _mm512_xor_si512(_mm512_srli_epi64(f0[i], 1), _mm512_srli_epi64(f0[i], 2));
                jac[i] = _mm512_xor_si512(jac[i], h);
                g0[i] = _mm512_srli_epi64(g0[i], 1);
                u[i] = _mm512_slli_epi64(u[i], 1);
                v[i] = _mm512_slli_epi64(v[i], 1);
            }
        }
        let mut all: __mmask8 = 0xff;
        for i in 0..G {
            let (nf, ng) = combine_shift_x2(c, &f[i], &g[i], u[i], v[i], q[i], r[i]);
            f[i] = nf;
            g[i] = ng;
            let mut is_one = _mm512_cmpeq_epi64_mask(f[i][0], one);
            for j in 1..5 {
                is_one &= _mm512_cmpeq_epi64_mask(f[i][j], zero);
            }
            let newly = is_one & !decided[i];
            residue[i] |= newly & _mm512_testn_epi64_mask(jac[i], one);
            decided[i] |= newly;
            all &= decided[i];
        }
        if all == 0xff {
            break;
        }
    }
    (residue, decided)
}

/// Computes `((u·f + v·g) >> JACOBI_K, (q·f + r·g) >> JACOBI_K)` in lock-step, sharing `f` and
/// `g` loads across Zen 5's dual 512-bit IFMA ports.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn combine_shift_x2(
    c: &Ctx,
    f: &L5,
    g: &L5,
    u: __m512i,
    v: __m512i,
    q: __m512i,
    r: __m512i,
) -> (L5, L5) {
    let zero = _mm512_setzero_si512();
    let mut t0 = [zero; 6];
    let mut t1 = [zero; 6];
    let mut hi0_prev = zero;
    let mut hi1_prev = zero;
    for j in 0..5 {
        let fj = f[j];
        let gj = g[j];
        let lo0 = _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(zero, u, fj), v, gj);
        let lo1 = _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(zero, q, fj), r, gj);
        let hi0 = _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(zero, u, fj), v, gj);
        let hi1 = _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(zero, q, fj), r, gj);
        t0[j] = _mm512_add_epi64(lo0, hi0_prev);
        t1[j] = _mm512_add_epi64(lo1, hi1_prev);
        hi0_prev = hi0;
        hi1_prev = hi1;
    }
    t0[5] = hi0_prev;
    t1[5] = hi1_prev;
    let mut c0 = zero;
    let mut c1 = zero;
    for j in 0..6 {
        let s0 = _mm512_add_epi64(t0[j], c0);
        let s1 = _mm512_add_epi64(t1[j], c1);
        t0[j] = _mm512_and_si512(s0, c.mask);
        t1[j] = _mm512_and_si512(s1, c.mask);
        c0 = _mm512_srli_epi64(s0, 52);
        c1 = _mm512_srli_epi64(s1, 52);
    }
    let mut out0 = [zero; 5];
    let mut out1 = [zero; 5];
    for j in 0..5 {
        out0[j] = _mm512_and_si512(
            _mm512_or_si512(
                _mm512_srli_epi64(t0[j], JACOBI_K),
                _mm512_slli_epi64(t0[j + 1], 52 - JACOBI_K),
            ),
            c.mask,
        );
        out1[j] = _mm512_and_si512(
            _mm512_or_si512(
                _mm512_srli_epi64(t1[j], JACOBI_K),
                _mm512_slli_epi64(t1[j + 1], 52 - JACOBI_K),
            ),
            c.mask,
        );
    }
    (out0, out1)
}

/// x^e on all lanes, one exponent, 4-bit fixed window, `G` independent groups interleaved for ILP.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn pow_multi<const G: usize>(c: &Ctx, x: &[L5; G], e: &[u64; 4]) -> [L5; G] {
    let mut table = [[c.one; 16]; G];
    for g in 0..G {
        table[g][1] = x[g];
    }
    for i in 2..16 {
        let mut g = 0;
        while g + 1 < G {
            let (r0, r1) = mont_mul_x2(c, &table[g][i - 1], &x[g], &table[g + 1][i - 1], &x[g + 1]);
            table[g][i] = r0;
            table[g + 1][i] = r1;
            g += 2;
        }
        if g < G {
            table[g][i] = mont_mul(c, &table[g][i - 1], &x[g]);
        }
    }
    let mut acc = [c.one; G];
    let mut started = false;
    for w in (0..64).rev() {
        let d = ((e[w / 16] >> ((w % 16) * 4)) & 0xf) as usize;
        if started {
            for _ in 0..4 {
                let mut g = 0;
                while g + 1 < G {
                    let (s0, s1) = mont_sqr_x2(c, &acc[g], &acc[g + 1]);
                    acc[g] = s0;
                    acc[g + 1] = s1;
                    g += 2;
                }
                if g < G {
                    acc[g] = mont_sqr(c, &acc[g]);
                }
            }
        }
        if d != 0 {
            let mut g = 0;
            while g + 1 < G {
                let (r0, r1) = mont_mul_x2(c, &acc[g], &table[g][d], &acc[g + 1], &table[g + 1][d]);
                acc[g] = r0;
                acc[g + 1] = r1;
                g += 2;
            }
            if g < G {
                acc[g] = mont_mul(c, &acc[g], &table[g][d]);
            }
            started = true;
        }
    }
    acc
}

/// Inverts, in place, one to `TASK_CHUNKS * GROUPS` groups of eight nonzero lanes using two
/// interleaved prefix chains and `pow_multi::<2>` (running `mont_sqr_x2` + `mont_mul_x2` across
/// Zen 5's dual 512-bit IFMA ports instead of stalling on a single serial chain).
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_inverse(c: &Ctx, d: &mut [L5]) {
    let groups = d.len();
    assert!((1..=TASK_CHUNKS * GROUPS).contains(&groups));
    if groups == 1 {
        d[0] = pow_multi::<1>(c, &[d[0]], &c.modulus_minus_two)[0];
        return;
    }
    let mut prefix = [c.one; TASK_CHUNKS * GROUPS];
    prefix[0] = d[0];
    prefix[1] = d[1];
    let mut g = 2;
    while g + 1 < groups {
        let (p0, p1) = mont_mul_x2(c, &prefix[g - 2], &d[g], &prefix[g - 1], &d[g + 1]);
        prefix[g] = p0;
        prefix[g + 1] = p1;
        g += 2;
    }
    if g < groups {
        prefix[g] = mont_mul(c, &prefix[g - 2], &d[g]);
    }
    let last_even = (groups - 1) & !1;
    let last_odd = if (groups - 1) & 1 == 1 {
        groups - 1
    } else {
        groups - 2
    };
    let mut inv = pow_multi::<2>(
        c,
        &[prefix[last_even], prefix[last_odd]],
        &c.modulus_minus_two,
    );
    for g in (2..groups).rev() {
        let parity = g & 1;
        let d_g = d[g];
        let (dg_inv, next_inv) = mont_mul_x2(c, &inv[parity], &prefix[g - 2], &inv[parity], &d_g);
        d[g] = dg_inv;
        inv[parity] = next_inv;
    }
    d[1] = inv[1];
    d[0] = inv[0];
}

/// `log_{g^(2^24)}` of eight elements of the order-256 subgroup (binary search over the sorted canonical
/// low limbs): the exponents, and the lanes whose element was found.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn dlog256(c: &Ctx, b: &L5) -> (__m512i, __mmask8) {
    let key = canon(c, b)[0];
    let keys = c.dlog_keys.as_ptr();
    let mut lo = _mm512_setzero_si512();
    let mut step = 128i64;
    while step > 0 {
        let probe = _mm512_add_epi64(lo, _mm512_set1_epi64(step));
        // SAFETY: `lo` is the sum of the steps taken so far and `probe` adds this one: distinct
        // powers of two from 128 down, so both stay below 256, the length of `dlog_keys`.
        let k = unsafe { _mm512_i64gather_epi64::<8>(probe, keys as *const _) };
        let le = _mm512_cmple_epu64_mask(k, key);
        lo = _mm512_mask_blend_epi64(le, lo, probe);
        step >>= 1;
    }
    // SAFETY: `lo` is below 256 (see the loop), the length of `dlog_keys` and of `dlog_vals`.
    let k = unsafe { _mm512_i64gather_epi64::<8>(lo, keys as *const _) };
    let found = _mm512_cmpeq_epi64_mask(k, key);
    // SAFETY: as for the keys just above.
    let j = unsafe { _mm512_i64gather_epi64::<8>(lo, c.dlog_vals.as_ptr() as *const _) };
    (j, found)
}

/// `g^(−j·2^(8i))` for eight `j` (window `i`), gathered from the table.
///
/// # Safety
/// `i` must be below 4 and every lane of `j` below 256: the words read are those of entry
/// `i·256 + j` of `neg_pow`, which holds 4·256 entries.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn neg_pow_gather(c: &Ctx, i: usize, j: __m512i) -> L5 {
    let e = _mm512_add_epi64(j, _mm512_set1_epi64((i * 256) as i64));
    let idx = _mm512_add_epi64(_mm512_slli_epi64(e, 2), e); // 5 qwords per entry
    let base = c.neg_pow.as_ptr();
    let mut r = [_mm512_setzero_si512(); 5];
    for l in 0..5 {
        // SAFETY: by this function's contract `idx` names an entry of `neg_pow` in every lane,
        // and `l` is one of the entry's five words.
        r[l] = unsafe { _mm512_i64gather_epi64::<8>(idx, base.add(l) as *const _) };
    }
    r
}

/// Square roots of `G` groups of eight lanes by the 2-adic discrete logarithm: returns the candidate
/// roots and, per group, the mask of lanes whose candidate squares back to the input (the residues).
/// Per group: one `(t−1)/2` exponentiation, 48 squarings, seven table products, four table lookups.
#[target_feature(enable = "avx512f,avx512ifma")]
fn sqrt_dlog<const G: usize>(c: &Ctx, a: &[L5; G]) -> ([L5; G], [__mmask8; G]) {
    let w = pow_multi::<G>(c, a, &c.trace_minus_one_div_two);
    let mut x = [c.one; G]; // w·a: the root up to a 2-power root of unity
    let mut b = [c.one; G]; // a^t = w²·a, in the order-2^32 subgroup
    let mut g = 0;
    while g + 1 < G {
        let (x0, x1) = mont_mul_x2(c, &w[g], &a[g], &w[g + 1], &a[g + 1]);
        let (b0, b1) = mont_mul_x2(c, &x0, &w[g], &x1, &w[g + 1]);
        x[g] = x0;
        x[g + 1] = x1;
        b[g] = b0;
        b[g + 1] = b1;
        g += 2;
    }
    if g < G {
        x[g] = mont_mul(c, &w[g], &a[g]);
        b[g] = mont_mul(c, &x[g], &w[g]);
    }
    // k = log_g(b) in four 8-bit windows from the low end: b^(2^(24−8i)) lies in the order-256 subgroup
    // once the lower windows are divided out
    let mut k = [_mm512_setzero_si512(); G];
    let mut found = [0xffu8; G];
    for i in 0..4 {
        let mut t = b;
        for _ in 0..(24 - 8 * i) {
            let mut g = 0;
            while g + 1 < G {
                let (s0, s1) = mont_sqr_x2(c, &t[g], &t[g + 1]);
                t[g] = s0;
                t[g + 1] = s1;
                g += 2;
            }
            if g < G {
                t[g] = mont_sqr(c, &t[g]);
            }
        }
        let mut j_win = [_mm512_setzero_si512(); G];
        for g in 0..G {
            let (j, f) = dlog256(c, &t[g]);
            found[g] &= f;
            j_win[g] = j;
            k[g] = _mm512_or_si512(
                k[g],
                _mm512_sllv_epi64(j, _mm512_set1_epi64((8 * i) as i64)),
            );
        }
        if i < 3 {
            let mut g = 0;
            while g + 1 < G {
                // SAFETY: `i` is below 3, and `dlog256` returns entries of `dlog_vals` (`0..256`).
                let np0 = unsafe { neg_pow_gather(c, i, j_win[g]) };
                // SAFETY: same as above.
                let np1 = unsafe { neg_pow_gather(c, i, j_win[g + 1]) };
                let (b0, b1) = mont_mul_x2(c, &b[g], &np0, &b[g + 1], &np1);
                b[g] = b0;
                b[g + 1] = b1;
                g += 2;
            }
            if g < G {
                // SAFETY: `i` is below 3, and `dlog256` returns entries of `dlog_vals` (`0..256`).
                let np = unsafe { neg_pow_gather(c, i, j_win[g]) };
                b[g] = mont_mul(c, &b[g], &np);
            }
        }
    }
    // a residue iff k is even; then √a = w·a·g^(−k/2)
    let mut even = [0u8; G];
    let mut half = [_mm512_setzero_si512(); G];
    for g in 0..G {
        even[g] = _mm512_testn_epi64_mask(k[g], _mm512_set1_epi64(1));
        half[g] = _mm512_srli_epi64(k[g], 1);
    }
    let byte = _mm512_set1_epi64(0xff);
    for i in 0..4 {
        let shift = _mm512_set1_epi64((8 * i) as i64);
        let mut g = 0;
        while g + 1 < G {
            let j0 = _mm512_and_si512(_mm512_srlv_epi64(half[g], shift), byte);
            let j1 = _mm512_and_si512(_mm512_srlv_epi64(half[g + 1], shift), byte);
            // SAFETY: `i < 4` and `j0`, `j1` were masked to their low 8 bits (`0..256`).
            let np0 = unsafe { neg_pow_gather(c, i, j0) };
            // SAFETY: same as above.
            let np1 = unsafe { neg_pow_gather(c, i, j1) };
            let (x0, x1) = mont_mul_x2(c, &x[g], &np0, &x[g + 1], &np1);
            x[g] = x0;
            x[g + 1] = x1;
            g += 2;
        }
        if g < G {
            let j = _mm512_and_si512(_mm512_srlv_epi64(half[g], shift), byte);
            // SAFETY: `i < 4` and `j` was masked to its low 8 bits (`0..256`).
            let np = unsafe { neg_pow_gather(c, i, j) };
            x[g] = mont_mul(c, &x[g], &np);
        }
    }
    let mut ok = [0u8; G];
    let mut g = 0;
    while g + 1 < G {
        let (sq0, sq1) = mont_sqr_x2(c, &x[g], &x[g + 1]);
        ok[g] = even[g] & found[g] & eq_lanes(c, &sq0, &a[g]);
        ok[g + 1] = even[g + 1] & found[g + 1] & eq_lanes(c, &sq1, &a[g + 1]);
        g += 2;
    }
    if g < G {
        let sq = mont_sqr(c, &x[g]);
        ok[g] = even[g] & found[g] & eq_lanes(c, &sq, &a[g]);
    }
    (x, ok)
}

/// 8 × 8 transpose of 64-bit words: `r[i]` holds point `i`'s eight words in; word `j` of every point out.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn transpose8(r: &[__m512i; 8]) -> [__m512i; 8] {
    let t0 = _mm512_unpacklo_epi64(r[0], r[1]);
    let t1 = _mm512_unpackhi_epi64(r[0], r[1]);
    let t2 = _mm512_unpacklo_epi64(r[2], r[3]);
    let t3 = _mm512_unpackhi_epi64(r[2], r[3]);
    let t4 = _mm512_unpacklo_epi64(r[4], r[5]);
    let t5 = _mm512_unpackhi_epi64(r[4], r[5]);
    let t6 = _mm512_unpacklo_epi64(r[6], r[7]);
    let t7 = _mm512_unpackhi_epi64(r[6], r[7]);
    // 128-bit lanes: gather lanes (0,2) / (1,3) of each pair
    let u0 = _mm512_shuffle_i64x2::<0x88>(t0, t2);
    let u1 = _mm512_shuffle_i64x2::<0xdd>(t0, t2);
    let u2 = _mm512_shuffle_i64x2::<0x88>(t1, t3);
    let u3 = _mm512_shuffle_i64x2::<0xdd>(t1, t3);
    let u4 = _mm512_shuffle_i64x2::<0x88>(t4, t6);
    let u5 = _mm512_shuffle_i64x2::<0xdd>(t4, t6);
    let u6 = _mm512_shuffle_i64x2::<0x88>(t5, t7);
    let u7 = _mm512_shuffle_i64x2::<0xdd>(t5, t7);
    [
        _mm512_shuffle_i64x2::<0x88>(u0, u4),
        _mm512_shuffle_i64x2::<0x88>(u2, u6),
        _mm512_shuffle_i64x2::<0x88>(u1, u5),
        _mm512_shuffle_i64x2::<0x88>(u3, u7),
        _mm512_shuffle_i64x2::<0xdd>(u0, u4),
        _mm512_shuffle_i64x2::<0xdd>(u2, u6),
        _mm512_shuffle_i64x2::<0xdd>(u1, u5),
        _mm512_shuffle_i64x2::<0xdd>(u3, u7),
    ]
}

/// 8 × 4 transpose of 64-bit words: `r[l]` holds lane `l`'s four words in; word `j` of every lane
/// out.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn transpose4(r: &[__m256i; 8]) -> [__m512i; 4] {
    // two lanes per register, paired so that the 128-bit shuffles below leave the lanes in order
    let pair = |a: usize, b: usize| _mm512_inserti64x4::<1>(_mm512_castsi256_si512(r[a]), r[b]);
    let (z0, z1, z2, z3) = (pair(0, 2), pair(1, 3), pair(4, 6), pair(5, 7));
    let t0 = _mm512_unpacklo_epi64(z0, z1);
    let t1 = _mm512_unpackhi_epi64(z0, z1);
    let t2 = _mm512_unpacklo_epi64(z2, z3);
    let t3 = _mm512_unpackhi_epi64(z2, z3);
    [
        _mm512_shuffle_i64x2::<0x88>(t0, t2),
        _mm512_shuffle_i64x2::<0x88>(t1, t3),
        _mm512_shuffle_i64x2::<0xdd>(t0, t2),
        _mm512_shuffle_i64x2::<0xdd>(t1, t3),
    ]
}

/// The eight words of `a` in a register.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn load_words(a: &[u64; 8]) -> __m512i {
    // SAFETY: `a` is the 64 bytes the load reads.
    unsafe { _mm512_loadu_si512(a.as_ptr() as *const _) }
}

/// The register's eight words, written to `a`.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn store_words(a: &mut [u64; 8], v: __m512i) {
    // SAFETY: `a` is the 64 bytes the store writes.
    unsafe { _mm512_storeu_si512(a.as_mut_ptr() as *mut _, v) }
}

#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn load(c: &Ctx, xs: &[Fq; 8]) -> L5 {
    let mut limbs = [[0u64; 8]; 5];
    for (k, x) in xs.iter().enumerate() {
        let l = to_limbs52(&x.into_bigint());
        for i in 0..5 {
            limbs[i][k] = l[i];
        }
    }
    let mut v = [_mm512_setzero_si512(); 5];
    let mut r2 = [_mm512_setzero_si512(); 5];
    for i in 0..5 {
        v[i] = load_words(&limbs[i]);
        r2[i] = _mm512_set1_epi64(c.r2[i] as i64);
    }
    mont_mul(c, &v, &r2)
}

#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn store(c: &Ctx, v: &L5) -> [Fq; 8] {
    let mut one_int = [_mm512_setzero_si512(); 5];
    one_int[0] = _mm512_set1_epi64(1);
    let r = canon(c, &mont_mul(c, v, &one_int)); // out of Montgomery form, canonical
    let mut limbs = [[0u64; 8]; 5];
    for i in 0..5 {
        store_words(&mut limbs[i], r[i]);
    }
    let mut out = [Fq::zero(); 8];
    for k in 0..8 {
        let mut l = [0u64; 5];
        for i in 0..5 {
            l[i] = limbs[i][k];
        }
        out[k] = Fq::from_bigint(from_limbs52(&l)).expect("canonical");
    }
    out
}

/// a + b with limb carries normalized. No modular reduction: the caller keeps the bound (inputs < 2p give
/// < 4p; `mont_mul` accepts any pair of inputs whose product is < p·2^260, e.g. 6p × 4p).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn add(c: &Ctx, a: &L5, b: &L5) -> L5 {
    let mut r = [_mm512_setzero_si512(); 5];
    let mut carry = _mm512_setzero_si512();
    for j in 0..5 {
        let v = _mm512_add_epi64(_mm512_add_epi64(a[j], b[j]), carry);
        r[j] = _mm512_and_si512(v, c.mask);
        carry = _mm512_srli_epi64(v, 52);
    }
    r
}

/// a - b + 2p (b < 2p keeps it non-negative), limbs normalized through a signed borrow chain.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn sub(c: &Ctx, a: &L5, b: &L5) -> L5 {
    let mut r = [_mm512_setzero_si512(); 5];
    let mut carry = _mm512_setzero_si512();
    for j in 0..5 {
        let v = _mm512_add_epi64(
            _mm512_sub_epi64(_mm512_add_epi64(a[j], c.two_p[j]), b[j]),
            carry,
        );
        r[j] = _mm512_and_si512(v, c.mask);
        carry = _mm512_srai_epi64(v, 52); // arithmetic: -1 where the limb went negative
    }
    r
}

/// The plain (non-Montgomery) canonical integer of each lane's value: `a · R⁻¹ mod p`, in `[0, p)`.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn to_plain(c: &Ctx, a: &L5) -> L5 {
    let mut one_int = [_mm512_setzero_si512(); 5];
    one_int[0] = _mm512_set1_epi64(1);
    canon(c, &mont_mul(c, a, &one_int))
}

/// Lane mask: which lanes of canonical `a` are zero.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn is_zero(a: &L5) -> __mmask8 {
    let zero = _mm512_setzero_si512();
    let mut m: __mmask8 = 0xff;
    for j in 0..5 {
        m &= _mm512_cmpeq_epi64_mask(a[j], zero);
    }
    m
}

/// Lane mask: which lanes of canonical `a` exceed `(p − 1) / 2`, i.e. are "positive" in the sense of
/// [`crate::element::is_positive`] (`a > −a` as canonical integers).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn is_positive(c: &Ctx, a: &L5) -> __mmask8 {
    let mut gt: __mmask8 = 0;
    let mut decided: __mmask8 = 0;
    for j in (0..5).rev() {
        let g = _mm512_cmpgt_epu64_mask(a[j], c.half_p[j]);
        let l = _mm512_cmplt_epu64_mask(a[j], c.half_p[j]);
        gt |= g & !decided;
        decided |= g | l;
    }
    gt
}

/// `p − a` canonical for canonical `a` (zero stays zero): the field negation on plain or Montgomery lanes.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn neg_canon(c: &Ctx, a: &L5) -> L5 {
    let z = is_zero(a);
    let mut r = [_mm512_setzero_si512(); 5];
    let mut borrow = _mm512_setzero_si512();
    for j in 0..5 {
        let d = _mm512_sub_epi64(_mm512_sub_epi64(c.p[j], a[j]), borrow);
        borrow = _mm512_srli_epi64(d, 63);
        r[j] = _mm512_and_si512(d, c.mask);
    }
    let zero = [_mm512_setzero_si512(); 5];
    sel(z, &r, &zero)
}

/// Five 52-bit limbs (a canonical value < 2^255) as four 64-bit words, the little-endian integer.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn limbs_to_words(l: &L5) -> [__m512i; 4] {
    [
        _mm512_or_si512(l[0], _mm512_slli_epi64(l[1], 52)),
        _mm512_or_si512(_mm512_srli_epi64(l[1], 12), _mm512_slli_epi64(l[2], 40)),
        _mm512_or_si512(_mm512_srli_epi64(l[2], 24), _mm512_slli_epi64(l[3], 28)),
        _mm512_or_si512(_mm512_srli_epi64(l[3], 36), _mm512_slli_epi64(l[4], 16)),
    ]
}

/// Four 64-bit words (ark's Montgomery representation, gathered one word per register) as five
/// 52-bit limbs; the inverse of [`limbs_to_words`].
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn words_to_limbs(c: &Ctx, w: &[__m512i; 4]) -> L5 {
    let m = c.mask;
    [
        _mm512_and_si512(w[0], m),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64(w[0], 52), _mm512_slli_epi64(w[1], 12)),
            m,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64(w[1], 40), _mm512_slli_epi64(w[2], 24)),
            m,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64(w[2], 28), _mm512_slli_epi64(w[3], 36)),
            m,
        ),
        _mm512_srli_epi64(w[3], 16),
    ]
}

/// A field element (ark Montgomery form, R = 2^256) as the lane form's limbs (R = 2^260): the lane
/// integer is x·2^260 mod p = the ark representation of 16·x.
pub(crate) fn bcast_limbs(x: &Fq) -> [u64; 5] {
    let x16 = *x * Fq::from(16u64);
    to_limbs52(&x16.0)
}

/// The same limbs on every lane.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn bcast(l: &[u64; 5]) -> L5 {
    let mut v = [_mm512_setzero_si512(); 5];
    for i in 0..5 {
        v[i] = _mm512_set1_epi64(l[i] as i64);
    }
    v
}

/// The eight lanes' limbs as a `[5][8]` array (lane-major storage of points).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn to_words(v: &L5) -> [[u64; 8]; 5] {
    let mut w = [[0u64; 8]; 5];
    for i in 0..5 {
        store_words(&mut w[i], v[i]);
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{LegendreSymbol, UniformRand};
    use rand_chacha::rand_core::SeedableRng;

    /// The lane symbol of every input, through groups of sixteen: `Some(is a nonzero residue)` where
    /// the lane settled, `None` where it did not.
    #[target_feature(enable = "avx512f,avx512ifma")]
    fn lane_symbols(xs: &[Fq]) -> Vec<Option<bool>> {
        let c = context();
        let mut out = Vec::with_capacity(xs.len());
        for chunk in xs.chunks(16) {
            let mut padded = [Fq::one(); 16];
            padded[..chunk.len()].copy_from_slice(chunk);
            let a = load(c, padded[..8].try_into().unwrap());
            let b = load(c, padded[8..].try_into().unwrap());
            let (res, dec) = jacobi_multi::<2>(c, &[a, b], JACOBI_BATCHES);
            for k in 0..chunk.len() {
                let bit = 1u8 << (k % 8);
                out.push((dec[k / 8] & bit != 0).then_some(res[k / 8] & bit != 0));
            }
        }
        out
    }

    /// `jacobi_multi` agrees with ark's `legendre()` (`is_qr`: a nonzero residue) on zero, one, −1,
    /// small integers, powers of two, squares, non-residues and random elements; every random input
    /// settles, and the few structured ones that do not are the fallback's.
    #[test]
    fn jacobi_matches_legendre() {
        if !crate::element::tests::lanes_under_test() {
            return;
        }
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(23);
        let mut xs: Vec<Fq> = vec![Fq::zero(), Fq::one(), -Fq::one(), Fq::from(2u64)];
        for k in 0..64u64 {
            xs.push(Fq::from(k + 3));
            xs.push(Fq::from(2u64).pow([k * 4 + 1]));
            xs.push(-Fq::from(k + 3));
        }
        let nr = (1..100u64)
            .map(Fq::from)
            .find(|v| v.legendre() == LegendreSymbol::QuadraticNonResidue)
            .unwrap();
        for _ in 0..2000 {
            let r = Fq::rand(&mut rng);
            xs.push(r);
            xs.push(r.square());
            xs.push(r.square() * nr);
        }
        let structured = xs.len() - 6000;
        let want: Vec<bool> = xs.iter().map(|x| x.legendre().is_qr()).collect();
        // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
        let got = unsafe { lane_symbols(&xs) };
        let mut unsettled = 0;
        for (i, (g, w)) in got.iter().zip(&want).enumerate() {
            match g {
                Some(q) => assert_eq!(q, w, "input {i}"),
                None => {
                    assert!(i < structured, "random input {i} did not settle");
                    unsettled += 1;
                }
            }
        }
        assert!(
            unsettled <= structured / 8,
            "{unsettled} unsettled of {structured}"
        );
        assert!(want.iter().filter(|q| **q).count() > 2000);
        assert!(want.iter().filter(|q| !**q).count() > 2000);
    }

    /// Zero, one and −1 are decided before any divstep, one and −1 as residues: with no batches
    /// at all they come back settled, and no other input does. The decode's numerator `a·x² − 1`
    /// is −1 at `x = 0` (the identity, and the padding of a short chunk), so a −1 left to the
    /// divsteps would hold every such chunk to the batches the slowest inputs take.
    #[test]
    fn jacobi_decides_zero_and_the_units_outright() {
        if !crate::element::tests::lanes_under_test() {
            return;
        }
        let c = context();
        let mut xs = [Fq::from(3u64); 8];
        xs[0] = Fq::zero();
        xs[1] = Fq::one();
        xs[2] = -Fq::one();
        // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
        let (res, dec) = unsafe { jacobi_multi::<1>(c, &[load(c, &xs)], 0) };
        assert_eq!(dec, [0b111], "the lanes settled without a divstep");
        assert_eq!(res, [0b110], "the residues among them");
    }

    /// The decode with the Jacobi lanes forced unsettled (no batches, then too few for most lanes)
    /// equals the decode at the full count: the exponentiation fallback decides the same lanes.
    #[test]
    fn decode_fallback_matches_settled_decode() {
        if !crate::element::tests::lanes_under_test() {
            return;
        }
        use ark_ec::CurveGroup;
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(29);
        for round in 0..4 {
            let mut xs = [[Fq::zero(); CHUNK]; TASK_CHUNKS];
            for (i, x) in xs.iter_mut().flatten().enumerate() {
                *x = if (i + round) % 3 == 0 {
                    (crate::Element::prime_subgroup_generator() * crate::Fr::rand(&mut rng))
                        .0
                        .into_affine()
                        .x
                } else {
                    Fq::rand(&mut rng)
                };
            }
            // every task length shares one inversion; each equals the settled decode
            for n in 1..=TASK_CHUNKS {
                // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
                let full = unsafe { decode_chunks_with(&xs[..n], JACOBI_BATCHES) };
                assert_eq!(full.len(), n);
                for batches in [0usize, 14] {
                    // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
                    let forced = unsafe { decode_chunks_with(&xs[..n], batches) };
                    for k in 0..n {
                        for i in 0..CHUNK {
                            assert_eq!(forced[k][i], full[k][i], "point {i} at {batches} batches");
                        }
                    }
                }
                // SAFETY: `lanes_under_test()` returned true, so the host has the extension.
                let single: Vec<ChunkDecode> = (0..n)
                    .map(|k| unsafe { decode_chunks_with(&xs[k..k + 1], JACOBI_BATCHES) }[0])
                    .collect();
                assert_eq!(
                    single, full,
                    "the shared inversion equals the per-chunk one"
                );
                assert!(full[0].iter().filter(|y| y.is_some()).count() >= CHUNK / 3);
            }
        }
    }

    /// Native AVX-512 IFMA verification: `mont_sqr` and `mont_mul_x2` produce bit-for-bit
    /// identical 52-bit limbs to `mont_mul` and match `ark-ff` across edge and random inputs.
    #[test]
    fn mont_sqr_and_mont_mul_x2_match_mont_mul() {
        if !crate::element::tests::lanes_under_test() {
            return;
        }
        let c = context();
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x52_2026);
        let mut xs: Vec<Fq> = vec![
            Fq::zero(),
            Fq::one(),
            -Fq::one(),
            Fq::from(2u64),
            Fq::from(5u64),
            -Fq::from(5u64),
            Fq::from(u64::MAX),
            Fq::from(1u128 << 127),
        ];
        for _ in 0..64 {
            xs.push(Fq::rand(&mut rng));
        }
        for chunk in xs.chunks_exact(8) {
            let a_arr: [Fq; 8] = chunk.try_into().unwrap();
            let b_arr: [Fq; 8] = core::array::from_fn(|i| a_arr[(i + 3) % 8] + Fq::from(i as u64));
            let c_arr: [Fq; 8] = core::array::from_fn(|i| a_arr[(i + 5) % 8] - Fq::from(i as u64));
            let d_arr: [Fq; 8] = core::array::from_fn(|i| b_arr[(i + 1) % 8] * Fq::from(3u64));
            // SAFETY: `lanes_under_test()` returned true, so the host has AVX-512 IFMA.
            unsafe {
                let la = load(c, &a_arr);
                let lb = load(c, &b_arr);
                let lc = load(c, &c_arr);
                let ld = load(c, &d_arr);

                let sq_ref = mont_mul(c, &la, &la);
                let sq_opt = mont_sqr(c, &la);
                assert_eq!(to_words(&sq_opt), to_words(&sq_ref));
                let sq_fq = store(c, &sq_opt);
                for i in 0..8 {
                    assert_eq!(sq_fq[i], a_arr[i].square());
                }

                let (sq0, sq1) = mont_sqr_x2(c, &la, &lb);
                assert_eq!(to_words(&sq0), to_words(&mont_sqr(c, &la)));
                assert_eq!(to_words(&sq1), to_words(&mont_sqr(c, &lb)));

                let (p0, p1) = mont_mul_x2(c, &la, &lb, &lc, &ld);
                assert_eq!(to_words(&p0), to_words(&mont_mul(c, &la, &lb)));
                assert_eq!(to_words(&p1), to_words(&mont_mul(c, &lc, &ld)));
                let f0 = store(c, &p0);
                let f1 = store(c, &p1);
                for i in 0..8 {
                    assert_eq!(f0[i], a_arr[i] * b_arr[i]);
                    assert_eq!(f1[i], c_arr[i] * d_arr[i]);
                }
            }
        }

        // Verify 2-chain `batch_inverse` across odd/even group counts up to `TASK_CHUNKS * GROUPS` (16).
        for groups in [1usize, 2, 3, 4, 5, 8, 15, TASK_CHUNKS * GROUPS] {
            let mut vals: Vec<[Fq; 8]> = Vec::with_capacity(groups);
            let mut lanes: Vec<L5> = Vec::with_capacity(groups);
            for _ in 0..groups {
                let arr: [Fq; 8] = core::array::from_fn(|_| {
                    let v = Fq::rand(&mut rng);
                    if v.is_zero() {
                        Fq::one()
                    } else {
                        v
                    }
                });
                // SAFETY: `lanes_under_test()` returned true, so the host has AVX-512 IFMA.
                lanes.push(unsafe { load(c, &arr) });
                vals.push(arr);
            }
            // SAFETY: `lanes_under_test()` returned true, so the host has AVX-512 IFMA.
            unsafe { batch_inverse(c, &mut lanes) };
            for (g, (arr, inv_l)) in vals.iter().zip(&lanes).enumerate() {
                // SAFETY: `lanes_under_test()` returned true, so the host has AVX-512 IFMA.
                let got = unsafe { store(c, inv_l) };
                for i in 0..8 {
                    assert_eq!(
                        got[i],
                        arr[i].inverse().unwrap(),
                        "batch_inverse mismatch groups={groups} g={g} lane={i}"
                    );
                }
            }
        }
    }

    /// Cost of the subgroup check per point: the lane Jacobi against the lane exponentiation it
    /// replaces (run with `--ignored --nocapture`).
    #[test]
    #[ignore]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bench_jacobi() {
        if !available() {
            return;
        }
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(31);
        let c = context();
        let n = 4096;
        let xs: Vec<Fq> = (0..n).map(|_| Fq::rand(&mut rng)).collect();
        // SAFETY: `available()` returned true above.
        let lanes: Vec<L5> = xs
            .chunks(8)
            .map(|ch| unsafe { load(c, ch.try_into().unwrap()) })
            .collect();
        for rep in 0..3 {
            let t = std::time::Instant::now();
            let mut acc = 0u32;
            for pair in lanes.chunks(2) {
                let (res, dec) =
                    // SAFETY: `available()` returned true above.
                    unsafe { jacobi_multi::<2>(c, &[pair[0], pair[1]], JACOBI_BATCHES) };
                acc += (res[0] & dec[0]).count_ones() + (res[1] & dec[1]).count_ones();
                assert_eq!(dec, [0xff, 0xff], "a random input did not settle");
            }
            let jac2_ns = t.elapsed().as_nanos() as f64 / n as f64;
            let t = std::time::Instant::now();
            let mut acc4 = 0u32;
            for quad in lanes.chunks(4) {
                // SAFETY: `available()` returned true above.
                let (res, dec) = unsafe {
                    jacobi_multi::<4>(c, &[quad[0], quad[1], quad[2], quad[3]], JACOBI_BATCHES)
                };
                for k in 0..4 {
                    acc4 += (res[k] & dec[k]).count_ones();
                }
            }
            let jac4_ns = t.elapsed().as_nanos() as f64 / n as f64;
            let t = std::time::Instant::now();
            let mut acc_e = 0u32;
            for quad in lanes.chunks(4) {
                // SAFETY: `available()` returned true above.
                let leg = unsafe {
                    pow_multi::<4>(
                        c,
                        &[quad[0], quad[1], quad[2], quad[3]],
                        &c.modulus_minus_one_div_two,
                    )
                };
                for l in &leg {
                    // SAFETY: `available()` returned true above.
                    acc_e += unsafe { eq_one(c, l) }.count_ones();
                }
            }
            let euler_ns = t.elapsed().as_nanos() as f64 / n as f64;
            assert_eq!(acc, acc_e);
            assert_eq!(acc4, acc_e);
            println!(
                "jacobi rep {rep}: {n} points, one thread: euler exponentiation {euler_ns:.0} ns/point, lane jacobi G=2 {jac2_ns:.0} ns/point (x{:.2}), G=4 {jac4_ns:.0} ns/point (x{:.2}); residues {acc}",
                euler_ns / jac2_ns,
                euler_ns / jac4_ns
            );
        }
    }
}
