//! Eight-lane AVX-512 IFMA Bandersnatch `Fq` arithmetic (radix 2^52, Montgomery `R = 2^260`),
//! SOS `mont_mul`/`mont_sqr`, twisted-Edwards point ops, and inversion-free batch point decode.
#![allow(clippy::needless_range_loop)]
use crate::{
    glv::{ENDO_B, ENDO_C1, ENDO_K},
    lanes::{ChunkDecode, LaneDecoder, CHUNK, TASK_CHUNKS},
    Fq,
};
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::{BandersnatchConfig, EdwardsAffine, EdwardsProjective};
use ark_ff::{BigInt, BigInteger, FftField, Field, One, PrimeField};
use core::arch::x86_64::*;
use std::sync::OnceLock;
const MASK52: u64 = (1u64 << 52) - 1;
pub(crate) type L5 = [__m512i; 5];
const GROUPS: usize = CHUNK / 8;
/// Projective extended point, eight lanes.
#[derive(Clone, Copy)]
pub(crate) struct PtL {
    pub(crate) x: L5,
    pub(crate) y: L5,
    pub(crate) t: L5,
    pub(crate) z: L5,
}
impl PtL {
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(crate) fn id(c: &Ctx) -> Self {
        let z = [_mm512_setzero_si512(); 5];
        Self {
            x: z,
            y: c.one,
            t: z,
            z: c.one,
        }
    }
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(crate) fn sel(m: __mmask8, a: &Self, b: &Self) -> Self {
        let (x, y) = (sel(m, &a.x, &b.x), sel(m, &a.y, &b.y));
        Self {
            x,
            y,
            t: sel(m, &a.t, &b.t),
            z: sel(m, &a.z, &b.z),
        }
    }
    #[inline]
    #[target_feature(enable = "avx512f")]
    pub(crate) fn neg(c: &Ctx, p: &Self) -> Self {
        let z = [_mm512_setzero_si512(); 5];
        Self {
            x: sub(c, &z, &p.x),
            y: p.y,
            t: sub(c, &z, &p.t),
            z: p.z,
        }
    }
}
pub(crate) fn available() -> bool {
    std::is_x86_feature_detected!("avx512f")
        && std::is_x86_feature_detected!("avx512ifma")
        && std::is_x86_feature_detected!("avx2")
}
pub(crate) fn decoder() -> Option<LaneDecoder> {
    fn checked(xs: &[[[u64; 4]; CHUNK]]) -> Vec<ChunkDecode> {
        // SAFETY: `decoder` only returns this when `available()` is true.
        unsafe { decode_chunks(xs) }
    }
    available().then_some(checked as LaneDecoder)
}
pub(crate) fn context() -> &'static Ctx {
    static CTX: OnceLock<Ctx> = OnceLock::new();
    CTX.get_or_init(|| {
        assert!(available(), "AVX-512 IFMA required");
        // SAFETY: `available()` verified above.
        unsafe { build_ctx() }
    })
}
pub(crate) struct Ctx {
    pub(crate) p: L5,
    pub(crate) two_p: L5,
    pub(crate) three_p: L5,
    pub(crate) n0: __m512i,
    pub(crate) mask: __m512i,
    pub(crate) one: L5,
    neg_one: L5,
    pub(crate) r2: L5,
    pub(crate) k264: L5,
    pub(crate) k256: L5,
    pub(crate) d: L5,
    pub(crate) endo_b: L5,
    pub(crate) endo_c1: L5,
    pub(crate) endo_k: L5,
    pub(crate) sw_bm: L5,
    pub(crate) sw_shift: L5,
    pub(crate) sw_a: L5,
    half_p: L5,
    dlog_mult: __m512i,
    dlog_keys: [u64; 2048],
    dlog_vals: [u64; 2048],
    neg_pow: Vec<u64>,
}
pub(crate) fn mont_n0(m0: u64) -> u64 {
    let mut inv = m0;
    for _ in 0..7 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
    }
    0u64.wrapping_sub(inv) & MASK52
}
fn add_limbs52(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    let (mut out, mut carry) = ([0u64; 5], 0u64);
    for i in 0..5 {
        let s = a[i] + b[i] + carry;
        (out[i], carry) = (s & MASK52, s >> 52);
    }
    debug_assert_eq!(carry, 0);
    out
}
#[inline]
pub(crate) fn sw_constants() -> (Fq, Fq, Fq) {
    let (ca, cd) = (BandersnatchConfig::COEFF_A, BandersnatchConfig::COEFF_D);
    let inv_ad = (ca - cd).inverse().unwrap();
    let (a_m, b_m) = (Fq::from(2u64) * (ca + cd) * inv_ad, Fq::from(4u64) * inv_ad);
    let inv_bm = b_m.inverse().unwrap();
    (b_m, inv_bm, a_m * (Fq::from(3u64) * b_m).inverse().unwrap())
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn build_ctx() -> Ctx {
    let p_l = to_limbs52(&Fq::MODULUS);
    let two_p_l = add_limbs52(&p_l, &p_l);
    let two = Fq::from(2u64);
    let one_l = to_limbs52(&two.pow([260u64]).into_bigint());
    let pow2 = |e: u64| bcast(&to_limbs52(&two.pow([e]).into_bigint()));
    let bfq = |x: &Fq| bcast(&bcast_limbs(x));
    let (b_m, inv_bm, sw_shift) = sw_constants();
    let a_m = sw_shift * Fq::from(3u64) * b_m;
    let sw_a = (Fq::from(3u64) - a_m * a_m) * (Fq::from(3u64).inverse().unwrap() * inv_bm * inv_bm);
    let mut c = Ctx {
        p: bcast(&p_l),
        two_p: bcast(&two_p_l),
        three_p: bcast(&add_limbs52(&two_p_l, &p_l)),
        n0: _mm512_set1_epi64(mont_n0(p_l[0]) as i64),
        mask: _mm512_set1_epi64(MASK52 as i64),
        one: bcast(&one_l),
        neg_one: bcast(&to_limbs52(&(-two.pow([260u64])).into_bigint())),
        r2: pow2(520),
        k264: pow2(264),
        k256: pow2(256),
        d: bfq(&BandersnatchConfig::COEFF_D),
        endo_b: bfq(&ENDO_B),
        endo_c1: bfq(&ENDO_C1),
        endo_k: bfq(&ENDO_K),
        sw_bm: bfq(&b_m),
        sw_shift: bfq(&sw_shift),
        sw_a: bfq(&sw_a),
        half_p: bcast(&to_limbs52(&Fq::MODULUS_MINUS_ONE_DIV_TWO)),
        dlog_mult: _mm512_setzero_si512(),
        dlog_keys: [u64::MAX; 2048],
        dlog_vals: [0; 2048],
        neg_pow: vec![0u64; 6 * 256 * 5],
    };
    assert_eq!(Fq::TWO_ADICITY, 32);
    let g = Fq::TWO_ADIC_ROOT_OF_UNITY;
    let (g24, mut e) = (g.pow([1u64 << 24]), Fq::one());
    let keyed: Vec<(u64, u64)> = (0..256u64)
        .map(|j| {
            let mut w = [0u64; 8];
            store_words(&mut w, canon(&c, &bcast(&bcast_limbs(&e)))[0]);
            e *= g24;
            (w[0], j)
        })
        .collect();
    let mut mult = 0x757c2f2f239b7u64;
    loop {
        c.dlog_keys.fill(u64::MAX);
        if keyed.iter().all(|&(k, v)| {
            let s = ((k.wrapping_mul(mult) & MASK52) >> 41) as usize;
            let ok = c.dlog_keys[s] == u64::MAX;
            if ok {
                (c.dlog_keys[s], c.dlog_vals[s]) = (k, v);
            }
            ok
        }) {
            break;
        }
        mult = mult.wrapping_add(0x9e3779b97f4a7) & MASK52 | 1;
    }
    c.dlog_mult = _mm512_set1_epi64(mult as i64);
    let g_inv = g.inverse().expect("root of unity is nonzero");
    for (row, shift) in [8u32, 16, 0, 7, 15, 23].into_iter().enumerate() {
        let (base, mut e) = (g_inv.pow([1u64 << shift]), Fq::one());
        for j in 0..256 {
            c.neg_pow[(row * 256 + j) * 5..(row * 256 + j + 1) * 5]
                .copy_from_slice(&bcast_limbs(&e));
            e *= base;
        }
    }
    c
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_reduce(mask: __m512i, p: &L5, n0: __m512i, mut s: [__m512i; 10]) -> L5 {
    let zero = _mm512_setzero_si512();
    for i in 0..5 {
        let m = _mm512_madd52lo_epu64(zero, s[i], n0);
        for j in 0..5 {
            s[i + j] = _mm512_madd52lo_epu64(s[i + j], m, p[j]);
            s[i + j + 1] = _mm512_madd52hi_epu64(s[i + j + 1], m, p[j]);
        }
        s[i + 1] = _mm512_add_epi64(s[i + 1], _mm512_srli_epi64(s[i], 52));
    }
    let (mut r, mut carry) = ([zero; 5], zero);
    for j in 0..5 {
        let v = _mm512_add_epi64(s[5 + j], carry);
        (r[j], carry) = (_mm512_and_si512(v, mask), _mm512_srli_epi64(v, 52));
    }
    r
}
/// 8-lane CIOS Montgomery multiplication (6-accumulator layout minimizes Zen 5 `zmm` spills).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul_mod(mask: __m512i, p: &L5, n0: __m512i, a: &L5, b: &L5) -> L5 {
    let zero = _mm512_setzero_si512();
    let mut t = [zero; 6];
    for i in 0..5 {
        let bi = b[i];
        for j in 0..5 {
            t[j] = _mm512_madd52lo_epu64(t[j], a[j], bi);
            t[j + 1] = _mm512_madd52hi_epu64(t[j + 1], a[j], bi);
        }
        let m = _mm512_madd52lo_epu64(zero, t[0], n0);
        let c0 = _mm512_srli_epi64(_mm512_madd52lo_epu64(t[0], m, p[0]), 52);
        let mut prev = _mm512_add_epi64(_mm512_madd52hi_epu64(t[1], m, p[0]), c0);
        for j in 1..5 {
            t[j - 1] = _mm512_madd52lo_epu64(prev, m, p[j]);
            prev = _mm512_madd52hi_epu64(t[j + 1], m, p[j]);
        }
        (t[4], t[5]) = (prev, zero);
    }
    let (mut r, mut carry) = ([zero; 5], zero);
    for j in 0..5 {
        let v = _mm512_add_epi64(t[j], carry);
        (r[j], carry) = (_mm512_and_si512(v, mask), _mm512_srli_epi64(v, 52));
    }
    r
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul(c: &Ctx, a: &L5, b: &L5) -> L5 {
    mont_mul_mod(c.mask, &c.p, c.n0, a, b)
}
/// 8-lane SOS Montgomery squaring (85 `vpmadd52` vs 105 in `mont_mul`).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_sqr(c: &Ctx, a: &L5) -> L5 {
    let mut s = [_mm512_setzero_si512(); 10];
    for i in 0..5 {
        for j in (i + 1)..5 {
            s[i + j] = _mm512_madd52lo_epu64(s[i + j], a[i], a[j]);
            s[i + j + 1] = _mm512_madd52hi_epu64(s[i + j + 1], a[i], a[j]);
        }
    }
    for k in 1..9 {
        s[k] = _mm512_add_epi64(s[k], s[k]);
    }
    for i in 0..5 {
        s[2 * i] = _mm512_madd52lo_epu64(s[2 * i], a[i], a[i]);
        s[2 * i + 1] = _mm512_madd52hi_epu64(s[2 * i + 1], a[i], a[i]);
    }
    mont_reduce(c.mask, &c.p, c.n0, s)
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn sub_borrow(mask: __m512i, a: &L5, b: &L5) -> (L5, __m512i) {
    let zero = _mm512_setzero_si512();
    let (mut d, mut borrow) = ([zero; 5], zero);
    for j in 0..5 {
        let v = _mm512_sub_epi64(_mm512_sub_epi64(a[j], b[j]), borrow);
        (borrow, d[j]) = (_mm512_srli_epi64(v, 63), _mm512_and_si512(v, mask));
    }
    (d, borrow)
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn canon_mod(mask: __m512i, m: &L5, a: &L5) -> L5 {
    let (d, borrow) = sub_borrow(mask, a, m);
    let ge = _mm512_cmpeq_epi64_mask(borrow, _mm512_setzero_si512());
    sel(ge, a, &d)
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn canon(c: &Ctx, a: &L5) -> L5 {
    canon_mod(c.mask, &c.p, a)
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn sel(m: __mmask8, a: &L5, b: &L5) -> L5 {
    core::array::from_fn(|j| _mm512_mask_blend_epi64(m, a[j], b[j]))
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn add(c: &Ctx, a: &L5, b: &L5) -> L5 {
    let (mut r, mut carry) = ([_mm512_setzero_si512(); 5], _mm512_setzero_si512());
    for j in 0..5 {
        let v = _mm512_add_epi64(_mm512_add_epi64(a[j], b[j]), carry);
        (r[j], carry) = (_mm512_and_si512(v, c.mask), _mm512_srli_epi64(v, 52));
    }
    r
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn add_red(c: &Ctx, a: &L5, b: &L5) -> L5 {
    canon_mod(c.mask, &c.two_p, &add(c, a, b))
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn sub(c: &Ctx, a: &L5, b: &L5) -> L5 {
    let (mut r, mut carry) = ([_mm512_setzero_si512(); 5], _mm512_setzero_si512());
    for j in 0..5 {
        let v = _mm512_add_epi64(
            _mm512_sub_epi64(_mm512_add_epi64(a[j], c.two_p[j]), b[j]),
            carry,
        );
        (r[j], carry) = (_mm512_and_si512(v, c.mask), _mm512_srai_epi64(v, 52));
    }
    r
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn sub_red(c: &Ctx, a: &L5, b: &L5) -> L5 {
    let (d, borrow) = sub_borrow(c.mask, a, b);
    let neg = _mm512_cmpneq_epi64_mask(borrow, _mm512_setzero_si512());
    sel(neg, &d, &add(c, &d, &c.two_p))
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn is_zero(a: &L5) -> __mmask8 {
    eq_canon(a, &[_mm512_setzero_si512(); 5])
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn eq_canon(a: &L5, b: &L5) -> __mmask8 {
    (0..5).fold(0xffu8, |m, j| m & _mm512_cmpeq_epi64_mask(a[j], b[j]))
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn is_positive(c: &Ctx, a: &L5) -> __mmask8 {
    let (mut gt, mut decided): (__mmask8, __mmask8) = (0, 0);
    for j in (0..5).rev() {
        let (g, l) = (
            _mm512_cmpgt_epu64_mask(a[j], c.half_p[j]),
            _mm512_cmplt_epu64_mask(a[j], c.half_p[j]),
        );
        gt |= g & !decided;
        decided |= g | l;
    }
    gt
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn neg_canon(c: &Ctx, a: &L5) -> L5 {
    let (r, _) = sub_borrow(c.mask, &c.p, a);
    sel(is_zero(a), &r, &[_mm512_setzero_si512(); 5])
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn to_plain(c: &Ctx, a: &L5) -> L5 {
    let z = _mm512_setzero_si512();
    let s = [a[0], a[1], a[2], a[3], a[4], z, z, z, z, z];
    canon(c, &mont_reduce(c.mask, &c.p, c.n0, s))
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn sub_ab(c: &Ctx, ee: &L5, a: &L5, b: &L5) -> L5 {
    let (mut e, mut borrow) = ([_mm512_setzero_si512(); 5], _mm512_setzero_si512());
    for j in 0..5 {
        let v = _mm512_add_epi64(
            _mm512_sub_epi64(
                _mm512_add_epi64(ee[j], c.three_p[j]),
                _mm512_add_epi64(a[j], b[j]),
            ),
            borrow,
        );
        (e[j], borrow) = (_mm512_and_si512(v, c.mask), _mm512_srai_epi64::<52>(v));
    }
    e
}
macro_rules! ed_finish {
    ($c:expr, $a:expr, $b:expr, $cc:expr, $dd:expr, $ee:expr) => {{
        let (c, a, b, cc, dd, ee) = ($c, &$a, &$b, &$cc, &$dd, &$ee);
        let e = sub_ab(c, ee, a, b);
        let (mut h, mut carry) = ([_mm512_setzero_si512(); 5], _mm512_setzero_si512());
        for j in 0..5 {
            let vh = _mm512_add_epi64(
                _mm512_add_epi64(_mm512_slli_epi64::<2>(a[j]), _mm512_add_epi64(a[j], b[j])),
                carry,
            );
            (h[j], carry) = (_mm512_and_si512(vh, c.mask), _mm512_srli_epi64::<52>(vh));
        }
        let (f, g) = (sub(c, dd, cc), add(c, dd, cc));
        PtL {
            x: mont_mul(c, &e, &f),
            y: mont_mul(c, &g, &h),
            t: mont_mul(c, &e, &h),
            z: mont_mul(c, &f, &g),
        }
    }};
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn madd_8m(c: &Ctx, p: &PtL, x: &L5, y: &L5, xy: &L5, dt: &L5) -> PtL {
    ed_finish!(
        c,
        mont_mul(c, &p.x, x),
        mont_mul(c, &p.y, y),
        mont_mul(c, &p.t, dt),
        p.z,
        mont_mul(c, &add(c, &p.x, &p.y), xy)
    )
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn padd_9m(c: &Ctx, p: &PtL, q: &PtL, q_dt: &L5) -> PtL {
    ed_finish!(
        c,
        mont_mul(c, &p.x, &q.x),
        mont_mul(c, &p.y, &q.y),
        mont_mul(c, &p.t, q_dt),
        mont_mul(c, &p.z, &q.z),
        mont_mul(c, &add(c, &p.x, &p.y), &add(c, &q.x, &q.y))
    )
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn padd_10m(c: &Ctx, p: &PtL, q: &PtL) -> PtL {
    padd_9m(c, p, q, &mont_mul(c, &q.t, &c.d))
}
/// 8-lane twisted-Edwards doubling for `a = -5`: 4S + 3M (`NEED_T = false`) or 4S + 4M (`true`).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn pdbl<const NEED_T: bool>(c: &Ctx, p: &PtL) -> PtL {
    let (a, b, z2) = (mont_sqr(c, &p.x), mont_sqr(c, &p.y), mont_sqr(c, &p.z));
    let (ee, cc) = (mont_sqr(c, &add(c, &p.x, &p.y)), add(c, &z2, &z2));
    let a2 = add_red(c, &a, &a);
    let a5 = add_red(c, &add_red(c, &a2, &a2), &a);
    let (e, g, fp, hp) = (
        sub_ab(c, &ee, &a, &b),
        sub(c, &b, &a5),
        sub(c, &add(c, &cc, &a5), &b),
        add(c, &a5, &b),
    );
    let (z, t) = ([_mm512_setzero_si512(); 5], NEED_T);
    PtL {
        x: mont_mul(c, &e, &fp),
        y: mont_mul(c, &g, &hp),
        t: if t { mont_mul(c, &e, &hp) } else { z },
        z: mont_mul(c, &fp, &g),
    }
}
/// 8-lane projective Bandersnatch GLV endomorphism `psi(P)` (2S + 8M, inversion-free).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn psi_proj(c: &Ctx, p: &PtL) -> PtL {
    let (y2, z2) = (mont_sqr(c, &p.y), mont_sqr(c, &p.z));
    let (by2, c1z2) = (mont_mul(c, &y2, &c.endo_b), mont_mul(c, &z2, &c.endo_c1));
    let nx = mont_mul(c, &mont_mul(c, &p.x, &c.endo_k), &sub(c, &c1z2, &by2));
    let dx = mont_mul(c, &p.y, &z2);
    let ny = sub(c, &c1z2, &y2);
    let dy = add(c, &z2, &by2);
    PtL {
        x: mont_mul(c, &nx, &dy),
        y: mont_mul(c, &ny, &dx),
        t: mont_mul(c, &nx, &ny),
        z: mont_mul(c, &dx, &dy),
    }
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn transpose8(r: &[__m512i; 8]) -> [__m512i; 8] {
    let t: [__m512i; 8] = core::array::from_fn(|i| {
        if i & 1 == 0 {
            _mm512_unpacklo_epi64(r[i], r[i + 1])
        } else {
            _mm512_unpackhi_epi64(r[i - 1], r[i])
        }
    });
    let sh = |lo: bool, a, b| {
        if lo {
            _mm512_shuffle_i64x2::<0x88>(a, b)
        } else {
            _mm512_shuffle_i64x2::<0xdd>(a, b)
        }
    };
    let u: [__m512i; 8] = core::array::from_fn(|i| {
        let base = (i & 4) | ((i >> 1) & 1);
        sh(i & 1 == 0, t[base], t[base + 2])
    });
    core::array::from_fn(|i| {
        let k = ((i & 1) << 1) | ((i >> 1) & 1);
        sh(i < 4, u[k], u[k + 4])
    })
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn transpose4(r: &[__m256i; 8]) -> [__m512i; 4] {
    let pair = |a, b| _mm512_inserti64x4::<1>(_mm512_castsi256_si512(r[a]), r[b]);
    let (z0, z1, z2, z3) = (pair(0, 2), pair(1, 3), pair(4, 6), pair(5, 7));
    let (t0, t1, t2, t3) = (
        _mm512_unpacklo_epi64(z0, z1),
        _mm512_unpackhi_epi64(z0, z1),
        _mm512_unpacklo_epi64(z2, z3),
        _mm512_unpackhi_epi64(z2, z3),
    );
    [
        _mm512_shuffle_i64x2::<0x88>(t0, t2),
        _mm512_shuffle_i64x2::<0x88>(t1, t3),
        _mm512_shuffle_i64x2::<0xdd>(t0, t2),
        _mm512_shuffle_i64x2::<0xdd>(t1, t3),
    ]
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn load_words(a: &[u64; 8]) -> __m512i {
    // SAFETY: `a` is 64 bytes valid for reads.
    unsafe { _mm512_loadu_si512(a.as_ptr() as *const _) }
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn store_words(a: &mut [u64; 8], v: __m512i) {
    // SAFETY: `a` is 64 bytes valid for writes.
    unsafe { _mm512_storeu_si512(a.as_mut_ptr() as *mut _, v) }
}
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
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn words_to_limbs(c: &Ctx, w: &[__m512i; 4]) -> L5 {
    macro_rules! join {
        ($a:expr, $b:expr, $r:literal, $l:literal) => {
            _mm512_and_si512(
                _mm512_or_si512(_mm512_srli_epi64::<$r>($a), _mm512_slli_epi64::<$l>($b)),
                c.mask,
            )
        };
    }
    [
        _mm512_and_si512(w[0], c.mask),
        join!(w[0], w[1], 52, 12),
        join!(w[1], w[2], 40, 24),
        join!(w[2], w[3], 28, 36),
        _mm512_srli_epi64::<16>(w[3]),
    ]
}
pub(crate) fn to_limbs52(b: &BigInt<4>) -> [u64; 5] {
    let w = b.0;
    core::array::from_fn(|i| {
        let (wi, off) = ((52 * i) / 64, (52 * i) % 64);
        let mut v = w[wi] >> off;
        if off > 12 && wi + 1 < 4 {
            v |= w[wi + 1] << (64 - off);
        }
        v & MASK52
    })
}
pub(crate) fn bcast_limbs(x: &Fq) -> [u64; 5] {
    to_limbs52(&(*x * Fq::from(16u64)).0)
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn bcast(l: &[u64; 5]) -> L5 {
    core::array::from_fn(|i| _mm512_set1_epi64(l[i] as i64))
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn to_words(v: &L5) -> [[u64; 8]; 5] {
    let mut w = [[0u64; 8]; 5];
    for i in 0..5 {
        store_words(&mut w[i], v[i]);
    }
    w
}
/// Loads 8 projective points (raw ark Montgomery limbs) from `ptrs[0..8]`.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) unsafe fn load_proj_ptrs(
    c: &Ctx,
    ptrs: [*const EdwardsProjective; 8],
) -> (L5, L5, L5, L5) {
    let (mut lo, mut hi) = ([_mm512_setzero_si512(); 8], [_mm512_setzero_si512(); 8]);
    for i in 0..8 {
        let p = ptrs[i] as *const u8;
        // SAFETY: caller vouches each `ptrs[i]` points to a 128-byte `EdwardsProjective`.
        unsafe {
            (lo[i], hi[i]) = (
                _mm512_loadu_si512(p as *const _),
                _mm512_loadu_si512(p.add(64) as *const _),
            );
        }
    }
    let (a, b) = (transpose8(&lo), transpose8(&hi));
    let coord = |o: usize| {
        let w = o / 8;
        let get = |k| if k < 8 { a[k] } else { b[k - 8] };
        words_to_limbs(c, &[get(w), get(w + 1), get(w + 2), get(w + 3)])
    };
    (
        coord(core::mem::offset_of!(EdwardsProjective, x)),
        coord(core::mem::offset_of!(EdwardsProjective, y)),
        coord(core::mem::offset_of!(EdwardsProjective, t)),
        coord(core::mem::offset_of!(EdwardsProjective, z)),
    )
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn store_limbs4(v: &L5) -> [[u64; 8]; 4] {
    let w = limbs_to_words(v);
    let mut out = [[0u64; 8]; 4];
    for j in 0..4 {
        store_words(&mut out[j], w[j]);
    }
    out
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn store_fq8_scaled(c: &Ctx, v: &L5, k: &L5) -> [Fq; 8] {
    let [w0, w1, w2, w3] = store_limbs4(&canon(c, &mont_mul(c, v, k)));
    core::array::from_fn(|l| Fq::new_unchecked(BigInt([w0[l], w1[l], w2[l], w3[l]])))
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn unlane_pt(c: &Ctx, p: &PtL) -> [EdwardsProjective; 8] {
    let (xs, ys, ts, zs) = (
        store_fq8_scaled(c, &p.x, &c.k256),
        store_fq8_scaled(c, &p.y, &c.k256),
        store_fq8_scaled(c, &p.t, &c.k256),
        store_fq8_scaled(c, &p.z, &c.k256),
    );
    core::array::from_fn(|l| EdwardsProjective::new_unchecked(xs[l], ys[l], ts[l], zs[l]))
}
const JACOBI_K: u32 = 51;
const JACOBI_BATCHES: usize = 22;
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn jacobi_multi<const G: usize>(
    c: &Ctx,
    x: &[L5; G],
    batches: usize,
) -> ([__mmask8; G], [__mmask8; G]) {
    let (zero, one, ones) = (
        _mm512_setzero_si512(),
        _mm512_set1_epi64(1),
        _mm512_set1_epi64(-1),
    );
    let (mut f, mut g, mut decided, mut residue) = ([c.p; G], [c.one; G], [0u8; G], [0u8; G]);
    for i in 0..G {
        g[i] = canon(c, &x[i]);
        let unit = eq_canon(&g[i], &c.one) | eq_canon(&g[i], &c.neg_one);
        (residue[i], decided[i]) = (unit, is_zero(&g[i]) | unit);
    }
    let (mut eta, mut jac, mut small) = ([ones; G], [zero; G], false);
    macro_rules! jac_step {
        ($f0:expr, $g0:expr, $eta:expr, $jac:expr $(, $u:expr, $v:expr, $q:expr, $r:expr)?) => {{
            let odd = _mm512_test_epi64_mask($g0, one);
            let swap = odd & _mm512_cmplt_epi64_mask($eta, zero);
            let fg = _mm512_srli_epi64(_mm512_and_si512($f0, $g0), 1);
            $jac = _mm512_mask_xor_epi64($jac, swap, $jac, fg);
            $g0 = _mm512_mask_add_epi64($g0, odd, $g0, $f0);
            $($q = _mm512_mask_add_epi64($q, odd, $q, $u);
              $r = _mm512_mask_add_epi64($r, odd, $r, $v);)?
            $f0 = _mm512_mask_sub_epi64($f0, swap, $g0, $f0);
            $($u = _mm512_mask_sub_epi64($u, swap, $q, $u);
              $v = _mm512_mask_sub_epi64($v, swap, $r, $v);)?
            $eta = _mm512_mask_xor_epi64(_mm512_sub_epi64($eta, one), swap, $eta, ones);
            $jac = _mm512_xor_si512(
                $jac,
                _mm512_xor_si512(_mm512_srli_epi64($f0, 1), _mm512_srli_epi64($f0, 2)),
            );
            $g0 = _mm512_srli_epi64($g0, 1);
            $(($u, $v) = (_mm512_slli_epi64($u, 1), _mm512_slli_epi64($v, 1));)?
        }};
    }
    for _ in 0..batches {
        let mut f0: [__m512i; G] =
            core::array::from_fn(|i| _mm512_or_si512(f[i][0], _mm512_slli_epi64::<52>(f[i][1])));
        let mut g0: [__m512i; G] =
            core::array::from_fn(|i| _mm512_or_si512(g[i][0], _mm512_slli_epi64::<52>(g[i][1])));
        let (mut u, mut v, mut q, mut r) = ([one; G], [zero; G], [zero; G], [one; G]);
        if small {
            for _ in 0..JACOBI_K {
                for i in 0..G {
                    jac_step!(f0[i], g0[i], eta[i], jac[i]);
                }
            }
        } else {
            for _ in 0..JACOBI_K {
                for i in 0..G {
                    jac_step!(f0[i], g0[i], eta[i], jac[i], u[i], v[i], q[i], r[i]);
                }
            }
        }
        let mut all: __mmask8 = 0xff;
        let mut next_small = true;
        for i in 0..G {
            let mut nlimbs = if small { 1 } else { 5usize };
            while nlimbs > 1
                && _mm512_test_epi64_mask(_mm512_or_si512(f[i][nlimbs - 1], g[i][nlimbs - 1]), ones)
                    == 0
            {
                nlimbs -= 1;
            }
            if nlimbs == 1 {
                (f[i][0], g[i][0]) = (f0[i], g0[i]);
            } else {
                (f[i], g[i]) = (
                    combine_shift(c, &f[i], &g[i], u[i], v[i], nlimbs),
                    combine_shift(c, &f[i], &g[i], q[i], r[i], nlimbs),
                );
                let hi = (1..nlimbs).fold(zero, |a, j| {
                    _mm512_or_si512(a, _mm512_or_si512(f[i][j], g[i][j]))
                });
                next_small &= _mm512_test_epi64_mask(hi, ones) == 0;
            }
            let is_one = (1..5).fold(_mm512_cmpeq_epi64_mask(f[i][0], one), |m, j| {
                m & _mm512_cmpeq_epi64_mask(f[i][j], zero)
            });
            let newly = is_one & !decided[i];
            residue[i] |= newly & _mm512_testn_epi64_mask(jac[i], one);
            decided[i] |= newly;
            all &= decided[i];
        }
        small = next_small;
        if all == 0xff {
            break;
        }
    }
    (residue, decided)
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn combine_shift(c: &Ctx, f: &L5, g: &L5, a: __m512i, b: __m512i, nlimbs: usize) -> L5 {
    let zero = _mm512_setzero_si512();
    let (mut t, mut hi_prev, mut carry) = ([zero; 6], zero, zero);
    for j in 0..nlimbs {
        let lo = _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(zero, a, f[j]), b, g[j]);
        let hi = _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(zero, a, f[j]), b, g[j]);
        (t[j], hi_prev) = (_mm512_add_epi64(lo, hi_prev), hi);
    }
    t[nlimbs] = hi_prev;
    for j in 0..=nlimbs {
        let s = _mm512_add_epi64(t[j], carry);
        (t[j], carry) = (_mm512_and_si512(s, c.mask), _mm512_srli_epi64(s, 52));
    }
    let mut out = [zero; 5];
    for j in 0..nlimbs {
        out[j] = _mm512_and_si512(
            _mm512_or_si512(
                _mm512_srli_epi64(t[j], JACOBI_K),
                _mm512_slli_epi64(t[j + 1], 52 - JACOBI_K),
            ),
            c.mask,
        );
    }
    out
}
/// Optimal BLS12-381 `v^((t - 1) / 2)` (`219 S + 30 M`).
#[target_feature(enable = "avx512f,avx512ifma")]
fn pow_e_sqrt<const G: usize>(c: &Ctx, v: &[L5; G]) -> [L5; G] {
    let sq = |mut x: [L5; G], n: usize| {
        for _ in 0..n {
            (0..G).for_each(|g| x[g] = mont_sqr(c, &x[g]));
        }
        x
    };
    let ml = |a: &[L5; G], b: &[L5; G]| core::array::from_fn(|g| mont_mul(c, &a[g], &b[g]));
    let pow_k = |x: &[L5; G]| {
        let x13 = ml(&sq(ml(&sq(*x, 1), x), 2), x);
        ml(&sq(ml(&sq(x13, 3), x), 9), x)
    };
    let v3 = ml(&sq(*v, 1), v);
    let v6 = sq(v3, 1);
    let (v7, v12) = (ml(&v6, v), sq(v6, 1));
    let (v13, v15) = (ml(&v12, v), ml(&v12, &v3));
    let b0 = sq(ml(&sq(ml(&sq(v13, 3), v), 9), v), 32);
    let h = ml(&sq(pow_k(&b0), 31), &b0);
    let mut p = ml(&sq(h, 4), &v7);
    for _ in 0..7 {
        p = ml(&sq(p, 4), &v15);
    }
    let p1 = ml(&sq(pow_k(&p), 32), &p);
    let p2 = ml(&sq(pow_k(&p1), 32), &p1);
    ml(&p2, &h)
}
/// Exact Pornin binary-GCD modular inverse on `Fq` (~1.27 us on Zen 5, zero lookup tables).
pub(crate) fn fq_inv_pornin(x: Fq) -> Fq {
    const P: [u64; 4] = Fq::MODULUS.0;
    const NEG_P0_INV: u64 = 0xffff_fffe_ffff_ffff;
    const R2_MOD_P: [u64; 4] = [
        0xc999_e990_f3f2_9c6d,
        0x2b6c_edcb_8792_5c23,
        0x05d3_1496_7254_398f,
        0x0748_d9d9_9f59_ff11,
    ];
    let mut a = x.0 .0;
    if a == [0; 4] {
        return Fq::from(0u64);
    }
    let (mut b, mut u, mut v) = (P, R2_MOD_P, [0u64; 4]);
    let bitlen = |x: &[u64; 4]| -> u32 {
        (0..4)
            .rev()
            .find(|&i| x[i] != 0)
            .map_or(0, |i| (i as u32 + 1) * 64 - x[i].leading_zeros())
    };
    #[inline(always)]
    fn inner(mut xa: u64, mut xb: u64) -> (i64, i64, i64, i64, u32) {
        let (mut f0, mut g0, mut f1, mut g1, mut k) = (1i64, 0i64, 0i64, 1i64, 0u32);
        while k < 31 && xa != 0 {
            let tz = xa.trailing_zeros().min(31 - k);
            if tz != 0 {
                (xa, f1, g1, k) = (xa >> tz, f1 << tz, g1 << tz, k + tz);
                if k == 31 {
                    break;
                }
            }
            if xa < xb {
                ((xa, xb), (f0, f1), (g0, g1)) = ((xb, xa), (f1, f0), (g1, g0));
            }
            (xa, f0, g0, f1, g1, k) = ((xa - xb) >> 1, f0 - f1, g0 - g1, f1 << 1, g1 << 1, k + 1);
        }
        (f0, g0, f1, g1, k)
    }
    #[inline(always)]
    fn lin4(a: &[u64; 4], b: &[u64; 4], f: i64, g: i64) -> ([u64; 4], i128) {
        let (mut c, mut t) = (0i128, [0u64; 4]);
        for i in 0..4 {
            let val = c + (f as i128) * (a[i] as i128) + (g as i128) * (b[i] as i128);
            (t[i], c) = (val as u64, val >> 64);
        }
        (t, c)
    }
    #[inline(always)]
    fn lshr(a: &[u64; 4], b: &[u64; 4], f: i64, g: i64, sh: u32) -> ([u64; 4], bool) {
        let (t4, c) = lin4(a, b, f, g);
        let mut t = [t4[0], t4[1], t4[2], t4[3], c as u64];
        if c < 0 {
            let mut br = 0u128;
            for w in &mut t {
                let val = 0u128.wrapping_sub(*w as u128).wrapping_sub(br);
                (*w, br) = (val as u64, (val >> 127) & 1);
            }
        }
        (
            core::array::from_fn(|i| (t[i] >> sh) | (t[i + 1] << (64 - sh))),
            c < 0,
        )
    }
    #[inline(always)]
    fn lmod(u: &[u64; 4], v: &[u64; 4], f: i64, g: i64, sh: u32) -> [u64; 4] {
        let (t, c) = lin4(u, v, f, g);
        let m = (t[0].wrapping_mul(NEG_P0_INV) & ((1u64 << sh) - 1)) as i128;
        let (mut c2, mut s) = (0i128, [0u64; 4]);
        for i in 0..4 {
            let val = (t[i] as i128) + m * (P[i] as i128) + c2;
            (s[i], c2) = (val as u64, val >> 64);
        }
        let (hi, rsh) = (c + c2, 64 - sh);
        let mut rb = BigInt(core::array::from_fn(|i| {
            let nxt = if i < 3 { s[i + 1] } else { hi as u64 };
            (s[i] >> sh) | (nxt << rsh)
        }));
        let top = hi >> sh;
        if top < 0 {
            rb.add_with_carry(&Fq::MODULUS);
        } else if top > 0 || rb >= Fq::MODULUS {
            rb.sub_with_borrow(&Fq::MODULUS);
        }
        rb.0
    }
    loop {
        let m = bitlen(&a).max(bitlen(&b));
        if m <= 64 {
            let (mut xa, mut xb) = (a[0], b[0]);
            while xa != 0 {
                let (f0, g0, f1, g1, k) = inner(xa, xb);
                let na = ((f0 as i128 * xa as i128 + g0 as i128 * xb as i128) >> k) as u64;
                let nb = ((f1 as i128 * xa as i128 + g1 as i128 * xb as i128) >> k) as u64;
                (xa, xb, u, v) = (na, nb, lmod(&u, &v, f0, g0, k), lmod(&u, &v, f1, g1, k));
            }
            return Fq::new_unchecked(BigInt(v));
        }
        let (wi, bi) = (((m - 32) >> 6) as usize, (m - 32) & 63);
        let top = |x: &[u64; 4]| {
            let hi = if bi == 0 || wi == 3 {
                x[wi] >> bi
            } else {
                (x[wi] >> bi) | (x[wi + 1] << (64 - bi))
            };
            ((hi & 0xffff_ffff) << 32) | (x[0] & 0xffff_ffff)
        };
        let (mut f0, mut g0, mut f1, mut g1, k) = inner(top(&a), top(&b));
        let ((na, neg_a), (nb, neg_b)) = (lshr(&a, &b, f0, g0, k), lshr(&a, &b, f1, g1, k));
        if neg_a {
            (f0, g0) = (-f0, -g0);
        }
        if neg_b {
            (f1, g1) = (-f1, -g1);
        }
        (a, b, u, v) = (na, nb, lmod(&u, &v, f0, g0, k), lmod(&u, &v, f1, g1, k));
    }
}
/// Inverts 32 field elements (`4 * 8` lanes in IFMA `R = 2^260`) via one scalar `fq_inv_pornin`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_inverse_4(c: &Ctx, d: &mut [L5; 4]) {
    let mut p = [d[0]; 4];
    (1..4).for_each(|i| p[i] = mont_mul(c, &p[i - 1], &d[i]));
    let raw = store_limbs4(&canon(c, &p[3]));
    let (mut f, mut zmask) = ([Fq::one(); 8], 0u8);
    for l in 0..8 {
        let w = [raw[0][l], raw[1][l], raw[2][l], raw[3][l]];
        if w == [0; 4] {
            zmask |= 1 << l;
        } else {
            f[l] = Fq::new_unchecked(BigInt(w));
        }
    }
    let (mut pr, mut out_w) = ([f[0]; 8], [[0u64; 8]; 4]);
    (1..8).for_each(|l| pr[l] = pr[l - 1] * f[l]);
    let mut sc_inv = fq_inv_pornin(pr[7]) * Fq::from(256u64);
    for l in (0..8).rev() {
        let li = if l == 0 { sc_inv } else { sc_inv * pr[l - 1] };
        sc_inv *= f[l];
        let w = if (zmask >> l) & 1 != 0 {
            [0; 4]
        } else {
            li.0 .0
        };
        (0..4).for_each(|j| out_w[j][l] = w[j]);
    }
    let mut inv = words_to_limbs(c, &core::array::from_fn(|j| load_words(&out_w[j])));
    for i in (1..4).rev() {
        let di = d[i];
        (d[i], inv) = (mont_mul(c, &inv, &p[i - 1]), mont_mul(c, &inv, &di));
    }
    d[0] = inv;
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn dlog256(c: &Ctx, b: &L5) -> (__m512i, __mmask8) {
    let key = canon(c, b)[0];
    let slot = _mm512_srli_epi64::<41>(_mm512_madd52lo_epu64(
        _mm512_setzero_si512(),
        key,
        c.dlog_mult,
    ));
    // SAFETY: `slot < 2048` (52 - 41 = 11 bits), within `c.dlog_keys` and `c.dlog_vals`.
    let (k, j) = unsafe {
        (
            _mm512_i64gather_epi64::<8>(slot, c.dlog_keys.as_ptr() as *const _),
            _mm512_i64gather_epi64::<8>(slot, c.dlog_vals.as_ptr() as *const _),
        )
    };
    (j, _mm512_cmpeq_epi64_mask(k, key))
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn neg_pow_gather(c: &Ctx, i: usize, j: __m512i) -> L5 {
    let e = _mm512_add_epi64(j, _mm512_set1_epi64((i * 256) as i64));
    let idx = _mm512_add_epi64(_mm512_slli_epi64(e, 2), e);
    // SAFETY: caller guarantees `i < 4` and each lane of `j < 256`.
    core::array::from_fn(|l| unsafe {
        _mm512_i64gather_epi64::<8>(idx, c.neg_pow.as_ptr().add(l) as *const _)
    })
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn sqrt_ratio_dlog(
    c: &Ctx,
    n: &[L5; GROUPS],
    d: &[L5; GROUPS],
) -> ([L5; GROUPS], [__mmask8; GROUPS]) {
    let v: [L5; GROUPS] = core::array::from_fn(|g| mont_mul(c, &n[g], &d[g]));
    let mut s = pow_e_sqrt::<GROUPS>(c, &v);
    let b: [L5; GROUPS] = core::array::from_fn(|g| mont_mul(c, &mont_sqr(c, &s[g]), &v[g]));
    let sq8 = |mut cur: [L5; GROUPS]| {
        for _ in 0..8 {
            for g in 0..GROUPS {
                cur[g] = mont_sqr(c, &cur[g]);
            }
        }
        cur
    };
    let b8 = sq8(b);
    let b16 = sq8(b8);
    let b24 = sq8(b16);
    let (mut y, mut ok) = ([c.one; GROUPS], [0u8; GROUPS]);
    for g in 0..GROUPS {
        let (j0, f0) = dlog256(c, &b24[g]);
        let even = _mm512_testn_epi64_mask(j0, _mm512_set1_epi64(1));
        // SAFETY: rows < 6 and `j0..j3 < 256` from `dlog_vals` (`j0 >> 1 < 128`).
        unsafe {
            let ml = |a: &L5, b: &L5| mont_mul(c, a, b);
            let np = |i, j| neg_pow_gather(c, i, j);
            let (j1, f1) = dlog256(c, &ml(&b16[g], &np(1, j0)));
            let h0 = np(2, _mm512_srli_epi64::<1>(j0));
            let (j2, f2) = dlog256(c, &ml(&ml(&b8[g], &np(0, j0)), &np(1, j1)));
            let u = ml(&ml(&h0, &np(3, j1)), &np(4, j2));
            let (j3, f3) = dlog256(c, &ml(&b[g], &mont_sqr(c, &u)));
            s[g] = ml(&ml(&s[g], &u), &np(5, j3));
            y[g] = ml(&s[g], &n[g]);
            let check = eq_canon(&canon(c, &ml(&mont_sqr(c, &s[g]), &v[g])), &c.one);
            ok[g] = even & f0 & f1 & f2 & f3 & check;
        }
    }
    (y, ok)
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn decode_chunks(xs: &[[[u64; 4]; CHUNK]]) -> Vec<ChunkDecode> {
    decode_chunks_with(xs, JACOBI_BATCHES)
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn decode_chunks_with(xs: &[[[u64; 4]; CHUNK]], jacobi_batches: usize) -> Vec<ChunkDecode> {
    assert!(!xs.is_empty() && xs.len() <= TASK_CHUNKS);
    let (c, zero) = (context(), [_mm512_setzero_si512(); 5]);
    xs.iter()
        .map(|chunk| {
            let (mut xv, mut nv, mut dv) = ([zero; GROUPS], [zero; GROUPS], [zero; GROUPS]);
            for g in 0..GROUPS {
                // SAFETY: `chunk[g*8 + l]` is `[u64; 4]` = 32 bytes.
                let halves = core::array::from_fn(|l| unsafe {
                    _mm256_loadu_si256(chunk[g * 8 + l].as_ptr() as *const _)
                });
                xv[g] = mont_mul(c, &words_to_limbs(c, &transpose4(&halves)), &c.r2);
                let x2 = mont_sqr(c, &xv[g]);
                let a2 = add_red(c, &x2, &x2);
                let pos = add_red(c, &add_red(c, &add_red(c, &a2, &a2), &x2), &c.one);
                (nv[g], dv[g]) = (
                    sub_red(c, &zero, &pos),
                    sub_red(c, &mont_mul(c, &x2, &c.d), &c.one),
                );
            }
            let mut qr_mask = [0u8; GROUPS];
            for pair in 0..GROUPS / 2 {
                let (res, dec) =
                    jacobi_multi::<2>(c, &[nv[2 * pair], nv[2 * pair + 1]], jacobi_batches);
                for j in 0..2 {
                    let g = 2 * pair + j;
                    qr_mask[g] = if dec[j] == 0xff {
                        res[j]
                    } else {
                        let [es] = pow_e_sqrt::<1>(c, &[nv[g]]);
                        let mut leg = mont_mul(c, &mont_sqr(c, &es), &nv[g]);
                        for _ in 0..31 {
                            leg = mont_sqr(c, &leg);
                        }
                        (res[j] & dec[j]) | (eq_canon(&canon(c, &leg), &c.one) & !dec[j])
                    };
                }
            }
            let (yv, ok) = sqrt_ratio_dlog(c, &nv, &dv);
            let mut pts = [None; CHUNK];
            for g in 0..GROUPS {
                let valid = qr_mask[g] & ok[g];
                let y_pos = sel(
                    !is_positive(c, &to_plain(c, &yv[g])),
                    &yv[g],
                    &sub_red(c, &zero, &yv[g]),
                );
                let (xs_g, ys_g) = (
                    store_fq8_scaled(c, &xv[g], &c.k256),
                    store_fq8_scaled(c, &y_pos, &c.k256),
                );
                for l in 0..8 {
                    if (valid >> l) & 1 != 0 {
                        pts[g * 8 + l] = Some(EdwardsAffine::new_unchecked(xs_g[l], ys_g[l]));
                    }
                }
            }
            pts
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::CurveGroup;
    use ark_ff::{LegendreSymbol, UniformRand, Zero};
    use rand_chacha::rand_core::SeedableRng;
    #[target_feature(enable = "avx512f,avx512ifma")]
    fn load_fq8(c: &Ctx, xs: &[Fq; 8]) -> L5 {
        let halves = core::array::from_fn(|l| {
            // SAFETY: each `xs[l].0.0` is 32 bytes (`[u64; 4]`).
            unsafe { _mm256_loadu_si256(xs[l].0 .0.as_ptr() as *const _) }
        });
        mont_mul(c, &words_to_limbs(c, &transpose4(&halves)), &c.k264)
    }
    #[test]
    fn mont_ops_jacobi_and_decode_match_scalar() {
        if !crate::element::tests::lanes_under_test() {
            return;
        }
        let (c, mut rng) = (context(), rand_chacha::ChaCha20Rng::seed_from_u64(23));
        let (a, b): ([Fq; 8], [Fq; 8]) = (
            core::array::from_fn(|_| Fq::rand(&mut rng)),
            core::array::from_fn(|_| Fq::rand(&mut rng)),
        );
        // SAFETY: `lanes_under_test()` verified IFMA.
        unsafe {
            let (la, lb) = (load_fq8(c, &a), load_fq8(c, &b));
            let s8 = |v| store_fq8_scaled(c, &v, &c.k256);
            assert_eq!(s8(mont_sqr(c, &la)), a.map(|x| x.square()));
            assert_eq!(
                s8(mont_mul(c, &la, &lb)),
                core::array::from_fn(|i| a[i] * b[i])
            );
            assert_eq!(
                s8(sub_red(c, &la, &lb)),
                core::array::from_fn(|i| a[i] - b[i])
            );
            for x in [Fq::zero(), Fq::one(), -Fq::one(), a[0], b[0], a[7] * b[7]] {
                assert_eq!(fq_inv_pornin(x), x.inverse().unwrap_or_default());
            }
            let mut u = [Fq::from(3u64); 8];
            (u[0], u[1], u[2]) = (Fq::zero(), Fq::one(), -Fq::one());
            assert_eq!(
                jacobi_multi::<1>(c, &[load_fq8(c, &u)], 0),
                ([0b110], [0b111])
            );
            let nr = (1..100u64)
                .map(Fq::from)
                .find(|v| v.legendre() == LegendreSymbol::QuadraticNonResidue)
                .unwrap();
            let xs: [Fq; 8] = core::array::from_fn(|i| {
                let r = Fq::rand(&mut rng).square();
                if i % 2 == 0 {
                    r
                } else {
                    r * nr
                }
            });
            let (res, dec) = jacobi_multi::<1>(c, &[load_fq8(c, &xs)], JACOBI_BATCHES);
            assert!(
                dec[0] == 0xff
                    && (0..8).all(|i| ((res[0] >> i) & 1 == 1) == xs[i].legendre().is_qr())
            );
            let mut dxs = [[[0u64; 4]; CHUNK]; TASK_CHUNKS];
            for (i, slot) in dxs.iter_mut().flatten().enumerate() {
                let x = if i % 3 == 0 {
                    (crate::Element::prime_subgroup_generator() * crate::Fr::rand(&mut rng))
                        .0
                        .into_affine()
                        .x
                } else {
                    Fq::rand(&mut rng)
                };
                *slot = x.into_bigint().0;
            }
            for n in 1..=TASK_CHUNKS {
                let full = decode_chunks_with(&dxs[..n], JACOBI_BATCHES);
                assert!(
                    decode_chunks_with(&dxs[..n], 0) == full
                        && decode_chunks_with(&dxs[..n], 14) == full
                        && full[0].iter().filter(|p| p.is_some()).count() >= CHUNK / 3
                );
            }
        }
    }
}
