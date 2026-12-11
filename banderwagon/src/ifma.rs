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
use ark_ff::{BigInt, FftField, Field, One, PrimeField};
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
        Self {
            x: sel(m, &a.x, &b.x),
            y: sel(m, &a.y, &b.y),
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
    std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512ifma")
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
    pub(crate) modulus_minus_two: [u64; 4],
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

#[target_feature(enable = "avx512f,avx512ifma")]
fn build_ctx() -> Ctx {
    let p_l = to_limbs52(&Fq::MODULUS);
    let two_p_l = add_limbs52(&p_l, &p_l);
    let two = Fq::from(2u64);
    let one_l = to_limbs52(&two.pow([260u64]).into_bigint());
    let mut pm2 = Fq::MODULUS;
    pm2.0[0] -= 2;
    let pow2 = |e: u64| bcast(&to_limbs52(&two.pow([e]).into_bigint()));
    let bfq = |x: &Fq| bcast(&bcast_limbs(x));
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
        modulus_minus_two: pm2.0,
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

/// 8-lane SOS Montgomery multiplication (highest ILP on Zen 5).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn mont_mul_mod(mask: __m512i, p: &L5, n0: __m512i, a: &L5, b: &L5) -> L5 {
    let mut s = [_mm512_setzero_si512(); 10];
    for i in 0..5 {
        for j in 0..5 {
            s[i + j] = _mm512_madd52lo_epu64(s[i + j], a[j], b[i]);
            s[i + j + 1] = _mm512_madd52hi_epu64(s[i + j + 1], a[j], b[i]);
        }
    }
    mont_reduce(mask, p, n0, s)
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
fn sub_borrow(mask: __m512i, a: &L5, b: &L5) -> (L5, __m512i) {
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
    sel(
        _mm512_cmpeq_epi64_mask(borrow, _mm512_setzero_si512()),
        a,
        &d,
    )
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
    sel(
        _mm512_cmpneq_epi64_mask(borrow, _mm512_setzero_si512()),
        &d,
        &add(c, &d, &c.two_p),
    )
}

#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) fn is_zero(a: &L5) -> __mmask8 {
    eq_canon(a, &[_mm512_setzero_si512(); 5])
}

#[inline]
#[target_feature(enable = "avx512f")]
fn eq_canon(a: &L5, b: &L5) -> __mmask8 {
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
    canon(
        c,
        &mont_reduce(
            c.mask,
            &c.p,
            c.n0,
            [a[0], a[1], a[2], a[3], a[4], z, z, z, z, z],
        ),
    )
}

#[inline]
#[target_feature(enable = "avx512f")]
fn sub_ab(c: &Ctx, ee: &L5, a: &L5, b: &L5) -> L5 {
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
pub(crate) fn padd_10m(c: &Ctx, p: &PtL, q: &PtL) -> PtL {
    ed_finish!(
        c,
        mont_mul(c, &p.x, &q.x),
        mont_mul(c, &p.y, &q.y),
        mont_mul(c, &mont_mul(c, &p.t, &q.t), &c.d),
        mont_mul(c, &p.z, &q.z),
        mont_mul(c, &add(c, &p.x, &p.y), &add(c, &q.x, &q.y))
    )
}

/// 8-lane twisted-Edwards doubling for `a = -5`: 4S + 3M (`NEED_T = false`) or 4S + 4M (`true`).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn pdbl<const NEED_T: bool>(c: &Ctx, p: &PtL) -> PtL {
    let (a, b, z2) = (mont_sqr(c, &p.x), mont_sqr(c, &p.y), mont_sqr(c, &p.z));
    let (ee, cc) = (mont_sqr(c, &add(c, &p.x, &p.y)), add_red(c, &z2, &z2));
    let a2 = add_red(c, &a, &a);
    let a5 = add_red(c, &add_red(c, &a2, &a2), &a);
    let (e, g, fp, hp) = (
        sub_ab(c, &ee, &a, &b),
        sub(c, &b, &a5),
        sub(c, &add_red(c, &cc, &a5), &b),
        add(c, &a5, &b),
    );
    PtL {
        x: mont_mul(c, &e, &fp),
        y: mont_mul(c, &g, &hp),
        t: if NEED_T {
            mont_mul(c, &e, &hp)
        } else {
            [_mm512_setzero_si512(); 5]
        },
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
    [
        _mm512_and_si512(w[0], c.mask),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64::<52>(w[0]), _mm512_slli_epi64::<12>(w[1])),
            c.mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64::<40>(w[1]), _mm512_slli_epi64::<24>(w[2])),
            c.mask,
        ),
        _mm512_and_si512(
            _mm512_or_si512(_mm512_srli_epi64::<28>(w[2]), _mm512_slli_epi64::<36>(w[3])),
            c.mask,
        ),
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
    let out = store_limbs4(&canon(c, &mont_mul(c, v, k)));
    core::array::from_fn(|l| {
        Fq::new_unchecked(BigInt([out[0][l], out[1][l], out[2][l], out[3][l]]))
    })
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
    let (mut eta, mut jac) = ([ones; G], [zero; G]);
    for _ in 0..batches {
        let mut f0: [__m512i; G] =
            core::array::from_fn(|i| _mm512_or_si512(f[i][0], _mm512_slli_epi64::<52>(f[i][1])));
        let mut g0: [__m512i; G] =
            core::array::from_fn(|i| _mm512_or_si512(g[i][0], _mm512_slli_epi64::<52>(g[i][1])));
        let (mut u, mut v, mut q, mut r) = ([one; G], [zero; G], [zero; G], [one; G]);
        for _ in 0..JACOBI_K {
            for i in 0..G {
                let odd = _mm512_test_epi64_mask(g0[i], one);
                let swap = odd & _mm512_cmplt_epi64_mask(eta[i], zero);
                jac[i] = _mm512_mask_xor_epi64(
                    jac[i],
                    swap,
                    jac[i],
                    _mm512_srli_epi64(_mm512_and_si512(f0[i], g0[i]), 1),
                );
                g0[i] = _mm512_mask_add_epi64(g0[i], odd, g0[i], f0[i]);
                q[i] = _mm512_mask_add_epi64(q[i], odd, q[i], u[i]);
                r[i] = _mm512_mask_add_epi64(r[i], odd, r[i], v[i]);
                f0[i] = _mm512_mask_sub_epi64(f0[i], swap, g0[i], f0[i]);
                u[i] = _mm512_mask_sub_epi64(u[i], swap, q[i], u[i]);
                v[i] = _mm512_mask_sub_epi64(v[i], swap, r[i], v[i]);
                eta[i] = _mm512_mask_xor_epi64(_mm512_sub_epi64(eta[i], one), swap, eta[i], ones);
                jac[i] = _mm512_xor_si512(
                    jac[i],
                    _mm512_xor_si512(_mm512_srli_epi64(f0[i], 1), _mm512_srli_epi64(f0[i], 2)),
                );
                g0[i] = _mm512_srli_epi64(g0[i], 1);
                (u[i], v[i]) = (_mm512_slli_epi64(u[i], 1), _mm512_slli_epi64(v[i], 1));
            }
        }
        let mut all: __mmask8 = 0xff;
        for i in 0..G {
            (f[i], g[i]) = (
                combine_shift(c, &f[i], &g[i], u[i], v[i]),
                combine_shift(c, &f[i], &g[i], q[i], r[i]),
            );
            let is_one = (1..5).fold(_mm512_cmpeq_epi64_mask(f[i][0], one), |m, j| {
                m & _mm512_cmpeq_epi64_mask(f[i][j], zero)
            });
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

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn combine_shift(c: &Ctx, f: &L5, g: &L5, a: __m512i, b: __m512i) -> L5 {
    let zero = _mm512_setzero_si512();
    let (mut t, mut hi_prev, mut carry) = ([zero; 6], zero, zero);
    for j in 0..5 {
        let lo = _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(zero, a, f[j]), b, g[j]);
        let hi = _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(zero, a, f[j]), b, g[j]);
        (t[j], hi_prev) = (_mm512_add_epi64(lo, hi_prev), hi);
    }
    t[5] = hi_prev;
    for j in 0..6 {
        let s = _mm512_add_epi64(t[j], carry);
        (t[j], carry) = (_mm512_and_si512(s, c.mask), _mm512_srli_epi64(s, 52));
    }
    core::array::from_fn(|j| {
        _mm512_and_si512(
            _mm512_or_si512(
                _mm512_srli_epi64(t[j], JACOBI_K),
                _mm512_slli_epi64(t[j + 1], 52 - JACOBI_K),
            ),
            c.mask,
        )
    })
}

/// `x^e` on `G` lane groups using 4-bit sliding window + SOS `mont_sqr` / `mont_mul`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn pow_multi<const G: usize>(c: &Ctx, x: &[L5; G], e: &[u64; 4]) -> [L5; G] {
    let odd: [[L5; 8]; G] = core::array::from_fn(|g| {
        let (x2, mut t) = (mont_sqr(c, &x[g]), [x[g]; 8]);
        for i in 1..8 {
            t[i] = mont_mul(c, &t[i - 1], &x2);
        }
        t
    });
    let bit = |k: usize| (e[k / 64] >> (k % 64)) & 1;
    let mut i = 256usize;
    while i > 0 && bit(i - 1) == 0 {
        i -= 1;
    }
    let (mut acc, mut first) = ([c.one; G], true);
    while i > 0 {
        i -= 1;
        if bit(i) == 0 {
            for g in 0..G {
                acc[g] = mont_sqr(c, &acc[g]);
            }
            continue;
        }
        let mut lo = i.saturating_sub(3);
        while bit(lo) == 0 {
            lo += 1;
        }
        let val = (lo..=i)
            .rev()
            .fold(0usize, |v, k| (v << 1) | bit(k) as usize);
        if !core::mem::take(&mut first) {
            for _ in 0..(i - lo + 1) {
                for g in 0..G {
                    acc[g] = mont_sqr(c, &acc[g]);
                }
            }
            for g in 0..G {
                acc[g] = mont_mul(c, &acc[g], &odd[g][val >> 1]);
            }
        } else {
            acc = core::array::from_fn(|g| odd[g][val >> 1]);
        }
        i = lo;
    }
    acc
}

#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_inverse_4(c: &Ctx, d: &mut [L5; 4]) {
    let mut p = [d[0]; 4];
    for i in 1..4 {
        p[i] = mont_mul(c, &p[i - 1], &d[i]);
    }
    let mut inv = pow_multi::<1>(c, &[p[3]], &c.modulus_minus_two)[0];
    for i in (1..4).rev() {
        let di = d[i];
        d[i] = mont_mul(c, &inv, &p[i - 1]);
        inv = mont_mul(c, &inv, &di);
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
    let mut s = pow_multi::<GROUPS>(c, &v, &Fq::TRACE_MINUS_ONE_DIV_TWO.0);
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
            let t1 = mont_mul(c, &b16[g], &neg_pow_gather(c, 1, j0));
            let h0 = neg_pow_gather(c, 2, _mm512_srli_epi64::<1>(j0));
            let (j1, f1) = dlog256(c, &t1);
            let t2 = mont_mul(
                c,
                &mont_mul(c, &b8[g], &neg_pow_gather(c, 0, j0)),
                &neg_pow_gather(c, 1, j1),
            );
            let (j2, f2) = dlog256(c, &t2);
            let u = mont_mul(
                c,
                &mont_mul(c, &h0, &neg_pow_gather(c, 3, j1)),
                &neg_pow_gather(c, 4, j2),
            );
            let (j3, f3) = dlog256(c, &mont_mul(c, &b[g], &mont_sqr(c, &u)));
            s[g] = mont_mul(c, &mont_mul(c, &s[g], &u), &neg_pow_gather(c, 5, j3));
            y[g] = mont_mul(c, &s[g], &n[g]);
            ok[g] = even
                & f0
                & f1
                & f2
                & f3
                & eq_canon(&canon(c, &mont_mul(c, &mont_sqr(c, &s[g]), &v[g])), &c.one);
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
                        let leg = pow_multi::<1>(c, &[nv[g]], &Fq::MODULUS_MINUS_ONE_DIV_TWO.0);
                        (res[j] & dec[j]) | (eq_canon(&canon(c, &leg[0]), &c.one) & !dec[j])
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
