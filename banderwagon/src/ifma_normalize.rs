//! Eight-lane AVX-512 IFMA normalization, scalar-field hashing, and fused commitment delta updates.
#![allow(clippy::needless_range_loop)]
use crate::ifma::*;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ff::{BigInt, Field, PrimeField};
use core::arch::x86_64::*;
use std::sync::OnceLock;
const BLOCK: usize = 2048;
const CHAINS: usize = 4;
const _: () = assert!(
    core::mem::size_of::<EdwardsProjective>() == 128
        && core::mem::size_of::<EdwardsAffine>() == 64
        && core::mem::size_of::<Fr>() == 32
        && core::mem::offset_of!(EdwardsAffine, x) == 0
        && core::mem::offset_of!(EdwardsAffine, y) == 32
);
pub(crate) struct FrMod {
    p: L5,
    n0: __m512i,
    k: L5,
}
pub(crate) fn fr_mod() -> &'static FrMod {
    static M: OnceLock<FrMod> = OnceLock::new();
    // SAFETY: callers verified `available()` first.
    M.get_or_init(|| unsafe {
        let r = to_limbs52(&Fr::MODULUS);
        FrMod {
            p: bcast(&r),
            n0: _mm512_set1_epi64(mont_n0(r[0]) as i64),
            k: bcast(&to_limbs52(&Fr::from(2u64).pow([516u64]).into_bigint())),
        }
    })
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) unsafe fn load_xy(c: &Ctx, recs: *const [u8; 64]) -> (L5, L5) {
    // SAFETY: caller vouches for 8 consecutive 64-byte records.
    let r = core::array::from_fn(|i| unsafe {
        _mm512_loadu_si512((recs as *const u8).add(64 * i) as *const _)
    });
    let a = transpose8(&r);
    (
        words_to_limbs(c, &[a[0], a[1], a[2], a[3]]),
        words_to_limbs(c, &[a[4], a[5], a[6], a[7]]),
    )
}
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) unsafe fn store_canon_plain_xy(c: &Ctx, x: &L5, y: &L5, out: *mut [u8; 64]) {
    let flip = !is_positive(c, y);
    let (xw, yw) = (
        limbs_to_words(&sel(flip, x, &neg_canon(c, x))),
        limbs_to_words(&sel(flip, y, &neg_canon(c, y))),
    );
    let r = transpose8(&[xw[0], xw[1], xw[2], xw[3], yw[0], yw[1], yw[2], yw[3]]);
    for i in 0..8 {
        // SAFETY: caller vouches for 8 consecutive 64-byte output records.
        unsafe { _mm512_storeu_si512((out as *mut u8).add(64 * i) as *mut _, r[i]) };
    }
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) unsafe fn store_canonical_xy(c: &Ctx, x: &L5, y: &L5, inv: &L5, out: *mut [u8; 64]) {
    let (xp, yp) = (
        canon(c, &mont_mul(c, x, inv)),
        canon(c, &mont_mul(c, y, inv)),
    );
    // SAFETY: caller vouches for 8 consecutive 64-byte output records.
    unsafe { store_canon_plain_xy(c, &xp, &yp, out) };
}
/// Transposes 4 ZMM word vectors (8 lanes) into 8 contiguous 32-byte little-endian AVX2 stores.
#[inline]
#[target_feature(enable = "avx512f,avx2")]
unsafe fn store_words4_le(w: &[__m512i; 4], out: *mut u8) {
    let t0 = _mm512_unpacklo_epi64(w[0], w[1]);
    let t1 = _mm512_unpackhi_epi64(w[0], w[1]);
    let t2 = _mm512_unpacklo_epi64(w[2], w[3]);
    let t3 = _mm512_unpackhi_epi64(w[2], w[3]);
    let (lo0, hi0) = (
        _mm512_castsi512_si256(t0),
        _mm512_extracti64x4_epi64::<1>(t0),
    );
    let (lo1, hi1) = (
        _mm512_castsi512_si256(t1),
        _mm512_extracti64x4_epi64::<1>(t1),
    );
    let (lo2, hi2) = (
        _mm512_castsi512_si256(t2),
        _mm512_extracti64x4_epi64::<1>(t2),
    );
    let (lo3, hi3) = (
        _mm512_castsi512_si256(t3),
        _mm512_extracti64x4_epi64::<1>(t3),
    );
    let rows = [
        _mm256_permute2x128_si256::<0x20>(lo0, lo2),
        _mm256_permute2x128_si256::<0x20>(lo1, lo3),
        _mm256_permute2x128_si256::<0x31>(lo0, lo2),
        _mm256_permute2x128_si256::<0x31>(lo1, lo3),
        _mm256_permute2x128_si256::<0x20>(hi0, hi2),
        _mm256_permute2x128_si256::<0x20>(hi1, hi3),
        _mm256_permute2x128_si256::<0x31>(hi0, hi2),
        _mm256_permute2x128_si256::<0x31>(hi1, hi3),
    ];
    for l in 0..8 {
        // SAFETY: caller guarantees `out` has `8 * 32 = 256` writable bytes.
        unsafe { _mm256_storeu_si256(out.add(l * 32) as *mut _, rows[l]) };
    }
}
/// Transposes 4 ZMM word vectors (8 lanes) into 8 contiguous 32-byte big-endian AVX2 stores.
#[inline]
#[target_feature(enable = "avx512f,avx2")]
unsafe fn store_words4_be(w: &[__m512i; 4], out: *mut u8) {
    let shuf = _mm256_setr_epi8(
        7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13,
        12, 11, 10, 9, 8,
    );
    let t0 = _mm512_unpacklo_epi64(w[3], w[2]);
    let t1 = _mm512_unpackhi_epi64(w[3], w[2]);
    let t2 = _mm512_unpacklo_epi64(w[1], w[0]);
    let t3 = _mm512_unpackhi_epi64(w[1], w[0]);
    let (lo0, hi0) = (
        _mm512_castsi512_si256(t0),
        _mm512_extracti64x4_epi64::<1>(t0),
    );
    let (lo1, hi1) = (
        _mm512_castsi512_si256(t1),
        _mm512_extracti64x4_epi64::<1>(t1),
    );
    let (lo2, hi2) = (
        _mm512_castsi512_si256(t2),
        _mm512_extracti64x4_epi64::<1>(t2),
    );
    let (lo3, hi3) = (
        _mm512_castsi512_si256(t3),
        _mm512_extracti64x4_epi64::<1>(t3),
    );
    let rows = [
        _mm256_permute2x128_si256::<0x20>(lo0, lo2),
        _mm256_permute2x128_si256::<0x20>(lo1, lo3),
        _mm256_permute2x128_si256::<0x31>(lo0, lo2),
        _mm256_permute2x128_si256::<0x31>(lo1, lo3),
        _mm256_permute2x128_si256::<0x20>(hi0, hi2),
        _mm256_permute2x128_si256::<0x20>(hi1, hi3),
        _mm256_permute2x128_si256::<0x31>(hi0, hi2),
        _mm256_permute2x128_si256::<0x31>(hi1, hi3),
    ];
    for l in 0..8 {
        let be = _mm256_shuffle_epi8(rows[l], shuf);
        // SAFETY: caller guarantees `out` has `8 * 32 = 256` writable bytes.
        unsafe { _mm256_storeu_si256(out.add(l * 32) as *mut _, be) };
    }
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma,avx2")]
pub(crate) fn store_fr8(c: &Ctx, m: &FrMod, u_plain: &L5, out: &mut [Fr]) {
    debug_assert!(out.len() >= 8);
    let prod = mont_mul_mod(c.mask, &m.p, m.n0, u_plain, &m.k);
    let w = limbs_to_words(&canon_mod(c.mask, &m.p, &prod));
    // SAFETY: `Fr` is 32-byte `BigInt([u64; 4])` (asserted above) and `out.len() >= 8`.
    unsafe { store_words4_le(&w, out.as_mut_ptr().cast()) };
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn store_affine8(c: &Ctx, x: &L5, y: &L5, inv: &L5, out: &mut [EdwardsAffine]) {
    let zero = [_mm512_setzero_si512(); 5];
    let (zm, inv_ark) = (is_zero(inv), mont_mul(c, inv, &c.k256));
    let xw = store_limbs4(&canon(c, &sel(zm, &mont_mul(c, x, &inv_ark), &zero)));
    let yw = store_limbs4(&canon(c, &sel(zm, &mont_mul(c, y, &inv_ark), &c.k256)));
    for (l, dst) in out.iter_mut().enumerate() {
        *dst = EdwardsAffine::new_unchecked(
            Fq::new_unchecked(BigInt([xw[0][l], xw[1][l], xw[2][l], xw[3][l]])),
            Fq::new_unchecked(BigInt([yw[0][l], yw[1][l], yw[2][l], yw[3][l]])),
        );
    }
}
pub(crate) struct InvScratch {
    dd: Vec<L5>,
    prefix: Vec<L5>,
    pub(crate) inv: Vec<L5>,
    zero: Vec<u8>,
}
impl InvScratch {
    pub(crate) fn new(c: &Ctx, n: usize) -> Self {
        Self {
            dd: vec![c.one; n],
            prefix: vec![c.one; n],
            inv: vec![c.one; n],
            zero: vec![0; n],
        }
    }
}
/// Computes `d[g]^-1` in lane form (or plain form when `PLAIN == true`), zero where `d == 0`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn invert_block<const PLAIN: bool>(c: &Ctx, d: &[L5], s: &mut InvScratch) {
    let n = d.len();
    if s.zero.len() < n {
        s.dd.resize(n, c.one);
        s.prefix.resize(n, c.one);
        s.inv.resize(n, c.one);
        s.zero.resize(n, 0);
    }
    for g in 0..n {
        let cd = canon(c, &d[g]);
        s.zero[g] = is_zero(&cd);
        s.dd[g] = sel(s.zero[g], &cd, &c.one);
        s.prefix[g] = if g < CHAINS {
            s.dd[g]
        } else {
            mont_mul(c, &s.prefix[g - CHAINS], &s.dd[g])
        };
    }
    let mut ends = [c.one; CHAINS];
    for k in 0..CHAINS.min(n) {
        ends[k] = s.prefix[(n - 1 - k) / CHAINS * CHAINS + k];
    }
    batch_inverse_4(c, &mut ends);
    let zero = [_mm512_setzero_si512(); 5];
    for g in (0..n).rev() {
        let k = g % CHAINS;
        let o = if g < CHAINS {
            ends[k]
        } else {
            let o = mont_mul(c, &ends[k], &s.prefix[g - CHAINS]);
            ends[k] = mont_mul(c, &ends[k], &s.dd[g]);
            o
        };
        s.inv[g] = sel(s.zero[g], &if PLAIN { to_plain(c, &o) } else { o }, &zero);
    }
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn proj_blocks<O, const PLAIN: bool>(
    elements: &[EdwardsProjective],
    out: &mut [O],
    mut store: impl FnMut(&Ctx, &L5, &L5, &L5, &mut [O]),
) {
    assert!(elements.len().is_multiple_of(8) && out.len() == elements.len());
    let (c, cap) = (context(), (elements.len() / 8).min(BLOCK / 8));
    let (mut xs, mut ys, mut zs) = (vec![c.one; cap], vec![c.one; cap], vec![c.one; cap]);
    let mut s = InvScratch::new(c, cap);
    for (blk, ob) in elements.chunks(BLOCK).zip(out.chunks_mut(BLOCK)) {
        let n = blk.len() / 8;
        for g in 0..n {
            // SAFETY: `8*g + 8 <= blk.len()`.
            (xs[g], ys[g], _, zs[g]) =
                unsafe { load_proj_ptrs(c, core::array::from_fn(|i| blk.as_ptr().add(8 * g + i))) };
        }
        invert_block::<PLAIN>(c, &zs[..n], &mut s);
        for g in 0..n {
            store(c, &xs[g], &ys[g], &s.inv[g], &mut ob[8 * g..8 * g + 8]);
        }
    }
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_to_commitments(elements: &[EdwardsProjective], out: &mut [[u8; 64]]) {
    proj_blocks::<[u8; 64], true>(elements, out, |c, x, y, inv, dst| {
        // SAFETY: `dst.len() == 8`.
        unsafe { store_canonical_xy(c, x, y, inv, dst.as_mut_ptr()) };
    });
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn map_blocks<T>(
    input: &[T],
    out: &mut [Fr],
    mut load: impl FnMut(&Ctx, &[T], &mut [L5], &mut [L5]),
) {
    assert!(input.len().is_multiple_of(8) && out.len() == input.len());
    let (c, m, cap) = (context(), fr_mod(), (input.len() / 8).min(BLOCK / 8));
    let (mut s, mut xs, mut ys) = (InvScratch::new(c, cap), vec![c.one; cap], vec![c.one; cap]);
    for (blk, ob) in input.chunks(BLOCK).zip(out.chunks_mut(BLOCK)) {
        let n = blk.len() / 8;
        load(c, blk, &mut xs[..n], &mut ys[..n]);
        invert_block::<true>(c, &ys[..n], &mut s);
        for g in 0..n {
            let v = canon(c, &mont_mul(c, &xs[g], &s.inv[g]));
            store_fr8(c, m, &v, &mut ob[8 * g..8 * g + 8]);
        }
    }
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_map_to_scalar_field(elements: &[EdwardsProjective], out: &mut [Fr]) {
    map_blocks(elements, out, |c, blk, xs, ys| {
        for g in 0..xs.len() {
            // SAFETY: `8*g + 8 <= blk.len()`.
            (xs[g], ys[g], _, _) =
                unsafe { load_proj_ptrs(c, core::array::from_fn(|i| blk.as_ptr().add(8 * g + i))) };
        }
    });
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_map_to_scalar_field_affine(elements: &[EdwardsAffine], out: &mut [Fr]) {
    // SAFETY: `EdwardsAffine` is 64-byte `(x, y)` (asserted above).
    let recs = unsafe {
        core::slice::from_raw_parts(elements.as_ptr().cast::<[u8; 64]>(), elements.len())
    };
    map_blocks(recs, out, |c, blk, xs, ys| {
        for g in 0..xs.len() {
            // SAFETY: `8*g + 8 <= blk.len()`.
            (xs[g], ys[g]) = unsafe { load_xy(c, blk.as_ptr().add(8 * g)) };
        }
    });
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn hash_commitments(records: &[[u8; 64]], out: &mut [Fr]) {
    map_blocks(records, out, |c, blk, xs, ys| {
        for bytes in blk {
            for coord in bytes.chunks_exact(32) {
                let w = core::array::from_fn(|i| {
                    u64::from_le_bytes(coord[i * 8..i * 8 + 8].try_into().unwrap())
                });
                assert!(
                    BigInt::<4>(w) < Fq::MODULUS,
                    "noncanonical commitment coordinate"
                );
            }
            #[cfg(debug_assertions)]
            let _ = crate::decoder_arithmetic::decode_uncompressed_unchecked(bytes);
        }
        for g in 0..xs.len() {
            // SAFETY: `8*g + 8 <= blk.len()`.
            (xs[g], ys[g]) = unsafe { load_xy(c, blk.as_ptr().add(8 * g)) };
        }
    });
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn ark_to_plain_mod(mask: __m512i, p: &L5, n0: __m512i, a: &L5) -> L5 {
    let mut s = [_mm512_setzero_si512(); 10];
    s[0] = _mm512_and_si512(_mm512_slli_epi64::<4>(a[0]), mask);
    for j in 1..5 {
        let or = _mm512_or_si512(
            _mm512_slli_epi64::<4>(a[j]),
            _mm512_srli_epi64::<48>(a[j - 1]),
        );
        s[j] = _mm512_and_si512(or, mask);
    }
    s[5] = _mm512_srli_epi64::<48>(a[4]);
    canon_mod(mask, p, &mont_reduce(mask, p, n0, s))
}
/// Encodes affine points to canonical 32-byte big-endian compressed form, 8 lanes at a time.
#[target_feature(enable = "avx512f,avx512ifma,avx2")]
pub(crate) fn batch_to_bytes(elements: &[EdwardsAffine], out: &mut [[u8; 32]]) {
    assert!(elements.len().is_multiple_of(8) && out.len() == elements.len());
    let c = context();
    // SAFETY: `EdwardsAffine` is 64-byte `(x, y)` (asserted above).
    let recs = unsafe {
        core::slice::from_raw_parts(elements.as_ptr().cast::<[u8; 64]>(), elements.len())
    };
    for g in 0..elements.len() / 8 {
        // SAFETY: `8 * g + 8 <= recs.len()`.
        let (x_ark, y_ark) = unsafe { load_xy(c, recs.as_ptr().add(8 * g)) };
        let (xp, yp) = (
            ark_to_plain_mod(c.mask, &c.p, c.n0, &x_ark),
            ark_to_plain_mod(c.mask, &c.p, c.n0, &y_ark),
        );
        let w = limbs_to_words(&sel(!is_positive(c, &yp), &xp, &neg_canon(c, &xp)));
        // SAFETY: `8 * g + 8 <= out.len()`, each `[u8; 32]` is 32 bytes.
        unsafe { store_words4_be(&w, out.as_mut_ptr().add(8 * g).cast()) };
    }
}
/// Normalizes projective points to affine in 8-lane IFMA (matching `EdwardsProjective::normalize_batch`).
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn batch_normalize_affine(elements: &[EdwardsProjective], out: &mut [EdwardsAffine]) {
    proj_blocks::<EdwardsAffine, false>(elements, out, |c, x, y, i, o| {
        store_affine8(c, x, y, i, o);
    });
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn lincomb_k<const K: usize>(
    c: &Ctx,
    m: &FrMod,
    acc: &mut [Fr],
    g0: usize,
    scaled: &[([u64; 5], *const Fr)],
) {
    const REDUCE_EVERY: usize = 512;
    let zero = _mm512_setzero_si512();
    let load8 = |ptr: *const Fr| {
        // SAFETY: caller guarantees 8 readable `Fr` elements at `ptr`.
        let h = core::array::from_fn(|l| unsafe { _mm256_loadu_si256(ptr.add(l) as *const _) });
        words_to_limbs(c, &transpose4(&h))
    };
    // SAFETY: caller guarantees `8 * (g0 + K) <= acc.len()` and each `scaled` poly has `>= acc.len()` elements.
    let mut a: [L5; K] = core::array::from_fn(|k| load8(unsafe { acc.as_ptr().add(8 * (g0 + k)) }));
    for chunk in scaled.chunks(REDUCE_EVERY) {
        let mut s = [[zero; 10]; K];
        for (idx, &(cl, ptr)) in chunk.iter().enumerate() {
            if K == 2 && idx + 2 < chunk.len() {
                // SAFETY: `chunk[idx + 2].1` has `>= 8 * (g0 + 2)` `Fr`s.
                unsafe {
                    let p = chunk[idx + 2].1.add(8 * g0) as *const i8;
                    _mm_prefetch(p, _MM_HINT_T0);
                    _mm_prefetch(p.add(256), _MM_HINT_T0);
                }
            }
            let cv = cl.map(|w| _mm512_set1_epi64(w as i64));
            for k in 0..K {
                // SAFETY: `8 * (g0 + k) + 8 <= poly.len()`.
                let b = load8(unsafe { ptr.add(8 * (g0 + k)) });
                for i in 0..5 {
                    for j in 0..5 {
                        s[k][i + j] = _mm512_madd52lo_epu64(s[k][i + j], b[j], cv[i]);
                        s[k][i + j + 1] = _mm512_madd52hi_epu64(s[k][i + j + 1], b[j], cv[i]);
                    }
                }
            }
        }
        for k in 0..K {
            let r = canon_mod(c.mask, &m.p, &mont_reduce(c.mask, &m.p, m.n0, s[k]));
            a[k] = canon_mod(c.mask, &m.p, &add(c, &a[k], &r));
        }
    }
    for k in 0..K {
        let w = store_limbs4(&a[k]);
        for l in 0..8 {
            acc[8 * (g0 + k) + l] = Fr::new_unchecked(BigInt([w[0][l], w[1][l], w[2][l], w[3][l]]));
        }
    }
}
/// Computes `acc[j] += sum_k terms[k].0 * terms[k].1[j]` using L1-resident poly-outer IFMA `Fr` ops.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn fr_lincomb_into(acc: &mut [Fr], terms: &[(Fr, &[Fr])]) {
    let (c, m, n, head) = (context(), fr_mod(), acc.len(), acc.len() & !7);
    let (mut stack, mut heap, mut len, use_stack) = (
        [([0u64; 5], core::ptr::null::<Fr>()); 16],
        Vec::new(),
        0,
        terms.len() <= 16,
    );
    for &(s, poly) in terms {
        assert_eq!(poly.len(), n);
        if s != Fr::from(0u64) {
            let e = (to_limbs52(&(s * Fr::from(16u64)).0), poly.as_ptr());
            if use_stack {
                (stack[len], len) = (e, len + 1);
            } else {
                heap.push(e);
            }
        }
    }
    let scaled = if use_stack { &stack[..len] } else { &heap };
    if scaled.is_empty() {
        return;
    }
    let (ng, mut g0) = (head / 8, 0);
    while g0 + 2 <= ng {
        // SAFETY: `8 * (g0 + 2) <= head <= n`.
        unsafe { lincomb_k::<2>(c, m, acc, g0, scaled) };
        g0 += 2;
    }
    if g0 < ng {
        // SAFETY: `8 * (g0 + 1) <= head <= n`.
        unsafe { lincomb_k::<1>(c, m, acc, g0, scaled) };
    }
    for j in head..n {
        acc[j] += terms.iter().map(|&(s, p)| s * p[j]).sum::<Fr>();
    }
}
/// Converts 32-byte little-endian unsigned integers to canonical `Fr` (`mod r`), 8 lanes at a time.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) fn fr_from_le_bytes_batch(bytes: &[[u8; 32]], out: &mut [Fr]) {
    assert_eq!(out.len(), bytes.len());
    let (c, m, bulk) = (context(), fr_mod(), bytes.len() & !7);
    for g in 0..bulk / 8 {
        // SAFETY: `8 * g + 8 <= bulk <= bytes.len()`, each `[u8; 32]` is 32 bytes.
        let h = core::array::from_fn(|l| unsafe {
            _mm256_loadu_si256(bytes.as_ptr().add(8 * g + l) as *const _)
        });
        let v = words_to_limbs(c, &transpose4(&h));
        store_fr8(c, m, &v, &mut out[8 * g..8 * g + 8]);
    }
    for i in bulk..bytes.len() {
        out[i] = crate::decoder_arithmetic::fr_from_le_bytes(&bytes[i]);
    }
}
/// Serializes `Fr` elements to canonical 32-byte little-endian form, 8 lanes at a time.
#[target_feature(enable = "avx512f,avx512ifma,avx2")]
pub(crate) fn fr_to_le_bytes_batch(scalars: &[Fr], out: &mut [[u8; 32]]) {
    assert_eq!(out.len(), scalars.len());
    let (c, m, bulk) = (context(), fr_mod(), scalars.len() & !7);
    for g in 0..bulk / 8 {
        // SAFETY: `8 * g + 8 <= bulk <= scalars.len()`, each `Fr` is 32 bytes.
        let h = core::array::from_fn(|l| unsafe {
            _mm256_loadu_si256(scalars.as_ptr().add(8 * g + l) as *const _)
        });
        let w = limbs_to_words(&ark_to_plain_mod(
            c.mask,
            &m.p,
            m.n0,
            &words_to_limbs(c, &transpose4(&h)),
        ));
        // SAFETY: `8 * g + 8 <= bulk <= out.len()`, each `[u8; 32]` is 32 bytes.
        unsafe { store_words4_le(&w, out.as_mut_ptr().add(8 * g).cast()) };
    }
    for i in bulk..scalars.len() {
        let w = scalars[i].into_bigint().0;
        (0..4).for_each(|k| out[i][k * 8..(k + 1) * 8].copy_from_slice(&w[k].to_le_bytes()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{element::tests::lanes_under_test, AffineElement, Element};
    use ark_ff::{One, UniformRand, Zero};
    use rand_chacha::rand_core::SeedableRng;
    #[test]
    fn normalize_and_hash_match_scalar() {
        if !lanes_under_test() {
            return;
        }
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(17);
        let mut pts: Vec<_> = (0..BLOCK + 16)
            .map(|_| Element(EdwardsProjective::rand(&mut rng)))
            .collect();
        pts[0] = Element::zero();
        pts[7] = Element(EdwardsProjective::new_unchecked(
            Fq::zero(),
            -Fq::one(),
            Fq::zero(),
            Fq::one(),
        ));
        for &n in &[8, 24, 32, BLOCK + 16] {
            let p = &pts[..n];
            let a: Vec<AffineElement> = p.iter().map(|&e| e.into()).collect();
            let r: Vec<_> = p.iter().map(|e| e.to_bytes_uncompressed()).collect();
            let (rp, ra): (Vec<_>, Vec<_>) = (
                p.iter().map(|e| e.0).collect(),
                a.iter().map(|e| e.0).collect(),
            );
            let (mut oc, mut ob, mut oa) = (
                vec![[0u8; 64]; n],
                vec![[0u8; 32]; n],
                vec![EdwardsAffine::zero(); n],
            );
            let (mut f1, mut f2, mut f3) = (
                vec![Fr::zero(); n],
                vec![Fr::zero(); n],
                vec![Fr::zero(); n],
            );
            // SAFETY: `lanes_under_test()` verified IFMA.
            unsafe {
                batch_to_commitments(&rp, &mut oc);
                batch_to_bytes(&ra, &mut ob);
                batch_normalize_affine(&rp, &mut oa);
                batch_map_to_scalar_field(&rp, &mut f1);
                batch_map_to_scalar_field_affine(&ra, &mut f2);
                hash_commitments(&r, &mut f3);
            }
            let want = Element::batch_map_to_scalar_field_scalar(p);
            assert!(
                oa == ra
                    && oc == Element::batch_to_commitments_scalar(p)
                    && ob == a.iter().map(AffineElement::to_bytes).collect::<Vec<_>>()
                    && f1 == want
                    && f2 == want
                    && f3 == want
            );
        }
        let polys: Vec<Vec<Fr>> = (0..140)
            .map(|_| (0..261).map(|_| Fr::rand(&mut rng)).collect())
            .collect();
        let scs: Vec<Fr> = (0..140).map(|_| Fr::rand(&mut rng)).collect();
        let mut got: Vec<Fr> = (0..261).map(|_| Fr::rand(&mut rng)).collect();
        let mut exp = got.clone();
        for (&s, p) in scs.iter().zip(&polys) {
            exp.iter_mut().zip(p).for_each(|(d, x)| *d += s * x);
        }
        let terms: Vec<(Fr, &[Fr])> = scs
            .iter()
            .copied()
            .zip(polys.iter().map(Vec::as_slice))
            .collect();
        // SAFETY: `lanes_under_test()` verified IFMA.
        unsafe { fr_lincomb_into(&mut got, &terms) };
        assert_eq!(got, exp);
        let mut bad = pts[0].to_bytes_uncompressed();
        bad[..32].fill(0xff);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: `lanes_under_test()` verified IFMA.
            unsafe { hash_commitments(&[bad; 8], &mut [Fr::zero(); 8]) };
        }))
        .is_err());
    }
}
