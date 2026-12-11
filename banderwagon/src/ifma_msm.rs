//! Eight-lane AVX-512 IFMA GLV multi-scalar multiplication and IPA base folding.
#![allow(clippy::needless_range_loop)]
use crate::{
    glv::{decompose, wnaf4},
    ifma::*,
    ifma_normalize::{invert_block, store_affine8, InvScratch},
    lanes::LaneMsm,
};
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fr};
use ark_ff::{AdditiveGroup, Zero};
use core::arch::x86_64::*;
use salt_macros::{chunks, chunks_mut, into_iter, num_threads, prelude::*};
use std::cell::Cell;
const BW: usize = 160;
const PW: usize = 24;
const GLV_BITS: usize = 127;
const SMALL_MSM_MAX: usize = 160;
const LMAX: usize = 64;
#[derive(Default)]
struct GroupScratch {
    store: Vec<u64>,
    nonempty: Vec<u8>,
    cnt: Vec<u32>,
    cursor: Vec<u32>,
    order: Vec<u64>,
    by_len: Vec<Vec<(u32, u32, u32)>>,
}
thread_local! { static GROUP_SCRATCH: Cell<Option<GroupScratch>> = const { Cell::new(None) }; }
#[derive(Clone, Copy)]
struct AffL {
    x: L5,
    y: L5,
    xy: L5,
    dt: L5,
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn load_aff8(c: &Ctx, bases: &[EdwardsAffine], start: usize) -> (L5, L5) {
    let n = bases.len();
    let rows = core::array::from_fn(|l| {
        let p = &bases[(start + l).min(n - 1)];
        // SAFETY: `EdwardsAffine` is 64 bytes `(x, y)`.
        unsafe { _mm512_loadu_si512(p as *const EdwardsAffine as *const _) }
    });
    let w = transpose8(&rows);
    let xl = words_to_limbs(c, &[w[0], w[1], w[2], w[3]]);
    let yl = words_to_limbs(c, &[w[4], w[5], w[6], w[7]]);
    (mont_mul(c, &xl, &c.k264), mont_mul(c, &yl, &c.k264))
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn prep_points_glv_chunk(c: &Ctx, bases: &[EdwardsAffine], out: &mut [u64]) {
    let (n, ng) = (bases.len(), bases.len().div_ceil(8));
    let (mut saved, mut dens) = (Vec::with_capacity(ng), vec![c.one; ng]);
    for g in 0..ng {
        let (x, y) = load_aff8(c, bases, g * 8);
        let y2 = mont_sqr(c, &y);
        let by2 = mont_mul(c, &y2, &c.endo_b);
        let dy = add_red(c, &c.one, &by2);
        dens[g] = mont_mul(c, &y, &dy);
        saved.push((x, y, y2, by2, dy));
    }
    let mut inv_s = InvScratch::new(c, ng);
    invert_block::<false>(c, &dens, &mut inv_s);
    let write_pt = |out: &mut [u64], idx: usize, ws: &[[[u64; 8]; 5]; 4], l: usize| {
        for coord in 0..4 {
            for j in 0..5 {
                out[idx * PW + coord * 5 + j] = ws[coord][j][l];
            }
        }
    };
    for (g, (x, y, y2, by2, dy)) in saved.iter().enumerate() {
        let (xy, dt) = (add(c, x, y), mont_mul(c, &mont_mul(c, x, y), &c.d));
        let (y_inv, dy_inv) = (
            mont_mul(c, &inv_s.inv[g], dy),
            mont_mul(c, &inv_s.inv[g], y),
        );
        let px = mont_mul(
            c,
            &mont_mul(c, &mont_mul(c, x, &c.endo_k), &sub_red(c, &c.endo_c1, by2)),
            &y_inv,
        );
        let py = mont_mul(c, &sub_red(c, &c.endo_c1, y2), &dy_inv);
        let (pxy, pdt) = (add(c, &px, &py), mont_mul(c, &mont_mul(c, &px, &py), &c.d));
        let w0 = [to_words(x), to_words(y), to_words(&xy), to_words(&dt)];
        let w1 = [to_words(&px), to_words(&py), to_words(&pxy), to_words(&pdt)];
        for l in 0..8.min(n - g * 8) {
            write_pt(out, 2 * (g * 8 + l), &w0, l);
            write_pt(out, 2 * (g * 8 + l) + 1, &w1, l);
        }
    }
}
pub(crate) fn lane_msm() -> Option<LaneMsm> {
    fn checked(bases: &[EdwardsAffine], scalars: &[Fr]) -> EdwardsProjective {
        // SAFETY: `lane_msm` only returns this when `available()` is true.
        unsafe { split_msm(bases, scalars) }
    }
    available().then_some(checked as LaneMsm)
}
#[inline]
fn phys_cores() -> usize {
    (num_threads!() / 2).clamp(1, 16)
}
unsafe fn split_msm(bases: &[EdwardsAffine], scalars: &[Fr]) -> EdwardsProjective {
    assert_eq!(
        bases.len(),
        scalars.len(),
        "number of bases should equal number of scalars"
    );
    let n = bases.len();
    if n == 0 {
        return EdwardsProjective::zero();
    }
    if n <= 4 {
        // SAFETY: caller guarantees AVX-512 IFMA is available.
        return unsafe { msm_small_group(bases, scalars) };
    }
    if n <= SMALL_MSM_MAX {
        return chunks!(bases, 4)
            .zip(chunks!(scalars, 4))
            // SAFETY: caller guarantees AVX-512 IFMA is available.
            .map(|(b, s)| unsafe { msm_small_group(b, s) })
            .sum();
    }
    // Each `msm_runs` spawns `groups = nwin.div_ceil(8)` (2-3) inner tasks; choose outer chunks
    // so `chunks * groups` saturates physical cores without shrinking `cbits` too far.
    let target_tasks = (n / 80).clamp(1, phys_cores());
    let len = n.div_ceil(target_tasks).max(1);
    chunks!(bases, len)
        .zip(chunks!(scalars, len))
        // SAFETY: caller guarantees AVX-512 IFMA is available.
        .map(|(b, s)| unsafe { msm_runs(b, s, lane_window(b.len())) })
        .sum()
}
fn lane_window(n: usize) -> usize {
    match n {
        0..=23 => 4,
        24..=47 => 5,
        48..=320 => 6,
        321..=1024 => 7,
        1025..=4096 => 8,
        _ => 9,
    }
}
/// Inversion-free 8-lane IFMA 4-bit GLV window MSM (`padd_9m`, up to 4 points = 8 GLV lanes).
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn msm_small_group(bases: &[EdwardsAffine], scalars: &[Fr]) -> EdwardsProjective {
    debug_assert!(!bases.is_empty() && bases.len() <= 4);
    let (c, id, zero) = (context(), PtL::id(context()), [_mm512_setzero_si512(); 5]);
    let (mut u, mut neg_mask, mut padded) = ([0u128; 8], 0u8, [EdwardsAffine::zero(); 8]);
    for i in 0..bases.len() {
        let (k1, k2) = decompose(&scalars[i]);
        (u[i], u[4 + i]) = (k1.unsigned_abs(), k2.unsigned_abs());
        neg_mask |= (u8::from(k1 < 0) << i) | (u8::from(k2 < 0) << (4 + i));
        (padded[i], padded[4 + i]) = (bases[i], bases[i]);
    }
    let (x, y) = load_aff8(c, &padded, 0);
    let p_all = PtL {
        x,
        y,
        t: mont_mul(c, &x, &y),
        z: c.one,
    };
    let p_base = PtL::sel(0xf0, &p_all, &psi_proj(c, &p_all));
    let p_signed = PtL::sel(neg_mask, &p_base, &PtL::neg(c, &p_base));
    let (mut tbl, mut tbl_dt) = ([id; 9], [zero; 9]);
    (tbl[1], tbl_dt[1]) = (p_signed, mont_mul(c, &p_signed.t, &c.d));
    for j in 2..=8 {
        tbl[j] = if j & 1 == 0 {
            pdbl::<true>(c, &tbl[j / 2])
        } else {
            padd_9m(c, &tbl[j - 1], &tbl[1], &tbl_dt[1])
        };
        tbl_dt[j] = mont_mul(c, &tbl[j].t, &c.d);
    }
    let (mut digs, mut tmp) = ([[0i8; 8]; 32], [0i64; 32]);
    for l in 0..8 {
        make_digits(u[l], 4, &mut tmp);
        for w in 0..32 {
            digs[w][l] = tmp[w] as i8;
        }
    }
    let select_step = |row: &[i8; 8]| -> (PtL, L5, u8) {
        let (mut abs_m, mut neg_m, mut nz): ([u8; 9], u8, u8) = ([0; 9], 0, 0);
        for l in 0..8 {
            let d = row[l];
            if d != 0 {
                abs_m[d.unsigned_abs() as usize] |= 1 << l;
                neg_m |= u8::from(d < 0) << l;
                nz |= 1 << l;
            }
        }
        let (mut pt, mut dt) = (id, zero);
        for j in 1..=8 {
            if abs_m[j] != 0 {
                pt = PtL::sel(abs_m[j], &pt, &tbl[j]);
                dt = sel(abs_m[j], &dt, &tbl_dt[j]);
            }
        }
        if neg_m != 0 {
            pt = PtL::sel(neg_m, &pt, &PtL::neg(c, &pt));
            dt = sel(neg_m, &dt, &sub(c, &zero, &dt));
        }
        (pt, dt, nz)
    };
    let mut acc = select_step(&digs[31]).0;
    for w in (0..31).rev() {
        let (q, qdt, nz) = select_step(&digs[w]);
        for _ in 0..3 {
            acc = pdbl::<false>(c, &acc);
        }
        acc = if nz != 0 {
            padd_9m(c, &pdbl::<true>(c, &acc), &q, &qdt)
        } else if w == 0 {
            pdbl::<true>(c, &acc)
        } else {
            pdbl::<false>(c, &acc)
        };
    }
    unlane_pt(c, &acc).into_iter().sum()
}
/// Computes `out[i] = (g_l[i] + scalar * g_r[i]).into_affine()` in parallel 8-lane IFMA (4-bit GLV wNAF).
pub(crate) fn fold_bases_affine(
    g_l: &[EdwardsAffine],
    g_r: &[EdwardsAffine],
    scalar: Fr,
) -> Option<Vec<EdwardsAffine>> {
    if !available() || g_l.len() < 4 {
        return None;
    }
    assert_eq!(g_l.len(), g_r.len());
    let (k1, k2) = decompose(&scalar);
    let ((w1, l1), (w2, l2)) = (wnaf4(k1.unsigned_abs()), wnaf4(k2.unsigned_abs()));
    let (len, neg1, neg2) = (l1.max(l2), k1 < 0, k2 < 0);
    let mut out = vec![EdwardsAffine::zero(); g_l.len()];
    let run = |(l_ch, r_ch, o_ch): (&[EdwardsAffine], &[EdwardsAffine], &mut [EdwardsAffine])| {
        // SAFETY: `available()` verified above.
        unsafe { fold_chunk(l_ch, r_ch, o_ch, &w1[..len], &w2[..len], neg1, neg2) };
    };
    let cs = if g_l.len() >= 16 {
        g_l.len().div_ceil(phys_cores()).max(8).next_multiple_of(8)
    } else {
        g_l.len()
    };
    chunks!(g_l, cs)
        .zip(chunks!(g_r, cs))
        .zip(chunks_mut!(out, cs))
        .for_each(|((l, r), o)| run((l, r, o)));
    Some(out)
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
#[allow(clippy::too_many_arguments)]
fn fold_groups<const K: usize>(
    c: &Ctx,
    g_l: &[EdwardsAffine],
    g_r: &[EdwardsAffine],
    g0: usize,
    w1: &[i8],
    w2: &[i8],
    neg1: bool,
    neg2: bool,
) -> [PtL; K] {
    let (id, zero) = (PtL::id(c), [_mm512_setzero_si512(); 5]);
    let (mut t1, mut dt1, mut t2, mut dt2) =
        ([[id; 4]; K], [[zero; 4]; K], [[id; 4]; K], [[zero; 4]; K]);
    for ck in 0..K {
        let (rx, ry) = load_aff8(c, g_r, (g0 + ck) * 8);
        let p_raw = PtL {
            x: rx,
            y: ry,
            t: mont_mul(c, &rx, &ry),
            z: c.one,
        };
        let q_raw = psi_proj(c, &p_raw);
        let p1 = if neg1 { PtL::neg(c, &p_raw) } else { p_raw };
        let p2 = if neg2 { PtL::neg(c, &q_raw) } else { q_raw };
        let build = |base: PtL, tbl: &mut [PtL; 4], dts: &mut [L5; 4]| {
            let d2 = pdbl::<true>(c, &base);
            let d2_dt = mont_mul(c, &d2.t, &c.d);
            tbl[0] = base;
            dts[0] = mont_mul(c, &base.t, &c.d);
            for j in 1..4 {
                tbl[j] = padd_9m(c, &tbl[j - 1], &d2, &d2_dt);
                dts[j] = mont_mul(c, &tbl[j].t, &c.d);
            }
        };
        build(p1, &mut t1[ck], &mut dt1[ck]);
        build(p2, &mut t2[ck], &mut dt2[ck]);
    }
    let (mut acc, mut started) = ([id; K], false);
    for i in (0..w1.len()).rev() {
        let (d1, d2) = (w1[i], w2[i]);
        let need_t = d1 != 0 || d2 != 0 || i == 0;
        if started {
            for ck in 0..K {
                acc[ck] = if need_t {
                    pdbl::<true>(c, &acc[ck])
                } else {
                    pdbl::<false>(c, &acc[ck])
                };
            }
        }
        for (d, tbl, dts) in [(d1, &t1, &dt1), (d2, &t2, &dt2)] {
            if d != 0 {
                let idx = (d.unsigned_abs() >> 1) as usize;
                for ck in 0..K {
                    let (q, qdt) = if d < 0 {
                        (PtL::neg(c, &tbl[ck][idx]), sub(c, &zero, &dts[ck][idx]))
                    } else {
                        (tbl[ck][idx], dts[ck][idx])
                    };
                    acc[ck] = if started {
                        padd_9m(c, &acc[ck], &q, &qdt)
                    } else {
                        q
                    };
                }
                started = true;
            }
        }
    }
    core::array::from_fn(|ck| {
        let (lx, ly) = load_aff8(c, g_l, (g0 + ck) * 8);
        if !started {
            PtL {
                x: lx,
                y: ly,
                t: c.one,
                z: c.one,
            }
        } else {
            let ldt = mont_mul(c, &mont_mul(c, &lx, &ly), &c.d);
            madd_8m(c, &acc[ck], &lx, &ly, &add(c, &lx, &ly), &ldt)
        }
    })
}
#[target_feature(enable = "avx512f,avx512ifma")]
#[allow(clippy::too_many_arguments)]
unsafe fn fold_chunk(
    g_l: &[EdwardsAffine],
    g_r: &[EdwardsAffine],
    out: &mut [EdwardsAffine],
    w1: &[i8],
    w2: &[i8],
    neg1: bool,
    neg2: bool,
) {
    let (c, n, ng) = (context(), g_l.len(), g_l.len().div_ceil(8));
    let (mut xs, mut ys, mut zs) = (vec![c.one; ng], vec![c.one; ng], vec![c.one; ng]);
    let mut g = 0;
    while g + 2 <= ng {
        let res = fold_groups::<2>(c, g_l, g_r, g, w1, w2, neg1, neg2);
        (0..2).for_each(|k| (xs[g + k], ys[g + k], zs[g + k]) = (res[k].x, res[k].y, res[k].z));
        g += 2;
    }
    if g < ng {
        let [res] = fold_groups::<1>(c, g_l, g_r, g, w1, w2, neg1, neg2);
        (xs[g], ys[g], zs[g]) = (res.x, res.y, res.z);
    }
    let mut inv_s = InvScratch::new(c, ng);
    invert_block::<false>(c, &zs, &mut inv_s);
    for g in 0..ng {
        let dst = &mut out[g * 8..(g * 8 + 8).min(n)];
        store_affine8(c, &xs[g], &ys[g], &inv_s.inv[g], dst);
    }
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn next_points(
    c: &Ctx,
    pts: &[u64],
    order: &[u64],
    starts: &[i64; 8],
    s: usize,
    m: __mmask8,
) -> AffL {
    let (mut neg, mut rows): (__mmask8, _) = (0, [[_mm512_setzero_si512(); 8]; 3]);
    for l in 0..8 {
        let pos = starts[l] as usize + if (m >> l) & 1 == 1 { s } else { 0 };
        // SAFETY: `order` is non-empty and low 32 bits index a valid 24-word entry in `pts`.
        let e = unsafe { *order.get_unchecked(pos.min(order.len() - 1)) };
        neg |= (((e >> 32) & 1) as u8) << l;
        // SAFETY: `e & 0xffff_ffff` is a valid point index into `pts` (stride `PW` u64s).
        unsafe {
            let base = pts.as_ptr().add((e & 0xffff_ffff) as usize * PW);
            for r in 0..3 {
                rows[r][l] = _mm512_loadu_si512(base.add(r * 8) as *const _);
            }
        }
    }
    let (t0, t1, t2) = (
        transpose8(&rows[0]),
        transpose8(&rows[1]),
        transpose8(&rows[2]),
    );
    let zero = [_mm512_setzero_si512(); 5];
    let (x, y, xy, dt) = (
        [t0[0], t0[1], t0[2], t0[3], t0[4]],
        [t0[5], t0[6], t0[7], t1[0], t1[1]],
        [t1[2], t1[3], t1[4], t1[5], t1[6]],
        [t1[7], t2[0], t2[1], t2[2], t2[3]],
    );
    AffL {
        x: sel(neg, &x, &sub(c, &zero, &x)),
        y,
        xy: sel(neg, &xy, &sub(c, &y, &x)),
        dt: sel(neg, &dt, &sub(c, &zero, &dt)),
    }
}
#[target_feature(enable = "avx512f,avx512ifma")]
#[allow(clippy::too_many_arguments)]
unsafe fn run_batch(
    c: &Ctx,
    pts: &[u64],
    order: &[u64],
    batch: &[(u32, u32, u32); 8],
    fill: usize,
    bptr: *mut u64,
    lane: usize,
    nonempty: &mut [u8],
) {
    let (mut sl, mut ll, mut maxlen) = ([0i64; 8], [0u64; 8], 0u32);
    for l in 0..fill {
        (sl[l], ll[l]) = (batch[l].1 as i64, batch[l].2 as u64);
        maxlen = maxlen.max(batch[l].2);
    }
    let m_valid: __mmask8 = ((1u16 << fill) - 1) as __mmask8;
    let len_v = load_words(&ll);
    // SAFETY: `order` and `pts` satisfy `next_points` preconditions.
    let first = unsafe { next_points(c, pts, order, &sl, 0, m_valid) };
    let mut p = PtL {
        x: first.x,
        y: first.y,
        t: mont_mul(c, &first.x, &first.y),
        z: c.one,
    };
    for s in 1..maxlen as usize {
        let m = _mm512_cmpgt_epi64_mask(len_v, _mm512_set1_epi64(s as i64)) & m_valid;
        // SAFETY: `order` and `pts` satisfy `next_points` preconditions.
        let q = unsafe { next_points(c, pts, order, &sl, s, m) };
        p = PtL::sel(m, &p, &madd_8m(c, &p, &q.x, &q.y, &q.xy, &q.dt));
    }
    // Direct scalar writes avoid Zen 5's high-latency `vpscatterqq` (20 scatters).
    let coords = [
        to_words(&p.x),
        to_words(&p.y),
        to_words(&p.t),
        to_words(&p.z),
    ];
    for l in 0..fill {
        let b = batch[l].0 as usize;
        // SAFETY: `b < nb` and `lane < 8`, so `b * BW + (k * 5 + j) * 8 + lane < nb * BW`.
        unsafe {
            let dst = bptr.add(b * BW + lane);
            for k in 0..4 {
                for j in 0..5 {
                    *dst.add((k * 5 + j) * 8) = coords[k][j][l];
                }
            }
        }
        nonempty[b] |= 1 << lane;
    }
}
struct Tables<'a> {
    digits: &'a [i16],
    pts: &'a [u64],
    nwin: usize,
    nb: usize,
}
fn build_digits(scalars: &[Fr], cbits: usize, nwin: usize) -> Vec<i16> {
    let mut digits = vec![0i16; 2 * scalars.len() * nwin];
    let fill = |sc: &[Fr], dst: &mut [i16]| {
        let mut tmp = [0i64; 32];
        for (i, s) in sc.iter().enumerate() {
            let (k1, k2) = decompose(s);
            for (half, k) in [(0usize, k1), (1usize, k2)] {
                make_digits(k.unsigned_abs(), cbits, &mut tmp[..nwin]);
                let (off, sign) = ((2 * i + half) * nwin, if k < 0 { -1i16 } else { 1i16 });
                for w in 0..nwin {
                    dst[off + w] = sign * tmp[w] as i16;
                }
            }
        }
    };
    if scalars.len() >= 512 {
        let cs = scalars.len().div_ceil(phys_cores()).max(64);
        chunks!(scalars, cs)
            .zip(chunks_mut!(digits, cs * 2 * nwin))
            .for_each(|(sc, dst)| fill(sc, dst));
    } else {
        fill(scalars, &mut digits);
    }
    digits
}
fn combine_windows(ws: &[EdwardsProjective], cbits: usize) -> EdwardsProjective {
    ws[0]
        + ws[1..]
            .iter()
            .rev()
            .fold(EdwardsProjective::zero(), |mut acc, s| {
                acc += s;
                for _ in 0..cbits {
                    acc.double_in_place();
                }
                acc
            })
}
#[target_feature(enable = "avx512f,avx512ifma")]
fn msm_runs(bases: &[EdwardsAffine], scalars: &[Fr], cbits: usize) -> EdwardsProjective {
    let (c, n) = (context(), bases.len());
    if n == 0 {
        return EdwardsProjective::zero();
    }
    let nwin = GLV_BITS.div_ceil(cbits);
    let nb = (1usize << (cbits - 1)).max(1usize << (GLV_BITS - (nwin - 1) * cbits)) + 1;
    assert!(nb - 1 <= i16::MAX as usize);
    let digits = build_digits(scalars, cbits, nwin);
    let mut pts = vec![0u64; 2 * n * PW];
    if n >= 512 {
        let cs = n.div_ceil(phys_cores()).max(64).next_multiple_of(8);
        chunks!(bases, cs)
            .zip(chunks_mut!(pts, cs * 2 * PW))
            .for_each(|(b, o)| prep_points_glv_chunk(c, b, o));
    } else {
        prep_points_glv_chunk(c, bases, &mut pts);
    }
    let tables = Tables {
        digits: &digits,
        pts: &pts,
        nwin,
        nb,
    };
    let groups = nwin.div_ceil(8);
    let sums: Vec<_> = into_iter!(0..groups)
        // SAFETY: `tables` matches `group_sums` preconditions and host has IFMA.
        .map(|g| unsafe { group_sums(&tables, g) })
        .collect();
    combine_windows(&sums.as_flattened()[..nwin], cbits)
}
fn make_digits(u: u128, w: usize, digits: &mut [i64]) {
    let (radix, mut carry, last) = (1u64 << w, 0u64, digits.len() - 1);
    for (i, out) in digits.iter_mut().enumerate() {
        let coef = carry + (((u >> (i * w)) as u64) & (radix - 1));
        carry = (coef + radix / 2) >> w;
        let mut d = (coef as i64) - (carry << w) as i64;
        if i == last {
            d += (carry << w) as i64;
        }
        *out = d;
    }
}
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn group_sums(tables: &Tables<'_>, g: usize) -> [EdwardsProjective; 8] {
    let (
        c,
        &Tables {
            digits,
            pts,
            nwin,
            nb,
        },
    ) = (context(), tables);
    let n = digits.len() / nwin;
    let mut sc = GROUP_SCRATCH.take().unwrap_or_default();
    if sc.by_len.len() < LMAX {
        sc.by_len.resize_with(LMAX, Vec::new);
    }
    if sc.store.len() < nb * BW {
        sc.store.resize(nb * BW, 0);
    }
    sc.nonempty.resize(nb, 0);
    sc.cnt.resize(nb, 0);
    sc.cursor.resize(nb, 0);
    sc.nonempty[..nb].fill(0);
    if sc.order.len() < n {
        sc.order.resize(n, 0);
    }
    let (bptr, mut top) = (sc.store.as_mut_ptr(), 0usize);
    for w in 8 * g..nwin.min(8 * g + 8) {
        let lane = w % 8;
        sc.cnt[..nb].fill(0);
        for i in 0..n {
            let d = digits[i * nwin + w];
            if d != 0 {
                sc.cnt[d.unsigned_abs() as usize] += 1;
            }
        }
        let mut start = 0u32;
        sc.by_len.iter_mut().for_each(Vec::clear);
        for b in 1..nb {
            let len = sc.cnt[b];
            sc.cursor[b] = start;
            if len > 0 {
                sc.by_len[(len as usize).min(LMAX - 1)].push((b as u32, start, len));
                start += len;
                top = top.max(b);
            }
        }
        for i in 0..n {
            let d = digits[i * nwin + w];
            if d != 0 {
                let b = d.unsigned_abs() as usize;
                sc.order[sc.cursor[b] as usize] = (i as u64) | (((d < 0) as u64) << 32);
                sc.cursor[b] += 1;
            }
        }
        let (mut batch, mut fill) = ([(0u32, 0u32, 0u32); 8], 0usize);
        let mut flush = |b: &[(u32, u32, u32); 8], f: usize| {
            // SAFETY: indices in `order` < `pts.len() / PW`, buckets < `nb`, `lane < 8`.
            unsafe { run_batch(c, pts, &sc.order[..n], b, f, bptr, lane, &mut sc.nonempty) };
        };
        for r in sc.by_len.iter().rev().flatten().copied() {
            batch[fill] = r;
            fill += 1;
            if fill == 8 {
                flush(&batch, 8);
                fill = 0;
            }
        }
        if fill > 0 {
            flush(&batch, fill);
        }
    }
    let id = PtL::id(c);
    let id_arr = [id.x, id.y, id.t, id.z];
    let (mut running, mut res) = (id, id);
    for b in (1..=top).rev() {
        let ne = sc.nonempty[b];
        let ld = |k: usize| {
            // SAFETY: `b <= top < nb`, so `b * BW + 160 <= sc.store.len()`.
            core::array::from_fn(|j| unsafe {
                _mm512_mask_loadu_epi64(
                    id_arr[k][j],
                    ne,
                    bptr.add(b * BW + (k * 5 + j) * 8) as *const _,
                )
            })
        };
        let p = PtL {
            x: ld(0),
            y: ld(1),
            t: ld(2),
            z: ld(3),
        };
        running = padd_10m(c, &running, &p);
        res = padd_10m(c, &res, &running);
    }
    let sums = unlane_pt(c, &res);
    GROUP_SCRATCH.set(Some(sc));
    sums
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::element::tests::lanes_under_test;
    use ark_ec::{CurveGroup, VariableBaseMSM};
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    #[test]
    fn lane_msm_small_and_fold_match_ark() {
        if !lanes_under_test() {
            return;
        }
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0xc6);
        for &n in &[0, 1, 2, 3, 4, 5, 7, 8, 16, 17, 48, 64, 129, 256, 330] {
            let (mut b, mut s): (Vec<_>, Vec<_>) = (0..n)
                .map(|_| (EdwardsAffine::rand(&mut rng), Fr::rand(&mut rng)))
                .unzip();
            if n > 3 {
                (b[1], s[2], s[3]) = (EdwardsAffine::zero(), Fr::zero(), -Fr::from(1u64));
            }
            assert_eq!(
                lane_msm().unwrap()(&b, &s),
                EdwardsProjective::msm(&b, &s).unwrap()
            );
        }
        let (b, s): (Vec<_>, Vec<_>) = (0..200)
            .map(|_| (EdwardsAffine::rand(&mut rng), Fr::rand(&mut rng)))
            .unzip();
        let want = EdwardsProjective::msm(&b, &s).unwrap();
        for cbits in 4..=11 {
            // SAFETY: `lanes_under_test()` verified IFMA.
            assert_eq!(unsafe { msm_runs(&b, &s, cbits) }, want);
        }
        for &m in &[4usize, 7, 8, 16, 24, 64] {
            let (gl, gr): (Vec<_>, Vec<_>) = (0..m)
                .map(|_| (EdwardsAffine::rand(&mut rng), EdwardsAffine::rand(&mut rng)))
                .unzip();
            for sc in [
                Fr::zero(),
                Fr::from(1u64),
                -Fr::from(1u64),
                Fr::rand(&mut rng),
            ] {
                let got = fold_bases_affine(&gl, &gr, sc).unwrap();
                for i in 0..m {
                    let exp = EdwardsProjective::from(gl[i]) + EdwardsProjective::from(gr[i]) * sc;
                    assert_eq!(got[i], exp.into_affine());
                }
            }
        }
    }
}
