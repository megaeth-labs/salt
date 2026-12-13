//! Eight-lane AVX-512 IFMA Short Weierstrass batched-affine fixed-base scalar multiplication
//! (`5M + 1S` per addition, WIN-major 64-byte aligned tables) and fused commitment updates.
#![allow(clippy::needless_range_loop)]
use crate::{
    ifma::*,
    ifma_normalize::{
        fr_mod, fr_to_le_bytes_batch, invert_block, load_xy, store_canon_plain_xy, store_fr8,
        InvScratch,
    },
    lanes::{window_digit, LANES, ZERO_COMMITMENT},
    Fq,
};
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fr};
use ark_ff::{One, Zero};
use core::{arch::x86_64::*, cell::RefCell};
use salt_macros::{iter, prelude::*};
use std::vec::Vec;
const BLK_G: usize = 192;
type SwRef<'a> = (&'a [L5], &'a [L5], &'a [__mmask8]);
type SwMut<'a> = (&'a mut [L5], &'a mut [L5], &'a mut [__mmask8]);
/// 64-byte cache-line-aligned Short Weierstrass entry in IFMA Montgomery form `R = 2^260`: `(X, Y)`.
#[derive(Clone, Copy, Debug)]
#[repr(C, align(64))]
pub(crate) struct LaneEntry {
    pub(crate) x: [u64; 4],
    pub(crate) y: [u64; 4],
}
const _: () =
    assert!(core::mem::size_of::<LaneEntry>() == 64 && core::mem::align_of::<LaneEntry>() == 64);
/// Converts a Short Weierstrass affine point `(X, Y)` back to twisted Edwards `(x, y)`.
#[inline]
pub(crate) fn sw_to_ed_scalar(x_sw: Fq, y_sw: Fq) -> (Fq, Fq) {
    if x_sw.is_zero() && y_sw.is_zero() {
        return (Fq::zero(), Fq::one());
    }
    if y_sw.is_zero() {
        return (Fq::zero(), -Fq::one());
    }
    let (b_m, _, shift) = sw_constants();
    let dx = x_sw - shift;
    let u = dx * b_m;
    (dx / y_sw, (u - Fq::one()) / (u + Fq::one()))
}
/// WIN-major flat SW table: entry `(base, win, idx)` is at `entries[win * win_stride + base * half_wnd + idx]`.
#[derive(Clone, Debug)]
pub(crate) struct LaneTables {
    pub(crate) entries: Vec<LaneEntry>,
    pub(crate) num_bases: usize,
    pub(crate) half_wnd: usize,
    pub(crate) win_stride: usize,
}
impl LaneTables {
    pub(crate) fn new(tables: &[Vec<EdwardsAffine>], w: usize) -> Option<Self> {
        if !available() {
            return None;
        }
        let (_, inv_bm, shift) = sw_constants();
        let (f16, num_bases, half_wnd, nwin) = (
            Fq::from(16u64),
            tables.len(),
            (1 << (w - 1)) + 1,
            253 / w + 1,
        );
        let shift16 = (shift * f16).0 .0;
        let per_base: Vec<Vec<LaneEntry>> = iter!(tables)
            .map(|table| {
                let mut dens: Vec<_> = table
                    .iter()
                    .map(|p| {
                        if p.x.is_zero() {
                            Fq::one()
                        } else {
                            (Fq::one() - p.y) * p.x
                        }
                    })
                    .collect();
                ark_ff::serial_batch_inversion_and_mul(&mut dens, &Fq::one());
                table
                    .iter()
                    .zip(&dens)
                    .map(|(p, &inv)| {
                        if p.x.is_zero() {
                            let x = if p.y == Fq::one() { [0; 4] } else { shift16 };
                            LaneEntry { x, y: [0; 4] }
                        } else {
                            let u_ib = (Fq::one() + p.y) * (inv * p.x) * inv_bm;
                            let inv_x = inv * (Fq::one() - p.y);
                            let (x, y) = (((u_ib + shift) * f16).0 .0, ((u_ib * inv_x) * f16).0 .0);
                            LaneEntry { x, y }
                        }
                    })
                    .collect()
            })
            .collect();
        let win_stride = num_bases * half_wnd;
        let mut entries = vec![
            LaneEntry {
                x: [0; 4],
                y: [0; 4]
            };
            nwin * win_stride
        ];
        for (b, tbl) in per_base.iter().enumerate() {
            for win in 0..nwin {
                let (dst, src) = (win * win_stride + b * half_wnd, win * half_wnd);
                entries[dst..dst + half_wnd].copy_from_slice(&tbl[src..src + half_wnd]);
            }
        }
        Some(Self {
            entries,
            num_bases,
            half_wnd,
            win_stride,
        })
    }
}
#[derive(Default)]
struct SwBuf {
    x: Vec<L5>,
    y: Vec<L5>,
    inf: Vec<__mmask8>,
}
impl SwBuf {
    fn ensure(&mut self, c: &Ctx, n: usize, inf_val: u8) {
        if self.x.len() < n {
            self.x.resize(n, c.one);
            self.y.resize(n, c.one);
            self.inf.resize(n, inf_val);
        }
    }
    fn copy_slot(&mut self, dst: usize, src: &SwBuf, s: usize) {
        (self.x[dst], self.y[dst], self.inf[dst]) = (src.x[s], src.y[s], src.inf[s]);
    }
    fn ref_n(&self, n: usize) -> SwRef<'_> {
        (&self.x[..n], &self.y[..n], &self.inf[..n])
    }
    fn mut_n(&mut self, n: usize) -> SwMut<'_> {
        (&mut self.x[..n], &mut self.y[..n], &mut self.inf[..n])
    }
}
#[derive(Default)]
struct SwScratch {
    dx: Vec<L5>,
    pref: Vec<L5>,
    same_x: Vec<__mmask8>,
}
impl SwScratch {
    fn ensure(&mut self, c: &Ctx, n: usize) {
        if self.dx.len() < n {
            self.dx.resize(n, c.one);
            self.pref.resize(n, c.one);
            self.same_x.resize(n, 0);
        }
    }
}
#[derive(Default)]
struct PlanBuf {
    offs: Vec<[u32; LANES]>,
    negs: Vec<u8>,
    bytes: Vec<[u8; 32]>,
}
impl PlanBuf {
    #[target_feature(enable = "avx512f,avx512ifma")]
    fn plan(
        &mut self,
        w: usize,
        half_wnd: usize,
        scalars: &[Fr],
        indices: &[usize],
    ) -> (usize, usize) {
        let (n, nwin, wnd_size) = (scalars.len(), 253 / w + 1, 1usize << w);
        let g_cnt = n.div_ceil(LANES);
        if self.offs.len() < nwin * g_cnt {
            self.offs.resize(nwin * g_cnt, [0; LANES]);
            self.negs.resize(nwin * g_cnt, 0);
        }
        if self.bytes.len() < n {
            self.bytes.resize(n, [0u8; 32]);
        }
        fr_to_le_bytes_batch(scalars, &mut self.bytes[..n]);
        for g in 0..g_cnt {
            let base_i = g * LANES;
            for i in 0..nwin {
                (self.negs[i * g_cnt + g], self.offs[i * g_cnt + g]) = (0, [0; LANES]);
            }
            for l in 0..LANES.min(n - base_i) {
                let b = &self.bytes[base_i + l];
                let words: [u64; 4] = core::array::from_fn(|j| {
                    u64::from_le_bytes(b[j * 8..j * 8 + 8].try_into().unwrap())
                });
                let (base_off, mut carry) = (indices[base_i + l] * half_wnd, 0usize);
                for i in 0..nwin {
                    let idx = window_digit(&words, w, i) + carry;
                    carry = usize::from(idx >= half_wnd);
                    let row = i * g_cnt + g;
                    self.negs[row] |= (carry as u8) << l;
                    self.offs[row][l] =
                        (base_off + if carry == 1 { wnd_size - idx } else { idx }) as u32;
                }
            }
        }
        (g_cnt, nwin)
    }
    #[inline]
    #[target_feature(enable = "avx512f")]
    unsafe fn pf_row(&self, wptr: *const LaneEntry, row: usize) {
        for &o in &self.offs[row] {
            // SAFETY: caller guarantees `o < win_stride` within `wptr`.
            unsafe { _mm_prefetch(wptr.add(o as usize) as *const i8, _MM_HINT_T0) };
        }
    }
    #[target_feature(enable = "avx512f")]
    unsafe fn load_win(
        &self,
        c: &Ctx,
        lane: &LaneTables,
        i: usize,
        g_cnt: usize,
        dst: &mut SwBuf,
        off: usize,
    ) {
        // SAFETY: `i < nwin` and every planned `self.offs[row][l] < lane.win_stride`.
        unsafe {
            let (wptr, row0) = (lane.entries.as_ptr().add(i * lane.win_stride), i * g_cnt);
            for g in 0..g_cnt {
                if g + 2 < g_cnt {
                    self.pf_row(wptr, row0 + g + 2);
                }
                (dst.x[off + g], dst.y[off + g], dst.inf[off + g]) =
                    load_sw8(c, wptr, &self.offs[row0 + g], self.negs[row0 + g]);
            }
        }
    }
    #[target_feature(enable = "avx512f")]
    unsafe fn load_all_wins(
        &self,
        c: &Ctx,
        lane: &LaneTables,
        g_cnt: usize,
        nwin: usize,
        dst: &mut SwBuf,
    ) {
        let base_ptr = lane.entries.as_ptr();
        // SAFETY: `i < nwin` and every planned offset is `< lane.win_stride`.
        unsafe {
            for i in 0..nwin {
                let (wptr, row0) = (base_ptr.add(i * lane.win_stride), i * g_cnt);
                if i + 1 < nwin {
                    let np = base_ptr.add((i + 1) * lane.win_stride);
                    for g in 0..g_cnt {
                        self.pf_row(np, (i + 1) * g_cnt + g);
                    }
                }
                for g in 0..g_cnt {
                    (dst.x[row0 + g], dst.y[row0 + g], dst.inf[row0 + g]) =
                        load_sw8(c, wptr, &self.offs[row0 + g], self.negs[row0 + g]);
                }
            }
        }
    }
}
struct CachedOld {
    raw: [u8; 64],
    ox: L5,
    oy: L5,
    oxy: L5,
    odt: L5,
    fr: Fr,
}
#[derive(Default)]
struct SwTls {
    s: SwScratch,
    p: PlanBuf,
    a: SwBuf,
    q: SwBuf,
    t: SwBuf,
    idx_v: Vec<usize>,
    sc_v: Vec<Fr>,
    inv_s: Option<InvScratch>,
    old_cache: Vec<CachedOld>,
}
thread_local! { static SW_TLS: RefCell<SwTls> = RefCell::new(SwTls::default()); }
#[cold]
#[target_feature(enable = "avx512f,avx512ifma")]
#[allow(clippy::too_many_arguments)]
fn sw_handle_same_x(
    c: &Ctx,
    same_x: __mmask8,
    x1: &L5,
    y1: &L5,
    y2: &L5,
    out_x: &mut L5,
    out_y: &mut L5,
    out_inf: &mut __mmask8,
) {
    let is_opp = same_x & is_zero(&canon(c, &add_red(c, y1, y2)));
    *out_inf |= is_opp;
    let is_dbl = same_x & !is_opp;
    if is_dbl != 0 {
        let x2 = mont_sqr(c, x1);
        let num = add_red(c, &add_red(c, &add_red(c, &x2, &x2), &x2), &c.sw_a);
        let mut d4 = [
            sel(is_dbl, &c.one, &add_red(c, y1, y1)),
            c.one,
            c.one,
            c.one,
        ];
        batch_inverse_4(c, &mut d4);
        let lam = mont_mul(c, &num, &d4[0]);
        let dx = sub_red(c, &mont_sqr(c, &lam), &add_red(c, x1, x1));
        let dy = sub_red(c, &mont_mul(c, &lam, &sub(c, x1, &dx)), y1);
        (*out_x, *out_y) = (sel(is_dbl, out_x, &dx), sel(is_dbl, out_y, &dy));
    }
}
/// 4-way pipelined Short Weierstrass batched-affine addition: `a += q` across `a.0.len()` groups.
#[target_feature(enable = "avx512f,avx512ifma")]
fn sw_batch_add(
    c: &Ctx,
    (ax, ay, a_inf): SwMut<'_>,
    (qx, qy, q_inf): SwRef<'_>,
    s: &mut SwScratch,
) {
    let b = ax.len();
    if b == 0 {
        return;
    }
    s.ensure(c, b);
    let (dx, pref, same_x) = (&mut s.dx[..b], &mut s.pref[..b], &mut s.same_x[..b]);
    for g in 0..b {
        let d = sub(c, &qx[g], &ax[g]);
        let dz = eq_canon(&d, &c.p) | eq_canon(&d, &c.two_p) | eq_canon(&d, &c.three_p);
        dx[g] = sel(a_inf[g] | q_inf[g] | dz, &d, &c.one);
        same_x[g] = dz & !a_inf[g] & !q_inf[g];
        pref[g] = if g < 4 {
            dx[g]
        } else {
            mont_mul(c, &pref[g - 4], &dx[g])
        };
    }
    let mut ends = [c.one; 4];
    for k in 0..b.min(4) {
        ends[k] = pref[(b - 1 - k) / 4 * 4 + k];
    }
    batch_inverse_4(c, &mut ends);
    let commit = |gi: usize, x3: &L5, y3: &L5, ax: &mut [L5], ay: &mut [L5], a_inf: &mut [u8]| {
        let (keep_a, take_q) = (q_inf[gi], a_inf[gi] & !q_inf[gi]);
        let (mut nx, mut ny, mut ninf) = (
            sel(keep_a, &sel(take_q, x3, &qx[gi]), &ax[gi]),
            sel(keep_a, &sel(take_q, y3, &qy[gi]), &ay[gi]),
            a_inf[gi] & q_inf[gi],
        );
        if same_x[gi] != 0 {
            sw_handle_same_x(
                c, same_x[gi], &ax[gi], &ay[gi], &qy[gi], &mut nx, &mut ny, &mut ninf,
            );
        }
        (ax[gi], ay[gi], a_inf[gi]) = (nx, ny, ninf);
    };
    let mut g = b;
    while g > (b & !3) {
        g -= 1;
        let k = g & 3;
        let inv_dx = if g < 4 {
            ends[k]
        } else {
            let o = mont_mul(c, &ends[k], &pref[g - 4]);
            ends[k] = mont_mul(c, &ends[k], &dx[g]);
            o
        };
        let lam = mont_mul(c, &sub(c, &qy[g], &ay[g]), &inv_dx);
        let x3 = sub_red(c, &mont_sqr(c, &lam), &add_red(c, &ax[g], &qx[g]));
        let y3 = sub_red(c, &mont_mul(c, &lam, &sub(c, &ax[g], &x3)), &ay[g]);
        commit(g, &x3, &y3, ax, ay, a_inf);
    }
    while g >= 4 {
        g -= 4;
        let inv_dx: [L5; 4] = if g == 0 {
            ends
        } else {
            let o = core::array::from_fn(|k| mont_mul(c, &ends[k], &pref[g - 4 + k]));
            (0..4).for_each(|k| ends[k] = mont_mul(c, &ends[k], &dx[g + k]));
            o
        };
        let dy: [L5; 4] = core::array::from_fn(|k| sub(c, &qy[g + k], &ay[g + k]));
        let lam: [L5; 4] = core::array::from_fn(|k| mont_mul(c, &dy[k], &inv_dx[k]));
        let lam2: [L5; 4] = core::array::from_fn(|k| mont_sqr(c, &lam[k]));
        let apq: [L5; 4] = core::array::from_fn(|k| add_red(c, &ax[g + k], &qx[g + k]));
        let x3: [L5; 4] = core::array::from_fn(|k| sub_red(c, &lam2[k], &apq[k]));
        let x1mx3: [L5; 4] = core::array::from_fn(|k| sub(c, &ax[g + k], &x3[k]));
        let ly: [L5; 4] = core::array::from_fn(|k| mont_mul(c, &lam[k], &x1mx3[k]));
        for k in 0..4 {
            let y3 = sub_red(c, &ly[k], &ay[g + k]);
            commit(g + k, &x3[k], &y3, ax, ay, a_inf);
        }
    }
}
/// Binary-tree reduces `cur` rows of `g_cnt` SW groups in place inside `buf`.
#[target_feature(enable = "avx512f,avx512ifma")]
fn sw_tree_reduce(
    c: &Ctx,
    buf: &mut SwBuf,
    g_cnt: usize,
    mut cur: usize,
    stop: usize,
    min_pairs: usize,
    s: &mut SwScratch,
) -> usize {
    while cur > stop && (cur / 2) * g_cnt >= min_pairs {
        let (pairs, carry) = (cur / 2, cur & 1);
        let (p_g, src) = (pairs * g_cnt, (pairs + carry) * g_cnt);
        let ((lx, rx), (ly, ry), (li, ri)) = (
            buf.x.split_at_mut(src),
            buf.y.split_at_mut(src),
            buf.inf.split_at_mut(src),
        );
        sw_batch_add(
            c,
            (&mut lx[..p_g], &mut ly[..p_g], &mut li[..p_g]),
            (&rx[..p_g], &ry[..p_g], &ri[..p_g]),
            s,
        );
        cur = pairs + carry;
    }
    cur
}
#[inline]
#[target_feature(enable = "avx512f")]
unsafe fn load_sw8(
    c: &Ctx,
    wptr: *const LaneEntry,
    offs: &[u32; LANES],
    neg: __mmask8,
) -> (L5, L5, __mmask8) {
    // SAFETY: `offs[l] < win_stride` and `LaneEntry` is 64B aligned.
    let rows = core::array::from_fn(|l| unsafe {
        _mm512_load_si512(wptr.add(offs[l] as usize) as *const _)
    });
    let w = transpose8(&rows);
    let (x, y_raw) = (
        words_to_limbs(c, &[w[0], w[1], w[2], w[3]]),
        words_to_limbs(c, &[w[4], w[5], w[6], w[7]]),
    );
    (
        x,
        sel(neg, &y_raw, &sub_borrow(c.mask, &c.p, &y_raw).0),
        is_zero(&x) & is_zero(&y_raw),
    )
}
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn sw_to_ed_proj(c: &Ctx, x: &L5, y: &L5, inf: __mmask8) -> PtL {
    let zero = [_mm512_setzero_si512(); 5];
    let dx = sub_red(c, x, &c.sw_shift);
    let u = mont_mul(c, &dx, &c.sw_bm);
    let (um1, up1) = (sub_red(c, &u, &c.one), add_red(c, &u, &c.one));
    let pt = PtL {
        x: mont_mul(c, &dx, &up1),
        y: mont_mul(c, y, &um1),
        t: mont_mul(c, &dx, &um1),
        z: mont_mul(c, y, &up1),
    };
    let t2 = PtL {
        x: zero,
        y: sub_red(c, &zero, &c.one),
        t: zero,
        z: c.one,
    };
    PtL::sel(
        inf,
        &PtL::sel(!inf & is_zero(&canon(c, y)), &pt, &t2),
        &PtL::id(c),
    )
}
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn eval_sw_delta(c: &Ctx, lane: &LaneTables, g_cnt: usize, nwin: usize, tls: &mut SwTls) {
    tls.a.ensure(c, g_cnt, 0);
    if g_cnt >= 96 {
        tls.q.ensure(c, g_cnt, 0);
        // SAFETY: `0..nwin` and planned offsets are within `lane`.
        unsafe { tls.p.load_win(c, lane, 0, g_cnt, &mut tls.a, 0) };
        for i in 1..nwin {
            // SAFETY: `i < nwin` and planned offsets are within `lane`.
            unsafe { tls.p.load_win(c, lane, i, g_cnt, &mut tls.q, 0) };
            sw_batch_add(c, tls.a.mut_n(g_cnt), tls.q.ref_n(g_cnt), &mut tls.s);
        }
        return;
    }
    let (half0, rem0) = (nwin / 2, nwin - nwin / 2);
    let (rem_g, half_g) = (rem0 * g_cnt, half0 * g_cnt);
    tls.t.ensure(c, rem_g, 0);
    tls.q.ensure(c, half_g, 0);
    // SAFETY: window indices `< nwin` and offsets within `lane`.
    unsafe {
        for k in 0..half0 {
            tls.p.load_win(c, lane, 2 * k, g_cnt, &mut tls.t, k * g_cnt);
            tls.p
                .load_win(c, lane, 2 * k + 1, g_cnt, &mut tls.q, k * g_cnt);
        }
        if rem0 > half0 {
            tls.p
                .load_win(c, lane, nwin - 1, g_cnt, &mut tls.t, half0 * g_cnt);
        }
    }
    sw_batch_add(c, tls.t.mut_n(half_g), tls.q.ref_n(half_g), &mut tls.s);
    sw_tree_reduce(c, &mut tls.t, g_cnt, rem0, 1, 1, &mut tls.s);
    (0..g_cnt).for_each(|g| tls.a.copy_slot(g, &tls.t, g));
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) unsafe fn mul_index_batch(
    lane: &LaneTables,
    w: usize,
    scalars: &[Fr],
    indices: &[usize],
) -> Vec<EdwardsProjective> {
    if scalars.is_empty() {
        return Vec::new();
    }
    let c = context();
    SW_TLS.with(|cell| {
        let tls = &mut *cell.borrow_mut();
        let (gc, nw) = tls.p.plan(w, lane.half_wnd, scalars, indices);
        // SAFETY: indices validated `< num_bases`.
        unsafe { eval_sw_delta(c, lane, gc, nw, tls) };
        let mut out = Vec::with_capacity(scalars.len());
        for g in 0..gc {
            let pt = sw_to_ed_proj(c, &tls.a.x[g], &tls.a.y[g], tls.a.inf[g]);
            out.extend_from_slice(&unlane_pt(c, &pt)[..LANES.min(scalars.len() - g * LANES)]);
        }
        out
    })
}
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) unsafe fn sum_terms_lanes(
    lane: &LaneTables,
    w: usize,
    terms: impl Iterator<Item = (usize, Fr)>,
) -> EdwardsProjective {
    let c = context();
    SW_TLS.with(|cell| {
        let tls = &mut *cell.borrow_mut();
        tls.idx_v.clear();
        tls.sc_v.clear();
        for (idx, sc) in terms {
            if !sc.is_zero() {
                tls.idx_v.push(idx);
                tls.sc_v.push(sc);
            }
        }
        if tls.sc_v.is_empty() {
            return EdwardsProjective::zero();
        }
        let (g_cnt, nwin) = tls.p.plan(w, lane.half_wnd, &tls.sc_v, &tls.idx_v);
        let total = nwin * g_cnt;
        tls.t.ensure(c, total, 0);
        // SAFETY: `0..nwin` and planned offsets are within `lane`.
        unsafe { tls.p.load_all_wins(c, lane, g_cnt, nwin, &mut tls.t) };
        let cur = sw_tree_reduce(c, &mut tls.t, 1, total, 16, 1, &mut tls.s);
        let to_pt = |g: usize| sw_to_ed_proj(c, &tls.t.x[g], &tls.t.y[g], tls.t.inf[g]);
        let mut acc = [to_pt(0), if cur > 1 { to_pt(1) } else { PtL::id(c) }];
        for g in 2..cur {
            acc[g & 1] = padd_10m(c, &acc[g & 1], &to_pt(g));
        }
        let sum = if cur > 1 {
            padd_10m(c, &acc[0], &acc[1])
        } else {
            acc[0]
        };
        unlane_pt(c, &sum).into_iter().sum()
    })
}
#[target_feature(enable = "avx512f,avx512ifma")]
#[allow(clippy::too_many_arguments)]
fn flush_ed_with_old(
    c: &Ctx,
    deltas: &[PtL],
    node_list: &[u32],
    old: &[[u8; 64]],
    out_new: &mut [[u8; 64]],
    mut out_dfr: Option<&mut [Fr]>,
    inv_opt: &mut Option<InvScratch>,
    old_cache: &mut Vec<CachedOld>,
) {
    enum OldKind {
        Zero,
        Const(Fr),
        Mixed(u32),
    }
    let (ng, need_fr, m, zc) = (deltas.len(), out_dfr.is_some(), fr_mod(), ZERO_COMMITMENT);
    if ng == 0 {
        return;
    }
    let (mut accs, mut dens) = (Vec::with_capacity(ng), Vec::with_capacity(ng));
    let mut old_ed = Vec::with_capacity(if need_fr { ng } else { 0 });
    let mut mixed_old: Vec<(L5, L5, L5, u8)> = Vec::new();
    let zero5 = [_mm512_setzero_si512(); 5];
    for (g, nodes) in node_list.chunks(LANES).enumerate() {
        let first = old[nodes[0] as usize];
        let all_same = nodes.iter().all(|&j| old[j as usize] == first);
        let (acc, kind) = if all_same && first == zc {
            (deltas[g], OldKind::Zero)
        } else if all_same {
            let ci = if let Some(pos) = old_cache.iter().position(|e| e.raw == first) {
                pos
            } else {
                let rec = [first; LANES];
                // SAFETY: `rec` holds 8 contiguous 64-byte commitments.
                let (ox_p, oy_p) = unsafe { load_xy(c, rec.as_ptr()) };
                let (ox, oy) = (mont_mul(c, &ox_p, &c.r2), mont_mul(c, &oy_p, &c.r2));
                let oxy = add(c, &ox, &oy);
                let odt = mont_mul(c, &mont_mul(c, &ox, &oy), &c.d);
                let fr = crate::Element::hash_commitments_scalar(&[first])[0];
                if old_cache.len() >= 8 {
                    old_cache.remove(0);
                }
                old_cache.push(CachedOld {
                    raw: first,
                    ox,
                    oy,
                    oxy,
                    odt,
                    fr,
                });
                old_cache.len() - 1
            };
            let co = &old_cache[ci];
            let acc = madd_8m(c, &deltas[g], &co.ox, &co.oy, &co.oxy, &co.odt);
            (acc, OldKind::Const(co.fr))
        } else {
            let (mut rec, mut zm) = ([zc; LANES], 0u8);
            for (l, &j) in nodes.iter().enumerate() {
                rec[l] = old[j as usize];
                zm |= u8::from(rec[l] == zc) << l;
            }
            // SAFETY: `rec` holds 8 contiguous 64-byte commitments.
            let (ox_p, oy_p) = unsafe { load_xy(c, rec.as_ptr()) };
            let (ox, oy) = (mont_mul(c, &ox_p, &c.r2), mont_mul(c, &oy_p, &c.r2));
            let odt = mont_mul(c, &mont_mul(c, &ox, &oy), &c.d);
            let acc = madd_8m(c, &deltas[g], &ox, &oy, &add(c, &ox, &oy), &odt);
            let oy_safe = sel(is_zero(&oy), &oy, &c.one);
            let mi = mixed_old.len() as u32;
            mixed_old.push((ox, oy_safe, zero5, zm));
            (acc, OldKind::Mixed(mi))
        };
        if need_fr {
            let zy = mont_mul(c, &acc.z, &acc.y);
            match kind {
                OldKind::Mixed(mi) => {
                    let (_, oy, ref mut slot_zy, _) = mixed_old[mi as usize];
                    *slot_zy = zy;
                    dens.push(mont_mul(c, &zy, &oy));
                    old_ed.push(OldKind::Mixed(mi));
                }
                other => {
                    dens.push(zy);
                    old_ed.push(other);
                }
            }
        } else {
            dens.push(acc.z);
        }
        accs.push(acc);
    }
    let inv_s = inv_opt.get_or_insert_with(|| InvScratch::new(c, ng));
    invert_block::<true>(c, &dens, inv_s);
    let mut buf8 = [[0u8; 64]; LANES];
    for (g, nodes) in node_list.chunks(LANES).enumerate() {
        let (acc, inv) = (&accs[g], &inv_s.inv[g]);
        let (inv_z, nfr_p, ofr_arr) = if need_fr {
            match old_ed[g] {
                OldKind::Zero => {
                    let (iz, iy) = (mont_mul(c, inv, &acc.y), mont_mul(c, inv, &acc.z));
                    (iz, canon(c, &mont_mul(c, &acc.x, &iy)), [Fr::zero(); LANES])
                }
                OldKind::Const(fr) => {
                    let (iz, iy) = (mont_mul(c, inv, &acc.y), mont_mul(c, inv, &acc.z));
                    (iz, canon(c, &mont_mul(c, &acc.x, &iy)), [fr; LANES])
                }
                OldKind::Mixed(mi) => {
                    let (ref ox, ref oy, ref zy, zm) = mixed_old[mi as usize];
                    let izy = mont_mul(c, inv, oy);
                    let (iz, iy) = (mont_mul(c, &izy, &acc.y), mont_mul(c, &izy, &acc.z));
                    let mut ofr = [Fr::zero(); LANES];
                    if zm != 0xff {
                        let oz = mont_mul(c, ox, &mont_mul(c, inv, zy));
                        let ofp = sel(zm, &canon(c, &oz), &zero5);
                        store_fr8(c, m, &ofp, &mut ofr);
                    }
                    (iz, canon(c, &mont_mul(c, &acc.x, &iy)), ofr)
                }
            }
        } else {
            (*inv, zero5, [Fr::zero(); LANES])
        };
        let (xp, yp) = (
            canon(c, &mont_mul(c, &acc.x, &inv_z)),
            canon(c, &mont_mul(c, &acc.y, &inv_z)),
        );
        // SAFETY: `buf8` holds 8 contiguous 64-byte records.
        unsafe { store_canon_plain_xy(c, &xp, &yp, buf8.as_mut_ptr()) };
        if let Some(dfr) = out_dfr.as_deref_mut() {
            let mut nfr = [Fr::zero(); LANES];
            store_fr8(c, m, &nfr_p, &mut nfr);
            for (l, &j) in nodes.iter().enumerate() {
                (out_new[j as usize], dfr[j as usize]) = (buf8[l], nfr[l] - ofr_arr[l]);
            }
        } else {
            nodes
                .iter()
                .enumerate()
                .for_each(|(l, &j)| out_new[j as usize] = buf8[l]);
        }
    }
}
#[target_feature(enable = "avx512f,avx512ifma")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn commit_add_nodes(
    lane: &LaneTables,
    w: usize,
    old: &[[u8; 64]],
    offsets: &[u32],
    pos: &[u8],
    scalars: &[Fr],
    out_new: &mut [[u8; 64]],
    mut out_dfr: Option<&mut [Fr]>,
) {
    let (c, n) = (context(), old.len());
    assert!(offsets.len() == n + 1 && out_new.len() == n);
    let (mut singles, mut multis) = (Vec::with_capacity(n), Vec::new());
    for j in 0..n {
        match offsets[j + 1] - offsets[j] {
            0 => {
                out_new[j] = old[j];
                if let Some(ref mut dfr) = out_dfr {
                    dfr[j] = Fr::zero();
                }
            }
            1 => singles.push(j as u32),
            len => multis.push((len, j as u32)),
        }
    }
    if singles.len() >= 64 {
        let (mut off, mut sum) = ([0u32; 256], 0u32);
        singles
            .iter()
            .for_each(|&j| off[pos[offsets[j as usize] as usize] as usize] += 1);
        off.iter_mut().for_each(|o| (*o, sum) = (sum, sum + *o));
        let mut tmp = vec![0u32; singles.len()];
        for &j in &singles {
            let b = pos[offsets[j as usize] as usize] as usize;
            (tmp[off[b] as usize], off[b]) = (j, off[b] + 1);
        }
        singles = tmp;
    } else {
        singles.sort_unstable_by_key(|&j| pos[offsets[j as usize] as usize]);
    }
    SW_TLS.with(|cell| {
        let tls = &mut *cell.borrow_mut();
        for blk in singles.chunks(BLK_G * LANES) {
            tls.sc_v.clear();
            tls.idx_v.clear();
            for &j in blk {
                let st = offsets[j as usize] as usize;
                tls.sc_v.push(scalars[st]);
                tls.idx_v.push(pos[st] as usize);
            }
            let (gc, nw) = tls.p.plan(w, lane.half_wnd, &tls.sc_v, &tls.idx_v);
            // SAFETY: `idx_v` entries are `< num_bases`.
            unsafe { eval_sw_delta(c, lane, gc, nw, tls) };
            let deltas: Vec<PtL> = (0..gc)
                .map(|g| sw_to_ed_proj(c, &tls.a.x[g], &tls.a.y[g], tls.a.inf[g]))
                .collect();
            let dfr = out_dfr.as_deref_mut();
            flush_ed_with_old(
                c,
                &deltas,
                blk,
                old,
                out_new,
                dfr,
                &mut tls.inv_s,
                &mut tls.old_cache,
            );
        }
        multis.sort_unstable_by_key(|b| core::cmp::Reverse(b.0));
        for blk in multis.chunks(BLK_G * LANES) {
            let (m_cnt, g_cnt, max_len) = (blk.len(), blk.len().div_ceil(LANES), blk[0].0 as usize);
            let d_stripe = (BLK_G / g_cnt).clamp(1, max_len);
            let slots = d_stripe * g_cnt;
            let mut acc = SwBuf::default();
            acc.ensure(c, slots, 0xff);
            let mut active = Vec::with_capacity(slots);
            for d0 in (0..max_len).step_by(d_stripe) {
                let dk_max = d_stripe.min(max_len - d0);
                tls.sc_v.clear();
                tls.idx_v.clear();
                active.clear();
                for k in 0..dk_max {
                    let di = d0 + k;
                    for g in 0..g_cnt {
                        let base_m = g * LANES;
                        if (blk[base_m].0 as usize) <= di {
                            break;
                        }
                        let fill = LANES.min(m_cnt - base_m);
                        active.push(k * g_cnt + g);
                        for l in 0..LANES {
                            let (s, p) = if l < fill && di < blk[base_m + l].0 as usize {
                                let raw = offsets[blk[base_m + l].1 as usize] as usize + di;
                                (scalars[raw], pos[raw] as usize)
                            } else {
                                (Fr::zero(), 0)
                            };
                            tls.sc_v.push(s);
                            tls.idx_v.push(p);
                        }
                    }
                }
                let act = active.len();
                if act == 0 {
                    break;
                }
                let (gc, nw) = tls.p.plan(w, lane.half_wnd, &tls.sc_v, &tls.idx_v);
                // SAFETY: `idx_v` entries are `< num_bases`.
                unsafe { eval_sw_delta(c, lane, gc, nw, tls) };
                if d0 == 0 {
                    active
                        .iter()
                        .enumerate()
                        .for_each(|(i, &s)| acc.copy_slot(s, &tls.a, i));
                } else if act == dk_max * g_cnt {
                    sw_batch_add(c, acc.mut_n(act), tls.a.ref_n(act), &mut tls.s);
                } else {
                    tls.t.ensure(c, act, 0);
                    active
                        .iter()
                        .enumerate()
                        .for_each(|(i, &s)| tls.t.copy_slot(i, &acc, s));
                    sw_batch_add(c, tls.t.mut_n(act), tls.a.ref_n(act), &mut tls.s);
                    active
                        .iter()
                        .enumerate()
                        .for_each(|(i, &s)| acc.copy_slot(s, &tls.t, i));
                }
            }
            let cur_d = sw_tree_reduce(c, &mut acc, g_cnt, d_stripe, 1, 8, &mut tls.s);
            let mut deltas: Vec<PtL> = (0..g_cnt)
                .map(|g| sw_to_ed_proj(c, &acc.x[g], &acc.y[g], acc.inf[g]))
                .collect();
            for row in 1..cur_d {
                for g in 0..g_cnt {
                    let i = row * g_cnt + g;
                    let pt = sw_to_ed_proj(c, &acc.x[i], &acc.y[i], acc.inf[i]);
                    deltas[g] = padd_10m(c, &deltas[g], &pt);
                }
            }
            let m_nodes: Vec<u32> = blk.iter().map(|&(_, j)| j).collect();
            let dfr = out_dfr.as_deref_mut();
            flush_ed_with_old(
                c,
                &deltas,
                &m_nodes,
                old,
                out_new,
                dfr,
                &mut tls.inv_s,
                &mut tls.old_cache,
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        element::{tests::lanes_under_test, Element},
        salt_committer::Committer,
    };
    use ark_ff::{One, UniformRand, Zero};
    use rand_chacha::rand_core::{RngCore, SeedableRng};
    #[test]
    fn lane_mul_index_and_commit_add_match_scalar() {
        if !lanes_under_test() {
            return;
        }
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(42);
        let g = Element::prime_subgroup_generator();
        let bases: Vec<_> = (1..=16u64).map(|i| g * Fr::from(i)).collect();
        let mut sc: Vec<_> = (0..25).map(|_| Fr::rand(&mut rng)).collect();
        (sc[0], sc[1], sc[2], sc[8]) = (Fr::zero(), Fr::one(), -Fr::one(), Fr::zero());
        let idx: Vec<_> = (0..25).map(|i| (i * 3) % bases.len()).collect();
        for w in [7, 10] {
            let c = Committer::new(&bases, w);
            for len in [0, 1, 7, 8, 9, 25] {
                let got = c.mul_index_batch(&sc[..len], &idx[..len]);
                assert!((0..len).all(|i| got[i] == c.mul_index(&sc[i], idx[i])));
            }
            let mut old = vec![(g * Fr::from(77u64)).to_bytes_uncompressed(); 22];
            (old[1], old[2], old[3], old[11]) = (
                bases[0].to_bytes_uncompressed(),
                (-bases[0]).to_bytes_uncompressed(),
                (g * Fr::from(3u64)).to_bytes_uncompressed(),
                Element::zero_commitment(),
            );
            let (mut offs, mut ps, mut scs, mut exp_e) =
                (vec![0u32], Vec::new(), Vec::new(), Vec::new());
            for (j, &o) in old.iter().enumerate() {
                let mut acc = Element::from_bytes_unchecked_uncompressed(o);
                if j == 1 || j == 2 {
                    ps.push(0);
                    scs.push(Fr::one());
                    acc += bases[0];
                } else {
                    for _ in 0..match j {
                        0 => 0,
                        3..=12 => 1,
                        13..=17 => 3,
                        _ => 5,
                    } {
                        let (p, s) = ((rng.next_u64() as usize) % bases.len(), Fr::rand(&mut rng));
                        ps.push(p as u8);
                        scs.push(s);
                        acc += bases[p] * s;
                    }
                }
                offs.push(ps.len() as u32);
                exp_e.push(acc);
            }
            let exp_c = Element::batch_to_commitments(&exp_e);
            let exp_fr: Vec<_> = Element::hash_commitments(&exp_c)
                .into_iter()
                .zip(Element::hash_commitments(&old))
                .map(|(n, o)| n - o)
                .collect();
            assert_eq!(
                c.commit_add_nodes(&old, &offs, &ps, &scs, true),
                (exp_c.clone(), exp_fr)
            );
            assert_eq!(
                c.commit_add_nodes(&old, &offs, &ps, &scs, false),
                (exp_c, Vec::new())
            );
            // Exercise constant-old cache hit, eviction (>8 distinct values), and zero-old chunks.
            for k in 0..10u64 {
                let raw = if k == 0 {
                    Element::zero_commitment()
                } else {
                    (g * Fr::from(100 + k)).to_bytes_uncompressed()
                };
                let old_c = vec![raw; 11];
                let offs_c: Vec<u32> = (0..=11).collect();
                let ps_c: Vec<u8> = (0..11).map(|i| (i % bases.len()) as u8).collect();
                let scs_c: Vec<Fr> = (0..11).map(|_| Fr::rand(&mut rng)).collect();
                let base_e = Element::from_bytes_unchecked_uncompressed(raw);
                let exp_e: Vec<_> = (0..11)
                    .map(|i| base_e + bases[ps_c[i] as usize] * scs_c[i])
                    .collect();
                let exp_c = Element::batch_to_commitments(&exp_e);
                let exp_fr: Vec<_> = Element::hash_commitments(&exp_c)
                    .into_iter()
                    .zip(Element::hash_commitments(&old_c))
                    .map(|(n, o)| n - o)
                    .collect();
                assert_eq!(
                    c.commit_add_nodes(&old_c, &offs_c, &ps_c, &scs_c, true),
                    (exp_c.clone(), exp_fr)
                );
                assert_eq!(
                    c.commit_add_nodes(&old_c, &offs_c, &ps_c, &scs_c, false),
                    (exp_c, Vec::new())
                );
            }
        }
    }
}
