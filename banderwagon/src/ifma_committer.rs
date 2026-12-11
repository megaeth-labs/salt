//! Eight-lane AVX-512 IFMA fixed-base scalar multiplication and fused commitment updates.
#![allow(clippy::needless_range_loop)]
use crate::{
    ifma::*,
    ifma_normalize::{fr_mod, invert_block, load_xy, store_canonical_xy, store_fr8, InvScratch},
    lanes::LANES,
    salt_committer::window_digit,
    Element, Fq,
};
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::{BandersnatchConfig, EdwardsAffine, EdwardsProjective, Fr};
use ark_ff::{PrimeField, Zero};
use core::arch::x86_64::*;
use salt_macros::{iter, prelude::*};
use std::vec::Vec;

const MAX_WIN: usize = 86;

/// Contiguous 96-byte table entry in IFMA Montgomery form `R = 2^260`: `(x, y, d*x*y)`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub(crate) struct LaneEntry {
    pub(crate) x: [u64; 4],
    pub(crate) y: [u64; 4],
    pub(crate) t: [u64; 4],
}
const _: () = assert!(core::mem::size_of::<LaneEntry>() == 96);

#[derive(Clone, Debug)]
pub(crate) struct LaneTables {
    pub(crate) entries: Vec<Vec<LaneEntry>>,
}

impl LaneTables {
    pub(crate) fn new(tables: &[Vec<EdwardsAffine>]) -> Option<Self> {
        if !available() {
            return None;
        }
        let (f16, d16) = (
            Fq::from(16u64),
            BandersnatchConfig::COEFF_D * Fq::from(16u64),
        );
        let entries = iter!(tables)
            .map(|table| {
                table
                    .iter()
                    .map(|p| LaneEntry {
                        x: (p.x * f16).0 .0,
                        y: (p.y * f16).0 .0,
                        t: (p.x * p.y * d16).0 .0,
                    })
                    .collect()
            })
            .collect();
        Some(Self { entries })
    }
}

struct Steps {
    w: usize,
    n: usize,
    entry: [[u32; LANES]; MAX_WIN],
    neg: [u8; MAX_WIN],
}

impl Steps {
    #[inline]
    fn new(w: usize) -> Self {
        let n = 253 / w + 1;
        assert!(n <= MAX_WIN, "window {w} exceeds stack limit");
        Self {
            w,
            n,
            entry: [[0; LANES]; MAX_WIN],
            neg: [0; MAX_WIN],
        }
    }

    #[inline]
    fn plan(&mut self, scalars: &[Fr]) {
        let (w, n, half_wnd, wnd_size) = (
            self.w,
            self.n,
            (1usize << (self.w - 1)) + 1,
            1usize << self.w,
        );
        self.neg[..n].fill(0);
        for (l, s) in scalars.iter().enumerate() {
            let (words, mut carry) = (s.into_bigint().0, 0usize);
            for i in 0..n {
                let idx = window_digit(&words, w, i) + carry;
                carry = (idx >= half_wnd) as usize;
                let idx = if carry == 1 { wnd_size - idx } else { idx };
                self.neg[i] |= (carry as u8) << l;
                self.entry[i][l] = (idx + i * half_wnd) as u32;
            }
        }
        for l in scalars.len()..LANES {
            for i in 0..n {
                self.entry[i][l] = self.entry[i][0];
            }
        }
    }

    #[target_feature(enable = "avx512f,avx512ifma")]
    unsafe fn eval_into(
        &self,
        c: &Ctx,
        lane: &LaneTables,
        indices: &[usize],
        init: Option<PtL>,
    ) -> PtL {
        let zero = [_mm512_setzero_si512(); 5];
        let ptrs: [*const LaneEntry; LANES] =
            core::array::from_fn(|l| lane.entries[indices[l.min(indices.len() - 1)]].as_ptr());
        let prefetch = |i: usize| {
            if i < self.n {
                for l in 0..LANES {
                    // SAFETY: `self.entry[i][l]` is below `lane.entries[g].len()`.
                    unsafe {
                        let p = ptrs[l].add(self.entry[i][l] as usize) as *const i8;
                        _mm_prefetch(p, _MM_HINT_T0);
                        _mm_prefetch(p.add(64), _MM_HINT_T0);
                    }
                }
            }
        };
        let load_step = |i: usize| -> (L5, L5, L5) {
            let (mut rows, mut halves) = (
                [_mm512_setzero_si512(); LANES],
                [_mm256_setzero_si256(); LANES],
            );
            for l in 0..LANES {
                // SAFETY: `LaneEntry` is 96 bytes (`x, y` in first 64B, `t` in last 32B).
                unsafe {
                    let p = ptrs[l].add(self.entry[i][l] as usize) as *const u8;
                    rows[l] = _mm512_loadu_si512(p as *const _);
                    halves[l] = _mm256_loadu_si256(p.add(64) as *const _);
                }
            }
            let w = transpose8(&rows);
            let (x, y, t) = (
                words_to_limbs(c, &[w[0], w[1], w[2], w[3]]),
                words_to_limbs(c, &[w[4], w[5], w[6], w[7]]),
                words_to_limbs(c, &transpose4(&halves)),
            );
            let neg = self.neg[i];
            (
                sel(neg, &x, &sub(c, &zero, &x)),
                y,
                sel(neg, &t, &sub(c, &zero, &t)),
            )
        };
        for i in 0..3 {
            prefetch(i);
        }
        let (mut acc, start) = match init {
            Some(p) => (p, 0),
            None => {
                let (x0, y0, _) = load_step(0);
                (
                    PtL {
                        x: x0,
                        y: y0,
                        t: mont_mul(c, &x0, &y0),
                        z: c.one,
                    },
                    1,
                )
            }
        };
        for i in start..self.n {
            prefetch(i + 2);
            let (x, y, t) = load_step(i);
            acc = madd_8m(c, &acc, &x, &y, &add(c, &x, &y), &t);
        }
        acc
    }
}

#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) unsafe fn mul_index_batch(
    lane: &LaneTables,
    w: usize,
    scalars: &[Fr],
    indices: &[usize],
) -> Vec<EdwardsProjective> {
    let (c, mut out, mut steps) = (context(), Vec::with_capacity(scalars.len()), Steps::new(w));
    for (s, g) in scalars.chunks(LANES).zip(indices.chunks(LANES)) {
        steps.plan(s);
        // SAFETY: `steps` plans at `w` and all `g` are in bounds per contract.
        let acc = unsafe { steps.eval_into(c, lane, g, None) };
        out.extend_from_slice(&unlane_pt(c, &acc)[..s.len()]);
    }
    out
}

#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) unsafe fn sum_terms_lanes(
    lane: &LaneTables,
    w: usize,
    mut terms: impl Iterator<Item = (usize, Fr)>,
) -> EdwardsProjective {
    let (c, id) = (context(), PtL::id(context()));
    let (mut sum, mut has_any, mut steps) = (id, false, Steps::new(w));
    let (mut s_buf, mut g_buf) = ([Fr::zero(); LANES], [0usize; LANES]);
    loop {
        let mut fill = 0usize;
        while fill < LANES {
            let Some((idx, sc)) = terms.next() else { break };
            if !sc.is_zero() {
                (g_buf[fill], s_buf[fill]) = (idx, sc);
                fill += 1;
            }
        }
        if fill == 0 {
            break;
        }
        steps.plan(&s_buf[..fill]);
        // SAFETY: `steps` plans at `w` and all `g_buf` are in bounds per contract.
        let mut pt = unsafe { steps.eval_into(c, lane, &g_buf[..fill], None) };
        if fill < LANES {
            pt = PtL::sel(((1u16 << fill) - 1) as __mmask8, &id, &pt);
        }
        sum = if has_any { padd_10m(c, &sum, &pt) } else { pt };
        has_any = true;
        if fill < LANES {
            break;
        }
    }
    if has_any {
        unlane_pt(c, &sum).into_iter().sum()
    } else {
        EdwardsProjective::zero()
    }
}

/// Fused fixed-base node commitment update: `new[j] = old[j] + sum(sc * G[pos])` and optional `dfr`.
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
    const BLK_G: usize = 64;
    let n = old.len();
    assert!(offsets.len() == n + 1 && out_new.len() == n);
    let (c, m, need_fr) = (context(), fr_mod(), out_dfr.is_some());

    // Partition nodes into single-delta (sorted by `pos` for L2 table locality) and multi-delta (sorted by descending len).
    let (mut singles, mut multis) = (Vec::with_capacity(n), Vec::new());
    for j in 0..n {
        let len = offsets[j + 1] - offsets[j];
        match len {
            0 => {
                out_new[j] = old[j];
                if let Some(ref mut dfr) = out_dfr {
                    dfr[j] = Fr::zero();
                }
            }
            1 => singles.push(j as u32),
            _ => multis.push((len, j as u32)),
        }
    }
    if singles.len() >= 64 {
        let (mut cnt, mut off, mut sum) = ([0u32; 256], [0u32; 256], 0u32);
        for &j in &singles {
            cnt[pos[offsets[j as usize] as usize] as usize] += 1;
        }
        for b in 0..256 {
            off[b] = sum;
            sum += cnt[b];
        }
        let mut tmp = vec![0u32; singles.len()];
        for &j in &singles {
            let b = pos[offsets[j as usize] as usize] as usize;
            tmp[off[b] as usize] = j;
            off[b] += 1;
        }
        singles = tmp;
    } else {
        singles.sort_unstable_by_key(|&j| pos[offsets[j as usize] as usize]);
    }
    if multis.len() > 1 {
        multis.sort_unstable_by(|&(l1, j1), &(l2, j2)| {
            l2.cmp(&l1).then_with(|| {
                pos[offsets[j1 as usize] as usize].cmp(&pos[offsets[j2 as usize] as usize])
            })
        });
    }

    let mut steps = Steps::new(w);
    let mut inv_s = InvScratch::new(c, BLK_G * 2);
    let (mut xs, mut ys, mut zs, mut dens) = (
        vec![c.one; BLK_G],
        vec![c.one; BLK_G],
        vec![c.one; BLK_G],
        vec![c.one; BLK_G * 2],
    );
    let mut grp_nodes = [[0u32; LANES]; BLK_G];
    let mut grp_fill = [0usize; BLK_G];
    let mut grp_old_fr = [None::<Fr>; BLK_G];
    let (mut mixed_ox, mut mixed_oy): (Vec<L5>, Vec<L5>) =
        (Vec::with_capacity(BLK_G), Vec::with_capacity(BLK_G));
    let mut cached_old: Option<([u8; 64], PtL, Fr)> = None;
    let mut ng = 0usize;

    macro_rules! flush_block {
        () => {
            if ng > 0 {
                let mut buf8 = [[0u8; 64]; LANES];
                if let Some(dfr) = out_dfr.as_deref_mut() {
                    for g in 0..ng {
                        dens[g] = mont_mul(c, &zs[g], &ys[g]);
                    }
                    dens[ng..ng + mixed_oy.len()].copy_from_slice(&mixed_oy);
                    invert_block::<true>(c, &dens[..ng + mixed_oy.len()], &mut inv_s);
                    let mut mi = 0usize;
                    for g in 0..ng {
                        let zy_inv = inv_s.inv[g];
                        let (z_inv, y_inv) =
                            (mont_mul(c, &zy_inv, &ys[g]), mont_mul(c, &zy_inv, &zs[g]));
                        // SAFETY: `buf8` holds 8 contiguous 64-byte records.
                        unsafe { store_canonical_xy(c, &xs[g], &ys[g], &z_inv, buf8.as_mut_ptr()) };
                        let mut nfr = [Fr::zero(); LANES];
                        store_fr8(c, m, &canon(c, &mont_mul(c, &xs[g], &y_inv)), &mut nfr);
                        let ofr = if let Some(f) = grp_old_fr[g] {
                            [f; LANES]
                        } else {
                            let mut tmp = [Fr::zero(); LANES];
                            store_fr8(
                                c,
                                m,
                                &canon(c, &mont_mul(c, &mixed_ox[mi], &inv_s.inv[ng + mi])),
                                &mut tmp,
                            );
                            mi += 1;
                            tmp
                        };
                        for l in 0..grp_fill[g] {
                            let idx = grp_nodes[g][l] as usize;
                            (out_new[idx], dfr[idx]) = (buf8[l], nfr[l] - ofr[l]);
                        }
                    }
                } else {
                    invert_block::<true>(c, &zs[..ng], &mut inv_s);
                    for g in 0..ng {
                        // SAFETY: `buf8` holds 8 contiguous 64-byte records.
                        unsafe {
                            store_canonical_xy(c, &xs[g], &ys[g], &inv_s.inv[g], buf8.as_mut_ptr())
                        };
                        for l in 0..grp_fill[g] {
                            out_new[grp_nodes[g][l] as usize] = buf8[l];
                        }
                    }
                }
                mixed_ox.clear();
                mixed_oy.clear();
            }
        };
    }

    let load_old = |recs: &[[u8; 64]; LANES]| -> (PtL, L5, L5) {
        // SAFETY: `recs` holds 8 contiguous 64-byte records.
        let (ox_p, oy_p) = unsafe { load_xy(c, recs.as_ptr()) };
        let (ox, oy) = (mont_mul(c, &ox_p, &c.r2), mont_mul(c, &oy_p, &c.r2));
        (
            PtL {
                x: ox,
                y: oy,
                t: mont_mul(c, &ox, &oy),
                z: c.one,
            },
            ox_p,
            oy_p,
        )
    };

    let multi_ids: Vec<u32> = multis.into_iter().map(|(_, j)| j).collect();
    for list in [&singles[..], &multi_ids[..]] {
        for nodes in list.chunks(LANES) {
            let (fill, g) = (nodes.len(), ng);
            let b0 = old[nodes[0] as usize];
            let mut acc = if (1..fill).all(|l| old[nodes[l] as usize] == b0) {
                let (pt, ofr) = match cached_old {
                    Some((cb, pt, f)) if cb == b0 => (pt, f),
                    _ => {
                        let (pt, _, _) = load_old(&[b0; LANES]);
                        let f = if need_fr {
                            Element::from_bytes_unchecked_uncompressed(b0).map_to_scalar_field()
                        } else {
                            Fr::zero()
                        };
                        cached_old = Some((b0, pt, f));
                        (pt, f)
                    }
                };
                grp_old_fr[g] = Some(ofr);
                pt
            } else {
                let mut recs = [b0; LANES];
                for l in 1..fill {
                    recs[l] = old[nodes[l] as usize];
                }
                let (pt, ox_p, oy_p) = load_old(&recs);
                grp_old_fr[g] = None;
                if need_fr {
                    mixed_ox.push(ox_p);
                    mixed_oy.push(oy_p);
                }
                pt
            };
            let max_k = nodes
                .iter()
                .map(|&j| (offsets[j as usize + 1] - offsets[j as usize]) as usize)
                .max()
                .unwrap_or(0);
            let (mut sc8, mut pos8) = ([Fr::zero(); LANES], [0usize; LANES]);
            for s in 0..max_k {
                for l in 0..fill {
                    let j = nodes[l] as usize;
                    let (st, en) = (offsets[j] as usize, offsets[j + 1] as usize);
                    if st + s < en {
                        (sc8[l], pos8[l]) = (scalars[st + s], pos[st + s] as usize);
                    } else {
                        (sc8[l], pos8[l]) = (Fr::zero(), 0);
                    }
                }
                for l in fill..LANES {
                    (sc8[l], pos8[l]) = (Fr::zero(), 0);
                }
                steps.plan(&sc8);
                // SAFETY: `pos8` entries are validated `< num_bases()` by caller.
                acc = unsafe { steps.eval_into(c, lane, &pos8, Some(acc)) };
            }
            (xs[g], ys[g], zs[g]) = (acc.x, acc.y, acc.z);
            grp_fill[g] = fill;
            grp_nodes[g][..fill].copy_from_slice(nodes);
            ng += 1;
            if ng == BLK_G {
                flush_block!();
                ng = 0;
            }
        }
    }
    flush_block!();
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
        let bases: Vec<_> = (1..=16u64)
            .map(|i| Element::prime_subgroup_generator() * Fr::from(i))
            .collect();
        let mut sc: Vec<_> = (0..25).map(|_| Fr::rand(&mut rng)).collect();
        (sc[0], sc[1], sc[2], sc[8]) = (Fr::zero(), Fr::one(), -Fr::one(), Fr::zero());
        let idx: Vec<_> = (0..25).map(|i| (i * 3) % bases.len()).collect();
        for w in [7, 10] {
            let c = Committer::new(&bases, w);
            for len in [0, 1, 7, 8, 9, 25] {
                let got = c.mul_index_batch(&sc[..len], &idx[..len]);
                assert!((0..len).all(|i| got[i] == c.mul_index(&sc[i], idx[i])));
            }
            let g = Element::prime_subgroup_generator();
            let mut old = vec![(g * Fr::from(77u64)).to_bytes_uncompressed(); 19];
            old[2] = (g * Fr::from(3u64)).to_bytes_uncompressed();
            old[11] = Element::zero_commitment();
            let (mut offs, mut ps, mut scs, mut exp_e) =
                (vec![0u32], Vec::new(), Vec::new(), Vec::new());
            for (j, &o) in old.iter().enumerate() {
                let mut acc = Element::from_bytes_unchecked_uncompressed(o);
                for _ in 0..match j {
                    0 => 0,
                    1..=10 => 1,
                    11..=15 => 3,
                    _ => 5,
                } {
                    let (p, s) = ((rng.next_u64() as usize) % bases.len(), Fr::rand(&mut rng));
                    ps.push(p as u8);
                    scs.push(s);
                    acc += bases[p] * s;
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
        }
    }
}
