//! Compact L2-resident BGMW (Brickell–Gordon–McCurley–Wilson) fixed-base multi-scalar
//! multiplication with signed `c = 10`-bit digits and ZERO window doublings.
//!
//! For `m` fixed generators `B_0, ..., B_{m-1}` (for SALT's CRS: `m = 257`, i.e., `G[0..256]`
//! followed by `Q`), this table stores only the `K = ceil(253 / 10) = 26` radix powers
//! `[2^(10·k)] · B_i` for `k = 0..26`, `i = 0..m`:
//! - `257 × 26 = 6,682` precomputed affine points total.
//! - Compact AVX-512 IFMA layout: `64 B (x, y) + 32 B (d·x·y) = 96 B/point` → **641.5 KiB**
//!   total (**100% resident in a single Zen 5 core's 1 MiB L2 cache**!).
//! - Signed `c = 10` digit recentering (`make_digits`) maps every scalar
//!   digit to `[-512, +511]` (top window `k = 25` to `[0, 8]`), so all `26` windows accumulate
//!   into a SINGLE set of `2^(c - 1) = 512` buckets with **ZERO window doublings** (~6,682
//!   `8M` mixed additions + 512-bucket reduction vs ~16,960 curve ops in variable-base Pippenger).
//! - On `x86_64` with AVX-512 IFMA, both bucket accumulation (longest-first 8-lane runs with
//!   `8M` `mont_mul_x2` mixed additions) and the 512-bucket reduction (8 parallel 64-bucket
//!   lanes = 64 steps × 2 `padd` + 6 scalar doublings) execute 8-wide in ZMM registers.

use crate::element::Element;
use crate::windowed::make_digits;
use ark_ec::CurveGroup;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ff::{AdditiveGroup, BigInt, Field, PrimeField, Zero};
use salt_macros::iter;
use salt_macros::prelude::*;
use std::{vec, vec::Vec};

/// Signed-digit window width `c = 10` bits: `2^9 = 512` signed buckets, `K = 26` windows.
pub const BGMW_C: usize = 10;
/// Number of `c = 10`-bit windows covering the 253-bit Bandersnatch scalar field `Fr`.
pub const BGMW_WINDOWS: usize = 253usize.div_ceil(BGMW_C); // 26
/// Number of signed magnitude buckets `2^(c - 1) = 512` (bucket magnitudes `1..=512`).
pub const BGMW_NUM_BUCKETS: usize = 1 << (BGMW_C - 1); // 512

/// Compact L2-resident BGMW (`c = 10`) fixed-base table for fast MSMs over fixed generators.
#[derive(Clone, Debug)]
pub struct BgmwTable {
    num_bases: usize,
    /// Portable affine points `[2^(10·k)] · B_i` indexed at `i * BGMW_WINDOWS + k`.
    table: Vec<EdwardsAffine>,
    /// Compact 96 B/point AVX-512 IFMA table (`641.5 KiB` for 257 bases), built only when
    /// `avx512f + avx512ifma` is available at runtime.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    ifma: Option<ifma_bgmw::BgmwIfmaTable>,
}

impl BgmwTable {
    /// Precomputes the `m × 26` BGMW table (`[2^(10·k)] · bases[i]`) for `bases`.
    pub fn new(bases: &[Element]) -> Self {
        let num_bases = bases.len();
        let per_base: Vec<Vec<EdwardsAffine>> = iter!(bases)
            .map(|base| {
                let mut proj = Vec::with_capacity(BGMW_WINDOWS);
                let mut cur = base.0;
                for k in 0..BGMW_WINDOWS {
                    proj.push(cur);
                    if k + 1 < BGMW_WINDOWS {
                        for _ in 0..BGMW_C {
                            cur.double_in_place();
                        }
                    }
                }
                EdwardsProjective::normalize_batch(&proj)
            })
            .collect();

        let mut table = Vec::with_capacity(num_bases * BGMW_WINDOWS);
        for base_pts in per_base {
            table.extend_from_slice(&base_pts);
        }

        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        let ifma = ifma_bgmw::BgmwIfmaTable::new(&table);

        Self {
            num_bases,
            table,
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            ifma,
        }
    }

    /// Number of fixed bases covered by this table.
    #[inline]
    pub fn num_bases(&self) -> usize {
        self.num_bases
    }

    /// Total precomputed points stored (`num_bases * 26`).
    #[inline]
    pub fn num_precomputed_points(&self) -> usize {
        self.table.len()
    }

    /// Returns whether this table was built for `prefix` followed by `last` (exact group equality).
    ///
    /// Fast path: compares `x` and `y` directly when `z == 1` (true for every CRS loaded from bytes
    /// or constructed via [`Element::from_bytes`]), falling back to Banderwagon quotient equality
    /// when a base carries non-unit `z` or negated coordinates.
    pub fn matches_slice_and_last(&self, prefix: &[Element], last: Element) -> bool {
        if self.num_bases != prefix.len() + 1 {
            return false;
        }
        let matches_one = |elem: Element, aff: &EdwardsAffine| {
            (elem.0.z == Fq::ONE && elem.0.x == aff.x && elem.0.y == aff.y)
                || elem == Element(EdwardsProjective::from(*aff))
        };
        for (i, &elem) in prefix.iter().enumerate() {
            if !matches_one(elem, &self.table[i * BGMW_WINDOWS]) {
                return false;
            }
        }
        matches_one(last, &self.table[prefix.len() * BGMW_WINDOWS])
    }

    /// Computes `Σ_i scalars[i] · bases[i]` using BGMW (`c = 10`, zero window doublings).
    ///
    /// Dispatches to the 8-lane AVX-512 IFMA kernel when available on `x86_64`, and to the
    /// portable `c = 10` BGMW kernel otherwise.
    ///
    /// # Panics
    /// Panics if `scalars.len() > self.num_bases()`.
    pub fn msm(&self, scalars: &[Fr]) -> Element {
        assert!(
            scalars.len() <= self.num_bases,
            "BGMW scalar count {} exceeds table base count {}",
            scalars.len(),
            self.num_bases
        );
        if scalars.is_empty() {
            return Element::zero();
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Some(ref ifma) = self.ifma {
            // SAFETY: `ifma` was constructed only after `crate::ifma::available()` returned true,
            // and `scalars.len() <= self.num_bases` was asserted above.
            return unsafe { ifma.msm_dense(scalars) };
        }
        self.msm_portable(scalars)
    }

    /// Computes `Σ_(idx, s) s · bases[idx]` for sparse fixed-base terms using BGMW (`c = 10`).
    ///
    /// Handles duplicate base indices and zero scalars identically to `multi_scalar_mul`.
    ///
    /// # Panics
    /// Panics if any `idx >= self.num_bases()`.
    pub fn msm_sparse(&self, terms: &[(usize, Fr)]) -> Element {
        for &(idx, _) in terms {
            assert!(
                idx < self.num_bases,
                "BGMW base index {idx} out of range ({})",
                self.num_bases
            );
        }
        if terms.is_empty() {
            return Element::zero();
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Some(ref ifma) = self.ifma {
            // SAFETY: `ifma` was constructed only after `crate::ifma::available()` returned true,
            // and every `idx < self.num_bases` was asserted above.
            return unsafe { ifma.msm_sparse(terms) };
        }
        self.msm_sparse_portable(terms)
    }

    /// Portable `c = 10` BGMW dense MSM (always compiled on all targets; also used for
    /// differential testing against `multi_scalar_mul` and the AVX-512 IFMA kernel).
    pub fn msm_portable(&self, scalars: &[Fr]) -> Element {
        assert!(scalars.len() <= self.num_bases);
        let mut buckets = vec![EdwardsProjective::zero(); BGMW_NUM_BUCKETS];
        let mut nonempty = [false; BGMW_NUM_BUCKETS];
        let mut digits = [0i64; BGMW_WINDOWS];

        for (base_idx, scalar) in scalars.iter().enumerate() {
            if scalar.is_zero() {
                continue;
            }
            let big: BigInt<4> = scalar.into_bigint();
            make_digits(&big.0, BGMW_C, &mut digits);
            let base_off = base_idx * BGMW_WINDOWS;
            for (k, &d) in digits.iter().enumerate() {
                if d > 0 {
                    let b = (d - 1) as usize;
                    let pt = &self.table[base_off + k];
                    if nonempty[b] {
                        buckets[b] += pt;
                    } else {
                        buckets[b] = EdwardsProjective::from(*pt);
                        nonempty[b] = true;
                    }
                } else if d < 0 {
                    let b = (-d - 1) as usize;
                    let pt = &self.table[base_off + k];
                    if nonempty[b] {
                        buckets[b] -= pt;
                    } else {
                        buckets[b] = -EdwardsProjective::from(*pt);
                        nonempty[b] = true;
                    }
                }
            }
        }

        Element(reduce_buckets_portable(&buckets, &nonempty))
    }

    /// Portable `c = 10` BGMW sparse MSM.
    pub fn msm_sparse_portable(&self, terms: &[(usize, Fr)]) -> Element {
        let mut buckets = vec![EdwardsProjective::zero(); BGMW_NUM_BUCKETS];
        let mut nonempty = [false; BGMW_NUM_BUCKETS];
        let mut digits = [0i64; BGMW_WINDOWS];

        for &(base_idx, scalar) in terms {
            assert!(base_idx < self.num_bases);
            if scalar.is_zero() {
                continue;
            }
            let big: BigInt<4> = scalar.into_bigint();
            make_digits(&big.0, BGMW_C, &mut digits);
            let base_off = base_idx * BGMW_WINDOWS;
            for (k, &d) in digits.iter().enumerate() {
                if d > 0 {
                    let b = (d - 1) as usize;
                    let pt = &self.table[base_off + k];
                    if nonempty[b] {
                        buckets[b] += pt;
                    } else {
                        buckets[b] = EdwardsProjective::from(*pt);
                        nonempty[b] = true;
                    }
                } else if d < 0 {
                    let b = (-d - 1) as usize;
                    let pt = &self.table[base_off + k];
                    if nonempty[b] {
                        buckets[b] -= pt;
                    } else {
                        buckets[b] = -EdwardsProjective::from(*pt);
                        nonempty[b] = true;
                    }
                }
            }
        }

        Element(reduce_buckets_portable(&buckets, &nonempty))
    }
}

/// Reduces `512` signed buckets `Σ_{b=1}^{512} b · buckets[b - 1]` with zero window doublings.
#[inline]
fn reduce_buckets_portable(
    buckets: &[EdwardsProjective],
    nonempty: &[bool; BGMW_NUM_BUCKETS],
) -> EdwardsProjective {
    let mut running_sum = EdwardsProjective::zero();
    let mut res = EdwardsProjective::zero();
    for b in (0..BGMW_NUM_BUCKETS).rev() {
        if nonempty[b] {
            running_sum += &buckets[b];
        }
        res += &running_sum;
    }
    res
}

/// 8-block × 64-row split bucket reduction used by the AVX-512 IFMA kernel (exposed in tests so
/// portable targets can verify exact algebraic identity against [`reduce_buckets_portable`]).
#[cfg(test)]
fn reduce_buckets_8x64_portable(
    buckets: &[EdwardsProjective],
    nonempty: &[bool; BGMW_NUM_BUCKETS],
) -> EdwardsProjective {
    let mut run_pts = [EdwardsProjective::zero(); 8];
    let mut tri_pts = [EdwardsProjective::zero(); 8];
    for row in (0..64).rev() {
        for lane in 0..8 {
            let idx = lane * 64 + row;
            if nonempty[idx] {
                run_pts[lane] += &buckets[idx];
            }
            tri_pts[lane] += &run_pts[lane];
        }
    }
    let mut tail_run = EdwardsProjective::zero();
    let mut weighted = EdwardsProjective::zero();
    for lane in (1..8).rev() {
        tail_run += &run_pts[lane];
        weighted += &tail_run;
    }
    for _ in 0..6 {
        weighted.double_in_place();
    }
    let mut total = weighted;
    for pt in &tri_pts {
        total += pt;
    }
    total
}

#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[allow(clippy::needless_range_loop)]
mod ifma_bgmw {
    use super::{BGMW_C, BGMW_NUM_BUCKETS, BGMW_WINDOWS};
    use crate::element::Element;
    use crate::ifma::msm::{consts, madd, neg_aff, padd, unlane, AffL, Consts, PtL};
    use crate::ifma::*;
    use crate::windowed::make_digits;
    use crate::Fq;
    use ark_ec::twisted_edwards::TECurveConfig;
    use ark_ed_on_bls12_381_bandersnatch::{
        BandersnatchConfig, EdwardsAffine, EdwardsProjective, Fr,
    };
    use ark_ff::{AdditiveGroup, BigInt, PrimeField, Zero};
    use core::arch::x86_64::*;
    use std::cell::Cell;
    use std::{vec, vec::Vec};

    /// Words per bucket row in lane-major layout: 20 words × 8 reduction lanes = 160 u64s.
    const BW: usize = 160;
    /// Number of rows in the 8-lane reduction store (`512 / 8 = 64` rows, 80 KiB total).
    const RED_ROWS: usize = BGMW_NUM_BUCKETS / 8;

    thread_local! {
        /// Per-thread 80 KiB lane-major bucket store (`64 * 160 * 8 B`), reused across BGMW calls.
        static BGMW_BUCKET_SCRATCH: Cell<Vec<u64>> = const { Cell::new(Vec::new()) };
    }

    /// Compact 96 B/point L2-resident AVX-512 IFMA table for BGMW (`641.5 KiB` for 257 bases).
    ///
    /// Each entry stores `(x·2^260 mod p, y·2^260 mod p)` in `xy` (64 bytes, canonical `< p`)
    /// and `(d·x·y·2^260 mod p)` in `dt` (32 bytes, canonical `< p`), matching the lanes'
    /// `R = 2^260` Montgomery representation directly via [`words_to_limbs`].
    #[derive(Clone, Debug)]
    pub(super) struct BgmwIfmaTable {
        xy: Vec<[u64; 8]>,
        dt: Vec<[u64; 4]>,
    }

    impl BgmwIfmaTable {
        pub(super) fn new(affine: &[EdwardsAffine]) -> Option<Self> {
            if !available() {
                return None;
            }
            let scale16 = Fq::from(16u64);
            let d16 = BandersnatchConfig::COEFF_D * scale16;
            let mut xy = Vec::with_capacity(affine.len());
            let mut dt = Vec::with_capacity(affine.len());
            for p in affine {
                let x16 = (p.x * scale16).0 .0;
                let y16 = (p.y * scale16).0 .0;
                let dt16 = (p.x * p.y * d16).0 .0;
                xy.push([
                    x16[0], x16[1], x16[2], x16[3], y16[0], y16[1], y16[2], y16[3],
                ]);
                dt.push(dt16);
            }
            Some(Self { xy, dt })
        }

        /// Dense BGMW MSM on AVX-512 IFMA.
        ///
        /// # Safety
        /// Host must support `avx512f + avx512ifma` and `scalars.len() * BGMW_WINDOWS <= self.xy.len()`.
        #[target_feature(enable = "avx512f,avx512ifma")]
        pub(super) unsafe fn msm_dense(&self, scalars: &[Fr]) -> Element {
            let mut cnt = [0u32; BGMW_NUM_BUCKETS + 1];
            let mut raw_terms: Vec<(u32, i16)> = Vec::with_capacity(scalars.len() * BGMW_WINDOWS);
            let mut digits = [0i64; BGMW_WINDOWS];
            for (base_idx, scalar) in scalars.iter().enumerate() {
                if scalar.is_zero() {
                    continue;
                }
                let big: BigInt<4> = scalar.into_bigint();
                make_digits(&big.0, BGMW_C, &mut digits);
                let base_off = (base_idx * BGMW_WINDOWS) as u32;
                for k in 0..BGMW_WINDOWS {
                    let d = digits[k] as i16;
                    if d != 0 {
                        cnt[d.unsigned_abs() as usize] += 1;
                        raw_terms.push((base_off + k as u32, d));
                    }
                }
            }
            if raw_terms.is_empty() {
                return Element::zero();
            }
            // SAFETY: every `base_off + k` is below `scalars.len() * BGMW_WINDOWS <= self.xy.len()`.
            unsafe { self.accumulate_and_reduce(&cnt, &raw_terms) }
        }

        /// Sparse BGMW MSM on AVX-512 IFMA.
        ///
        /// # Safety
        /// Host must support `avx512f + avx512ifma` and every `(idx + 1) * BGMW_WINDOWS <= self.xy.len()`.
        #[target_feature(enable = "avx512f,avx512ifma")]
        pub(super) unsafe fn msm_sparse(&self, terms: &[(usize, Fr)]) -> Element {
            let mut cnt = [0u32; BGMW_NUM_BUCKETS + 1];
            let mut raw_terms: Vec<(u32, i16)> = Vec::with_capacity(terms.len() * BGMW_WINDOWS);
            let mut digits = [0i64; BGMW_WINDOWS];
            for &(base_idx, scalar) in terms {
                if scalar.is_zero() {
                    continue;
                }
                let big: BigInt<4> = scalar.into_bigint();
                make_digits(&big.0, BGMW_C, &mut digits);
                let base_off = (base_idx * BGMW_WINDOWS) as u32;
                for k in 0..BGMW_WINDOWS {
                    let d = digits[k] as i16;
                    if d != 0 {
                        cnt[d.unsigned_abs() as usize] += 1;
                        raw_terms.push((base_off + k as u32, d));
                    }
                }
            }
            if raw_terms.is_empty() {
                return Element::zero();
            }
            // SAFETY: every `base_off + k` is below `self.xy.len()` per caller contract.
            unsafe { self.accumulate_and_reduce(&cnt, &raw_terms) }
        }

        /// Bucket-sorts `raw_terms`, accumulates 8 longest-first bucket runs in parallel in ZMM
        /// registers, and reduces all 512 buckets in 64 8-lane steps + 6 scalar doublings.
        ///
        /// # Safety
        /// `raw_terms` must be non-empty, every point index in `raw_terms` must be below
        /// `self.xy.len()`, and `cnt` must match the exact magnitude histogram of `raw_terms`.
        #[target_feature(enable = "avx512f,avx512ifma")]
        unsafe fn accumulate_and_reduce(
            &self,
            cnt: &[u32; BGMW_NUM_BUCKETS + 1],
            raw_terms: &[(u32, i16)],
        ) -> Element {
            let c = context();
            let k = consts();

            const LMAX: usize = 64;
            let mut cursor = [0u32; BGMW_NUM_BUCKETS + 1];
            let mut by_len: [Vec<(u32, u32, u32)>; LMAX] = core::array::from_fn(|_| Vec::new());
            let mut start = 0u32;
            for b in 1..=BGMW_NUM_BUCKETS {
                let len = cnt[b];
                cursor[b] = start;
                if len > 0 {
                    by_len[(len as usize).min(LMAX - 1)].push((b as u32, start, len));
                    start += len;
                }
            }

            let mut order = vec![0u64; raw_terms.len()];
            for &(pt_idx, d) in raw_terms {
                let b = d.unsigned_abs() as usize;
                let pos = cursor[b] as usize;
                order[pos] = (pt_idx as u64) | (((d < 0) as u64) << 32);
                cursor[b] += 1;
            }

            let mut store = BGMW_BUCKET_SCRATCH.take();
            let words = RED_ROWS * BW;
            if store.len() < words {
                store.resize(words, 0);
            }
            let bptr = store.as_mut_ptr();
            let mut nonempty = [0u8; RED_ROWS];

            let mut batch: [(u32, u32, u32); 8] = [(0, 0, 0); 8];
            let mut fill = 0usize;
            for bin in (0..LMAX).rev() {
                for &run in &by_len[bin] {
                    batch[fill] = run;
                    fill += 1;
                    if fill == 8 {
                        // SAFETY: `order` is non-empty, all point indices are below `self.xy.len()`,
                        // and every bucket in `batch` is a distinct value in `1..=512`, mapping
                        // bijectively into `store[0..RED_ROWS * BW]`.
                        unsafe {
                            self.run_batch(c, k, &order, &batch, 8, bptr, &mut nonempty);
                        }
                        fill = 0;
                    }
                }
            }
            if fill > 0 {
                // SAFETY: same as full batch above.
                unsafe {
                    self.run_batch(c, k, &order, &batch, fill, bptr, &mut nonempty);
                }
            }

            // 64-step 8-lane bucket reduction: lane `l` owns buckets `64*l + 1 ..= 64*l + 64`.
            let zero = _mm512_setzero_si512();
            let id = [k.id.x, k.id.y, k.id.t, k.id.z];
            let id_words = id.as_flattened();
            let mut running = k.id;
            let mut tri = k.id;
            for row in (0..RED_ROWS).rev() {
                let ne: __mmask8 = nonempty[row];
                let mut wv = [zero; 20];
                // SAFETY: `row < RED_ROWS` and `store` holds `RED_ROWS * BW` words (`BW = 160`).
                unsafe {
                    let base = bptr.add(row * BW);
                    for kk in 0..20 {
                        wv[kk] =
                            _mm512_mask_loadu_epi64(id_words[kk], ne, base.add(kk * 8) as *const _);
                    }
                }
                let p = PtL {
                    x: [wv[0], wv[1], wv[2], wv[3], wv[4]],
                    y: [wv[5], wv[6], wv[7], wv[8], wv[9]],
                    t: [wv[10], wv[11], wv[12], wv[13], wv[14]],
                    z: [wv[15], wv[16], wv[17], wv[18], wv[19]],
                };
                running = padd(c, k, &running, &p);
                tri = padd(c, k, &tri, &running);
            }
            let run_pts = unlane(c, &running);
            let tri_pts = unlane(c, &tri);
            BGMW_BUCKET_SCRATCH.set(store);

            // Combine 8 blocks of 64 buckets: Σ tri[l] + 64 * Σ_{l=1..7} l * run[l].
            let mut tail_run = EdwardsProjective::zero();
            let mut weighted = EdwardsProjective::zero();
            for lane in (1..8).rev() {
                tail_run += &run_pts[lane];
                weighted += &tail_run;
            }
            for _ in 0..6 {
                weighted.double_in_place();
            }
            let mut total = weighted;
            for pt in &tri_pts {
                total += pt;
            }
            Element(total)
        }

        /// Loads 8 BGMW points (64 B `(x, y)` + 32 B `d·x·y` each) from the L2-resident table,
        /// transposes in registers, and negates where the signed digit is negative.
        ///
        /// # Safety
        /// `order` must be non-empty and the low 32 bits of each entry must index `self.xy` & `self.dt`.
        #[inline]
        #[target_feature(enable = "avx512f,avx512ifma")]
        unsafe fn next_points(
            &self,
            c: &Ctx,
            k: &Consts,
            order: &[u64],
            starts: &[i64; 8],
            s: usize,
            m: __mmask8,
        ) -> AffL {
            let mut neg: __mmask8 = 0;
            let mut rows = [_mm512_setzero_si512(); 8];
            let mut halves = [_mm256_setzero_si256(); 8];
            for l in 0..8 {
                let pos = if (m >> l) & 1 == 1 {
                    starts[l] as usize + s
                } else {
                    starts[l] as usize
                };
                // SAFETY: `order` is non-empty per caller contract.
                let e = unsafe { *order.get_unchecked(pos.min(order.len() - 1)) };
                neg |= (((e >> 32) & 1) as u8) << l;
                let idx = (e & 0xffff_ffff) as usize;
                // SAFETY: `idx` is below `self.xy.len() == self.dt.len()` per caller contract.
                unsafe {
                    rows[l] = _mm512_loadu_si512(self.xy.as_ptr().add(idx) as *const _);
                    halves[l] = _mm256_loadu_si256(self.dt.as_ptr().add(idx) as *const _);
                }
            }
            let w_xy = transpose8(&rows);
            let x = words_to_limbs(c, &[w_xy[0], w_xy[1], w_xy[2], w_xy[3]]);
            let y = words_to_limbs(c, &[w_xy[4], w_xy[5], w_xy[6], w_xy[7]]);
            let dt = words_to_limbs(c, &transpose4(&halves));
            let xy = add(c, &x, &y);
            let q = AffL { x, y, xy, dt };
            neg_aff(c, k, &q, neg)
        }

        /// Accumulates up to 8 distinct bucket runs in parallel in ZMM registers and scatters each
        /// finished bucket `b ∈ 1..=512` to `(row = (b - 1) & 63, red_lane = (b - 1) >> 6)` in `bptr`.
        ///
        /// # Safety
        /// - `order` must satisfy [`Self::next_points`].
        /// - `fill` must be in `1..=8`, with distinct buckets in `1..=512`.
        /// - `bptr` must be valid for writes over `RED_ROWS * BW` `u64` words.
        #[target_feature(enable = "avx512f,avx512ifma")]
        #[allow(clippy::too_many_arguments)]
        unsafe fn run_batch(
            &self,
            c: &Ctx,
            k: &Consts,
            order: &[u64],
            batch: &[(u32, u32, u32); 8],
            fill: usize,
            bptr: *mut u64,
            nonempty: &mut [u8; RED_ROWS],
        ) {
            let mut base_offsets = [0u64; 8];
            let mut sl = [0i64; 8];
            let mut ll = [0u64; 8];
            let mut maxlen = 0u32;
            for l in 0..fill {
                let b = (batch[l].0 as usize) - 1;
                let row = b & 63;
                let red_lane = b >> 6;
                base_offsets[l] = (row * BW + red_lane) as u64;
                sl[l] = batch[l].1 as i64;
                ll[l] = batch[l].2 as u64;
                maxlen = maxlen.max(batch[l].2);
            }
            let m_valid: __mmask8 = ((1u16 << fill) - 1) as __mmask8;
            let len_v = load_words(&ll);
            let base_v = load_words(&base_offsets);

            // SAFETY: `order` satisfies caller contract.
            let first = unsafe { self.next_points(c, k, order, &sl, 0, m_valid) };
            let mut p = PtL {
                x: first.x,
                y: first.y,
                t: mont_mul(c, &first.x, &first.y),
                z: c.one,
            };
            for s in 1..maxlen as usize {
                let m: __mmask8 =
                    _mm512_cmpgt_epi64_mask(len_v, _mm512_set1_epi64(s as i64)) & m_valid;
                // SAFETY: same as step 0 above.
                let q = unsafe { self.next_points(c, k, order, &sl, s, m) };
                let r = madd(c, &p, &q);
                p = PtL {
                    x: sel(m, &p.x, &r.x),
                    y: sel(m, &p.y, &r.y),
                    t: sel(m, &p.t, &r.t),
                    z: sel(m, &p.z, &r.z),
                };
            }

            let out = [
                p.x[0], p.x[1], p.x[2], p.x[3], p.x[4], p.y[0], p.y[1], p.y[2], p.y[3], p.y[4],
                p.t[0], p.t[1], p.t[2], p.t[3], p.t[4], p.z[0], p.z[1], p.z[2], p.z[3], p.z[4],
            ];
            for kk in 0..20 {
                // SAFETY: each lane `l < fill` writes a distinct `(row * BW + kk * 8 + red_lane)`
                // strictly within `RED_ROWS * BW` words.
                unsafe {
                    _mm512_mask_i64scatter_epi64::<8>(
                        bptr as *mut _,
                        m_valid,
                        _mm512_add_epi64(base_v, _mm512_set1_epi64((kk * 8) as i64)),
                        out[kk],
                    );
                }
            }
            for l in 0..fill {
                let b = (batch[l].0 as usize) - 1;
                nonempty[b & 63] |= 1u8 << (b >> 6);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multi_scalar_mul;
    use ark_ff::{One, UniformRand};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn bgmw_table_size_for_257_bases_is_l2_resident() {
        let bases: Vec<Element> = (0..257)
            .map(|i| Element::prime_subgroup_generator() * Fr::from((i + 1) as u64))
            .collect();
        let bgmw = BgmwTable::new(&bases);
        assert_eq!(bgmw.num_bases(), 257);
        assert_eq!(bgmw.num_precomputed_points(), 257 * 26);
        // 6,682 points × 96 B = 641,472 bytes (~626.4 KiB), fitting comfortably in Zen 5's 1 MiB L2.
        assert_eq!(bgmw.num_precomputed_points() * 96, 641_472);
    }

    #[test]
    fn bgmw_dense_and_sparse_match_variable_base_msm_across_boundary_scalars() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB640);
        let bases: Vec<Element> = (0..257)
            .map(|_| Element(EdwardsProjective::rand(&mut rng)))
            .collect();
        let bgmw = BgmwTable::new(&bases);

        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if crate::element::tests::lanes_under_test() {
            assert!(
                bgmw.ifma.is_some(),
                "BgmwTable must engage AVX-512 IFMA when BANDERWAGON_REQUIRE_IFMA is active"
            );
        }

        // Edge-case & boundary scalars: 0, 1, -1 (r-1), 2^127, 2^128-1, +/-512, +/-513, random.
        let mut scalars: Vec<Fr> = (0..257).map(|_| Fr::rand(&mut rng)).collect();
        scalars[0] = Fr::zero();
        scalars[1] = Fr::one();
        scalars[2] = -Fr::one();
        scalars[3] = Fr::from(1u128 << 127);
        scalars[4] = Fr::from(u128::MAX);
        scalars[5] = Fr::from(512u64);
        scalars[6] = -Fr::from(512u64);
        scalars[7] = Fr::from(513u64);
        scalars[8] = -Fr::from(513u64);
        scalars[256] = -Fr::one();

        for len in [0usize, 1, 7, 16, 129, 256, 257] {
            let expected = multi_scalar_mul(&bases[..len], &scalars[..len]);
            let got = bgmw.msm(&scalars[..len]);
            let got_portable = bgmw.msm_portable(&scalars[..len]);
            assert_eq!(got, expected, "dense BGMW mismatch at len={len}");
            assert_eq!(
                got_portable, expected,
                "portable BGMW mismatch at len={len}"
            );
        }

        // All-zero scalars.
        let zeros = vec![Fr::zero(); 257];
        assert_eq!(bgmw.msm(&zeros), Element::zero());
        assert_eq!(bgmw.msm_portable(&zeros), Element::zero());

        // Sparse terms including duplicates (mimicking IPA L/R and general Committer::msm).
        let mut terms: Vec<(usize, Fr)> = (0..129)
            .map(|i| ((i * 2) % 257, Fr::rand(&mut rng)))
            .collect();
        terms.push((0, -Fr::one()));
        terms.push((0, Fr::from(1u128 << 127)));
        terms.push((256, Fr::zero()));
        let (t_bases, t_scalars): (Vec<Element>, Vec<Fr>) =
            terms.iter().map(|&(i, s)| (bases[i], s)).unzip();
        let expected_sparse = multi_scalar_mul(&t_bases, &t_scalars);
        assert_eq!(bgmw.msm_sparse(&terms), expected_sparse);
        assert_eq!(bgmw.msm_sparse_portable(&terms), expected_sparse);
    }

    #[test]
    fn bgmw_8x64_split_reduction_matches_serial_reduction() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x8640);
        let mut buckets = vec![EdwardsProjective::zero(); BGMW_NUM_BUCKETS];
        let mut nonempty = [false; BGMW_NUM_BUCKETS];
        for b in 0..BGMW_NUM_BUCKETS {
            if b % 3 != 0 || b == 0 || b == 63 || b == 64 || b == 511 {
                buckets[b] = EdwardsProjective::rand(&mut rng);
                nonempty[b] = true;
            }
        }
        let want = reduce_buckets_portable(&buckets, &nonempty);
        let got = reduce_buckets_8x64_portable(&buckets, &nonempty);
        assert_eq!(Element(got), Element(want));
    }
}
