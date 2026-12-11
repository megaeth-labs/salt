//! Fixed-base precomputed Multi-Scalar Multiplication (`Committer`) for SALT commitments.
use crate::{element::Element, lanes::window_digit};
use ark_ec::{twisted_edwards::TECurveConfig, AdditiveGroup, CurveGroup};
use ark_ed_on_bls12_381_bandersnatch::{
    BandersnatchConfig, EdwardsAffine, EdwardsProjective, Fq, Fr,
};
use ark_ff::{PrimeField, Zero};
use salt_macros::{chunks, iter, prelude::*, thread_chunk_size};
use std::vec::Vec;
/// Precomputed fixed-base MSM engine storing signed-window multiples of base points.
#[derive(Clone, Debug)]
pub struct Committer {
    window_size: usize,
    tables: Vec<Vec<EdwardsAffine>>,
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    lane: Option<crate::ifma_committer::LaneTables>,
}
impl Committer {
    pub fn new(bases: &[Element], window_size: usize) -> Committer {
        Self::build(bases, window_size, true)
    }
    fn build(bases: &[Element], window_size: usize, use_lanes: bool) -> Committer {
        let (win_num, half) = (253 / window_size + 1, 1usize << (window_size - 1));
        let tables: Vec<Vec<EdwardsAffine>> = iter!(bases)
            .map(|base| {
                let (mut t, mut el) = (Vec::with_capacity(win_num * (half + 1)), base.0);
                for _ in 0..win_num {
                    let step = el;
                    t.extend([EdwardsProjective::zero(), el]);
                    for _ in 1..half {
                        el += &step;
                        t.push(el);
                    }
                    el += el;
                }
                EdwardsProjective::normalize_batch(&t)
            })
            .collect();
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        let lane = use_lanes
            .then(|| crate::ifma_committer::LaneTables::new(&tables, window_size))
            .flatten();
        #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
        let _ = use_lanes;
        Committer {
            window_size,
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            tables: if lane.is_some() { Vec::new() } else { tables },
            #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
            tables,
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            lane,
        }
    }
    pub fn num_bases(&self) -> usize {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Some(l) = &self.lane {
            return l.num_bases;
        }
        self.tables.len()
    }
    #[inline(always)]
    fn table_xy(&self, g_i: usize, idx: usize) -> (Fq, Fq) {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Some(l) = &self.lane {
            // `LaneEntry` stores `(x, y)` in IFMA Montgomery form `R = 2^260` = `16 * x_ark`.
            const INV16: Fq = Fq::new(ark_ff::BigInt([
                0x0fff_ffff_1000_0001,
                0xfe81_c9c2_cffe_763f,
                0xb006_3a87_8907_ba84,
                0x6cae_ccdd_f703_a573,
            ]));
            let (win, d) = (idx / l.half_wnd, idx % l.half_wnd);
            let e = &l.entries[win * l.win_stride + g_i * l.half_wnd + d];
            return crate::ifma_committer::sw_to_ed_scalar(
                Fq::new_unchecked(ark_ff::BigInt(e.x)) * INV16,
                Fq::new_unchecked(ark_ff::BigInt(e.y)) * INV16,
            );
        }
        let p = &self.tables[g_i][idx];
        (p.x, p.y)
    }
    pub fn mul_index(&self, scalar: &Fr, g_i: usize) -> Element {
        let (words, w) = (scalar.into_bigint().0, self.window_size);
        let (win_num, half_win, wnd_size) = (253 / w + 1, 1usize << (w - 1), 1usize << w);
        let (mut carry, mut r) = (0usize, EdwardsProjective::default());
        for i in 0..win_num {
            let mut idx = window_digit(&words, w, i) + carry;
            if idx == 0 {
                continue;
            }
            let neg = idx > half_win;
            if neg {
                idx = wnd_size - idx;
            }
            carry = usize::from(neg);
            if idx != 0 {
                let (x, y) = self.table_xy(g_i, idx + i * (half_win + 1));
                let x = if neg { -x } else { x };
                let (mut a, b) = (r.x * x, r.y * y);
                let c = r.t * (x * y) * BandersnatchConfig::COEFF_D;
                let e = (r.x + r.y) * (x + y) - a - b;
                let (f, g) = (r.z - c, r.z + c);
                a = a.double().double() + a;
                let h = b + a;
                (r.x, r.y, r.t, r.z) = (e * f, g * h, e * h, f * g);
            }
        }
        Element(r)
    }
    pub fn mul_index_batch(&self, scalars: &[Fr], indices: &[usize]) -> Vec<Element> {
        assert_eq!(scalars.len(), indices.len(), "one index per scalar");
        let nb = self.num_bases();
        assert!(indices.iter().all(|&g| g < nb), "base index out of range");
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Some(lane) = &self.lane {
            // SAFETY: `lane` was built at `self.window_size` and all `indices < nb`.
            let p = unsafe {
                crate::ifma_committer::mul_index_batch(lane, self.window_size, scalars, indices)
            };
            return p.into_iter().map(Element).collect();
        }
        scalars
            .iter()
            .zip(indices)
            .map(|(s, &g)| self.mul_index(s, g))
            .collect()
    }
    /// Fused node commitment update: `new[j] = old[j] + sum_{(p,s) in node j} s * G[p]`,
    /// returning canonical 64-byte commitments and optionally `hash(new[j]) - hash(old[j])`.
    pub fn commit_add_nodes(
        &self,
        old: &[[u8; 64]],
        offsets: &[u32],
        pos: &[u8],
        scalars: &[Fr],
        need_fr: bool,
    ) -> (Vec<[u8; 64]>, Vec<Fr>) {
        let n = old.len();
        assert!(
            offsets.len() == n + 1
                && pos.len() == scalars.len()
                && offsets[n] as usize == pos.len()
                && offsets.windows(2).all(|w| w[0] <= w[1])
                && pos.iter().all(|&p| (p as usize) < self.num_bases()),
            "invalid commit_add_nodes arguments"
        );
        if n == 0 {
            return (Vec::new(), Vec::new());
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if n >= 4 {
            if let Some(lane) = &self.lane {
                let mut out_new = std::vec![[0u8; 64]; n];
                let mut out_dfr = if need_fr {
                    std::vec![Fr::zero(); n]
                } else {
                    Vec::new()
                };
                // SAFETY: `lane` matches `self.window_size`, offsets and positions were validated above.
                unsafe {
                    crate::ifma_committer::commit_add_nodes(
                        lane,
                        self.window_size,
                        old,
                        offsets,
                        pos,
                        scalars,
                        &mut out_new,
                        need_fr.then_some(&mut out_dfr[..]),
                    );
                }
                return (out_new, out_dfr);
            }
        }
        let elems: Vec<Element> = (0..n)
            .map(|j| {
                let (st, en) = (offsets[j] as usize, offsets[j + 1] as usize);
                let it = pos[st..en]
                    .iter()
                    .zip(&scalars[st..en])
                    .map(|(&p, &s)| (p as usize, s));
                let d = if en - st > 32 {
                    self.msm(&it.collect::<Vec<_>>())
                } else {
                    self.sum_terms(it)
                };
                Element::from_bytes_unchecked_uncompressed(old[j]) + d
            })
            .collect();
        let nc = Element::batch_to_commitments(&elems);
        let dfr = if need_fr {
            Element::hash_commitments(&nc)
                .into_iter()
                .zip(Element::hash_commitments(old))
                .map(|(n, o)| n - o)
                .collect()
        } else {
            Vec::new()
        };
        (nc, dfr)
    }
    pub fn msm(&self, terms: &[(usize, Fr)]) -> Element {
        let nb = self.num_bases();
        assert!(
            terms.iter().all(|&(g, _)| g < nb),
            "base index out of range"
        );
        if terms.len() <= 32 {
            return self.sum_terms(terms.iter().copied());
        }
        chunks!(terms, self.msm_task_size(terms.len()))
            .map(|t| self.sum_terms(t.iter().copied()))
            .sum()
    }
    pub fn msm_dense(&self, scalars: &[Fr]) -> Element {
        assert!(scalars.len() <= self.num_bases(), "base index out of range");
        if scalars.len() <= 32 {
            return self.sum_terms(scalars.iter().copied().enumerate());
        }
        let ts = self.msm_task_size(scalars.len());
        chunks!(scalars, ts)
            .enumerate()
            .map(|(t, s)| self.sum_terms((t * ts..).zip(s.iter().copied())))
            .sum()
    }
    pub fn msm_pair(&self, left: &[(usize, Fr)], right: &[(usize, Fr)]) -> (Element, Element) {
        let nb = self.num_bases();
        assert!(
            left.iter().chain(right).all(|&(g, _)| g < nb),
            "base index out of range"
        );
        let total = left.len() + right.len();
        if total <= 32 {
            return (
                self.sum_terms(left.iter().copied()),
                self.sum_terms(right.iter().copied()),
            );
        }
        let max_tasks = (total / self.msm_task_size(total)).clamp(2, 16);
        let nl = ((max_tasks * left.len() + total / 2) / total).clamp(1, max_tasks - 1);
        let nr = (max_tasks - nl).max(1);
        let parts: Vec<_> = salt_macros::into_iter!(0..(nl + nr))
            .map(|ci| {
                let (sl, i, cnt) = if ci < nl {
                    (left, ci, nl)
                } else {
                    (right, ci - nl, nr)
                };
                let s = i * sl.len() / cnt;
                let e = (i + 1) * sl.len() / cnt;
                (ci < nl, self.sum_terms(sl[s..e].iter().copied()))
            })
            .collect();
        parts
            .into_iter()
            .fold((Element::zero(), Element::zero()), |(l, r), (is_l, v)| {
                if is_l {
                    (l + v, r)
                } else {
                    (l, r + v)
                }
            })
    }
    fn sum_terms(&self, terms: impl Iterator<Item = (usize, Fr)>) -> Element {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if let Some(lane) = &self.lane {
            // SAFETY: callers validate indices < `num_bases()`, and `lane` matches `window_size`.
            return Element(unsafe {
                crate::ifma_committer::sum_terms_lanes(lane, self.window_size, terms)
            });
        }
        terms
            .filter(|(_, s)| !s.is_zero())
            .map(|(idx, s)| self.mul_index(&s, idx))
            .sum()
    }
    fn msm_task_size(&self, len: usize) -> usize {
        // Use >= 64 scalars per task (4 tasks for 256-term IPA MSMs, scaling up to 16 cores for larger inputs)
        // to amortize SW batch-inversion and avoid 32-vCPU cross-CCD / SMT thrashing.
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if self.lane.is_some() {
            let max_tasks = (salt_macros::num_threads!() / 2).clamp(1, 16);
            return ((len / max_tasks).max(64) & !(crate::lanes::LANES - 1))
                .max(crate::lanes::LANES);
        }
        thread_chunk_size!(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{multi_scalar_mul, platform};
    use ark_ff::UniformRand;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    use std::{str::FromStr, string::ToString};
    #[test]
    fn msm_batch_neg_one_and_windows() {
        let bases: Vec<_> = (1..=256u64)
            .map(|i| Element::prime_subgroup_generator() * Fr::from(i))
            .collect();
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let mut s: Vec<_> = (0..256).map(|_| Fr::rand(&mut rng)).collect();
        (s[1], s[2], s[3], s[255]) = (Fr::zero(), -Fr::from(1u64), Fr::zero(), Fr::zero());
        let idx: Vec<_> = (0..21).map(|i| (i * 5) % 16).collect();
        for w in [
            platform::DEFAULT_PRECOMP_WINDOW_SIZE,
            platform::LANE_PRECOMP_WINDOW_SIZE,
        ] {
            for use_lanes in [true, false] {
                let c = Committer::build(&bases, w, use_lanes);
                for len in [256, 100, 1, 0] {
                    let terms: Vec<_> = s[..len].iter().copied().enumerate().collect();
                    let d = c.msm_dense(&s[..len]);
                    assert_eq!(
                        (d, d),
                        (c.msm(&terms), multi_scalar_mul(&bases[..len], &s[..len]))
                    );
                    let (l, r) = c.msm_pair(&terms[..len / 2], &terms[len / 2..]);
                    assert_eq!(l + r, d);
                }
                for len in [0, 1, 7, 8, 9, 21] {
                    let b = c.mul_index_batch(&s[..len], &idx[..len]);
                    assert!((0..len).all(
                        |i| b[i] == c.mul_index(&s[i], idx[i]) && b[i] == bases[idx[i]] * s[i]
                    ));
                }
            }
        }
        let g = [Element::prime_subgroup_generator()];
        let qm1 = Fr::from_str(
            "13108968793781547619861935127046491459309155893440570251786403306729687672800",
        )
        .unwrap();
        let a = Committer::new(&g, platform::DEFAULT_PRECOMP_WINDOW_SIZE)
            .mul_index(&qm1, 0)
            .0
            .into_affine();
        assert_eq!(
            (a.x.to_string().as_str(), a.y.to_string().as_str()),
            (
                "33549696307925229982445904590536874618633472405590028303463218160177641247209",
                "19188667384257783945677642223292697773471335439753913231509108946878080696678"
            )
        );
        for w in 3..14 {
            let (c, sc) = (Committer::new(&g, w), Fr::rand(&mut rng));
            assert_eq!(
                c.mul_index(&sc, 0).0.into_affine(),
                (g[0] * sc).0.into_affine()
            );
        }
    }
    #[test]
    #[should_panic(expected = "one index per scalar")]
    fn mul_index_batch_rejects_unequal_lengths() {
        Committer::new(&[Element::prime_subgroup_generator()], 6)
            .mul_index_batch(&[Fr::from(1u64), Fr::from(2u64)], &[0]);
    }
    #[test]
    #[should_panic(expected = "base index out of range")]
    fn mul_index_batch_rejects_an_index_past_the_bases() {
        Committer::new(&[Element::prime_subgroup_generator(); 2], 10)
            .mul_index_batch(&[Fr::from(1u64), Fr::from(2u64)], &[1, 2]);
    }
}
