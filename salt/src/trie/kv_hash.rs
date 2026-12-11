//! Batched KV hashing (`blake3` -> `Fr` mod `r`) with 16-way AVX-512F BLAKE3 + IFMA `Fr` reduction.
use crate::{constant::EMPTY_SLOT_HASH, types::SaltValue, Lazy};
use banderwagon::{fr_from_le_bytes, Fr};
use std::vec::Vec;
pub(crate) static EMPTY_SLOT_FR: Lazy<Fr> = Lazy::new(|| fr_from_le_bytes(&EMPTY_SLOT_HASH));
#[inline(always)]
pub(crate) fn kv_hash_some(sv: &SaltValue) -> Fr {
    fr_from_le_bytes(blake3::hash(&sv.data[2..sv.data_len()]).as_bytes())
}
#[inline(always)]
pub(crate) fn kv_hash(entry: &Option<SaltValue>) -> Fr {
    entry.as_ref().map_or_else(|| *EMPTY_SLOT_FR, kv_hash_some)
}
/// Hashes `vals` into `out` via 16-way AVX-512 BLAKE3 + IFMA `Fr` (falls back to scalar).
pub(crate) fn kv_hash_values_batch(vals: &[&SaltValue], out: &mut [Fr]) {
    assert_eq!(vals.len(), out.len());
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if vals.len() >= 4 && std::is_x86_feature_detected!("avx512f") {
        // SAFETY: `avx512f` checked above.
        unsafe { simd::hash_values_avx512(vals, out) };
        return;
    }
    vals.iter().zip(out).for_each(|(v, d)| *d = kv_hash_some(v));
}
/// Hashes `Option<SaltValue>` refs (`None` -> `EMPTY_SLOT_FR`, `Some` -> batched SIMD BLAKE3 + `Fr`).
pub(crate) fn kv_hash_opts_batch(vals: &[&Option<SaltValue>], out: &mut [Fr]) {
    assert_eq!(vals.len(), out.len());
    let empty = *EMPTY_SLOT_FR;
    if vals.len() < 4 {
        for (v, d) in vals.iter().zip(out) {
            *d = v.as_ref().map_or(empty, kv_hash_some);
        }
        return;
    }
    let (mut svs, mut idxs) = (
        Vec::with_capacity(vals.len()),
        Vec::with_capacity(vals.len()),
    );
    for (i, v) in vals.iter().enumerate() {
        if let Some(sv) = v {
            svs.push(sv);
            idxs.push(i);
        } else {
            out[i] = empty;
        }
    }
    if !svs.is_empty() {
        let mut frs = std::vec![empty; svs.len()];
        kv_hash_values_batch(&svs, &mut frs);
        idxs.into_iter().zip(frs).for_each(|(i, f)| out[i] = f);
    }
}
#[cfg(all(target_arch = "x86_64", feature = "std"))]
mod simd {
    use super::*;
    use core::arch::x86_64::*;
    const IV: [u32; 8] = [
        0x6A09_E667,
        0xBB67_AE85,
        0x3C6E_F372,
        0xA54F_F53A,
        0x510E_527F,
        0x9B05_688C,
        0x1F83_D9AB,
        0x5BE0_CD19,
    ];
    const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const G_IDX: [(usize, usize, usize, usize, usize, usize); 8] = [
        (0, 4, 8, 12, 0, 1),
        (1, 5, 9, 13, 2, 3),
        (2, 6, 10, 14, 4, 5),
        (3, 7, 11, 15, 6, 7),
        (0, 5, 10, 15, 8, 9),
        (1, 6, 11, 12, 10, 11),
        (2, 7, 8, 13, 12, 13),
        (3, 4, 9, 14, 14, 15),
    ];
    #[inline]
    #[target_feature(enable = "avx512f")]
    fn compress16(
        cv: &[__m512i; 8],
        blocks: &[[u8; 64]; 16],
        blen: __m512i,
        flags: __m512i,
    ) -> [__m512i; 8] {
        // SAFETY: `blocks[l]` is 64 readable bytes.
        let r: [__m512i; 16] =
            core::array::from_fn(|l| unsafe { _mm512_loadu_si512(blocks[l].as_ptr() as *const _) });
        let t: [__m512i; 16] = core::array::from_fn(|i| {
            let p = i & !1;
            if i & 1 == 0 {
                _mm512_unpacklo_epi32(r[p], r[p + 1])
            } else {
                _mm512_unpackhi_epi32(r[p], r[p + 1])
            }
        });
        let u: [__m512i; 16] = core::array::from_fn(|i| match (i & !3, i & 3) {
            (b, 0) => _mm512_unpacklo_epi64(t[b], t[b + 2]),
            (b, 1) => _mm512_unpackhi_epi64(t[b], t[b + 2]),
            (b, 2) => _mm512_unpacklo_epi64(t[b + 1], t[b + 3]),
            (b, _) => _mm512_unpackhi_epi64(t[b + 1], t[b + 3]),
        });
        let sh = |lo: bool, a, b| {
            if lo {
                _mm512_shuffle_i32x4::<0x88>(a, b)
            } else {
                _mm512_shuffle_i32x4::<0xdd>(a, b)
            }
        };
        let zero = _mm512_setzero_si512();
        let mut m = [zero; 16];
        for k in 0..4 {
            let (s0, s1) = (sh(true, u[k], u[4 + k]), sh(false, u[k], u[4 + k]));
            let (s2, s3) = (
                sh(true, u[8 + k], u[12 + k]),
                sh(false, u[8 + k], u[12 + k]),
            );
            (m[k], m[k + 8]) = (sh(true, s0, s2), sh(false, s0, s2));
            (m[k + 4], m[k + 12]) = (sh(true, s1, s3), sh(false, s1, s3));
        }
        let mut v = [zero; 16];
        v[..8].copy_from_slice(cv);
        for i in 0..4 {
            v[8 + i] = _mm512_set1_epi32(IV[i] as i32);
        }
        (v[14], v[15]) = (blen, flags);
        for round in 0..7 {
            for &(a, b, c, d, mx, my) in &G_IDX {
                v[a] = _mm512_add_epi32(_mm512_add_epi32(v[a], v[b]), m[mx]);
                v[d] = _mm512_ror_epi32::<16>(_mm512_xor_si512(v[d], v[a]));
                v[c] = _mm512_add_epi32(v[c], v[d]);
                v[b] = _mm512_ror_epi32::<12>(_mm512_xor_si512(v[b], v[c]));
                v[a] = _mm512_add_epi32(_mm512_add_epi32(v[a], v[b]), m[my]);
                v[d] = _mm512_ror_epi32::<8>(_mm512_xor_si512(v[d], v[a]));
                v[c] = _mm512_add_epi32(v[c], v[d]);
                v[b] = _mm512_ror_epi32::<7>(_mm512_xor_si512(v[b], v[c]));
            }
            if round < 6 {
                let prev = m;
                m = core::array::from_fn(|i| prev[MSG_PERM[i]]);
            }
        }
        core::array::from_fn(|i| _mm512_xor_si512(v[i], v[i + 8]))
    }
    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn hash_values_avx512(vals: &[&SaltValue], out: &mut [Fr]) {
        let iv: [__m512i; 8] = core::array::from_fn(|i| _mm512_set1_epi32(IV[i] as i32));
        let (mut blk0, mut blk1) = ([[0u8; 64]; 16], [[0u8; 64]; 16]);
        let (mut digests, mut tmp_w) = ([[0u8; 32]; 16], [[0u32; 16]; 8]);
        for (chunk, dst) in vals.chunks(16).zip(out.chunks_mut(16)) {
            let (k, mut two_mask) = (chunk.len(), 0u16);
            let (mut blen0, mut blen1, mut flg0) = ([0u32; 16], [0u32; 16], [11u32; 16]);
            for l in 0..k {
                let s = &chunk[l].data[2..chunk[l].data_len()];
                debug_assert!(s.len() <= 128);
                if s.len() <= 64 {
                    (blk0[l], blen0[l]) = ([0; 64], s.len() as u32);
                    blk0[l][..s.len()].copy_from_slice(s);
                } else {
                    blk0[l].copy_from_slice(&s[..64]);
                    (blk1[l], blen0[l], blen1[l], flg0[l]) =
                        ([0; 64], 64, (s.len() - 64) as u32, 1);
                    blk1[l][..s.len() - 64].copy_from_slice(&s[64..]);
                    two_mask |= 1 << l;
                }
            }
            // SAFETY: `blen0`, `flg0`, `blen1` are 64-byte stack arrays.
            let mut res = unsafe {
                compress16(
                    &iv,
                    &blk0,
                    _mm512_loadu_si512(blen0.as_ptr() as *const _),
                    _mm512_loadu_si512(flg0.as_ptr() as *const _),
                )
            };
            if two_mask != 0 {
                // SAFETY: `blen1` is a 64-byte stack array.
                let b1 = unsafe { _mm512_loadu_si512(blen1.as_ptr() as *const _) };
                let res2 = compress16(&res, &blk1, b1, _mm512_set1_epi32(10));
                for i in 0..8 {
                    res[i] = _mm512_mask_blend_epi32(two_mask, res[i], res2[i]);
                }
            }
            for i in 0..8 {
                // SAFETY: `tmp_w[i]` is 64 writable bytes.
                unsafe { _mm512_storeu_si512(tmp_w[i].as_mut_ptr() as *mut _, res[i]) };
            }
            for l in 0..k {
                for w in 0..8 {
                    digests[l][w * 4..w * 4 + 4].copy_from_slice(&tmp_w[w][l].to_le_bytes());
                }
            }
            banderwagon::fr_from_le_bytes_batch(&digests[..k], dst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::PrimeField;
    #[test]
    fn kv_hash_batch_matches_scalar_across_lengths() {
        let vals: Vec<_> = [0usize, 1, 16, 32, 52, 60, 63, 64, 65, 84, 91, 92]
            .into_iter()
            .enumerate()
            .map(|(i, t)| {
                let kl = t.min(52);
                let k: Vec<u8> = (0..kl).map(|j| (i * 31 + j * 17 + 3) as u8).collect();
                let v: Vec<u8> = (0..t - kl).map(|j| (i * 13 + j * 29 + 7) as u8).collect();
                SaltValue::new(&k, &v)
            })
            .collect();
        let all: Vec<_> = vals.iter().chain(&vals).chain(&vals).cloned().collect();
        for n in [0, 1, 3, 4, 7, 8, 15, 16, 17, 33, all.len()] {
            let (refs, mut got): (Vec<_>, _) =
                (all[..n].iter().collect(), std::vec![Fr::from(0u64); n]);
            kv_hash_values_batch(&refs, &mut got);
            assert!(refs.iter().zip(&got).all(|(sv, &g)| {
                g == Fr::from_le_bytes_mod_order(
                    blake3::hash(&sv.data[2..sv.data_len()]).as_bytes(),
                )
            }));
        }
        let opts: Vec<_> = all
            .iter()
            .enumerate()
            .map(|(i, v)| (i % 3 != 0).then(|| v.clone()))
            .collect();
        let (orefs, mut ogot): (Vec<_>, _) =
            (opts.iter().collect(), std::vec![Fr::from(0u64); opts.len()]);
        kv_hash_opts_batch(&orefs, &mut ogot);
        assert!(orefs.iter().zip(&ogot).all(|(o, &g)| g == kv_hash(o)));
    }
}
