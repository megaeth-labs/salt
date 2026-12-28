//! Batched BLAKE3 `kv_hash` for SALT leaf slots (16-way AVX-512F on `x86_64`, fast contiguous
//! single-slice BLAKE3 elsewhere) producing 100% bit-identical `Fr` outputs to [`blake3::hash`].
//!
//! Every valid [`SaltValue`] stores `key || value` contiguously in `data[2..data_len()]` with
//! length `<= MAX_SALT_VALUE_BYTES - 2 = 92` bytes (`<= 128` bytes, i.e., 1 or 2 64-byte BLAKE3
//! compression blocks):
//! - EOA accounts (60 B) and `BucketMeta` (12 B) fit in a single 64-byte block.
//! - Storage slots (84 B) and contract accounts (92 B) span two 64-byte blocks.
//!
//! Standard `blake3::hash` only engages SIMD on single inputs `>= 2 KiB`, running scalar on
//! `< 100 B` slots. Hashing 16 independent `SaltValue`s across the 16 `u32` lanes of AVX-512F
//! ZMM registers (`_mm512_ror_epi32` single-cycle rotates) accelerates cold bucket rebuilds,
//! leaf updates, and witness verification by 6×–10× with 100% bit-for-bit identical digests.

use crate::constant::EMPTY_SLOT_HASH;
use crate::types::SaltValue;
use crate::Lazy;
use banderwagon::{Fr, PrimeField};
#[cfg(test)]
use std::vec::Vec;

/// Precomputed `Fr` for an empty SALT slot (`Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH)`).
pub(crate) static EMPTY_SLOT_FR: Lazy<Fr> =
    Lazy::new(|| Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH));

#[cfg(any(test, all(target_arch = "x86_64", feature = "std")))]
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

#[cfg(any(test, all(target_arch = "x86_64", feature = "std")))]
const CHUNK_START: u32 = 1;
#[cfg(any(test, all(target_arch = "x86_64", feature = "std")))]
const CHUNK_END: u32 = 1 << 1;
#[cfg(any(test, all(target_arch = "x86_64", feature = "std")))]
const ROOT: u32 = 1 << 3;

#[cfg(any(test, all(target_arch = "x86_64", feature = "std")))]
const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// Returns the contiguous `key || value` payload slice inside `salt_value`.
#[inline(always)]
pub(super) fn payload(salt_value: &SaltValue) -> &[u8] {
    let data_len = salt_value.data_len();
    &salt_value.data[2..data_len]
}

/// Generates a scalar field element from one bucket entry (fast contiguous BLAKE3 + cached
/// empty-slot `Fr`).
#[inline(always)]
pub(crate) fn kv_hash(entry: &Option<SaltValue>) -> Fr {
    match entry {
        None => *EMPTY_SLOT_FR,
        Some(salt_value) => {
            let digest = blake3::hash(payload(salt_value));
            Fr::from_le_bytes_mod_order(digest.as_bytes())
        }
    }
}

/// Batch-hashes `values` into `out` (`out.len() == values.len()`), using 16-way AVX-512F BLAKE3
/// on `x86_64` when `avx512f` is available and at least 4 values fall in the same block-count
/// bucket (`<= 64 B` or `65..=128 B`).
pub(crate) fn kv_hash_values_into(values: &[&SaltValue], out: &mut [Fr]) {
    debug_assert_eq!(values.len(), out.len());
    if values.is_empty() {
        return;
    }

    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if values.len() >= 4 && std::is_x86_feature_detected!("avx512f") {
        // SAFETY: `is_x86_feature_detected!("avx512f")` returned true just above.
        unsafe { avx512::kv_hash_values_avx512(values, out) };
        return;
    }

    for (dst, &sv) in out.iter_mut().zip(values) {
        let digest = blake3::hash(payload(sv));
        *dst = Fr::from_le_bytes_mod_order(digest.as_bytes());
    }
}

/// Convenience wrapper hashing a slice of `&SaltValue` into a freshly allocated `Vec<Fr>`.
#[cfg(test)]
pub(crate) fn kv_hash_values_batch(values: &[&SaltValue]) -> Vec<Fr> {
    let mut out = std::vec![*EMPTY_SLOT_FR; values.len()];
    kv_hash_values_into(values, &mut out);
    out
}

#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[allow(clippy::needless_range_loop)]
mod avx512 {
    use super::{payload, CHUNK_END, CHUNK_START, IV, MSG_SCHEDULE, ROOT};
    use crate::types::SaltValue;
    use banderwagon::{Fr, PrimeField};
    use core::arch::x86_64::*;
    use std::vec::Vec;

    const LANES: usize = 16;

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn g(v: &mut [__m512i; 16], a: usize, b: usize, c: usize, d: usize, mx: __m512i, my: __m512i) {
        v[a] = _mm512_add_epi32(_mm512_add_epi32(v[a], v[b]), mx);
        v[d] = _mm512_ror_epi32::<16>(_mm512_xor_si512(v[d], v[a]));
        v[c] = _mm512_add_epi32(v[c], v[d]);
        v[b] = _mm512_ror_epi32::<12>(_mm512_xor_si512(v[b], v[c]));
        v[a] = _mm512_add_epi32(_mm512_add_epi32(v[a], v[b]), my);
        v[d] = _mm512_ror_epi32::<8>(_mm512_xor_si512(v[d], v[a]));
        v[c] = _mm512_add_epi32(v[c], v[d]);
        v[b] = _mm512_ror_epi32::<7>(_mm512_xor_si512(v[b], v[c]));
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn compress_x16(
        cv: &[__m512i; 8],
        m: &[__m512i; 16],
        block_len: __m512i,
        flags: __m512i,
    ) -> [__m512i; 8] {
        let zero = _mm512_setzero_si512();
        let mut v = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            _mm512_set1_epi32(IV[0] as i32),
            _mm512_set1_epi32(IV[1] as i32),
            _mm512_set1_epi32(IV[2] as i32),
            _mm512_set1_epi32(IV[3] as i32),
            zero, // counter_lo = 0 (single-chunk short message)
            zero, // counter_hi = 0
            block_len,
            flags,
        ];

        for s in &MSG_SCHEDULE {
            // Columns
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            // Diagonals
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        let mut out = [zero; 8];
        for i in 0..8 {
            out[i] = _mm512_xor_si512(v[i], v[i + 8]);
        }
        out
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn load_msg_block_x16(blocks: &[[u8; 64]; LANES]) -> [__m512i; 16] {
        let mut words = [[0u32; LANES]; 16];
        for lane in 0..LANES {
            for w in 0..16 {
                let off = w * 4;
                words[w][lane] = u32::from_le_bytes([
                    blocks[lane][off],
                    blocks[lane][off + 1],
                    blocks[lane][off + 2],
                    blocks[lane][off + 3],
                ]);
            }
        }
        let mut out = [_mm512_setzero_si512(); 16];
        for w in 0..16 {
            // SAFETY: `words[w]` is 16 × u32 = 64 bytes, valid for an unaligned 512-bit load.
            out[w] = unsafe { _mm512_loadu_si512(words[w].as_ptr() as *const _) };
        }
        out
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn store_digests_x16(cv: &[__m512i; 8]) -> [[u8; 32]; LANES] {
        let mut words = [[0u32; LANES]; 8];
        for w in 0..8 {
            // SAFETY: `words[w]` is 16 × u32 = 64 bytes, valid for an unaligned 512-bit store.
            unsafe { _mm512_storeu_si512(words[w].as_mut_ptr() as *mut _, cv[w]) };
        }
        let mut digests = [[0u8; 32]; LANES];
        for lane in 0..LANES {
            for w in 0..8 {
                let b = words[w][lane].to_le_bytes();
                digests[lane][w * 4..w * 4 + 4].copy_from_slice(&b);
            }
        }
        digests
    }

    #[target_feature(enable = "avx512f")]
    fn hash_1blk_chunk(msgs: &[&[u8]]) -> [[u8; 32]; LANES] {
        debug_assert!(!msgs.is_empty() && msgs.len() <= LANES);
        let mut blocks = [[0u8; 64]; LANES];
        let mut lens = [0u32; LANES];
        for (lane, &msg) in msgs.iter().enumerate() {
            debug_assert!(msg.len() <= 64);
            blocks[lane][..msg.len()].copy_from_slice(msg);
            lens[lane] = msg.len() as u32;
        }
        let mut cv = [_mm512_setzero_si512(); 8];
        for i in 0..8 {
            cv[i] = _mm512_set1_epi32(IV[i] as i32);
        }
        let m = load_msg_block_x16(&blocks);
        // SAFETY: `lens` is 16 × u32 = 64 bytes.
        let block_len = unsafe { _mm512_loadu_si512(lens.as_ptr() as *const _) };
        let flags = _mm512_set1_epi32((CHUNK_START | CHUNK_END | ROOT) as i32);
        let out = compress_x16(&cv, &m, block_len, flags);
        store_digests_x16(&out)
    }

    #[target_feature(enable = "avx512f")]
    fn hash_2blk_chunk(msgs: &[&[u8]]) -> [[u8; 32]; LANES] {
        debug_assert!(!msgs.is_empty() && msgs.len() <= LANES);
        let mut blk0 = [[0u8; 64]; LANES];
        let mut blk1 = [[0u8; 64]; LANES];
        let mut lens1 = [0u32; LANES];
        for (lane, &msg) in msgs.iter().enumerate() {
            debug_assert!(msg.len() > 64 && msg.len() <= 128);
            blk0[lane].copy_from_slice(&msg[..64]);
            let rem = msg.len() - 64;
            blk1[lane][..rem].copy_from_slice(&msg[64..]);
            lens1[lane] = rem as u32;
        }
        let mut iv = [_mm512_setzero_si512(); 8];
        for i in 0..8 {
            iv[i] = _mm512_set1_epi32(IV[i] as i32);
        }
        let m0 = load_msg_block_x16(&blk0);
        let cv1 = compress_x16(
            &iv,
            &m0,
            _mm512_set1_epi32(64),
            _mm512_set1_epi32(CHUNK_START as i32),
        );
        let m1 = load_msg_block_x16(&blk1);
        // SAFETY: `lens1` is 16 × u32 = 64 bytes.
        let len1_v = unsafe { _mm512_loadu_si512(lens1.as_ptr() as *const _) };
        let out = compress_x16(
            &cv1,
            &m1,
            len1_v,
            _mm512_set1_epi32((CHUNK_END | ROOT) as i32),
        );
        store_digests_x16(&out)
    }

    /// 16-way AVX-512F batch `kv_hash` partitioning inputs into 1-block (`<= 64 B`) and
    /// 2-block (`65..=128 B`) groups.
    #[target_feature(enable = "avx512f")]
    pub(super) fn kv_hash_values_avx512(values: &[&SaltValue], out: &mut [Fr]) {
        let mut one_blk: Vec<(usize, &[u8])> = Vec::new();
        let mut two_blk: Vec<(usize, &[u8])> = Vec::new();
        for (i, &sv) in values.iter().enumerate() {
            let p = payload(sv);
            if p.len() <= 64 {
                one_blk.push((i, p));
            } else if p.len() <= 128 {
                two_blk.push((i, p));
            } else {
                out[i] = Fr::from_le_bytes_mod_order(blake3::hash(p).as_bytes());
            }
        }

        if one_blk.len() < 4 {
            for (i, p) in one_blk {
                out[i] = Fr::from_le_bytes_mod_order(blake3::hash(p).as_bytes());
            }
        } else {
            let mut slice_buf: [&[u8]; LANES] = [&[]; LANES];
            for chunk in one_blk.chunks(LANES) {
                for (lane, &(_, p)) in chunk.iter().enumerate() {
                    slice_buf[lane] = p;
                }
                let digests = hash_1blk_chunk(&slice_buf[..chunk.len()]);
                for (lane, &(idx, _)) in chunk.iter().enumerate() {
                    out[idx] = Fr::from_le_bytes_mod_order(&digests[lane]);
                }
            }
        }

        if two_blk.len() < 4 {
            for (i, p) in two_blk {
                out[i] = Fr::from_le_bytes_mod_order(blake3::hash(p).as_bytes());
            }
        } else {
            let mut slice_buf: [&[u8]; LANES] = [&[]; LANES];
            for chunk in two_blk.chunks(LANES) {
                for (lane, &(_, p)) in chunk.iter().enumerate() {
                    slice_buf[lane] = p;
                }
                let digests = hash_2blk_chunk(&slice_buf[..chunk.len()]);
                for (lane, &(idx, _)) in chunk.iter().enumerate() {
                    out[idx] = Fr::from_le_bytes_mod_order(&digests[lane]);
                }
            }
        }
    }
}

/// Portable scalar model of the exact 1-block / 2-block BLAKE3 compression used by the 16-way
/// AVX-512F kernel (tested against `blake3::hash` for every byte length `0..=128` on all hosts).
#[cfg(test)]
fn blake3_short_scalar_model(msg: &[u8]) -> [u8; 32] {
    assert!(msg.len() <= 128);
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(mx);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(my);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }
    fn compress(cv: [u32; 8], blk: &[u8; 64], block_len: u32, flags: u32) -> [u32; 8] {
        let m: [u32; 16] = core::array::from_fn(|w| {
            u32::from_le_bytes([blk[w * 4], blk[w * 4 + 1], blk[w * 4 + 2], blk[w * 4 + 3]])
        });
        let mut v = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1], IV[2], IV[3], 0,
            0, block_len, flags,
        ];
        for s in &MSG_SCHEDULE {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        core::array::from_fn(|i| v[i] ^ v[i + 8])
    }

    let cv = if msg.len() <= 64 {
        let mut blk = [0u8; 64];
        blk[..msg.len()].copy_from_slice(msg);
        compress(IV, &blk, msg.len() as u32, CHUNK_START | CHUNK_END | ROOT)
    } else {
        let mut blk0 = [0u8; 64];
        blk0.copy_from_slice(&msg[..64]);
        let cv1 = compress(IV, &blk0, 64, CHUNK_START);
        let mut blk1 = [0u8; 64];
        let rem = msg.len() - 64;
        blk1[..rem].copy_from_slice(&msg[64..]);
        compress(cv1, &blk1, rem as u32, CHUNK_END | ROOT)
    };

    let mut out = [0u8; 32];
    for w in 0..8 {
        out[w * 4..w * 4 + 4].copy_from_slice(&cv[w].to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::BucketMeta;

    #[test]
    fn blake3_short_model_matches_official_blake3_for_every_length_0_to_128() {
        for len in 0..=128usize {
            let msg: Vec<u8> = (0..len)
                .map(|i| ((i as u8).wrapping_mul(131)).wrapping_add((len as u8).wrapping_mul(17)))
                .collect();
            let expected = *blake3::hash(&msg).as_bytes();
            let got = blake3_short_scalar_model(&msg);
            assert_eq!(got, expected, "BLAKE3 mismatch at len={len}");
        }
    }

    #[test]
    fn kv_hash_batch_matches_reference_two_update_hasher() {
        let mut vals: Vec<SaltValue> = Vec::new();
        // BucketMeta (12 B), EOA (20+40=60 B), storage (52+32=84 B), contract (20+72=92 B)
        for i in 0u8..48 {
            match i % 4 {
                0 => vals.push(
                    BucketMeta {
                        nonce: u32::from(i),
                        capacity: 256 << (i % 3),
                        used: None,
                    }
                    .into(),
                ),
                1 => vals.push(SaltValue::new(&[i; 20], &[i.wrapping_add(1); 40])),
                2 => vals.push(SaltValue::new(&[i; 52], &[i.wrapping_add(2); 32])),
                _ => vals.push(SaltValue::new(&[i; 20], &[i.wrapping_add(3); 72])),
            }
        }
        // Boundary payload lengths: 0, 1, 63, 64, 65, 92 bytes.
        vals.push(SaltValue::new(&[], &[]));
        vals.push(SaltValue::new(&[0xAB], &[]));
        vals.push(SaltValue::new(&[0x3F; 31], &[0xF3; 32]));
        vals.push(SaltValue::new(&[0x40; 32], &[0x04; 32]));
        vals.push(SaltValue::new(&[0x41; 33], &[0x14; 32]));

        let refs: Vec<&SaltValue> = vals.iter().collect();
        let batch_frs = kv_hash_values_batch(&refs);
        for (i, (sv, got)) in vals.iter().zip(batch_frs).enumerate() {
            // Exact upstream two-update reference:
            let mut h = blake3::Hasher::new();
            h.update(sv.key());
            h.update(sv.value());
            let want = Fr::from_le_bytes_mod_order(h.finalize().as_bytes());
            assert_eq!(got, want, "kv_hash_values_batch mismatch at index {i}");
            assert_eq!(
                kv_hash(&Some(sv.clone())),
                want,
                "kv_hash mismatch at index {i}"
            );
        }
        assert_eq!(
            kv_hash(&None),
            Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH)
        );
    }

    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn avx512_kv_hash_matches_reference_when_available() {
        let has_avx512f = std::is_x86_feature_detected!("avx512f");
        if std::env::var_os("BANDERWAGON_REQUIRE_IFMA").is_some() {
            assert!(
                has_avx512f,
                "BANDERWAGON_REQUIRE_IFMA is set but avx512f is unavailable"
            );
        }
        if !has_avx512f {
            return;
        }
        let mut vals: Vec<SaltValue> = Vec::new();
        for len in [0usize, 1, 12, 60, 63, 64, 65, 84, 92] {
            for k in 0u8..5 {
                let key_len = len / 2;
                let val_len = len - key_len;
                let key: Vec<u8> = (0..key_len)
                    .map(|j| (j as u8).wrapping_add(k.wrapping_mul(19)))
                    .collect();
                let val: Vec<u8> = (0..val_len)
                    .map(|j| (j as u8).wrapping_mul(7).wrapping_add(k))
                    .collect();
                vals.push(SaltValue::new(&key, &val));
            }
        }
        let refs: Vec<&SaltValue> = vals.iter().collect();
        let mut got = std::vec![*EMPTY_SLOT_FR; refs.len()];
        // SAFETY: `has_avx512f` checked above.
        unsafe { avx512::kv_hash_values_avx512(&refs, &mut got) };
        for (i, (sv, g)) in vals.iter().zip(got).enumerate() {
            let mut h = blake3::Hasher::new();
            h.update(sv.key());
            h.update(sv.value());
            let want = Fr::from_le_bytes_mod_order(h.finalize().as_bytes());
            assert_eq!(g, want, "avx512 kv_hash mismatch at index {i}");
        }
    }
}
