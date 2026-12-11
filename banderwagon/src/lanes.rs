//! Shared constants and dispatch signatures between scalar and AVX-512 IFMA lane code.
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fr};
use std::vec::Vec;
/// Elements per vector register in AVX-512 IFMA kernels.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
pub(crate) const LANES: usize = 8;
/// Points per vector-lane decode chunk (4 interleaved groups of 8 lanes).
pub(crate) const CHUNK: usize = 32;
/// Lane chunks per decode call (128 points).
pub(crate) const TASK_CHUNKS: usize = 4;
/// Decoded chunk: affine point `(x, y)` (positive `y`) where lanes accepted, `None` otherwise.
pub(crate) type ChunkDecode = [Option<EdwardsAffine>; CHUNK];
/// Vector batch decoder taking canonical little-endian `x` words.
pub(crate) type LaneDecoder = fn(&[[[u64; 4]; CHUNK]]) -> Vec<ChunkDecode>;
/// Vector multi-scalar multiplication over affine bases.
pub(crate) type LaneMsm = fn(&[EdwardsAffine], &[Fr]) -> EdwardsProjective;
/// Canonical uncompressed 64-byte encoding of the Banderwagon identity commitment.
pub(crate) const ZERO_COMMITMENT: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 255, 255, 255, 255, 254, 91, 254, 255, 2, 164, 189, 83, 5, 216, 161, 9, 8, 216, 57,
    51, 72, 125, 157, 41, 83, 167, 237, 115,
];
#[inline(always)]
pub(crate) fn window_digit(words: &[u64; 4], w: usize, i: usize) -> usize {
    let (word, off) = ((i * w) >> 6, (i * w) & 63);
    let mut d = words[word] >> off;
    if off + w > 64 && word < 3 {
        d |= words[word + 1] << (64 - off);
    }
    (d & ((1u64 << w) - 1)) as usize
}
