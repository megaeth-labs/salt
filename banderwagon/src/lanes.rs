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
