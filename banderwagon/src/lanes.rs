//! What the scalar code and the vector lanes agree on: how many items the lanes take at a time
//! and the signatures of the lane routines the scalar side dispatches to. The lane modules exist
//! only on `x86_64` with `std`; this one is compiled everywhere.

use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use std::vec::Vec;

/// Multiplications per vector register in the lane path of
/// [`Committer::mul_index_batch`](crate::salt_committer::Committer::mul_index_batch). The lane
/// kernels and the committer's split into parallel tasks both go by it.
pub(crate) const LANES: usize = 8;

/// Points per vector-lane chunk of the batch decode: four interleaved groups of eight lanes, enough
/// independent multiplication chains to cover the IFMA latency.
pub(crate) const CHUNK: usize = 32;

/// Lane chunks one vector decode call takes (up to 128 points); its chunks share one inversion
/// exponentiation.
pub(crate) const TASK_CHUNKS: usize = 4;

/// The vector decode of one chunk: per point, a `y` of either sign where the lanes found a root
/// of `y² = n/d` and `1 − a·x²` to be a nonzero residue, `None` otherwise.
pub(crate) type ChunkDecode = [Option<Fq>; CHUNK];

/// The vector lanes' decode of one to [`TASK_CHUNKS`] chunks.
pub(crate) type LaneDecoder = fn(&[[Fq; CHUNK]]) -> Vec<ChunkDecode>;

/// The signature of the vector multi-scalar multiplication (`ifma::msm`), which is
/// [`msm_windowed`](crate::windowed::msm_windowed)'s.
pub(crate) type LaneMsm = fn(&[EdwardsAffine], &[Fr]) -> EdwardsProjective;
