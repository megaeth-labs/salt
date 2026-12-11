//! Cryptographic proof and witness system for SALT's authenticated key-value store.

use crate::types::SaltKey;
use std::string::String;
use thiserror::Error;

mod commitments;
pub mod prover;
pub mod salt_witness;
pub mod shape;
pub mod subtrie;
#[cfg(test)]
pub(crate) mod test_utils;
pub mod witness;

pub use commitments::{PathCommitments, SerdeCommitment};
pub use prover::{fx_hashmap_serde, SaltProof, SerdeMultiPointProof};
pub use salt_witness::SaltWitness;
pub use subtrie::NodePolyCache;
pub use witness::Witness;

#[derive(Debug, Error)]
pub enum ProofError {
    #[error("failed to read state: {reason}")]
    StateReadError { reason: String },
    #[error("missing root commitment in proof")]
    MissingRootCommitment,
    #[error("state root mismatch: expected {expected:?}, got {actual:?}")]
    RootMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error("multi-point proof check failed")]
    MultiPointProofFailed,
    #[error("invalid lookup table: {reason}")]
    InvalidLookupTable { reason: String },
    #[error("invalid salt key {key:?}: slot_id {} exceeds {} for bucket {}", key.slot_id(), capacity, key.bucket_id())]
    InvalidSaltKey { key: SaltKey, capacity: u64 },
}

pub type ProofResult<T> = Result<T, ProofError>;
