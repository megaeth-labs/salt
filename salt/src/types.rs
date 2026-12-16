//! Core data types for the SALT data structure.
//!
//! This module defines the fundamental types used throughout the SALT implementation:
//! - [`SaltKey`]: 64-bit addressing for bucket slots
//! - [`SaltValue`]: Variable-length encoding for key-value pairs
//! - [`BucketMeta`]: Bucket metadata (nonce, capacity, usage)
//! - [`NodeId`]: 64-bit identifiers for trie nodes
//! - Cryptographic types: [`CommitmentBytes`] and [`ScalarBytes`]

use core::ops::RangeInclusive;
use std::{
    boxed::Box,
    format,
    string::{String, ToString},
};

use crate::constant::{
    BUCKET_SLOT_BITS, BUCKET_SLOT_ID_MASK, MAX_BUCKET_SIZE, MAX_SUBTREE_LEVELS, META_BUCKET_SIZE,
    MIN_BUCKET_SIZE, MIN_BUCKET_SIZE_BITS, NUM_BUCKETS, NUM_META_BUCKETS, TRIE_WIDTH,
};
use derive_more::{Deref, DerefMut};

/// 64-byte uncompressed group element for cryptographic commitments.
pub type CommitmentBytes = [u8; 64];

/// 32-byte scalar field element for cryptographic commitments.
pub type ScalarBytes = [u8; 32];

/// Hash a 64-byte commitment into its 32-byte compressed format.
pub fn hash_commitment(commitment: CommitmentBytes) -> ScalarBytes {
    use banderwagon::{CanonicalSerialize, Element};
    let mut bytes = [0u8; 32];
    Element::from_bytes_unchecked_uncompressed(commitment)
        .map_to_scalar_field()
        .serialize_compressed(&mut bytes[..])
        .expect("Failed to serialize scalar to bytes");
    bytes
}

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unified error type for SALT operations.
///
/// This enum consolidates all string-based errors throughout the SALT codebase
/// into a structured, type-safe error system using the `thiserror` crate.
#[derive(Error, Debug, Clone, PartialEq)]
pub enum SaltError {
    #[error("Invalid data format: {message}")]
    InvalidFormat { message: &'static str },

    #[error("{what} not available in witness")]
    NotInWitness { what: &'static str },

    #[error("Operation '{operation}' not supported")]
    UnsupportedOperation { operation: &'static str },

    /// A [`StateUpdates`](crate::StateUpdates) transition that does not chain onto the
    /// accumulated one. Boxed to keep the error small; it only exists on the failure path.
    #[error("{0}")]
    UnchainedTransition(Box<UnchainedTransition>),
}

/// A [`StateUpdates`](crate::StateUpdates) transition that does not chain onto the one
/// already recorded for `key`: the incoming `actual` old value differs from the accumulated
/// `expected` new value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnchainedTransition {
    /// Key whose transition failed to chain.
    pub key: SaltKey,
    /// New value already recorded for `key`.
    pub expected: Option<SaltValue>,
    /// Old value the rejected transition started from.
    pub actual: Option<SaltValue>,
}

/// Renders a stored value for diagnostics.
pub(crate) fn describe_value(key: &SaltKey, val: &SaltValue) -> String {
    if val.data_len() > MAX_SALT_VALUE_BYTES {
        return format!(
            "[MALFORMED] key_len: {}, value_len: {}, Raw: {}",
            val.data[0],
            val.data[1],
            hex::encode(val.data)
        );
    }

    if key.is_in_meta_bucket() {
        match BucketMeta::try_from(val) {
            Ok(m) => format!(
                "[METADATA] Nonce: {}, Capacity: {}, Used: {:?}",
                m.nonce, m.capacity, m.used
            ),
            Err(_) => format!(
                "[METADATA - DECODE ERROR] Raw: {}",
                hex::encode(&val.data[..val.data_len()])
            ),
        }
    } else {
        format!(
            "Raw: {}, Plain Key: {:?}, Plain Value: {:?}",
            hex::encode(&val.data[..val.data_len()]),
            String::from_utf8_lossy(val.key()),
            String::from_utf8_lossy(val.value())
        )
    }
}

impl std::fmt::Display for UnchainedTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key = &self.key;
        let format_value = |val_opt: &Option<SaltValue>| match val_opt {
            Some(val) => describe_value(key, val),
            None => "None".to_string(),
        };

        write!(
            f,
            "\n=== Invalid State Transition ===\n\
             Key: {} (bucket: {}, slot: {}, type: {})\n\
             EXPECTED (existing entry's new_value): {}\n\
             ACTUAL (incoming old_value): {}\n\
             ================================\n",
            key.0,
            key.bucket_id(),
            key.slot_id(),
            if key.is_in_meta_bucket() {
                "METADATA"
            } else {
                "DATA"
            },
            format_value(&self.expected),
            format_value(&self.actual)
        )
    }
}

/// 24-bit bucket identifier (up to ~16M buckets).
pub type BucketId = u32;

/// 40-bit slot identifier within a bucket (up to ~1T slots).
pub type SlotId = u64;

/// Metadata for a bucket containing nonce, capacity, and usage statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BucketMeta {
    /// Nonce for SHI hash table operations.
    pub nonce: u32,
    /// Total # slots of the bucket.
    pub capacity: u64,
    /// Number of occupied slots in the bucket. This field can be computed by
    /// counting the actual number of SaltKeys in the bucket, so it does not
    /// participate in serialization or the computation of bucket commitment.
    pub used: Option<u64>,
}

impl Default for BucketMeta {
    /// Returns default bucket metadata with unknown usage statistics.
    ///
    /// This default represents a bucket with:
    /// - `nonce`: 0 (no rehashing operations performed)
    /// - `capacity`: MIN_BUCKET_SIZE (256 slots)
    /// - `used`: None (unknown, must be computed by counting actual entries)
    ///
    /// **Important**: A bucket with default metadata can still contain data entries.
    /// Default metadata simply means the bucket hasn't been explicitly resized or
    /// rehashed, but it may have been populated with entries that fit within the
    /// default capacity.
    fn default() -> Self {
        Self {
            nonce: 0,
            capacity: MIN_BUCKET_SIZE as u64,
            used: None,
        }
    }
}

impl TryFrom<&[u8]> for BucketMeta {
    type Error = SaltError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != 12 {
            return Err(SaltError::InvalidFormat {
                message: "BucketMeta requires exactly 12 bytes",
            });
        }
        let (nonce, capacity) = bytes.split_at(4);
        let nonce = u32::from_le_bytes(nonce.try_into().expect("4 bytes after the length check"));
        let capacity =
            u64::from_le_bytes(capacity.try_into().expect("8 bytes after the length check"));
        // A decoded capacity feeds `probe` (which divides by it) and
        // `subtree_root_level` (which has no level below 0), so bound it here
        // rather than at every consumer. This is only the range the trie can
        // represent; that the protocol only ever produces `MIN_BUCKET_SIZE`
        // doubled some number of times is not enforced here.
        if !Self::is_valid_capacity(capacity) {
            return Err(SaltError::InvalidFormat {
                message: "BucketMeta capacity must be in 1..=MAX_BUCKET_SIZE",
            });
        }
        Ok(Self {
            nonce,
            capacity,
            used: None,
        })
    }
}

impl TryFrom<&SaltValue> for BucketMeta {
    type Error = SaltError;
    fn try_from(value: &SaltValue) -> Result<Self, Self::Error> {
        if value.data[0] != 12 || value.data[1] != 0 {
            return Err(SaltError::InvalidFormat {
                message: "BucketMeta SaltValue must have 12-byte key and empty value",
            });
        }
        Self::try_from(&value.data[2..14])
    }
}

impl BucketMeta {
    /// Returns whether `capacity` is one the trie can represent: at least one slot
    /// (`probe` divides by the capacity) and at most [`MAX_BUCKET_SIZE`] (above it
    /// `subtree_root_level` has no level left to return).
    ///
    /// This is the one statement of that range. Decoding (`TryFrom<&[u8]>`) and
    /// `shi_rehash` both go through it, and code that builds a `BucketMeta` from
    /// untrusted bytes without `TryFrom` should check it too. It is deliberately
    /// wider than what the protocol produces, which is `MIN_BUCKET_SIZE` doubled
    /// some number of times.
    pub const fn is_valid_capacity(capacity: u64) -> bool {
        capacity != 0 && capacity <= MAX_BUCKET_SIZE
    }

    /// Serialize bucket metadata to a 12-byte little-endian byte array.
    ///
    /// Layout: `nonce`(4) | `capacity`(8)
    ///
    /// Note: The `used` field is not serialized as it can be computed dynamically.
    pub fn to_bytes(&self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[4..12].copy_from_slice(&self.capacity.to_le_bytes());
        bytes
    }

    /// Checks if this bucket metadata represents default values.
    ///
    /// A bucket has default metadata when:
    /// - `nonce` is 0 (no rehashing operations performed)
    /// - `capacity` is `MIN_BUCKET_SIZE` (256 slots)
    ///
    /// The `used` field is ignored since it's computed dynamically and may vary
    /// even for buckets with otherwise default metadata.
    ///
    /// # Returns
    ///
    /// `true` if this metadata has default `nonce` and `capacity` values, `false` otherwise.
    pub fn is_default(&self) -> bool {
        self.nonce == 0 && self.capacity == MIN_BUCKET_SIZE as u64
    }
}

impl Serialize for BucketMeta {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let bytes = self.to_bytes();
        bytes.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BucketMeta {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes: [u8; 12] = <[u8; 12]>::deserialize(deserializer)?;
        BucketMeta::try_from(&bytes[..]).map_err(serde::de::Error::custom)
    }
}

/// 64-bit storage key encoding bucket and slot identifiers.
///
/// This is the key used by the underlying database to store SALT state.
///
/// Layout: `bucket_id` (high 24 bits) | `slot_id` (low 40 bits)
/// - Supports ~16M buckets (2^24)
/// - Supports ~1T slots per bucket (2^40)
#[derive(
    Clone,
    Copy,
    Deref,
    DerefMut,
    Debug,
    Default,
    PartialEq,
    Eq,
    Deserialize,
    Serialize,
    PartialOrd,
    Ord,
    Hash,
)]
pub struct SaltKey(pub u64);

impl SaltKey {
    /// Extract the 24-bit bucket ID from the high bits.
    #[inline]
    pub const fn bucket_id(&self) -> BucketId {
        (self.0 >> BUCKET_SLOT_BITS) as BucketId
    }

    /// Extract the 40-bit slot ID from the low bits.
    #[inline]
    pub const fn slot_id(&self) -> SlotId {
        self.0 as SlotId & BUCKET_SLOT_ID_MASK
    }

    /// Check if this key belongs to a metadata bucket (first 65,536 buckets).
    pub const fn is_in_meta_bucket(&self) -> bool {
        self.bucket_id() < NUM_META_BUCKETS as BucketId
    }

    /// Creates an inclusive range covering all possible SaltKeys within the given
    /// bucket range.
    ///
    /// This method generates a range from the first slot (0) of the start bucket
    /// to the last slot (BUCKET_SLOT_ID_MASK) of the end bucket.
    ///
    /// # Arguments
    /// * `start_bucket` - The first bucket ID in the range (inclusive)
    /// * `end_bucket` - The last bucket ID in the range (inclusive)
    ///
    /// # Returns
    /// An inclusive range covering all keys in the specified buckets.
    pub fn bucket_range(start_bucket: BucketId, end_bucket: BucketId) -> RangeInclusive<SaltKey> {
        SaltKey::from((start_bucket, 0))..=SaltKey::from((end_bucket, BUCKET_SLOT_ID_MASK))
    }
}

impl From<(BucketId, SlotId)> for SaltKey {
    #[inline]
    fn from(value: (BucketId, SlotId)) -> Self {
        Self(((value.0 as u64) << BUCKET_SLOT_BITS) + value.1)
    }
}

impl From<u64> for SaltKey {
    #[inline]
    fn from(value: u64) -> Self {
        Self(value)
    }
}

/// The maximum number of bytes that can be stored in a [`SaltValue`].
/// There are 3 types of [`SaltValue`]: `Account`, `Storage`, and `BucketMeta`.
///
/// For `Account`, the key length is 20 bytes, and the value length is either 40
/// (when the account's code hash is the empty-code hash) or 72 bytes (any other
/// code hash: a contract, or an EIP-7702-delegated EOA, whose code hash covers
/// its delegation designator). So, encoding an `Account` requires:
///     `key_len`(1) + `value_len`(1) + `key`(20) + `value`(40 or 72) = 62 or 94 bytes.
///
/// For `Storage`, the key length is 52 bytes, and the value length is 32 bytes.
/// So, encoding a `Storage` requires:
///     `key_len`(1) + `value_len`(1) + `key`(52) + `value`(32) = 86 bytes.
///
/// For `BucketMeta`, the serialized form is 12 bytes (nonce:4 + capacity:8).
/// So, encoding a `BucketMetadata` requires:
///     `key_len`(1) + `value_len`(1) + `key`(12) + `value`(0) = 14 bytes.
///
/// Hence, the maximum number of bytes that can be stored in a [`SaltValue`] is 94,
/// which is the maximum of 94, 86, and 14.
pub const MAX_SALT_VALUE_BYTES: usize = 94;

/// Variable-length encoding of key-value pairs with length prefixes.
///
/// Format: `key_len` (1 byte) | `value_len` (1 byte) | `key` | `value`
/// Supports Account, Storage, and BucketMeta types.
///
/// The encoded bytes are followed by zero padding out to `MAX_SALT_VALUE_BYTES`, so
/// `2 + key_len + value_len` never exceeds `MAX_SALT_VALUE_BYTES`. Serde deserialization
/// enforces both that length bound and zero trailing padding (see `deserialize_checked_data`)
/// so that a decoded value can be sliced by [`SaltValue::key`] and [`SaltValue::value`] without
/// running past the buffer and has canonical serialization padding for a given `(key, value)`.
///
/// Note: this only constrains wire/padding canonicality; it does **not** enforce commitment-level
/// split uniqueness, because leaf commitments hash `key || value` without a length delimiter.
/// Callers verifying untrusted witnesses should enforce a split-unambiguous `(key, value)` shape
/// policy (e.g. via [`Witness::verify_with`](crate::proof::Witness::verify_with)).
#[derive(Clone, Debug, Deref, DerefMut, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaltValue {
    /// Fixed-size array accommodating the largest possible encoded data (94 bytes).
    #[deref]
    #[deref_mut]
    #[serde(
        serialize_with = "serde_arrays::serialize",
        deserialize_with = "deserialize_checked_data"
    )]
    pub data: [u8; MAX_SALT_VALUE_BYTES],
}

/// Deserializes [`SaltValue::data`] through `serde_arrays`, the same wire shape a
/// plain `#[serde(with = "serde_arrays")]` field has, and rejects a buffer whose
/// declared lengths overrun it or whose trailing padding is non-zero.
fn deserialize_checked_data<'de, D>(deserializer: D) -> Result<[u8; MAX_SALT_VALUE_BYTES], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = SaltValue {
        data: serde_arrays::deserialize(deserializer)?,
    };
    let data_len = value.data_len();
    if data_len > MAX_SALT_VALUE_BYTES {
        return Err(serde::de::Error::custom(
            "SaltValue key_len + value_len overruns MAX_SALT_VALUE_BYTES",
        ));
    }
    if value.data[data_len..].iter().any(|&b| b != 0) {
        return Err(serde::de::Error::custom(
            "SaltValue trailing padding must be zero",
        ));
    }
    Ok(value.data)
}

impl SaltValue {
    /// Create a new encoded value from separate key and value byte slices.
    ///
    /// Encodes the data in the format: `key_len`(1) | `value_len`(1) | `key` | `value`
    pub fn new(key: &[u8], value: &[u8]) -> Self {
        let key_len = key.len();
        let value_len = value.len();

        let mut data = [0u8; MAX_SALT_VALUE_BYTES];
        data[0] = key_len as u8;
        data[1] = value_len as u8;
        data[2..2 + key_len].copy_from_slice(key);
        data[2 + key_len..2 + key_len + value_len].copy_from_slice(value);

        Self { data }
    }

    /// Extract the key portion from the encoded data.
    pub fn key(&self) -> &[u8] {
        let key_len = self.data[0] as usize;
        &self.data[2..2 + key_len]
    }

    /// Extract the value portion from the encoded data.
    pub fn value(&self) -> &[u8] {
        let key_len = self.data[0] as usize;
        let value_len = self.data[1] as usize;
        &self.data[2 + key_len..2 + key_len + value_len]
    }

    /// Returns the total length of the encoded data (header + key + value).
    ///
    /// This is the sum of:
    /// - 2 bytes for the length headers (key_len and value_len)
    /// - key length
    /// - value length
    pub fn data_len(&self) -> usize {
        let key_len = self.data[0] as usize;
        let value_len = self.data[1] as usize;
        2 + key_len + value_len
    }
}

impl From<BucketMeta> for SaltValue {
    fn from(value: BucketMeta) -> Self {
        Self::new(&value.to_bytes(), &[])
    }
}

impl TryFrom<SaltValue> for BucketMeta {
    type Error = SaltError;
    fn try_from(value: SaltValue) -> Result<Self, Self::Error> {
        Self::try_from(&value)
    }
}

/// 64-bit unique identifier used to address nodes in both the main trie and
/// bucket subtrees (note: only regular data buckets can grow dynamically).
///
/// **Main trie structure (4 levels, 0-3):**
/// - Level 0 (root): 1 node
/// - Level 1: 256 nodes
/// - Level 2: 65,536 nodes
/// - Level 3: 16,777,216 nodes (bucket roots)
/// - Total: 16,843,009 nodes
///
/// **Bucket subtree structure (up to 5 levels, 0-4):**
/// - Level 0: 1 node (the root, addressed via main trie)
/// - Level 1: 256 nodes
/// - Level 2: 65,536 nodes
/// - Level 3: 16,777,216 nodes
/// - Level 4: 4,294,967,296 nodes
/// - Total: 4,311,810,305 nodes
///
/// **Node addressing scheme:**
///
/// *Main trie nodes (25 bits):*
/// - Uses lowest 25 bits for node position (25 bits needed since 2^25 > 16,843,009)
/// - BFS numbering: root=0, top-to-bottom, left-to-right
/// - Upper 39 bits unused (always 0)
/// - **Important**: Bucket roots are addressed as main trie nodes at level 3
///
/// *Bucket subtree nodes (24 + 33 bits):*
/// - Highest 24 bits: bucket ID (must be > 65,535 since meta buckets never grow)
/// - Lowest 40 bits: local position (33 bits needed since 2^33 > 4,311,810,305, 7 bits unused)
/// - Each subtree uses same BFS numbering starting from 0
/// - **Important**: Only used for internal subtree nodes (position > 0), never for roots
///
/// **Addressing bucket roots:**
/// Bucket roots can theoretically be addressed in two ways:
/// 1. As leaf nodes in the main trie (level 3) - e.g., bucket 0's root is at main trie position 16,843,008
/// 2. As position 0 in their own subtree - e.g., (bucket_id << 40 | 0)
///
/// To avoid ambiguity, **we always use the main trie addressing scheme (option 1)** for bucket roots.
/// This means a bucket root's NodeId has upper 39 bits = 0 and lower 25 bits = its main trie position.
///
/// **Examples:**
/// - Main trie root: NodeId = 0
/// - Bucket 0's root: NodeId = 65,793 (main trie level 3, position 0)
/// - Bucket 100000's root: NodeId = 165,793 (main trie level 3, position 100000)
/// - Bucket 100000's internal node at position 256: NodeId = (100000 << 40) | 256
pub type NodeId = u64;

/// Returns the local number of a node within its trie (either the main trie or
/// a bucket subtree) by clearing out the highest 24 bits in `NodeId`.
pub fn get_local_number(node_id: NodeId) -> u64 {
    node_id & BUCKET_SLOT_ID_MASK
}

/// Returns true if the given NodeId addresses a node in a bucket subtree.
///
/// According to the NodeId addressing scheme:
/// - If bucket_id (highest 24 bits) = 0: main trie node → returns false
/// - If bucket_id >= NUM_META_BUCKETS (65536): subtree node → returns true
/// - If bucket_id is 1-65535: INVALID (metadata buckets cannot have subtrees) → panics
#[inline]
pub fn is_subtree_node(node_id: NodeId) -> bool {
    let bucket_id = node_id >> BUCKET_SLOT_BITS;
    if bucket_id == 0 {
        false // Main trie node
    } else if bucket_id < NUM_META_BUCKETS as u64 {
        panic!("metadata buckets cannot have subtrees (bucket_id: {bucket_id})");
    } else {
        true // Subtree node
    }
}

/// Returns the BFS number of the leftmost node at the specified level in a complete N-ary tree.
///
/// In a breadth-first search (BFS) numbering scheme:
/// - The root node is numbered 0
/// - Node numbers increase with each level from top to bottom
/// - Within each level, nodes are numbered consecutively from left to right
///
/// This function calculates the number of the leftmost node at the given level using the
/// mathematical formula for the sum of a geometric series:
///
/// ```text
/// f(level) = (N^level - 1) / (N - 1)
/// ```
///
/// where N is `TRIE_WIDTH` (256 in this implementation).
///
/// # Arguments
///
/// * `level` - The 0-based level index. Level 0 is the root node.
///
/// # Returns
///
/// * `Some(node_id)` - The BFS number of the leftmost node at the specified level if it fits in a u64.
/// * `None` - If the result is too large for a u64.
///
/// # Examples
///
/// ```ignore
/// // Level 0 (root): BFS number = 0
/// assert_eq!(leftmost_node(0), Some(0));
///
/// // Level 1: BFS number = 1 (since there's 1 node at level 0)
/// assert_eq!(leftmost_node(1), Some(1));
///
/// // Level 2: BFS number = 257 (since there are 1 + 256 nodes at levels 0 and 1)
/// assert_eq!(leftmost_node(2), Some(257));
/// ```
pub const fn leftmost_node(level: u32) -> Option<u64> {
    if level == 0 {
        return Some(0);
    }

    // Compute the sum of the geometric series in an overflow-safe manner
    let width = TRIE_WIDTH as u128;
    let pow_result = match width.checked_pow(level) {
        Some(p) => p,
        None => return None,
    };
    let result = (pow_result - 1) / (width - 1);
    if result > u64::MAX as u128 {
        None // The result is valid but too large for a u64.
    } else {
        Some(result as u64) // It fits, so we can safely cast and return.
    }
}

/// Calculate the BFS level where the specified node is located in a complete 256-ary tree.
///
/// This function determines which level a given node belongs to by finding the highest level
/// whose starting BFS number is ≤ that of the given node.
///
/// # Arguments
/// * `bfs_number` - The node whose level to determine
///
/// # Returns
/// The level (0-based) where the node is located
pub fn get_bfs_level(bfs_number: u64) -> usize {
    for level in (0..=8).rev() {
        if let Some(leftmost) = leftmost_node(level) {
            if bfs_number >= leftmost {
                return level as usize;
            }
        }
    }
    unreachable!("n = {bfs_number} should always match at least level 0")
}

/// Determines the top level of a bucket's subtree based on its capacity.
///
/// Different bucket capacities require different subtree depths to efficiently
/// organize their slots. This function calculates the minimal subtree depth needed
/// to accommodate the given capacity.
///
/// # Subtree Level Mapping
///
/// The root climbs *upward* as capacity grows: a small bucket is a lone leaf at the
/// deepest level, while a maximal one is rooted at level 0 over a full 5-level subtree.
///
/// ```text
/// capacity ≤ 2^8  (256)             → level 4   a lone leaf, no internal nodes
/// capacity ≤ 2^16 (65,536)          → level 3   over up to 256 leaves
/// capacity ≤ 2^24 (16,777,216)      → level 2   over up to 65,536 leaves
/// capacity ≤ 2^32 (4,294,967,296)   → level 1   over up to 16,777,216 leaves
/// capacity ≤ 2^40 (1,099,511,627,776) → level 0 over up to 4,294,967,296 leaves
/// ```
///
/// The last row is the ceiling, [`MAX_BUCKET_SIZE`].
///
/// # Arguments
/// * `capacity` - The total number of slots the bucket needs to accommodate. Callers
///   must keep it at or below `MAX_BUCKET_SIZE`; past that `level` underflows (a
///   panic in debug builds, a wrap in release builds).
///
/// # Returns
/// The subtree level (0-4) that should serve as the root for this capacity
pub(crate) fn subtree_root_level(mut capacity: u64) -> usize {
    // Start from the deepest possible level
    let mut level = MAX_SUBTREE_LEVELS - 1;

    // Work upward until capacity fits in a single level
    // Each level up can handle 256x more slots
    while capacity > MIN_BUCKET_SIZE as u64 {
        level -= 1; // Move up one level
        capacity = (capacity + MIN_BUCKET_SIZE as u64 - 1) >> MIN_BUCKET_SIZE_BITS;
    }

    level
}

/// The valid range of metadata keys. Metadata keys span from bucket 0 slot 0
/// to bucket (NUM_META_BUCKETS-1) slot BUCKET_SLOT_ID_MASK.
pub const METADATA_KEYS_RANGE: RangeInclusive<SaltKey> =
    SaltKey(0)..=SaltKey(((NUM_META_BUCKETS - 1) as u64) << BUCKET_SLOT_BITS | BUCKET_SLOT_ID_MASK);

/// Checks if a bucket ID refers to a valid data bucket.
#[inline]
pub fn is_valid_data_bucket(bucket_id: BucketId) -> bool {
    bucket_id >= NUM_META_BUCKETS as BucketId && bucket_id < NUM_BUCKETS as BucketId
}

/// Calculate the SaltKey where bucket metadata is stored.
///
/// SALT uses a metadata storage scheme where each metadata bucket (first 65,536 buckets)
/// stores metadata for 256 regular buckets. Given a `bucket_id`, this function:
/// 1. Divides by 256 (>> 8 bits) to find the metadata bucket ID
/// 2. Takes modulo 256 to find the slot within that metadata bucket
///
/// This allows ~16M buckets to store their metadata in just 65,536 dedicated metadata buckets.
///
/// # Arguments
/// * `bucket_id` - The bucket ID whose metadata location to find. Must be a valid data
///   bucket ID (NUM_META_BUCKETS <= bucket_id < NUM_BUCKETS).
///
/// # Returns
/// SaltKey pointing to the metadata storage location
///
/// # Panics
/// Panics if `bucket_id` is not a valid data bucket:
/// - Meta buckets (0 to NUM_META_BUCKETS-1) don't have their own metadata
/// - Invalid bucket IDs (>= NUM_BUCKETS)
#[inline]
pub fn bucket_metadata_key(bucket_id: BucketId) -> SaltKey {
    assert!(
        is_valid_data_bucket(bucket_id),
        "bucket_id {bucket_id} must be a valid data bucket ID (range: {NUM_META_BUCKETS}..{NUM_BUCKETS})"
    );

    SaltKey::from((
        bucket_id >> MIN_BUCKET_SIZE_BITS,
        bucket_id as SlotId % MIN_BUCKET_SIZE as SlotId,
    ))
}

/// Fallibly extract the original data bucket ID from a metadata storage key.
///
/// This is the non-panicking counterpart to [`bucket_id_from_metadata_key`] and the exact
/// fallible inverse of [`bucket_metadata_key`]. It should be preferred for untrusted or
/// unverified inputs. Returns `None` if `key` is not in a metadata bucket
/// (`!key.is_in_meta_bucket()`), if `key.slot_id() >= META_BUCKET_SIZE`, or if the
/// reconstructed bucket ID falls in the reserved metadata range (`< NUM_META_BUCKETS`, i.e.,
/// metadata buckets `0..256`).
#[inline]
pub const fn try_bucket_id_from_metadata_key(key: SaltKey) -> Option<BucketId> {
    if !key.is_in_meta_bucket() || key.slot_id() >= META_BUCKET_SIZE as u64 {
        return None;
    }
    let bucket_id = (key.bucket_id() << MIN_BUCKET_SIZE_BITS) + key.slot_id() as BucketId;
    if bucket_id < NUM_META_BUCKETS as BucketId {
        return None;
    }
    Some(bucket_id)
}

/// Extract the original bucket ID from an already-validated metadata storage key.
///
/// This is the inverse operation of [`bucket_metadata_key`]. Given a SaltKey that points
/// to a metadata storage location, reconstructs the original bucket ID whose metadata
/// is stored there.
///
/// Only call this on keys that have already been validated (e.g. after proof verification
/// or when constructed locally); for unverified inputs use [`try_bucket_id_from_metadata_key`].
///
/// # Arguments
/// * `key` - SaltKey pointing to a metadata storage location. Must be within
///   [`METADATA_KEYS_RANGE`] with `key.slot_id() < META_BUCKET_SIZE` and correspond to a
///   valid data bucket (`key.bucket_id() >= 256`, i.e., decoded bucket ID `>= NUM_META_BUCKETS`).
///
/// # Returns
/// The original bucket ID whose metadata is stored at this key
///
/// # Panics
/// Panics if the provided key is not in a metadata bucket, its slot ID is `>= META_BUCKET_SIZE`,
/// or it falls in a reserved metadata bucket (`0..256`).
#[inline]
pub const fn bucket_id_from_metadata_key(key: SaltKey) -> BucketId {
    match try_bucket_id_from_metadata_key(key) {
        Some(bucket_id) => bucket_id,
        None => panic!("SaltKey is not in valid metadata key range"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests the basic operations of SaltKey: construction from bucket/slot pair and
    /// extraction of bucket ID and slot ID components. Verifies that the 64-bit layout
    /// correctly encodes bucket ID in high 24 bits and slot ID in low 40 bits.
    #[test]
    fn salt_key_operations() {
        let bucket_id = 0x123456;
        let slot_id = 0x789ABCDEF0;
        let key = SaltKey::from((bucket_id, slot_id));

        assert_eq!(key.bucket_id(), bucket_id);
        assert_eq!(key.slot_id(), slot_id);
        assert_eq!(key.0, ((bucket_id as u64) << 40) + slot_id);
    }

    /// Tests SaltKey behavior at the boundaries of its bit allocation. Verifies that
    /// maximum values (24-bit bucket ID, 40-bit slot ID) and minimum values (0, 0)
    /// are handled correctly without overflow or underflow issues.
    #[test]
    fn salt_key_boundaries() {
        // Test maximum values - ensures no overflow in bit shifting
        let max_bucket = (1u32 << 24) - 1; // 16,777,215 (24-bit max)
        let max_slot = (1u64 << 40) - 1; // 1,099,511,627,775 (40-bit max)
        let key = SaltKey::from((max_bucket, max_slot));

        assert_eq!(key.bucket_id(), max_bucket);
        assert_eq!(key.slot_id(), max_slot);

        // Test minimum values - ensures correct handling of zero values
        let key = SaltKey::from((0, 0));
        assert_eq!(key.bucket_id(), 0);
        assert_eq!(key.slot_id(), 0);
    }

    /// Tests the metadata bucket detection logic. SALT uses the first 65,536 buckets
    /// as metadata storage. This test verifies that is_bucket_meta_slot() correctly
    /// identifies whether a SaltKey points to a metadata storage location.
    #[test]
    fn salt_key_meta_bucket_detection() {
        let meta_key = SaltKey::from((100, 50)); // bucket 100 < 65536 (metadata)
        let regular_key = SaltKey::from((70000, 50)); // bucket 70000 >= 65536 (regular)

        assert!(meta_key.is_in_meta_bucket());
        assert!(!regular_key.is_in_meta_bucket());
    }

    /// Tests BucketMeta serialization and deserialization roundtrip. Verifies that
    /// the 12-byte little-endian encoding (nonce:4 + capacity:8) correctly
    /// preserves nonce and capacity values through serialize-then-deserialize operations.
    #[test]
    fn bucket_meta_serialization() {
        let meta = BucketMeta {
            nonce: 0x12345678,
            capacity: 0x123456789A, // arbitrary, within 1..=MAX_BUCKET_SIZE
            used: Some(100),        // This value is not serialized
        };
        let bytes = meta.to_bytes();
        let recovered = BucketMeta::try_from(&bytes[..]).unwrap();

        assert_eq!(recovered.nonce, meta.nonce);
        assert_eq!(recovered.capacity, meta.capacity);
        assert_eq!(recovered.used, None); // Used field is not serialized
        assert_eq!(bytes.len(), 12);

        // Serialize using bincode (which will use our custom serde implementation)
        let bincode_bytes = bincode::serde::encode_to_vec(meta, bincode::config::legacy()).unwrap();

        assert_eq!(bincode_bytes, bytes);

        let bincode_recovered: BucketMeta =
            bincode::serde::decode_from_slice(&bincode_bytes, bincode::config::legacy())
                .unwrap()
                .0;

        assert_eq!(bincode_recovered, recovered);
    }

    /// Tests that decoding bounds the capacity to what the trie can represent:
    /// 0 would divide by zero in `probe` and recurse without bound in `shi_upsert`,
    /// and anything above `MAX_BUCKET_SIZE` has no subtree level to hold it.
    #[test]
    fn bucket_meta_decode_bounds_capacity() {
        let meta = |capacity: u64| BucketMeta {
            nonce: 7,
            capacity,
            used: None,
        };

        for capacity in [1, MIN_BUCKET_SIZE as u64, MAX_BUCKET_SIZE] {
            assert!(BucketMeta::is_valid_capacity(capacity));
            let decoded = BucketMeta::try_from(&meta(capacity).to_bytes()[..])
                .unwrap_or_else(|e| panic!("capacity {capacity} must decode: {e}"));
            assert_eq!(decoded.capacity, capacity);
        }

        for capacity in [0, MAX_BUCKET_SIZE + 1, u64::MAX] {
            assert!(!BucketMeta::is_valid_capacity(capacity));
            assert!(
                BucketMeta::try_from(&meta(capacity).to_bytes()[..]).is_err(),
                "capacity {capacity} must be rejected"
            );
        }

        // The same bound applies when the metadata arrives inside a SaltValue.
        for capacity in [0, MAX_BUCKET_SIZE + 1, u64::MAX] {
            let sv = SaltValue::from(meta(capacity));
            assert!(BucketMeta::try_from(&sv).is_err());
            assert!(BucketMeta::try_from(sv).is_err());
        }
    }

    /// Tests BucketMeta default constructor. Verifies that default values match
    /// expected initialization: nonce=0, capacity=MIN_BUCKET_SIZE (256), used=None.
    #[test]
    fn bucket_meta_default() {
        let meta = BucketMeta::default();
        assert_eq!(meta.nonce, 0);
        assert_eq!(meta.capacity, MIN_BUCKET_SIZE as u64);
        assert_eq!(meta.used, None);
    }

    /// Tests SaltValue encoding format: key_len(1) | value_len(1) | key | value.
    /// Verifies that arbitrary key-value pairs are correctly encoded with length
    /// prefixes and that extraction methods return the original data.
    #[test]
    fn salt_value_encoding() {
        let key = b"test_key";
        let value = b"test_value_data";
        let salt_value = SaltValue::new(key, value);

        assert_eq!(salt_value.key(), key);
        assert_eq!(salt_value.value(), value);
        assert_eq!(salt_value.data[0], key.len() as u8);
        assert_eq!(salt_value.data[1], value.len() as u8);
    }

    #[test]
    fn salt_value_max_layout_lengths() {
        let account = SaltValue::new(&[0x11; 20], &[0x22; 72]);
        assert_eq!(account.data_len(), MAX_SALT_VALUE_BYTES);
        assert_eq!(account.key(), &[0x11; 20]);
        assert_eq!(account.value(), &[0x22; 72]);

        let storage = SaltValue::new(&[0x33; 52], &[0x44; 32]);
        assert_eq!(storage.data_len(), 86);
        assert_eq!(storage.key(), &[0x33; 52]);
        assert_eq!(storage.value(), &[0x44; 32]);

        let metadata = SaltValue::new(&[0x55; 12], &[]);
        assert_eq!(metadata.data_len(), 14);
        assert_eq!(metadata.key(), &[0x55; 12]);
        assert!(metadata.value().is_empty());
    }

    /// Tests that SaltValue deserialization keeps the derived wire shape (94 raw
    /// bytes under bincode, a one-field struct under a self-describing format) and
    /// rejects a payload whose declared lengths overrun the buffer.
    #[test]
    fn salt_value_deserialize_bounds_declared_lengths() {
        let value = SaltValue::new(&[0x11; 20], &[0x22; 72]);
        assert_eq!(value.data_len(), MAX_SALT_VALUE_BYTES);

        let bytes = bincode::serde::encode_to_vec(&value, bincode::config::legacy()).unwrap();
        assert_eq!(bytes, value.data);
        let (decoded, _): (SaltValue, _) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::legacy()).unwrap();
        assert_eq!(decoded, value);

        let json = serde_json::to_string(&value).unwrap();
        let decoded: SaltValue = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, value);

        // One byte past the largest legal layout (20 + 72) is rejected...
        let mut overrun = value.data;
        overrun[1] = 73;
        let result: Result<(SaltValue, _), _> =
            bincode::serde::decode_from_slice(&overrun, bincode::config::legacy());
        assert!(
            result.is_err(),
            "key_len + value_len overrun must be rejected"
        );

        // ...and so is a key_len that overruns on its own.
        let mut overrun = [0u8; MAX_SALT_VALUE_BYTES];
        overrun[0] = u8::MAX;
        let result: Result<(SaltValue, _), _> =
            bincode::serde::decode_from_slice(&overrun, bincode::config::legacy());
        assert!(result.is_err(), "key_len overrun must be rejected");

        // Non-zero trailing padding must be rejected (both immediately after payload and at the tail).
        let padded_base = SaltValue::new(&[0x11; 20], &[0x22; 40]);
        for idx in [padded_base.data_len(), MAX_SALT_VALUE_BYTES - 1] {
            let mut non_canonical = padded_base.data;
            non_canonical[idx] = 0xFF;
            let result: Result<(SaltValue, _), _> =
                bincode::serde::decode_from_slice(&non_canonical, bincode::config::legacy());
            assert!(
                result.is_err(),
                "non-zero trailing padding at byte {idx} must be rejected"
            );
        }

        // An all-zero buffer (key_len = value_len = 0) is still a valid encoding.
        let (decoded, _): (SaltValue, _) = bincode::serde::decode_from_slice(
            &[0u8; MAX_SALT_VALUE_BYTES],
            bincode::config::legacy(),
        )
        .unwrap();
        assert_eq!(decoded, SaltValue::new(&[], &[]));
    }

    /// Tests conversion between BucketMeta and SaltValue. For metadata, the key
    /// contains the 12-byte serialized BucketMeta and the value is empty. Verifies
    /// both borrowed (`&SaltValue`) and owned (`SaltValue`) conversions on valid
    /// inputs, trailing value bytes, exact-max buffers, and overrunning headers.
    #[test]
    fn salt_value_bucket_meta_conversion() {
        let meta = BucketMeta {
            nonce: 0xDEADBEEF,
            capacity: 1024,
            used: Some(100), // This value is not serialized
        };
        let expected_meta = BucketMeta {
            nonce: meta.nonce,
            capacity: meta.capacity,
            used: None, // Used field is not serialized
        };
        let salt_value = SaltValue::from(meta);

        assert_eq!(salt_value.data[0], 12); // key length (BucketMeta serialized size)
        assert_eq!(salt_value.data[1], 0); // value length (empty for metadata)

        assert_eq!(BucketMeta::try_from(&salt_value), Ok(expected_meta));
        assert_eq!(BucketMeta::try_from(salt_value), Ok(expected_meta));

        // Reject trailing value bytes, wrong key_len, and overrunning headers without panicking.
        let mut bad_cases = [
            SaltValue::new(&meta.to_bytes(), b"extra"),
            SaltValue::from(meta),
            SaltValue::from(meta),
            SaltValue::from(meta),
        ];
        bad_cases[1].data[0] = (MAX_SALT_VALUE_BYTES - 1) as u8;
        bad_cases[2].data[0] = u8::MAX;
        bad_cases[2].data[1] = 1;
        bad_cases[3].data[0] = 11;
        for bad in bad_cases {
            assert!(BucketMeta::try_from(&bad).is_err());
            assert!(BucketMeta::try_from(bad).is_err());
        }
    }

    /// Tests the metadata storage mapping scheme. Each metadata bucket (0-65535) stores
    /// metadata for 256 regular buckets. bucket_metadata_key() divides bucket_id by 256
    /// to find the metadata bucket and uses modulo 256 for the slot within that bucket.
    #[test]
    fn bucket_metadata_key_mapping() {
        let test_cases = [
            // Only test valid data bucket IDs (>= NUM_META_BUCKETS)
            (NUM_META_BUCKETS as BucketId, 256, 0), // first data bucket -> meta bucket 256, slot 0
            (NUM_META_BUCKETS as BucketId + 1, 256, 1), // second data bucket -> meta bucket 256, slot 1
            (NUM_META_BUCKETS as BucketId + 255, 256, 255), // last slot in meta bucket 256
            (NUM_META_BUCKETS as BucketId + 256, 257, 0), // first slot in meta bucket 257
            (100000, 390, 160), // bucket 100000 -> meta bucket 390, slot 160 (100000 % 256)
            (NUM_BUCKETS as BucketId - 1, 65535, 255), // max bucket -> meta bucket 65535, slot 255
        ];

        for (bucket_id, expected_meta_bucket, expected_slot) in test_cases {
            let key = bucket_metadata_key(bucket_id);
            assert_eq!(
                key.bucket_id(),
                expected_meta_bucket,
                "bucket_id={}",
                bucket_id
            );
            assert_eq!(key.slot_id(), expected_slot, "bucket_id={}", bucket_id);
        }
    }

    /// Tests that bucket_metadata_key correctly panics for meta bucket IDs.
    #[test]
    #[should_panic]
    fn bucket_metadata_key_meta_bucket_panic() {
        let last_meta_bucket = NUM_META_BUCKETS as BucketId - 1;
        bucket_metadata_key(last_meta_bucket); // Last meta bucket
    }

    /// Tests that bucket_metadata_key correctly panics for invalid bucket IDs.
    #[test]
    #[should_panic]
    fn bucket_metadata_key_invalid_bucket_panic() {
        bucket_metadata_key(NUM_BUCKETS as BucketId); // >= NUM_BUCKETS
    }

    /// Tests the bidirectional conversion between bucket IDs and metadata storage keys.
    /// bucket_metadata_key() and bucket_id_from_metadata_key() should be perfect inverses,
    /// allowing any bucket ID to be mapped to a metadata key and back without loss.
    #[test]
    fn metadata_key_roundtrip() {
        let test_buckets = [
            NUM_META_BUCKETS as BucketId,     // First data bucket
            NUM_META_BUCKETS as BucketId + 1, // Second data bucket
            100000,                           // Arbitrary data bucket
            NUM_BUCKETS as BucketId - 1,      // Last valid bucket
        ];

        for bucket_id in test_buckets {
            let key = bucket_metadata_key(bucket_id);
            let recovered = bucket_id_from_metadata_key(key);
            assert_eq!(
                bucket_id, recovered,
                "Failed roundtrip for bucket {}",
                bucket_id
            );
        }
    }

    /// Tests that bucket_id_from_metadata_key correctly panics for keys outside the valid
    /// metadata key range. Only keys that correspond to actual data bucket metadata should
    /// be accepted.
    #[test]
    #[should_panic(expected = "SaltKey")]
    fn bucket_id_from_metadata_key_invalid_range_panic() {
        // Test with a key that's outside the valid metadata range
        // Use a key from a bucket beyond NUM_META_BUCKETS-1, which is outside metadata buckets
        let invalid_key = SaltKey::from((NUM_META_BUCKETS as u32, 0u64));
        bucket_id_from_metadata_key(invalid_key);
    }

    #[test]
    #[should_panic(expected = "SaltKey")]
    fn bucket_id_from_metadata_key_rejects_slot_ge_meta_bucket_size() {
        bucket_id_from_metadata_key(SaltKey::from((256u32, META_BUCKET_SIZE as u64)));
    }

    #[test]
    fn try_bucket_id_from_metadata_key_valid_and_invalid() {
        for bucket_id in [
            NUM_META_BUCKETS as BucketId,
            NUM_META_BUCKETS as BucketId + 1,
            100_000,
            NUM_BUCKETS as BucketId - 1,
        ] {
            assert_eq!(
                try_bucket_id_from_metadata_key(bucket_metadata_key(bucket_id)),
                Some(bucket_id)
            );
        }

        // Lowest valid data-bucket metadata key `(256, 0)` maps to `NUM_META_BUCKETS`.
        assert_eq!(
            try_bucket_id_from_metadata_key(SaltKey::from((256u32, 0u64))),
            Some(NUM_META_BUCKETS as BucketId)
        );

        // Valid upper slot boundary inside a metadata bucket.
        assert_eq!(
            try_bucket_id_from_metadata_key(SaltKey::from((256u32, (META_BUCKET_SIZE - 1) as u64))),
            Some((256 << MIN_BUCKET_SIZE_BITS) + (META_BUCKET_SIZE - 1) as BucketId)
        );

        // Reject reserved metadata buckets `0..256`, data buckets, and out-of-range metadata slots
        // (including u32 truncation aliases).
        for bad_key in [
            SaltKey::from((0u32, 0u64)),
            SaltKey::from((255u32, (META_BUCKET_SIZE - 1) as u64)),
            SaltKey::from((NUM_META_BUCKETS as u32, 0)),
            SaltKey::from((256u32, META_BUCKET_SIZE as u64)),
            SaltKey::from((256u32, META_BUCKET_SIZE as u64 + 1)),
            SaltKey::from((256u32, (1u64 << 32) | 5)),
        ] {
            assert_eq!(try_bucket_id_from_metadata_key(bad_key), None);
        }
    }

    #[test]
    #[should_panic(expected = "SaltKey")]
    fn bucket_id_from_metadata_key_rejects_reserved_meta_bucket() {
        bucket_id_from_metadata_key(SaltKey::from((255u32, (META_BUCKET_SIZE - 1) as u64)));
    }

    #[test]
    #[should_panic(expected = "SaltKey")]
    fn bucket_id_from_metadata_key_rejects_u32_truncation_alias() {
        bucket_id_from_metadata_key(SaltKey::from((256u32, (1u64 << 32) | 5)));
    }

    /// Tests BucketMeta deserialization error handling. The try_from implementation
    /// requires exactly 12 bytes for proper deserialization. Tests both
    /// insufficient data (should fail) and correct size data (should succeed).
    #[test]
    fn bucket_meta_error_handling() {
        // Test insufficient bytes - should return error
        let short_bytes = [1u8; 10];
        assert!(BucketMeta::try_from(&short_bytes[..]).is_err());

        // Test too many bytes - should return error
        let long_bytes = [1u8; 20];
        assert!(BucketMeta::try_from(&long_bytes[..]).is_err());

        // Test exactly 12 bytes (required) with an in-range capacity - should succeed
        let valid_bytes = BucketMeta::default().to_bytes();
        assert!(BucketMeta::try_from(&valid_bytes[..]).is_ok());
    }

    /// Tests NodeId subtree node detection. Tests the three cases:
    /// - bucket_id = 0 (main trie): returns false
    /// - bucket_id >= NUM_META_BUCKETS (subtree): returns true
    /// - bucket_id 1-65535 (invalid): panics
    #[test]
    fn node_id_subtree_detection() {
        // Main trie nodes (bucket_id = 0) - should all return false
        let main_trie_nodes = [0, 1, 256, 65536, 16777216, 16843008];
        for node_id in main_trie_nodes {
            assert!(
                !is_subtree_node(node_id),
                "Main trie node {} incorrectly detected as subtree",
                node_id
            );
        }

        // Data bucket subtree nodes (bucket_id >= 65536) - should all return true
        let bucket_65536 = (65536u64 << BUCKET_SLOT_BITS) | 1;
        let bucket_100000 = (100000u64 << BUCKET_SLOT_BITS) | 1000;
        let bucket_max = (16777215u64 << BUCKET_SLOT_BITS) | 500;

        assert!(is_subtree_node(bucket_65536));
        assert!(is_subtree_node(bucket_100000));
        assert!(is_subtree_node(bucket_max));

        // Even bucket root addressing for data buckets should return true
        let bucket_root_65536 = 65536u64 << BUCKET_SLOT_BITS;
        assert!(is_subtree_node(bucket_root_65536));
    }

    #[test]
    #[should_panic(expected = "metadata buckets cannot have subtrees")]
    fn is_subtree_node_panics_for_metadata_namespace() {
        is_subtree_node(1u64 << BUCKET_SLOT_BITS);
    }

    #[test]
    fn bucket_range_spans_exact_full_slot_range() {
        let start_bucket = NUM_META_BUCKETS as BucketId;
        let end_bucket = start_bucket + 2;
        let range = SaltKey::bucket_range(start_bucket, end_bucket);

        assert_eq!(*range.start(), SaltKey::from((start_bucket, 0)));
        assert_eq!(
            *range.end(),
            SaltKey::from((end_bucket, BUCKET_SLOT_ID_MASK))
        );
    }

    /// Tests the leftmost_node function which calculates the NodeId of the leftmost node at a given level.
    ///
    /// For a complete 256-ary tree:
    /// - Level 0: 1 node        -> leftmost node ID = 0
    /// - Level 1: 256 nodes     -> leftmost node ID = 1
    /// - Level 2: 65,536 nodes  -> leftmost node ID = 1 + 256 = 257
    /// - Level 3: 16,777,216 nodes -> leftmost node ID = 1 + 256 + 65,536 = 65,793
    /// - Level 4: 4,294,967,296 nodes -> leftmost node ID = 1 + 256 + 65,536 + 16,777,216 = 16,843,009
    /// - ...
    /// - Level 9 and above: Overflow u64
    #[test]
    fn leftmost_node_calculation() {
        // Test level 0 (root node)
        assert_eq!(
            leftmost_node(0),
            Some(0),
            "Level 0 should have leftmost node at position 0"
        );

        // Test level 1
        assert_eq!(
            leftmost_node(1),
            Some(1),
            "Level 1 should have leftmost node at position 1"
        );

        // Test level 2: 1 + 256 = 257
        assert_eq!(
            leftmost_node(2),
            Some(257),
            "Level 2 should have leftmost node at position 257"
        );

        // Test level 3: 1 + 256 + 65536 = 65793
        assert_eq!(
            leftmost_node(3),
            Some(65793),
            "Level 3 should have leftmost node at position 65793"
        );

        // Test level 4: 1 + 256 + 65536 + 16777216 = 16843009
        assert_eq!(
            leftmost_node(4),
            Some(16843009),
            "Level 4 should have leftmost node at position 16843009"
        );

        // Test level 5: 1 + 256 + 65536 + 16777216 + 4294967296 = 4311810305
        assert_eq!(
            leftmost_node(5),
            Some(4311810305),
            "Level 5 should have leftmost node at position 4311810305"
        );

        // Test level 8: This should still fit in u64
        // For a 256-ary tree, level 8 would be at position:
        // (256^8 - 1) / 255 = 72340172838076673
        assert_eq!(
            leftmost_node(8),
            Some(72340172838076673),
            "Level 8 should have leftmost node at position 72340172838076673"
        );

        // Test level 9: This should overflow u64
        // For a 256-ary tree, level 9 would be at position:
        // (256^9 - 1) / 255 = 18519084246547628289
        // This is larger than u64::MAX (18446744073709551615)
        assert_eq!(
            leftmost_node(9),
            None,
            "Level 9 should overflow and return None"
        );

        // Test level 10: This should also overflow u64
        assert_eq!(
            leftmost_node(10),
            None,
            "Level 10 should overflow and return None"
        );
    }

    /// Tests BFS level detection for complete 256-ary trees. Both the main trie and bucket subtrees
    /// use BFS numbering to label its nodes. This test verifies that get_bfs_level correctly identifies
    /// the level for nodes at level boundaries and within each level.
    #[test]
    fn bfs_level_detection() {
        // Level 0: Root node only (ID 0)
        assert_eq!(get_bfs_level(0), 0, "Root node should be at level 0");

        // Level 1: Nodes 1-256 (256 nodes total)
        assert_eq!(get_bfs_level(1), 1, "First level 1 node");
        assert_eq!(get_bfs_level(128), 1, "Middle level 1 node");
        assert_eq!(get_bfs_level(256), 1, "Last level 1 node");

        // Level 2: Nodes 257-65,792 (65,536 nodes total)
        assert_eq!(get_bfs_level(257), 2, "First level 2 node");
        assert_eq!(get_bfs_level(32000), 2, "Middle level 2 node");
        assert_eq!(get_bfs_level(65792), 2, "Last level 2 node");

        // Level 3: Nodes 65,793-16,843,008 (16,777,216 nodes total)
        assert_eq!(get_bfs_level(65793), 3, "First level 3 node");
        assert_eq!(get_bfs_level(1000000), 3, "Middle level 3 node");
        assert_eq!(get_bfs_level(16843008), 3, "Last level 3 node");

        // Level 8: Nodes 72,340,172,838,076,673-18,519,084,246,547,628,288 (2^64 nodes total)
        assert_eq!(get_bfs_level(72340172838076673), 8, "First level 8 node");
        assert_eq!(get_bfs_level(9446744073709551615), 8, "Middle level 8 node");
        assert_eq!(get_bfs_level(u64::MAX), 8, "Largest node number in u64");
    }

    #[test]
    fn unchained_transition_display_metadata_and_lossy_utf8() {
        use std::string::ToString;

        let meta_key = bucket_metadata_key(NUM_META_BUCKETS as BucketId);
        let valid_meta = SaltValue::from(BucketMeta {
            nonce: 7,
            capacity: 512,
            used: None,
        });
        let bad_meta = SaltValue::new(b"not-meta", b"bad");
        let meta_out = UnchainedTransition {
            key: meta_key,
            expected: Some(valid_meta),
            actual: Some(bad_meta.clone()),
        }
        .to_string();
        assert!(meta_out.contains("type: METADATA"), "{meta_out}");
        assert!(
            meta_out.contains("[METADATA] Nonce: 7, Capacity: 512, Used: None"),
            "{meta_out}"
        );
        assert!(
            meta_out.contains("[METADATA - DECODE ERROR] Raw: "),
            "{meta_out}"
        );
        assert!(
            meta_out.contains(&hex::encode(&bad_meta.data[..bad_meta.data_len()])),
            "{meta_out}"
        );

        // Mixed valid + invalid UTF-8 bytes must render identically to `String::from_utf8_lossy`.
        let data_key = SaltKey::from((NUM_META_BUCKETS as BucketId + 1, 3));
        let mixed_key = b"pre\xffmid\xfe\xfdend";
        let mixed_val = b"\x80ok\xc3";
        let mixed = SaltValue::new(mixed_key, mixed_val);
        let data_out = UnchainedTransition {
            key: data_key,
            expected: Some(mixed.clone()),
            actual: None,
        }
        .to_string();
        let expected_key_dbg =
            std::format!("{:?}", std::string::String::from_utf8_lossy(mixed_key));
        let expected_val_dbg =
            std::format!("{:?}", std::string::String::from_utf8_lossy(mixed_val));
        assert!(data_out.contains("type: DATA"), "{data_out}");
        assert!(
            data_out.contains(&std::format!("Plain Key: {expected_key_dbg}")),
            "{data_out}"
        );
        assert!(
            data_out.contains(&std::format!("Plain Value: {expected_val_dbg}")),
            "{data_out}"
        );
        assert!(
            data_out.contains(&hex::encode(&mixed.data[..mixed.data_len()])),
            "{data_out}"
        );
    }

    /// Tests the subtree_root_level function for various capacity values.
    ///
    /// Verifies that the function returns the correct subtree level based on
    /// capacity thresholds and level transitions.
    #[test]
    fn test_subtree_root_level() {
        // Test cases: (capacity, expected_level)
        let cases = [
            (1, 4),          // Single slot → deepest level
            (256, 4),        // Exactly one leaf node
            (257, 3),        // Just over one leaf → level 3
            (65536, 3),      // 256^2 slots → still level 3
            (65537, 2),      // Just over 256^2 → level 2
            (16777216, 2),   // 256^3 slots → still level 2
            (16777217, 1),   // Just over 256^3 → level 1
            (4294967296, 1), // 256^4 slots → still level 1
            (4294967297, 0), // Just over 256^4 → root level
            // The top of the range: a maximally expanded bucket is rooted at level 0
            // over 2^32 segments of 256 slots. Anything larger has nowhere to go.
            (1 << 39, 0),             // largest capacity the old bound allowed
            (MAX_BUCKET_SIZE - 1, 0), // BUCKET_SLOT_ID_MASK
            (MAX_BUCKET_SIZE, 0),     // 2^40 — still fits the full subtree
        ];

        for (capacity, expected) in cases {
            assert_eq!(
                subtree_root_level(capacity),
                expected,
                "capacity={}",
                capacity
            );
        }
    }
}
