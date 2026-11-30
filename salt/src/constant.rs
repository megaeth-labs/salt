//! Constants defining the SALT data structure.
//!
//! SALT is a cryptographically authenticated key-value store organized as a 256-ary trie.
//! The structure consists of:
//! - A 4-level main trie with 256^3 = 16,777,216 leaf nodes (buckets)
//! - Each bucket can dynamically resize to hold key-value pairs
//! - The first 65,536 buckets store metadata, the rest store actual data
//!
//! ## Trie Structure
//! ```text
//!                    Root (Level 0)
//!                      /    |    \
//!                   /       |       \  [256 children]
//!            Level 1    Level 1   ...
//!               /|\        /|\
//!              / | \      / | \     [256 children each]
//!           Level 2    Level 2  ...
//!             /|\        /|\
//!            / | \      / | \       [256 children each]
//!         Buckets    Buckets ...    [16,777,216 total]
//! ```
pub use crate::node_addressing::{default_commitment, ROOT_NODE_ID, STARTING_NODE_ID};

// ============================================================================
// Bucket Size Constants
// ============================================================================

/// Number of bits to represent the minimum bucket size.
pub const MIN_BUCKET_SIZE_BITS: usize = 8;
/// Minimum capacity of a SALT bucket (256 slots).
/// Buckets are dynamically resized but their capacities cannot drop below this value.
/// This represents the number of key-value pairs a bucket can hold at minimum.
pub const MIN_BUCKET_SIZE: usize = 1 << MIN_BUCKET_SIZE_BITS;
/// Fixed capacity of metadata buckets.
/// Set equal to MIN_BUCKET_SIZE since metadata buckets don't need to resize
/// and maintaining uniform size simplifies the implementation.
pub const META_BUCKET_SIZE: usize = MIN_BUCKET_SIZE;
/// Maximum capacity of a SALT bucket (2^40 = 1,099,511,627,776 slots).
///
/// A bucket keeps its slots in the deepest level of its subtree, which holds
/// `TRIE_WIDTH^(MAX_SUBTREE_LEVELS - 1)` = 256^4 = 2^32 segments of `MIN_BUCKET_SIZE`
/// = 256 slots each. So a bucket can address 2^32 * 2^8 = 2^40 slots, and
/// `subtree_root_level(MAX_BUCKET_SIZE)` is 0, the topmost subtree level.
///
/// This equals `1 << BUCKET_SLOT_BITS`: slot IDs run over `0..MAX_BUCKET_SIZE`, whose
/// largest member is `BUCKET_SLOT_ID_MASK`, so every slot ID still fits in the low
/// `BUCKET_SLOT_BITS` bits of a `SaltKey`.
///
/// **Note**: `MAX_BUCKET_SIZE` is a slot *count*, whereas `BUCKET_SLOT_ID_MASK` is the
/// largest slot *index*. Bounding a capacity by the mask caps it one doubling short,
/// at 2^39, because capacities only ever double up from `MIN_BUCKET_SIZE`.
pub const MAX_BUCKET_SIZE: u64 =
    1 << ((MAX_SUBTREE_LEVELS - 1) * TRIE_WIDTH_BITS + MIN_BUCKET_SIZE_BITS);

// `MAX_BUCKET_SIZE` is derived from the subtree shape while `BUCKET_SLOT_BITS` is the
// `SaltKey` layout; tie them together at compile time so neither can drift.
const _: () = {
    // The shift form above is the segment count times the segment size.
    assert!(
        MAX_BUCKET_SIZE
            == (TRIE_WIDTH as u64).pow((MAX_SUBTREE_LEVELS - 1) as u32) * MIN_BUCKET_SIZE as u64
    );
    // Every slot index of a maximally expanded bucket fits the slot field, and the
    // largest one is exactly `BUCKET_SLOT_ID_MASK`.
    assert!(MAX_BUCKET_SIZE == 1 << BUCKET_SLOT_BITS);
};

// ============================================================================
// Trie Structure Constants
// ============================================================================

/// Number of levels in the SALT main trie.
/// - Level 0: Root node (1 node)
/// - Level 1: 256 nodes
/// - Level 2: 65,536 nodes
/// - Level 3: 16,777,216 nodes (buckets)
///
/// This gives us 256^3 = 16,777,216 total buckets.
pub const MAIN_TRIE_LEVELS: usize = 4;
/// Maximum levels in bucket subtrees.
///
/// Bucket subtrees organize data into 256-slot segments. These segments are ALWAYS
/// leaf nodes at the deepest level (level 4) of the MAXIMAL subtree structure. As
/// bucket capacity increases, the subtree root moves UP to accommodate more leaves.
///
/// Structure evolution by capacity (see `subtree_root_level`):
/// - 256 slots (1 segment): Single-node subtree, root at level 4
/// - 512-65,536 slots: Root at level 3, leaves at level 4
/// - 65,537-16,777,216 slots: Root at level 2
/// - 16,777,217-4,294,967,296 slots: Root at level 1
/// - 4,294,967,297-1,099,511,627,776 slots: Root at level 0, the full 5-level subtree
///
/// The last row ends at [`MAX_BUCKET_SIZE`], whose doc derives that ceiling.
///
/// Example for 512-slot bucket (2 segments):
/// ```text
///        Root (level 3, in subtree)
///         /                \
///   Segment_0           Segment_1  (level 4, in subtree)
///   [slots 0-255]    [slots 256-511]
///   NodeId: 16843009  NodeId: 16843010
/// ```
///
/// Key invariants:
/// - Bucket segments are always at level 4 (NodeId starts at 16843009)
/// - Each segment holds exactly 256 consecutive slots
/// - The root position depends on capacity (see subtree_root_level function)
pub const MAX_SUBTREE_LEVELS: usize = 5;
/// Metadata buckets never expand, so their subtree always has 1 level.
pub(crate) const METADATA_BUCKET_LEVEL: u8 = 1;
/// Number of bits to represent the trie width (branching factor).
pub const TRIE_WIDTH_BITS: usize = 8;

/// Branch factor of SALT trie nodes (256 children per node).
/// 256 was chosen because:
/// - Matches byte boundaries (one byte selects a child)
/// - Provides good fanout for reducing tree depth
/// - Aligns with common cryptographic block sizes
pub const TRIE_WIDTH: usize = 1 << TRIE_WIDTH_BITS;
/// Total number of buckets (leaf nodes) in the SALT trie.
/// Calculated as: 256^3 = 16,777,216 buckets
/// (3 levels of 256-way branching below the root)
pub const NUM_BUCKETS: usize = 1 << ((MAIN_TRIE_LEVELS - 1) * TRIE_WIDTH_BITS);
/// Number of metadata buckets in the SALT trie.
/// Calculated as: 16,777,216 / 256 = 65,536 buckets
/// These store bucket metadata (nonce, capacity) for all data buckets.
pub const NUM_META_BUCKETS: usize = NUM_BUCKETS / MIN_BUCKET_SIZE;
/// Number of data buckets for storing actual key-value pairs.
/// Calculated as: 16,777,216 - 65,536 = 16,711,680 buckets
pub const NUM_KV_BUCKETS: usize = NUM_BUCKETS - NUM_META_BUCKETS;

// ============================================================================
// Node Addressing Constants
// ============================================================================

/// Default hash value for empty slots in buckets.
/// Set to [1u8; 32] to distinguish from zero-initialized memory.
pub const EMPTY_SLOT_HASH: [u8; 32] = [1u8; 32];

/// Maximum number of bits to represent a bucket ID.
/// 24 bits supports up to ~16.7 million buckets, which matches NUM_BUCKETS.
pub const BUCKET_ID_BITS: usize = 24;

/// Maximum number of bits to represent a slot index in a bucket.
/// 40 bits holds every slot index of a maximally expanded bucket, which has
/// `MAX_BUCKET_SIZE` = 2^40 (~1.1 trillion) slots indexed `0..=BUCKET_SLOT_ID_MASK`.
pub const BUCKET_SLOT_BITS: usize = 40;

/// Mask to extract the slot ID from a NodeId or SaltKey.
/// The slot ID occupies the lower 40 bits.
/// Example: node_id & BUCKET_SLOT_ID_MASK extracts the position within a bucket.
pub const BUCKET_SLOT_ID_MASK: u64 = (1 << BUCKET_SLOT_BITS) - 1;

// ============================================================================
// Resizing Parameters
// ============================================================================

/// Load factor threshold (as percentage) that triggers bucket resizing.
/// When a bucket's usage exceeds this percentage of its capacity, it will be resized.
/// 80% provides a good balance between space efficiency and collision avoidance.
pub const BUCKET_RESIZE_LOAD_FACTOR_PCT: u64 = 80;

/// Multiplier used when expanding bucket capacity during resize operations.
/// The new capacity will be the old capacity multiplied by this factor.
pub const BUCKET_RESIZE_MULTIPLIER: u64 = 2;

// ============================================================================
// Cryptographic Constants
// ============================================================================

/// Size of the evaluation domain for polynomial commitments. 256 matches our trie
/// branching factor for efficient proof generation.
pub const DOMAIN_SIZE: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NodeId;

    #[test]
    fn test_consensus_constants_are_pinned() {
        assert_eq!(MIN_BUCKET_SIZE_BITS, 8);
        assert_eq!(MIN_BUCKET_SIZE, 256);
        assert_eq!(META_BUCKET_SIZE, 256);
        assert_eq!(MAX_BUCKET_SIZE, 1_099_511_627_776);
        assert_eq!(MAIN_TRIE_LEVELS, 4);
        assert_eq!(MAX_SUBTREE_LEVELS, 5);
        assert_eq!(TRIE_WIDTH_BITS, 8);
        assert_eq!(TRIE_WIDTH, 256);
        assert_eq!(NUM_BUCKETS, 16_777_216);
        assert_eq!(NUM_META_BUCKETS, 65_536);
        assert_eq!(NUM_KV_BUCKETS, 16_711_680);
        assert_eq!(ROOT_NODE_ID, 0);
        assert_eq!(BUCKET_ID_BITS, 24);
        assert_eq!(BUCKET_SLOT_BITS, 40);
        assert_eq!(BUCKET_SLOT_ID_MASK, (1u64 << 40) - 1);
        assert_eq!(BUCKET_RESIZE_LOAD_FACTOR_PCT, 80);
        assert_eq!(BUCKET_RESIZE_MULTIPLIER, 2);
        assert_eq!(DOMAIN_SIZE, 256);
        assert_eq!(EMPTY_SLOT_HASH, [1u8; 32]);
        assert_eq!(STARTING_NODE_ID, [0, 1, 257, 65_793, 16_843_009]);
    }

    #[test]
    fn test_default_commitment_boundary_selection() {
        assert_eq!(default_commitment(ROOT_NODE_ID), default_commitment(0));

        assert_ne!(
            default_commitment(STARTING_NODE_ID[1]),
            default_commitment(STARTING_NODE_ID[1] + 1)
        );
        assert_ne!(
            default_commitment(STARTING_NODE_ID[2] + MIN_BUCKET_SIZE as NodeId - 1),
            default_commitment(STARTING_NODE_ID[2] + MIN_BUCKET_SIZE as NodeId)
        );
        assert_ne!(
            default_commitment(STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId - 1),
            default_commitment(STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId)
        );

        let first_data_bucket = (NUM_META_BUCKETS as NodeId) << BUCKET_SLOT_BITS;
        assert_ne!(
            default_commitment(first_data_bucket | STARTING_NODE_ID[0]),
            default_commitment(first_data_bucket | STARTING_NODE_ID[4])
        );
        assert_eq!(
            default_commitment(first_data_bucket | STARTING_NODE_ID[4]),
            default_commitment(STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId)
        );
    }
}
