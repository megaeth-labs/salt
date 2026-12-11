//! Constants defining SALT's 4-level main trie, 5-level bucket subtrees, and resizing thresholds.
pub use crate::node_addressing::{default_commitment, ROOT_NODE_ID, STARTING_NODE_ID};

pub const MIN_BUCKET_SIZE_BITS: usize = 8;
pub const MIN_BUCKET_SIZE: usize = 1 << MIN_BUCKET_SIZE_BITS;
pub const META_BUCKET_SIZE: usize = MIN_BUCKET_SIZE;
/// Maximum capacity of a SALT bucket (`2^40` slots = `256^4` segments of 256 slots).
pub const MAX_BUCKET_SIZE: u64 =
    1 << ((MAX_SUBTREE_LEVELS - 1) * TRIE_WIDTH_BITS + MIN_BUCKET_SIZE_BITS);

const _: () = {
    assert!(
        MAX_BUCKET_SIZE
            == (TRIE_WIDTH as u64).pow((MAX_SUBTREE_LEVELS - 1) as u32) * MIN_BUCKET_SIZE as u64
    );
    assert!(MAX_BUCKET_SIZE == 1 << BUCKET_SLOT_BITS);
};

pub const MAIN_TRIE_LEVELS: usize = 4;
pub const MAX_SUBTREE_LEVELS: usize = 5;
pub(crate) const METADATA_BUCKET_LEVEL: u8 = 1;
pub const TRIE_WIDTH_BITS: usize = 8;
pub const TRIE_WIDTH: usize = 1 << TRIE_WIDTH_BITS;
pub const NUM_BUCKETS: usize = 1 << ((MAIN_TRIE_LEVELS - 1) * TRIE_WIDTH_BITS);
pub const NUM_META_BUCKETS: usize = NUM_BUCKETS / MIN_BUCKET_SIZE;
pub const NUM_KV_BUCKETS: usize = NUM_BUCKETS - NUM_META_BUCKETS;

pub const EMPTY_SLOT_HASH: [u8; 32] = [1u8; 32];
pub const BUCKET_ID_BITS: usize = 24;
pub const BUCKET_SLOT_BITS: usize = 40;
pub const BUCKET_SLOT_ID_MASK: u64 = (1 << BUCKET_SLOT_BITS) - 1;

pub const BUCKET_RESIZE_LOAD_FACTOR_PCT: u64 = 80;
pub const BUCKET_RESIZE_MULTIPLIER: u64 = 2;
pub const DOMAIN_SIZE: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NodeId;

    #[test]
    fn consensus_constants_and_default_commitment_boundaries() {
        assert_eq!(
            (MIN_BUCKET_SIZE_BITS, MIN_BUCKET_SIZE, META_BUCKET_SIZE),
            (8, 256, 256)
        );
        assert_eq!(
            (MAX_BUCKET_SIZE, MAIN_TRIE_LEVELS, MAX_SUBTREE_LEVELS),
            (1_099_511_627_776, 4, 5)
        );
        assert_eq!(
            (TRIE_WIDTH_BITS, TRIE_WIDTH, DOMAIN_SIZE, EMPTY_SLOT_HASH),
            (8, 256, 256, [1u8; 32])
        );
        assert_eq!(
            (NUM_BUCKETS, NUM_META_BUCKETS, NUM_KV_BUCKETS, ROOT_NODE_ID),
            (16_777_216, 65_536, 16_711_680, 0)
        );
        assert_eq!(
            (BUCKET_ID_BITS, BUCKET_SLOT_BITS, BUCKET_SLOT_ID_MASK),
            (24, 40, (1u64 << 40) - 1)
        );
        assert_eq!(
            (BUCKET_RESIZE_LOAD_FACTOR_PCT, BUCKET_RESIZE_MULTIPLIER),
            (80, 2)
        );
        assert_eq!(STARTING_NODE_ID, [0, 1, 257, 65_793, 16_843_009]);

        let (m2, m3) = (
            STARTING_NODE_ID[2] + MIN_BUCKET_SIZE as NodeId,
            STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId,
        );
        let b = (NUM_META_BUCKETS as NodeId) << BUCKET_SLOT_BITS;
        assert_eq!(default_commitment(ROOT_NODE_ID), default_commitment(0));
        assert_ne!(
            default_commitment(STARTING_NODE_ID[1]),
            default_commitment(STARTING_NODE_ID[1] + 1)
        );
        assert_ne!(default_commitment(m2 - 1), default_commitment(m2));
        assert_ne!(default_commitment(m3 - 1), default_commitment(m3));
        assert_ne!(
            default_commitment(b | STARTING_NODE_ID[0]),
            default_commitment(b | STARTING_NODE_ID[4])
        );
        assert_eq!(
            default_commitment(b | STARTING_NODE_ID[4]),
            default_commitment(m3)
        );
    }
}
