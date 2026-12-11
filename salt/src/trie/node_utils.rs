//! Node addressing utilities for SALT's 4-level main trie and 5-level bucket subtrees.

use crate::{
    constant::{
        BUCKET_SLOT_BITS, MAIN_TRIE_LEVELS, MAX_SUBTREE_LEVELS, MIN_BUCKET_SIZE_BITS,
        STARTING_NODE_ID, TRIE_WIDTH, TRIE_WIDTH_BITS,
    },
    get_local_number,
    types::{get_bfs_level, BucketId, NodeId, SaltKey},
};

/// Returns a node's 0..256 position within its parent's vector commitment.
pub(crate) fn vc_position_in_parent(node_id: &NodeId) -> usize {
    let local = get_local_number(*node_id);
    let level = get_bfs_level(local);
    ((local - STARTING_NODE_ID[level]) % TRIE_WIDTH as u64) as usize
}

/// Computes the `NodeId` of `parent`'s `child_idx`-th child (`0..256`).
pub fn get_child_node(parent: &NodeId, child_idx: usize) -> NodeId {
    let local = get_local_number(*parent);
    let bucket_prefix = *parent - local;
    let level = get_bfs_level(local);
    let rel = local - STARTING_NODE_ID[level];
    bucket_prefix + STARTING_NODE_ID[level + 1] + (rel << TRIE_WIDTH_BITS) + child_idx as NodeId
}

/// Computes the parent `NodeId` for a non-root node in the main trie or a bucket subtree.
pub(crate) fn get_parent_node(node_id: &NodeId) -> NodeId {
    let local = get_local_number(*node_id);
    let bucket_prefix = *node_id - local;
    let level = get_bfs_level(local);
    let parent_rel = (local - STARTING_NODE_ID[level]) >> TRIE_WIDTH_BITS;
    bucket_prefix + parent_rel + STARTING_NODE_ID[level - 1]
}

/// Maps `bucket_id` to its level-3 root node ID in the main trie.
pub(crate) fn bucket_root_node_id(bucket_id: BucketId) -> NodeId {
    bucket_id as NodeId + STARTING_NODE_ID[MAIN_TRIE_LEVELS - 1]
}

/// Maps a `SaltKey` to its level-4 leaf segment `NodeId` inside its bucket subtree.
pub(crate) fn subtree_leaf_for_key(key: &SaltKey) -> NodeId {
    ((key.bucket_id() as u64) << BUCKET_SLOT_BITS)
        + (key.slot_id() >> MIN_BUCKET_SIZE_BITS)
        + STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1]
}

/// Returns the first `SaltKey` covered by a level-4 subtree leaf `NodeId`.
pub(crate) fn subtree_leaf_start_key(node_id: &NodeId) -> SaltKey {
    let local = get_local_number(*node_id);
    let bucket_prefix = *node_id - local;
    let slot_id = (local - STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1]) << MIN_BUCKET_SIZE_BITS;
    SaltKey(bucket_prefix + slot_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constant::{MAX_BUCKET_SIZE, NUM_BUCKETS, NUM_META_BUCKETS};

    #[test]
    fn navigation_and_positions() {
        let last_slot = SaltKey::from((NUM_META_BUCKETS as BucketId, MAX_BUCKET_SIZE - 1));
        let node = subtree_leaf_for_key(&last_slot);
        let parent = get_parent_node(&node);
        assert!(get_local_number(node) > u32::MAX as u64);
        assert_eq!(vc_position_in_parent(&node), TRIE_WIDTH - 1);
        assert_eq!(get_child_node(&parent, TRIE_WIDTH - 1), node);
        assert_eq!(
            get_local_number(parent),
            STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1] - 1
        );

        let b100k = 100_000u64 << BUCKET_SLOT_BITS;
        for (id, exp) in [
            (1, 0),
            (256, 255),
            (257, 0),
            (512, 255),
            (65793, 0),
            (65793 + 255, 255),
            (b100k | 1, 0),
            (b100k | 512, 255),
            ((16_777_215u64 << BUCKET_SLOT_BITS) | 1000, 231),
        ] {
            assert_eq!(vc_position_in_parent(&id), exp);
        }
        for (p, i, c) in [
            (0, 0, 1),
            (0, 255, 256),
            (1, 0, 257),
            (2, 0, 513),
            (b100k | 1, 0, b100k | 257),
            (b100k | 261, 0, b100k | (65793 + 1024)),
            (b100k | 65793, 0, b100k | 16843009),
        ] {
            assert_eq!(get_child_node(&p, i), c);
            assert_eq!(get_parent_node(&c), p);
        }
        for p in [0, 1, 128, b100k | 1, b100k | 257, b100k | 65793] {
            for idx in [0, 127, 255] {
                assert_eq!(get_parent_node(&get_child_node(&p, idx)), p);
            }
        }
        let (l3, l4, mb) = (
            STARTING_NODE_ID[MAIN_TRIE_LEVELS - 1],
            STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1],
            NUM_META_BUCKETS as BucketId,
        );
        for bid in [0, mb - 1, mb, NUM_BUCKETS as BucketId - 1] {
            assert_eq!(bucket_root_node_id(bid), l3 + bid as NodeId);
        }
        for (bid, slot, seg) in [
            (0, 255, 0),
            (100, 1024, 4),
            (mb, 65_536, 256),
            (16_777_215, 512, 2),
        ] {
            let leaf = subtree_leaf_for_key(&SaltKey::from((bid, slot)));
            assert_eq!(leaf, ((bid as NodeId) << BUCKET_SLOT_BITS) + l4 + seg);
            assert_eq!(
                subtree_leaf_start_key(&leaf),
                (bid, (slot / 256) * 256).into()
            );
        }
    }
}
