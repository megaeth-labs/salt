//! Parent-child path analysis and encoded bridge node IDs for SALT proofs.

use crate::{
    constant::{
        BUCKET_SLOT_BITS, MAIN_TRIE_LEVELS, MAX_SUBTREE_LEVELS, ROOT_NODE_ID, STARTING_NODE_ID,
    },
    trie::node_utils::{
        bucket_root_node_id, get_parent_node, subtree_leaf_for_key, vc_position_in_parent,
    },
    BucketId, NodeId, SaltKey,
};
use hashbrown::HashMap;
use rustc_hash::FxBuildHasher;
use std::vec::Vec;

type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

fn main_trie_path(bid: BucketId, mut push: impl FnMut(NodeId, usize)) {
    let mut node = bucket_root_node_id(bid);
    for _ in 0..MAIN_TRIE_LEVELS - 1 {
        let p = get_parent_node(&node);
        push(p, vc_position_in_parent(&node));
        node = p;
    }
    debug_assert_eq!(node, ROOT_NODE_ID);
}

fn subtree_path(bid: BucketId, mut node: NodeId, level: u8, mut push: impl FnMut(NodeId, usize)) {
    let mut count = level;
    while count > 2 {
        let p = get_parent_node(&node);
        push(p, vc_position_in_parent(&node));
        node = p;
        count -= 1;
    }
    if count == 2 {
        push(
            encode_parent(bucket_root_node_id(bid), level),
            vc_position_in_parent(&node),
        );
    }
}

fn slot_node(bid: BucketId, leaf: NodeId, level: u8) -> NodeId {
    if level == 1 {
        bucket_root_node_id(bid)
    } else {
        leaf
    }
}

pub(super) fn slot_position(key: &SaltKey) -> usize {
    (key.slot_id() & 0xFF) as usize
}

/// Sorted, deduplicated internal `(node, pos)` pairs and leaf `(node, pos, key_idx)` triples.
pub(crate) type SortedParentsAndPoints = (Vec<(NodeId, u8)>, Vec<(NodeId, u8, u32)>);

pub(crate) fn sorted_parents_and_points(
    salt_keys: &[SaltKey],
    levels: &FxHashMap<BucketId, u8>,
) -> SortedParentsAndPoints {
    let (mut internal, mut slots) = (
        Vec::with_capacity(salt_keys.len() * 2 + 8),
        Vec::with_capacity(salt_keys.len()),
    );
    let (mut prev_bucket, mut prev_leaf) = (None, None);
    for (idx, sk) in salt_keys.iter().enumerate() {
        let (bid, level) = (sk.bucket_id(), levels[&sk.bucket_id()]);
        if prev_bucket != Some(bid) {
            prev_bucket = Some(bid);
            main_trie_path(bid, |p, pos| internal.push((p, pos as u8)));
        }
        let leaf = subtree_leaf_for_key(sk);
        if prev_leaf != Some((leaf, level)) {
            prev_leaf = Some((leaf, level));
            subtree_path(bid, leaf, level, |p, pos| internal.push((p, pos as u8)));
        }
        slots.push((
            slot_node(bid, leaf, level),
            slot_position(sk) as u8,
            idx as u32,
        ));
    }
    internal.sort_unstable();
    internal.dedup();
    slots.sort_unstable();
    slots.dedup_by(|a, b| (a.0, a.1) == (b.0, b.1));
    (internal, slots)
}

pub const fn encode_parent(parent: NodeId, level: u8) -> NodeId {
    parent | ((level as u64) << 33)
}
pub const fn is_encoded_node(n: NodeId) -> bool {
    n & (0x07 << 33) != 0
}
pub const fn connect_parent_id(n: NodeId) -> NodeId {
    if is_encoded_node(n) {
        n & ((1 << 33) - 1)
    } else {
        n
    }
}
pub const fn logic_parent_id(n: NodeId) -> NodeId {
    if is_encoded_node(n) {
        let bid = (n & ((1 << 33) - 1)) - STARTING_NODE_ID[3];
        STARTING_NODE_ID[MAX_SUBTREE_LEVELS - (n >> 33) as usize] | (bid << BUCKET_SLOT_BITS)
    } else {
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn parents_points_and_encoded_bridge() {
        let cases = [
            (0, 1, 0xFF),
            (256, 1, 0xFF),
            (65535, 1, 0xFFFF),
            (65536, 1, 0xFF),
            (65540, 2, 0xFFFF),
            (1_000_000, 3, 0xFFFFFF),
            (5_000_000, 4, 0xFFFFFFFF),
            (16_777_215, 5, 0xFFFFFFFF),
        ];
        let mut rng = StdRng::seed_from_u64(11);
        for round in 0..8 {
            let (mut levels, mut keys) = (FxHashMap::default(), Vec::<SaltKey>::new());
            for &(bid, lvl, mask) in &cases {
                levels.insert(bid, lvl);
                for _ in 0..(1 + round * 3) {
                    let s = rng.random::<u64>() & mask;
                    keys.push((bid, s).into());
                    if rng.random::<u8>() < 40 {
                        keys.push((bid, s).into());
                    }
                }
            }
            if round % 2 == 1 {
                keys.sort_unstable();
            }
            let (mut im, mut sm) = (
                BTreeMap::<NodeId, BTreeSet<u8>>::new(),
                BTreeMap::<NodeId, BTreeSet<u8>>::new(),
            );
            for k in &keys {
                let (bid, lvl, leaf) = (
                    k.bucket_id(),
                    levels[&k.bucket_id()],
                    subtree_leaf_for_key(k),
                );
                let mut push = |p, pos| {
                    im.entry(p).or_default().insert(pos as u8);
                };
                main_trie_path(bid, &mut push);
                subtree_path(bid, leaf, lvl, &mut push);
                sm.entry(slot_node(bid, leaf, lvl))
                    .or_default()
                    .insert(slot_position(k) as u8);
            }
            let (iv, sv) = sorted_parents_and_points(&keys, &levels);
            let flat = |m: BTreeMap<NodeId, BTreeSet<u8>>| {
                m.into_iter()
                    .flat_map(|(n, ps)| ps.into_iter().map(move |p| (n, p)))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                (iv, sv.iter().map(|&(n, p, _)| (n, p)).collect::<Vec<_>>()),
                (flat(im), flat(sm))
            );
            assert!(sv.iter().all(|&(node, pos, idx)| {
                let k = &keys[idx as usize];
                (
                    slot_node(
                        k.bucket_id(),
                        subtree_leaf_for_key(k),
                        levels[&k.bucket_id()],
                    ),
                    (k.slot_id() & 0xFF) as u8,
                ) == (node, pos)
            }));
        }
        for n in [0, 1, 257, 65793, 16843009, (1 << 33) - 1] {
            assert!(!is_encoded_node(n) && connect_parent_id(n) == n && logic_parent_id(n) == n);
        }
        assert!(is_encoded_node(0x07 << 32) && !is_encoded_node(0x08 << 33));
        for bid in [
            crate::constant::NUM_META_BUCKETS as BucketId,
            65540,
            crate::constant::NUM_BUCKETS as BucketId - 1,
        ] {
            let root = bucket_root_node_id(bid);
            for lvl in 1..=MAX_SUBTREE_LEVELS as u8 {
                let enc = encode_parent(root, lvl);
                let exp_logic = STARTING_NODE_ID[MAX_SUBTREE_LEVELS - lvl as usize]
                    | ((bid as u64) << BUCKET_SLOT_BITS);
                assert!(
                    is_encoded_node(enc)
                        && connect_parent_id(enc) == root
                        && logic_parent_id(enc) == exp_logic
                );
            }
        }
    }
}
