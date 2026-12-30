use super::*;
use crate::constant::{MAIN_TRIE_LEVELS, MAX_BUCKET_SIZE, MIN_BUCKET_SIZE, ROOT_NODE_ID};
use crate::proof::{
    prover::SaltProof,
    salt_witness::SaltWitness,
    shape::{encode_parent, is_encoded_node},
};
use crate::trie::trie::TrieUpdates;
use crate::types::bucket_metadata_key;
use std::collections::BTreeMap;

/// A slot value filled with `byte`.
fn value(byte: u8) -> Option<SaltValue> {
    Some(SaltValue::new(&[byte; 32], &[byte; 32]))
}

/// Bucket metadata with `nonce` and `capacity`.
fn meta(nonce: u32, capacity: u64) -> Option<SaltValue> {
    Some(SaltValue::from(BucketMeta {
        nonce,
        capacity,
        ..BucketMeta::default()
    }))
}

/// Two consecutive blocks over 16 distinct single-level data buckets, independent of
/// `test-bucket-resize` bucket compression: block A populates slots, and block B updates,
/// deletes, and inserts slots across multiple L1/L2 main-trie parents without resizing.
fn two_block_salt_fixture(seed: u32) -> (MemStore, StateUpdates, TrieUpdates) {
    let store = MemStore::new();
    let base_bucket = NUM_META_BUCKETS as BucketId + 10_000 + seed * 4_096;
    let bucket_of = |i: u32| base_bucket + i * 257;

    let updates_a = StateUpdates {
        data: (0..16u32)
            .flat_map(|i| {
                let b = bucket_of(i);
                [
                    (SaltKey::from((b, 1)), (None, value((i * 2 + 1) as u8))),
                    (SaltKey::from((b, 2)), (None, value((i * 2 + 2) as u8))),
                ]
            })
            .collect(),
    };
    apply_block(&store, updates_a);

    let mut data = BTreeMap::new();
    // 6 updates, 4 deletes, 6 inserts across all 16 distinct buckets.
    for i in 0..6u32 {
        let b = bucket_of(i);
        data.insert(
            SaltKey::from((b, 1)),
            (value((i * 2 + 1) as u8), value((100 + i) as u8)),
        );
    }
    for i in 6..10u32 {
        let b = bucket_of(i);
        data.insert(SaltKey::from((b, 2)), (value((i * 2 + 2) as u8), None));
    }
    for i in 10..16u32 {
        let b = bucket_of(i);
        data.insert(SaltKey::from((b, 5)), (None, value((150 + i) as u8)));
    }
    let updates_b = StateUpdates { data };
    let (_, trie_b) = StateRoot::new(&store).update_fin(&updates_b).unwrap();
    (store, updates_b, trie_b)
}

/// A store holding `bucket` with slots 3 and 5 set to `value(1)` and `value(2)`.
fn store_with_two_slots(bucket: BucketId) -> MemStore {
    let store = MemStore::new();
    let key = |slot| SaltKey::from((bucket, slot));
    apply_block(
        &store,
        StateUpdates {
            data: [(key(3), (None, value(1))), (key(5), (None, value(2)))]
                .into_iter()
                .collect(),
        },
    );
    store
}

/// Whether `node` is a leaf of its trie: a main-trie bucket root or a subtree leaf.
fn is_leaf_node(node: NodeId) -> bool {
    let leaf_level = if subtree_bucket_id(node).is_none() {
        MAIN_TRIE_LEVELS - 1
    } else {
        MAX_SUBTREE_LEVELS - 1
    };
    !is_encoded_node(node) && get_bfs_level(get_local_number(node)) == leaf_level
}

/// The polynomial a witness rebuilds from storage for `node`; the root of an expanded
/// bucket is passed encoded, as `parents_and_points` keys it.
fn rebuilt_polynomial(store: &MemStore, node: NodeId) -> LagrangeBasis {
    if is_leaf_node(node) {
        leaf_polynomial(store, node).unwrap()
    } else {
        internal_polynomials(store, &[node]).unwrap().remove(0)
    }
}

/// The `(old, new)` pair `trie_updates` records for `node`.
fn transition(trie_updates: &TrieUpdates, node: NodeId) -> (CommitmentBytes, CommitmentBytes) {
    trie_updates
        .iter()
        .find(|(id, _)| *id == node)
        .unwrap_or_else(|| panic!("node {node} is not in the transition"))
        .1
}

/// The nodes of a transition, and the parents of a plan.
fn node_set<'a>(nodes: impl IntoIterator<Item = &'a NodeId>) -> BTreeSet<NodeId> {
    nodes.into_iter().copied().collect()
}

/// The patched positions the plan holds for `node`.
fn planned_positions(plan: &FxHashMap<NodeId, ParentPatch>, node: NodeId) -> BTreeSet<usize> {
    plan[&node].positions.iter().map(|(i, _)| *i).collect()
}

/// Whether `node` is the main-trie root of a data bucket.
fn is_data_bucket_root(node: NodeId) -> bool {
    subtree_bucket_id(node).is_none() && node >= bucket_root_node_id(NUM_META_BUCKETS as BucketId)
}

/// Every changed node is planned with its own transition, and every entry the refresh
/// inserts equals the polynomial a rebuild from the post-block store produces, for
/// main-trie leaves and internal nodes alike.
#[test]
fn refreshed_polynomials_equal_a_storage_rebuild() {
    let (store, updates_b, trie_b) = two_block_salt_fixture(1);
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let plan = refresh_plan(&refresh);
    assert_eq!(
        node_set(plan.keys()),
        node_set(trie_b.iter().map(|(node, _)| node))
    );
    for &(node, (old, new)) in &trie_b {
        assert_eq!(
            (plan[&node].old, plan[&node].new),
            (old, new),
            "node {node}"
        );
    }
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &keys, Some(&refresh), &cache).unwrap();
    assert!(verify_ipa_proof(queries));

    store.update_state(updates_b);
    store.update_trie(trie_b.clone());
    let (mut leaves, mut internal) = (0, 0);
    for &(node, (_, new)) in &trie_b {
        let entry = cache
            .get(node, &new)
            .unwrap_or_else(|| panic!("node {node} was not refreshed"));
        assert_eq!(*entry, rebuilt_polynomial(&store, node), "node {node}");
        if is_leaf_node(node) {
            leaves += 1;
        } else {
            internal += 1;
        }
    }
    assert!(
        leaves >= 1 && internal >= 1,
        "{leaves} leaves, {internal} internal nodes"
    );
}

/// In an expanded bucket the refresh keys the subtree top under the bucket root, every
/// other subtree node under its own id and every slot under its subtree leaf.
#[test]
fn refresh_covers_expanded_bucket_subtrees() {
    let bucket = NUM_META_BUCKETS as BucketId + 3 * MIN_BUCKET_SIZE as BucketId + 7;
    let capacity = 131072u64;
    let key = |slot| SaltKey::from((bucket, slot));
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);

    // Block A: two slots, then an expansion to a three-level subtree (top at level 2).
    let store = store_with_two_slots(bucket);
    apply_block(
        &store,
        StateUpdates {
            data: [
                (
                    bucket_metadata_key(bucket),
                    (meta(0, MIN_BUCKET_SIZE as u64), meta(0, capacity)),
                ),
                (key(3), (value(1), None)),
                (key(2049), (None, value(3))),
                (key(capacity - 259), (None, value(4))),
                (key(capacity - 1), (None, value(5))),
            ]
            .into_iter()
            .collect(),
        },
    );

    // Block B: two segments under two different subtree children, capacity unchanged.
    let updates_b = StateUpdates {
        data: [
            (key(2049), (value(3), value(13))),
            (key(2050), (None, value(14))),
            (key(capacity - 259), (value(4), value(15))),
        ]
        .into_iter()
        .collect(),
    };
    let (_, trie_b) = StateRoot::new(&store).update_fin(&updates_b).unwrap();
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };

    // The plan keys the top under the bucket root and patches exactly the changed
    // children and slots at their positions.
    let root = bucket_root_node_id(bucket);
    let parent = get_parent_node(&root);
    let leaf = |slot| subtree_leaf_for_key(&key(slot));
    let plan = refresh_plan(&refresh);
    assert_eq!(
        node_set(plan.keys()),
        node_set(trie_b.iter().map(|(node, _)| node))
    );
    assert_eq!(planned_positions(&plan, root), [0, 1].into());
    assert_eq!(
        planned_positions(&plan, get_parent_node(&leaf(2049))),
        [8].into()
    );
    assert_eq!(
        planned_positions(&plan, get_parent_node(&leaf(capacity - 259))),
        [254].into()
    );
    assert_eq!(planned_positions(&plan, leaf(2049)), [1, 2].into());
    assert_eq!(planned_positions(&plan, leaf(capacity - 259)), [253].into());
    assert_eq!(
        planned_positions(&plan, parent),
        [vc_position_in_parent(&root)].into()
    );

    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &keys, Some(&refresh), &cache).unwrap();
    assert!(verify_ipa_proof(queries));

    store.update_state(updates_b);
    store.update_trie(trie_b.clone());
    let (_, new_root) = transition(&trie_b, root);
    assert_eq!(
        *cache.get(root, &new_root).unwrap(),
        rebuilt_polynomial(&store, encode_parent(root, 3)),
        "subtree top under the bucket root"
    );
    let (mut internal, mut leaves) = (0, 0);
    for &(node, (_, new)) in &trie_b {
        if subtree_bucket_id(node).is_none() {
            continue;
        }
        if is_leaf_node(node) {
            leaves += 1;
        } else {
            internal += 1;
        }
        assert_eq!(
            *cache.get(node, &new).unwrap(),
            rebuilt_polynomial(&store, node),
            "subtree node {node}"
        );
    }
    assert_eq!((internal, leaves), (2, 2));
    let (_, new_parent) = transition(&trie_b, parent);
    assert_eq!(
        *cache.get(parent, &new_parent).unwrap(),
        rebuilt_polynomial(&store, parent),
        "main-trie parent of the bucket root"
    );
}

/// Kills bit-shift direction mutants (`>>` vs `<<`) in subtree bucket identification and
/// `refresh_plan`, including nodes whose low 24 bits are zero (`local_number % 2^24 == 0`,
/// where `node << 40 == 0`) and level-4 leaves above `u32::MAX` (32-bit `i686` safety).
#[test]
fn subtree_bucket_id_and_deep_multi_level_refresh_kill_shift_mutants() {
    let bucket = NUM_META_BUCKETS as BucketId + 11 * MIN_BUCKET_SIZE as BucketId + 29;
    let shifted = (bucket as NodeId) << BUCKET_SLOT_BITS;

    // Direct `subtree_bucket_id` pins on main-trie and subtree boundary ids.
    assert_eq!(subtree_bucket_id(ROOT_NODE_ID), None);
    assert_eq!(subtree_bucket_id(STARTING_NODE_ID[1]), None);
    assert_eq!(subtree_bucket_id(bucket_root_node_id(bucket)), None);
    assert_eq!(subtree_bucket_id(BUCKET_SLOT_ID_MASK), None);
    assert_eq!(subtree_bucket_id(shifted), Some(bucket));
    assert_eq!(subtree_bucket_id(shifted | (1u64 << 24)), Some(bucket));
    assert_eq!(subtree_bucket_id(shifted | (1u64 << 25)), Some(bucket));

    // Case 1: 4-level expanded bucket (`capacity = 2^32`, subtree top at level 1) updating a
    // slot whose L4 leaf has `local_number == 2^25 == 33_554_432`, so `(leaf << 40) == 0`.
    let cap_4 = 1u64 << 32;
    let slot_l4_low24_zero = ((1u64 << 25) - STARTING_NODE_ID[4]) * 256 + 7;
    assert!(slot_l4_low24_zero < cap_4);
    let key4 = SaltKey::from((bucket, slot_l4_low24_zero));
    let leaf4 = subtree_leaf_for_key(&key4);
    assert_eq!(get_local_number(leaf4), 1u64 << 25);
    assert_eq!(leaf4 << BUCKET_SLOT_BITS, 0);

    let store4 = MemStore::new();
    apply_block(
        &store4,
        StateUpdates {
            data: [
                (
                    bucket_metadata_key(bucket),
                    (meta(0, MIN_BUCKET_SIZE as u64), meta(0, cap_4)),
                ),
                (key4, (None, value(1))),
            ]
            .into_iter()
            .collect(),
        },
    );
    let updates4 = StateUpdates {
        data: [(key4, (value(1), value(2)))].into_iter().collect(),
    };
    let (_, trie4) = StateRoot::new(&store4).update_fin(&updates4).unwrap();
    let refresh4 = NodePolyRefresh {
        trie_updates: &trie4,
        state_updates: &updates4,
    };
    let plan4 = refresh_plan(&refresh4);
    assert_eq!(
        node_set(plan4.keys()),
        node_set(trie4.iter().map(|(node, _)| node))
    );
    assert_eq!(planned_positions(&plan4, leaf4), [7].into());

    let cache4 = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let (queries4, _, _) =
        create_sub_trie_with_cache(&store4, &[key4], Some(&refresh4), &cache4).unwrap();
    assert!(verify_ipa_proof(queries4));
    store4.update_state(updates4);
    store4.update_trie(trie4.clone());
    let root4 = bucket_root_node_id(bucket);
    for &(node, (_, new)) in &trie4 {
        let logical = if node == root4 {
            encode_parent(root4, 4)
        } else {
            node
        };
        assert_eq!(
            *cache4.get(node, &new).unwrap(),
            rebuilt_polynomial(&store4, logical),
            "4-level node {node}"
        );
    }

    // Case 2: 5-level `MAX_BUCKET_SIZE` expanded bucket (`capacity = 2^40`, subtree top at
    // level 0) updating a slot whose L3 internal node has `local_number == 2^24 == 16_777_216`
    // (`(l3 << 40) == 0`) AND whose L4 leaf has `local_number > u32::MAX`.
    let bucket5 = bucket + 1;
    let l3_rel = (1u64 << 24) - STARTING_NODE_ID[3];
    let slot_l3_low24_zero = (l3_rel * 256) * 256 + 19;
    assert!(slot_l3_low24_zero < MAX_BUCKET_SIZE);
    let key5 = SaltKey::from((bucket5, slot_l3_low24_zero));
    let leaf5 = subtree_leaf_for_key(&key5);
    let l3_node5 = get_parent_node(&leaf5);
    assert!(get_local_number(leaf5) > u32::MAX as u64);
    assert_eq!(get_local_number(l3_node5), 1u64 << 24);
    assert_eq!(l3_node5 << BUCKET_SLOT_BITS, 0);

    let store5 = MemStore::new();
    apply_block(
        &store5,
        StateUpdates {
            data: [
                (
                    bucket_metadata_key(bucket5),
                    (meta(0, MIN_BUCKET_SIZE as u64), meta(0, MAX_BUCKET_SIZE)),
                ),
                (key5, (None, value(3))),
            ]
            .into_iter()
            .collect(),
        },
    );
    let updates5 = StateUpdates {
        data: [(key5, (value(3), value(4)))].into_iter().collect(),
    };
    let (_, trie5) = StateRoot::new(&store5).update_fin(&updates5).unwrap();
    let refresh5 = NodePolyRefresh {
        trie_updates: &trie5,
        state_updates: &updates5,
    };
    let plan5 = refresh_plan(&refresh5);
    assert_eq!(
        node_set(plan5.keys()),
        node_set(trie5.iter().map(|(node, _)| node))
    );
    assert_eq!(planned_positions(&plan5, leaf5), [19].into());
    assert_eq!(
        planned_positions(&plan5, get_parent_node(&l3_node5)),
        [vc_position_in_parent(&l3_node5)].into()
    );

    let cache5 = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let (queries5, _, _) =
        create_sub_trie_with_cache(&store5, &[key5], Some(&refresh5), &cache5).unwrap();
    assert!(verify_ipa_proof(queries5));
    store5.update_state(updates5);
    store5.update_trie(trie5.clone());
    let root5 = bucket_root_node_id(bucket5);
    for &(node, (_, new)) in &trie5 {
        let logical = if node == root5 {
            encode_parent(root5, 5)
        } else {
            node
        };
        assert_eq!(
            *cache5.get(node, &new).unwrap(),
            rebuilt_polynomial(&store5, logical),
            "5-level node {node}"
        );
    }
}

/// Edge cases of `refresh_plan`: duplicate `trie_updates` fold `(first old, last new)`,
/// level-0 subtree nodes are skipped without panicking, slots in absent subtree leaves are
/// ignored, and metadata entries with `None` old value conservatively freeze the bucket.
#[test]
fn refresh_plan_handles_duplicates_level0_subtree_and_dropped_slots() {
    let bucket = NUM_META_BUCKETS as BucketId + 13 * MIN_BUCKET_SIZE as BucketId + 3;
    let leaf = subtree_leaf_for_key(&SaltKey::from((bucket, 0)));
    let dropped_key = SaltKey::from((bucket, 512));
    let root = bucket_root_node_id(bucket);
    let level0_subtree = (bucket as NodeId) << BUCKET_SLOT_BITS;

    let c0 = default_commitment(leaf);
    let c1 = default_commitment(ROOT_NODE_ID);
    let c2 = default_commitment(STARTING_NODE_ID[1]);

    // Duplicate entries for `leaf` fold to `(c0, c2)`; `level0_subtree` does not panic;
    // `dropped_key`'s leaf is absent from `trie_updates` so it is skipped.
    let trie_updates = vec![
        (leaf, (c0, c1)),
        (leaf, (c1, c2)),
        (root, (c0, c2)),
        (level0_subtree, (c0, c2)),
    ];
    let state_updates = StateUpdates {
        data: [
            (SaltKey::from((bucket, 5)), (None, value(1))),
            (dropped_key, (None, value(2))),
        ]
        .into_iter()
        .collect(),
    };
    let plan = refresh_plan(&NodePolyRefresh {
        trie_updates: &trie_updates,
        state_updates: &state_updates,
    });
    assert_eq!((plan[&leaf].old, plan[&leaf].new), (c0, c2));
    assert_eq!(planned_positions(&plan, leaf), [5].into());
    assert!(!plan.contains_key(&subtree_leaf_for_key(&dropped_key)));
    assert!(!plan.contains_key(&level0_subtree));

    // A metadata transition with `None` old value conservatively freezes the bucket.
    let meta_key = bucket_metadata_key(bucket);
    let meta_root = bucket_root_node_id(meta_key.bucket_id());
    let frozen_updates = StateUpdates {
        data: [
            (meta_key, (None, meta(0, MIN_BUCKET_SIZE as u64))),
            (SaltKey::from((bucket, 5)), (None, value(1))),
        ]
        .into_iter()
        .collect(),
    };
    let frozen_trie = vec![(root, (c0, c2)), (meta_root, (c0, c2))];
    let frozen_plan = refresh_plan(&NodePolyRefresh {
        trie_updates: &frozen_trie,
        state_updates: &frozen_updates,
    });
    assert!(!frozen_plan.contains_key(&root));
    assert_eq!(
        planned_positions(&frozen_plan, meta_root),
        [slot_position(&meta_key)].into()
    );
}

/// A bucket whose capacity changes is frozen for the block: nothing inside it is
/// refreshed, while its root's position in the main trie and the metadata leaf are; the
/// next witness over the bucket rebuilds from storage.
#[test]
fn refresh_skips_buckets_whose_capacity_changed() {
    let bucket = NUM_META_BUCKETS as BucketId + 5 * MIN_BUCKET_SIZE as BucketId + 9;
    let store = store_with_two_slots(bucket);
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let key = |slot| SaltKey::from((bucket, slot));
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);
    let parent = get_parent_node(&root);
    let meta_root = bucket_root_node_id(meta_key.bucket_id());

    // Witnesses `witnessed` against the current store with the block's refresh, applies
    // the block and checks what was and was not refreshed.
    let run = |updates: StateUpdates, witnessed: &[SaltKey]| {
        let (_, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
        let refresh = NodePolyRefresh {
            trie_updates: &trie_updates,
            state_updates: &updates,
        };
        let plan = refresh_plan(&refresh);
        assert!(
            plan.keys()
                .all(|&node| node != root && subtree_bucket_id(node).is_none()),
            "the frozen bucket was planned"
        );
        assert_eq!(
            planned_positions(&plan, parent),
            [vc_position_in_parent(&root)].into()
        );
        assert_eq!(
            planned_positions(&plan, meta_root),
            [slot_position(&meta_key)].into()
        );

        let (queries, _, _) =
            create_sub_trie_with_cache(&store, witnessed, Some(&refresh), &cache).unwrap();
        assert!(verify_ipa_proof(queries));
        store.update_state(updates);
        store.update_trie(trie_updates.clone());

        let (_, new_root) = transition(&trie_updates, root);
        assert!(
            cache.get(root, &new_root).is_none(),
            "the frozen bucket's root was refreshed"
        );
        for &(node, (_, new)) in &trie_updates {
            if subtree_bucket_id(node).is_some() {
                assert!(
                    cache.get(node, &new).is_none(),
                    "subtree node {node} of the frozen bucket was refreshed"
                );
            }
        }
        let (_, new_meta_root) = transition(&trie_updates, meta_root);
        assert_eq!(
            *cache.get(meta_root, &new_meta_root).unwrap(),
            rebuilt_polynomial(&store, meta_root),
            "metadata leaf"
        );
        let (_, new_parent) = transition(&trie_updates, parent);
        assert_eq!(
            *cache.get(parent, &new_parent).unwrap(),
            rebuilt_polynomial(&store, parent),
            "main-trie parent of the bucket root"
        );
    };

    // Block B doubles the capacity, deleting one slot and inserting one beyond the old
    // capacity; the witness covers only slots below the old capacity.
    run(
        StateUpdates {
            data: [
                (
                    meta_key,
                    (
                        meta(0, MIN_BUCKET_SIZE as u64),
                        meta(0, 2 * MIN_BUCKET_SIZE as u64),
                    ),
                ),
                (key(3), (value(1), None)),
                (key(300), (None, value(3))),
            ]
            .into_iter()
            .collect(),
        },
        &[meta_key, key(3), key(5)],
    );
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &[key(5), key(300)], None, &cache).unwrap();
    assert!(verify_ipa_proof(queries));

    // Block C contracts it back, removing the slot beyond the new capacity.
    run(
        StateUpdates {
            data: [
                (
                    meta_key,
                    (
                        meta(0, 2 * MIN_BUCKET_SIZE as u64),
                        meta(0, MIN_BUCKET_SIZE as u64),
                    ),
                ),
                (key(300), (value(3), None)),
            ]
            .into_iter()
            .collect(),
        },
        &[meta_key, key(5)],
    );
    let (queries, _, _) = create_sub_trie_with_cache(&store, &[key(5)], None, &cache).unwrap();
    assert!(verify_ipa_proof(queries));
}

/// A retried witness re-applies the block's refresh: its lookups miss on the re-keyed
/// entries, rebuild from the pre-block store and refresh again to the same entries, and
/// the proof bytes do not change.
#[test]
fn refresh_is_idempotent_across_a_retried_witness() {
    let (store, updates_b, trie_b) = two_block_salt_fixture(2);
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let build =
        || SaltProof::create_with_refresh(keys.iter().copied(), &store, Some(&refresh)).unwrap();
    let encode = |proof: &SaltProof| {
        bincode::serde::encode_to_vec(proof, bincode::config::legacy()).unwrap()
    };

    let first = encode(&build());
    let global = NodePolyCache::global();
    let entries: Vec<Option<Arc<LagrangeBasis>>> = trie_b
        .iter()
        .map(|&(node, (_, new))| {
            let entry = global.get(node, &new);
            assert!(
                entry.is_some() || !is_data_bucket_root(node),
                "node {node} was not refreshed"
            );
            entry
        })
        .collect();
    let second = encode(&build());
    assert_eq!(
        first, second,
        "a re-applied refresh must not change the proof"
    );
    let mut compared = 0;
    for (&(node, (_, new)), before) in trie_b.iter().zip(entries) {
        if let (Some(after), Some(before)) = (global.get(node, &new), before) {
            assert_eq!(*after, *before, "node {node}");
            compared += 1;
        }
    }
    assert!(compared >= 1);

    // `SaltWitness::create_with_refresh` produces byte-identical witnesses to `create`.
    let w_plain = SaltWitness::create(&keys, &store).unwrap();
    let w_refresh = SaltWitness::create_with_refresh(&keys, &store, Some(&refresh)).unwrap();
    assert_eq!(
        bincode::serde::encode_to_vec(&w_plain, bincode::config::legacy()).unwrap(),
        bincode::serde::encode_to_vec(&w_refresh, bincode::config::legacy()).unwrap()
    );
    w_refresh.verify_proof().unwrap();
}

/// The debug self-check rejects a transition whose new commitment is not what the patched
/// positions commit to.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "does not commit")]
fn refresh_debug_check_rejects_an_inconsistent_transition() {
    let (store, updates_b, mut trie_b) = two_block_salt_fixture(3);
    let foreign = trie_b
        .iter()
        .find(|(node, _)| *node != ROOT_NODE_ID)
        .unwrap()
        .1
         .1;
    trie_b
        .iter_mut()
        .find(|(node, _)| *node == ROOT_NODE_ID)
        .unwrap()
        .1
         .1 = foreign;
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let _ = create_sub_trie_with_cache(&store, &keys, Some(&refresh), &cache);
}

/// The debug self-check rejects a slot whose new value is not what its leaf's new
/// commitment was computed from.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "does not commit")]
fn refresh_debug_check_rejects_a_wrong_slot_value() {
    let (store, mut updates_b, trie_b) = two_block_salt_fixture(4);
    let key = *updates_b
        .data
        .iter()
        .find(|(key, (_, new))| !key.is_in_meta_bucket() && new.is_some())
        .unwrap()
        .0;
    updates_b.data.get_mut(&key).unwrap().1 = Some(SaltValue::new(&[9; 20], &[9; 40]));
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let _ = create_sub_trie_with_cache(&store, &keys, Some(&refresh), &cache);
}

/// A planned parent the witness did not read takes its base from the cache's entry for its
/// old commitment, and is skipped while the cache holds none.
#[test]
fn refresh_uses_cached_bases_for_parents_the_witness_did_not_read() {
    let (store, updates_b, trie_b) = two_block_salt_fixture(5);
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let bucket = keys
        .iter()
        .find(|key| !key.is_in_meta_bucket())
        .unwrap()
        .bucket_id();
    let witnessed: Vec<SaltKey> = keys
        .iter()
        .copied()
        .filter(|key| key.bucket_id() == bucket)
        .collect();
    let unread_roots: Vec<(NodeId, CommitmentBytes)> = trie_b
        .iter()
        .filter(|&&(node, _)| is_data_bucket_root(node) && node != bucket_root_node_id(bucket))
        .map(|&(node, (_, new))| (node, new))
        .collect();
    assert!(
        unread_roots.len() >= 8,
        "{} unread roots",
        unread_roots.len()
    );

    // Nothing holds those roots' pre-state polynomials yet, so they are skipped.
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &witnessed, Some(&refresh), &cache).unwrap();
    assert!(verify_ipa_proof(queries));
    for &(node, new) in &unread_roots {
        assert!(
            cache.get(node, &new).is_none(),
            "node {node} was refreshed without a base"
        );
    }

    // A witness over the pre-state caches every parent under its old commitment.
    create_sub_trie_with_cache(&store, &keys, None, &cache).unwrap();
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &witnessed, Some(&refresh), &cache).unwrap();
    assert!(verify_ipa_proof(queries));

    store.update_state(updates_b);
    store.update_trie(trie_b.clone());
    for &(node, new) in &unread_roots {
        let entry = cache
            .get(node, &new)
            .unwrap_or_else(|| panic!("node {node} was not refreshed from its cached base"));
        assert_eq!(*entry, rebuilt_polynomial(&store, node), "node {node}");
    }
    for &(node, (_, new)) in &trie_b {
        if let Some(entry) = cache.get(node, &new) {
            assert_eq!(*entry, rebuilt_polynomial(&store, node), "node {node}");
        }
    }
}

/// Every planned parent whose base is in hand at its old commitment is applied: the
/// refresh inserts one entry per planned parent, skipping none, and each entry equals the
/// polynomial a rebuild from the post-block store produces.
#[test]
fn refresh_applies_every_planned_parent() {
    let (store, updates_b, trie_b) = two_block_salt_fixture(9);
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let plan = refresh_plan(&refresh);
    let planned = plan.len();
    let in_hand = plan
        .keys()
        .map(|&node| {
            let base = Arc::new(rebuilt_polynomial(&store, node));
            (node, (store.commitment(node).unwrap(), base))
        })
        .collect();
    assert_eq!(apply_refresh(&cache, plan, &in_hand), planned);

    store.update_state(updates_b);
    store.update_trie(trie_b.clone());
    for &(node, (_, new)) in &trie_b {
        let entry = cache
            .get(node, &new)
            .unwrap_or_else(|| panic!("node {node} was not refreshed"));
        assert_eq!(*entry, rebuilt_polynomial(&store, node), "node {node}");
    }
}

/// The witness must read the transition's pre-state: over the post-state store every
/// parent is read at its new commitment, which the debug guard rejects before any entry
/// is derived from it.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "other than the refresh's pre-state")]
fn refresh_rejects_a_witness_over_the_post_state() {
    let (store, updates_b, trie_b) = two_block_salt_fixture(6);
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    store.update_state(updates_b.clone());
    store.update_trie(trie_b.clone());
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let _ = create_sub_trie_with_cache(&store, &keys, Some(&refresh), &cache);
}

/// A parent the witness read at a commitment other than the refresh's old one is skipped,
/// never patched. Debug builds reject such a witness outright instead
/// (`refresh_rejects_a_witness_over_the_post_state`).
#[cfg(not(debug_assertions))]
#[test]
fn refresh_skips_a_parent_read_at_a_foreign_commitment() {
    let bucket = NUM_META_BUCKETS as BucketId + 7 * MIN_BUCKET_SIZE as BucketId + 11;
    let key = |slot| SaltKey::from((bucket, slot));
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);

    // Blocks A and B change slot 3; block C, computed over B, changes slot 5.
    let store = store_with_two_slots(bucket);
    let pre_b = store.clone();
    apply_block(
        &store,
        StateUpdates {
            data: [(key(3), (value(1), value(3)))].into_iter().collect(),
        },
    );
    let updates_c = StateUpdates {
        data: [(key(5), (value(2), value(4)))].into_iter().collect(),
    };
    let (_, trie_c) = StateRoot::new(&store).update_fin(&updates_c).unwrap();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_c,
        state_updates: &updates_c,
    };

    let (queries, _, _) =
        create_sub_trie_with_cache(&pre_b, &[key(3), key(5)], Some(&refresh), &cache).unwrap();
    assert!(verify_ipa_proof(queries));

    store.update_state(updates_c);
    store.update_trie(trie_c.clone());
    let root = bucket_root_node_id(bucket);
    let (_, new_root) = transition(&trie_c, root);
    assert!(
        cache.get(root, &new_root).is_none(),
        "a parent read at a foreign commitment was patched"
    );
    for &(node, (_, new)) in &trie_c {
        if let Some(entry) = cache.get(node, &new) {
            assert_eq!(*entry, rebuilt_polynomial(&store, node), "node {node}");
        }
    }
}

/// A metadata change that keeps the capacity (a rehash under a new nonce) does not freeze
/// the bucket: over a two-level, 512-slot subtree the moved slots are patched in their
/// leaves, the changed leaves in the top under the bucket root, and the metadata leaf at
/// the bucket's slot.
#[test]
fn refresh_patches_a_rehashed_bucket_with_unchanged_capacity() {
    let store = MemStore::new();
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let bucket = NUM_META_BUCKETS as BucketId + 9 * MIN_BUCKET_SIZE as BucketId + 13;
    let capacity = 2 * MIN_BUCKET_SIZE as u64;
    let key = |slot| SaltKey::from((bucket, slot));
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);
    let meta_root = bucket_root_node_id(meta_key.bucket_id());

    // Block A: a 512-slot bucket holding two values in its first leaf and one in its
    // second.
    apply_block(
        &store,
        StateUpdates {
            data: [
                (
                    meta_key,
                    (Some(BucketMeta::default().into()), meta(0, capacity)),
                ),
                (key(3), (None, value(1))),
                (key(5), (None, value(2))),
                (key(300), (None, value(3))),
            ]
            .into_iter()
            .collect(),
        },
    );

    // Block B: a rehash under a new nonce moves the values, capacity unchanged.
    let updates_b = EphemeralSaltState::new(&store)
        .set_nonce(bucket, 1)
        .unwrap();
    assert_eq!(
        updates_b.data[&meta_key],
        (meta(0, capacity), meta(1, capacity))
    );
    let (_, trie_b) = StateRoot::new(&store).update_fin(&updates_b).unwrap();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };

    // Every changed node is planned; the leaves at their moved slots, the top at the
    // changed leaves, the metadata leaf at the bucket's slot.
    let mut moved: BTreeMap<NodeId, BTreeSet<usize>> = BTreeMap::new();
    for key in updates_b.data.keys().filter(|key| !key.is_in_meta_bucket()) {
        moved
            .entry(subtree_leaf_for_key(key))
            .or_default()
            .insert(slot_position(key));
    }
    assert_eq!(moved.len(), 2, "both leaves change");
    let plan = refresh_plan(&refresh);
    assert_eq!(
        node_set(plan.keys()),
        node_set(trie_b.iter().map(|(node, _)| node))
    );
    for (leaf, slots) in &moved {
        assert_eq!(planned_positions(&plan, *leaf), *slots, "leaf {leaf}");
    }
    assert_eq!(
        planned_positions(&plan, root),
        moved.keys().map(vc_position_in_parent).collect()
    );
    assert_eq!(
        planned_positions(&plan, meta_root),
        [slot_position(&meta_key)].into()
    );

    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &keys, Some(&refresh), &cache).unwrap();
    assert!(verify_ipa_proof(queries));

    store.update_state(updates_b);
    store.update_trie(trie_b.clone());
    let (_, new_root) = transition(&trie_b, root);
    assert_eq!(
        *cache.get(root, &new_root).unwrap(),
        rebuilt_polynomial(&store, encode_parent(root, 2)),
        "subtree top under the bucket root"
    );
    for leaf in moved.keys() {
        let (_, new) = transition(&trie_b, *leaf);
        assert_eq!(
            *cache.get(*leaf, &new).unwrap(),
            rebuilt_polynomial(&store, *leaf),
            "leaf {leaf}"
        );
    }
    let (_, new_meta_root) = transition(&trie_b, meta_root);
    assert_eq!(
        *cache.get(meta_root, &new_meta_root).unwrap(),
        rebuilt_polynomial(&store, meta_root),
        "metadata leaf"
    );
}

/// With a disabled cache (`capacity == 0`) or a large-miss bypass burst, `NodePolyRefresh`
/// never inserts unvalidated rebuilt misses into the cache, while still refreshing
/// already-cached validated hits in place.
#[test]
fn refresh_with_disabled_cache_or_oversized_miss_burst_skips_unvalidated_misses() {
    let (store, updates_b, trie_b) = two_block_salt_fixture(17);
    let keys: Vec<SaltKey> = updates_b.data.keys().copied().collect();
    let refresh = NodePolyRefresh {
        trie_updates: &trie_b,
        state_updates: &updates_b,
    };

    // 1. Disabled cache (`capacity == 0`): proof verifies and nothing enters the cache.
    let disabled = NodePolyCache::with_capacity(0);
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &keys, Some(&refresh), &disabled).unwrap();
    assert!(verify_ipa_proof(queries));
    assert!(disabled.nodes().is_empty());

    // 2. Oversized miss burst: pre-warm one bucket's path, then cap `max_insert_batch` at 1
    //    so all other buckets bypass `batch_opens`. Pre-warmed entries (hits) refresh cleanly
    //    to post-state commitments, while bypassed misses do NOT pollute the cache via refresh.
    let guarded = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    create_sub_trie_with_cache(&store, &keys[..1], None, &guarded).unwrap();
    let pre_warmed = guarded.nodes();
    assert!(!pre_warmed.is_empty());

    guarded.set_max_insert_batch(1);
    let (queries, _, _) =
        create_sub_trie_with_cache(&store, &keys, Some(&refresh), &guarded).unwrap();
    assert!(verify_ipa_proof(queries));

    // No unvalidated cold bucket root was inserted by refresh.
    assert_eq!(guarded.nodes(), pre_warmed);
    // And the pre-warmed root node WAS refreshed in place to block B's post-state commitment.
    store.update_state(updates_b);
    store.update_trie(trie_b.clone());
    let (_, new_root) = transition(&trie_b, ROOT_NODE_ID);
    assert_eq!(
        *guarded.get(ROOT_NODE_ID, &new_root).unwrap(),
        rebuilt_polynomial(&store, ROOT_NODE_ID)
    );
}
