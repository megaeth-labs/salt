use super::*;

#[test]
#[should_panic(expected = "deferred_levels must be in")]
fn test_with_deferred_levels_rejects_zero() {
    let _ = StateRoot::new(&EmptySalt).with_deferred_levels(0);
}

#[test]
#[should_panic(expected = "deferred_levels must be in")]
fn test_with_deferred_levels_rejects_main_trie_levels() {
    let _ = StateRoot::new(&EmptySalt).with_deferred_levels(MAIN_TRIE_LEVELS);
}

#[test]
fn test_drop_updates_below_level_exact_threshold() {
    let level = 2;
    let threshold = STARTING_NODE_ID[level];
    let updates = vec![
        (threshold - 1, ([0; 64], [1; 64])),
        (threshold, ([0; 64], [2; 64])),
        (threshold + 1, ([0; 64], [3; 64])),
    ];

    assert_eq!(
        StateRoot::<EmptySalt>::drop_updates_below_level(&updates, level),
        vec![(threshold - 1, ([0; 64], [1; 64]))]
    );
}

#[test]
fn test_apply_updates_to_caches_chains_original_old_value() {
    let mut trie = StateRoot::new(&EmptySalt);
    let node_id = 42;

    trie.apply_updates_to_caches(vec![
        (node_id, ([1; 64], [2; 64])),
        (node_id, ([2; 64], [3; 64])),
    ]);

    assert_eq!(trie.cache[&node_id], [3; 64]);
    assert_eq!(trie.updates[&node_id], ([1; 64], [3; 64]));
}

#[test]
fn test_create_node_aligned_chunks_never_splits_duplicate_node() {
    let trie = StateRoot::new(&EmptySalt);
    let zero = Element::zero();
    let deltas = vec![
        (1, zero),
        (1, zero),
        (2, zero),
        (2, zero),
        (2, zero),
        (3, zero),
    ];

    assert_eq!(
        trie.create_node_aligned_chunks(&deltas, 2),
        vec![0..2, 2..5, 5..6]
    );
    assert_eq!(trie.create_node_aligned_chunks(&Vec::new(), 2), vec![0..0]);

    // A duplicate-node run extending exactly to the end: the boundary
    // check must not emit a trailing empty range.
    let run_to_end = vec![(1, zero), (2, zero), (2, zero)];
    assert_eq!(trie.create_node_aligned_chunks(&run_to_end, 2), vec![0..3]);

    // Distinct nodes with task size 3: the stride must advance
    // additively (3, 6), not multiplicatively (3, 9).
    let eight: Vec<_> = (1..=8).map(|i| (i as NodeId, zero)).collect();
    assert_eq!(
        trie.create_node_aligned_chunks(&eight, 3),
        vec![0..3, 3..6, 6..8]
    );
}

/// Drives the manual capacity machinery under the default feature set:
/// nonce-only rehash at minimum capacity, expansion to a three-level
/// subtree, nonce-only rehash while expanded, and contraction back.
/// Beyond root/rebuild equality, every persisted node must match a store
/// built from scratch with the same final state — stale intermediate
/// commitments are invisible to the root but not to this comparison.
///
/// Gated out of test-bucket-resize: under that feature the plain inserts
/// already resize buckets, so the cycle's minimum-capacity baseline does
/// not hold (that configuration exercises the same machinery through its
/// own load-factor driven tests).
#[test]
#[cfg(not(feature = "test-bucket-resize"))]
fn test_manual_capacity_cycle_preserves_node_exactness() {
    let kvs = create_random_kvs(6);
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let updates = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
    store.update_state(updates.clone());
    let (root0, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
    store.update_trie(trie_updates);

    let bid = crate::hasher::bucket_id(&kvs[0].0);
    let nonce = store.metadata(bid).unwrap().nonce;
    let mut apply_rehash = |new_nonce: u32, capacity: u64| {
        let mut rehash = StateUpdates::default();
        state
            .shi_rehash(bid, new_nonce, capacity, &mut rehash)
            .unwrap();
        store.update_state(rehash.clone());
        let (root, trie_updates) = StateRoot::new(&store).update_fin(&rehash).unwrap();
        store.update_trie(trie_updates);
        assert_eq!(root, StateRoot::rebuild(&store).unwrap().0);
        root
    };

    // Nonce-only metadata change at minimum capacity (capacity-equal
    // branch on an unexpanded bucket).
    apply_rehash(nonce + 1, MIN_BUCKET_SIZE as u64);
    // Expand to a three-level subtree.
    apply_rehash(nonce + 1, MIN_BUCKET_SIZE as u64 * 257);
    // Nonce-only metadata change while expanded.
    apply_rehash(nonce + 2, MIN_BUCKET_SIZE as u64 * 257);
    // Contract back to the original shape.
    let root3 = apply_rehash(nonce, MIN_BUCKET_SIZE as u64);

    // Build a from-scratch reference store holding the same final state.
    let fresh = MemStore::new();
    let mut fresh_state = EphemeralSaltState::new(&fresh);
    let fresh_updates = fresh_state
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    fresh.update_state(fresh_updates.clone());
    let (root0_fresh, fresh_trie) = StateRoot::new(&fresh).update_fin(&fresh_updates).unwrap();
    fresh.update_trie(fresh_trie);
    assert_eq!(root0, root0_fresh, "virgin baselines disagree");

    // The cycled state must return exactly to the pre-cycle content,
    // modulo the explicitly written (default-valued) metadata entry.
    let meta_key = bucket_metadata_key(bid);
    let cycled_entries: Vec<_> = store
        .entries(SaltKey(0)..=SaltKey(u64::MAX))
        .unwrap()
        .into_iter()
        .filter(|(key, _)| *key != meta_key)
        .collect();
    let fresh_entries = fresh.entries(SaltKey(0)..=SaltKey(u64::MAX)).unwrap();
    assert_eq!(cycled_entries, fresh_entries, "state did not return");
    assert_eq!(
        store.value(meta_key).unwrap(),
        Some(
            BucketMeta {
                nonce,
                capacity: MIN_BUCKET_SIZE as u64,
                used: None,
            }
            .into()
        ),
        "final metadata is not the default"
    );

    // Node-exact comparison: every persisted commitment must match the
    // from-scratch store (which answers unset nodes with defaults), so a
    // stale intermediate node names itself even though the roots below
    // would also catch it.
    for (node_id, _) in store.node_entries(0..NodeId::MAX).unwrap() {
        assert_eq!(
            store.commitment(node_id).unwrap(),
            fresh.commitment(node_id).unwrap(),
            "stale commitment at node {node_id}"
        );
    }
    assert_eq!(root3, root0, "cycle did not return to the virgin root");
}

/// A TrieReader that refuses to invent default commitments: every read
/// must hit a node that was actually persisted or explicitly warmed.
/// MemStore silently falls back to defaults, which hides bugs in the
/// expansion cache-warming logic; this wrapper makes them fatal.
#[derive(Debug)]
struct StrictStore<'a> {
    inner: &'a MemStore,
    nodes: HashMap<NodeId, CommitmentBytes>,
}

impl<'a> StrictStore<'a> {
    fn snapshot(inner: &'a MemStore) -> Self {
        let nodes = inner
            .node_entries(0..NodeId::MAX)
            .unwrap()
            .into_iter()
            .collect();
        Self { inner, nodes }
    }
}

impl StateReader for StrictStore<'_> {
    type Error = SaltError;

    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        self.inner.value(key)
    }

    fn entries(
        &self,
        range: core::ops::RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        self.inner.entries(range)
    }

    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        self.inner.metadata(bucket_id)
    }

    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        self.inner.bucket_used_slots(bucket_id)
    }

    fn plain_value_fast(&self, plain_key: &[u8]) -> Result<SaltKey, Self::Error> {
        self.inner.plain_value_fast(plain_key)
    }
}

impl TrieReader for StrictStore<'_> {
    type Error = SaltError;

    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.nodes
            .get(&node_id)
            .copied()
            .ok_or(SaltError::NotInWitness {
                what: "strict trie node",
            })
    }

    fn node_entries(
        &self,
        range: core::ops::Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        self.inner.node_entries(range)
    }
}

/// Expansion must warm every default commitment it later reads: against
/// a reader without default fallbacks, a skipped or misaddressed warmup
/// becomes an error instead of a silently absorbed default.
#[test]
fn test_expansion_never_reads_unwarmed_nodes() {
    let kvs = create_random_kvs(4);
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let updates = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
    store.update_state(updates.clone());
    let (_, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
    store.update_trie(trie_updates);

    let bid = crate::hasher::bucket_id(&kvs[0].0);
    let nonce = store.metadata(bid).unwrap().nonce;

    // Persist the metadata leaf's path first (a nonce-only rehash), so
    // the only unpersisted nodes the expansion may read are the ones it
    // is expected to warm itself.
    let mut pre = StateUpdates::default();
    state
        .shi_rehash(bid, nonce + 1, MIN_BUCKET_SIZE as u64, &mut pre)
        .unwrap();
    store.update_state(pre.clone());
    let (_, trie_updates) = StateRoot::new(&store).update_fin(&pre).unwrap();
    store.update_trie(trie_updates);

    let mut rehash = StateUpdates::default();
    state
        .shi_rehash(bid, nonce + 1, MIN_BUCKET_SIZE as u64 * 257, &mut rehash)
        .unwrap();

    let strict = StrictStore::snapshot(&store);
    let (strict_root, _) = StateRoot::new(&strict).update_fin(&rehash).unwrap();
    let (root, _) = StateRoot::new(&store).update_fin(&rehash).unwrap();
    assert_eq!(strict_root, root);
}

#[test]
fn zero_batch_size_accepts_empty_updates() {
    let mut trie = StateRoot::new(&EmptySalt).with_min_par_batch_size(0);
    assert_eq!(trie.par_batch_size(0), 1);
    let empty = StateUpdates::default();
    let actual = trie.update_fin(&empty).unwrap();
    let expected = StateRoot::new(&EmptySalt).update_fin(&empty).unwrap();
    assert_eq!(actual.0, expected.0);
}

#[test]
fn test_par_batch_size_respects_minimum() {
    let trie = StateRoot::new(&EmptySalt).with_min_par_batch_size(7);

    assert_eq!(trie.par_batch_size(0), 7);
    assert_eq!(trie.par_batch_size(1), 7);
    assert_eq!(trie.par_batch_size(7), 7);
    assert!(trie.par_batch_size(100_000) >= 7);
}

/// Runs inside a pool wider than the batch factor of 10: corrupting
/// `10 * threads` into `10 / threads` zeroes the batch count there (a
/// div_ceil-by-zero panic on any wide-enough worker), so the formula
/// must be pinned rather than treated as a free heuristic.
#[test]
#[cfg(feature = "parallel")]
fn test_par_batch_size_scales_with_thread_count() {
    let trie = StateRoot::new(&EmptySalt);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(16)
        .build()
        .unwrap();

    let batch_size = pool.install(|| trie.par_batch_size(100_000));
    assert_eq!(batch_size, 100_000usize.div_ceil(10 * 16));
}

#[test]
fn test_kv_hash_empty_is_pinned_and_distinct() {
    let empty_hash = kv_hash(&None);
    let value_hash = kv_hash(&Some(SaltValue::new(&[1; 20], &[2; 32])));

    assert_eq!(empty_hash, Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH));
    assert_ne!(empty_hash, Fr::zero());
    assert_ne!(empty_hash, value_hash);
}

#[test]
fn test_subtrie_change_info_capacity_boundaries() {
    fn assert_change(
        old_capacity: u64,
        new_capacity: u64,
        old_top_level: usize,
        new_top_level: usize,
    ) {
        let bucket_id = NUM_META_BUCKETS as BucketId + 7;
        let bucket_prefix = (bucket_id as NodeId) << BUCKET_SLOT_BITS;
        let change = SubtrieChangeInfo::new(bucket_id, old_capacity, new_capacity);

        assert_eq!(change.old_capacity, old_capacity);
        assert_eq!(change.new_capacity, new_capacity);
        assert_eq!(change.old_top_level, old_top_level);
        assert_eq!(change.new_top_level, new_top_level);
        assert_eq!(
            change.old_top_id,
            bucket_prefix + STARTING_NODE_ID[old_top_level]
        );
        assert_eq!(
            change.new_top_id,
            bucket_prefix + STARTING_NODE_ID[new_top_level]
        );
        assert_eq!(change.root_id, bucket_root_node_id(bucket_id));
    }

    assert_change(256, 512, 4, 3);
    assert_change(512, 256, 3, 4);
    assert_change(65_536, 65_792, 3, 2);
    assert_change(65_537, 65_536, 2, 3);

    // Top of the range: every capacity above 2^32 is rooted at level 0, so the
    // 2^39 <-> 2^40 doubling is an ordinary level-0 transition, and
    // STARTING_NODE_ID[0] == 0 makes the top id exactly `bucket_id << BUCKET_SLOT_BITS`.
    assert_change(1 << 32, (1 << 32) + 1, 1, 0);
    assert_change(1 << 39, MAX_BUCKET_SIZE, 0, 0);
    assert_change(MAX_BUCKET_SIZE, 1 << 39, 0, 0);
}

/// Tests incremental trie updates (applying changes sequentially to the same
/// trie instance) produce identical results to batch updates (applying all
/// changes at once to a fresh trie).
#[test]
fn test_incremental_vs_batch_update() {
    let mut trie = StateRoot::new(&EmptySalt); // Trie for incremental updates
    let mut cumulative = StateUpdates::default(); // Tracks all changes for batch comparison

    // Test data: 3 keys in bucket 65538
    let (k1, k2, k3) = (
        SaltKey::from((65538, 0)),
        SaltKey::from((65538, 1)),
        SaltKey::from((65538, 2)),
    );
    let (v1, v2, v3) = (
        SaltValue::new(&[1; 32], &[1; 32]),
        SaltValue::new(&[2; 32], &[2; 32]),
        SaltValue::new(&[3; 32], &[3; 32]),
    );

    // Update 1: Insert 3 keys
    let mut updates1 = StateUpdates::default();
    updates1.add(k1, None, Some(v1.clone()));
    updates1.add(k2, None, Some(v2.clone()));
    updates1.add(k3, None, Some(v3));
    cumulative.merge(updates1.clone());
    trie.update_fin(&updates1).unwrap();

    // Update 2: k1: v1 → v2
    let mut updates2 = StateUpdates::default();
    updates2.add(k1, Some(v1.clone()), Some(v2.clone()));
    cumulative.merge(updates2.clone());

    let (incremental_root2, _) = trie.update_fin(&updates2).unwrap();
    let (batch_root2, _) = StateRoot::new(&EmptySalt).update_fin(&cumulative).unwrap();
    assert_eq!(incremental_root2, batch_root2);

    // Update 3: k2: v2 → v1
    let mut updates3 = StateUpdates::default();
    updates3.add(k2, Some(v2), Some(v1));
    cumulative.merge(updates3.clone());

    let (incremental_root3, _) = trie.update_fin(&updates3).unwrap();
    let (batch_root3, _) = StateRoot::new(&EmptySalt).update_fin(&cumulative).unwrap();
    assert_eq!(incremental_root3, batch_root3);
}

#[test]
fn expansion_and_contraction_no_kvchanges() {
    let store = MemStore::new();
    let mut trie = StateRoot::new(&store);
    let bid = KV_BUCKET_OFFSET as BucketId + 4;
    let salt_key = bucket_metadata_key(bid);
    // initialize the trie
    let state_updates = StateUpdates {
        data: vec![(
            (bid, 3).into(),
            (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
        )]
        .into_iter()
        .collect(),
    };
    let (root, trie_updates) = trie.update_fin(&state_updates).unwrap();
    store.update_state(state_updates);
    store.update_trie(trie_updates);

    // only expand capacity
    let state_updates = StateUpdates {
        data: vec![(
            salt_key,
            (
                Some(BucketMeta::default().into()),
                Some(bucket_meta(0, 131072).into()),
            ),
        )]
        .into_iter()
        .collect(),
    };
    let (root1, trie_updates) = trie.update_fin(&state_updates).unwrap();
    store.update_state(state_updates);
    store.update_trie(trie_updates);
    let (cmp_root, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root1, cmp_root);

    // only ‌contract capacity
    let state_updates = StateUpdates {
        data: vec![(
            salt_key,
            (
                Some(bucket_meta(0, 131072).into()),
                Some(BucketMeta::default().into()),
            ),
        )]
        .into_iter()
        .collect(),
    };
    let (root1, _) = trie.update_fin(&state_updates).unwrap();
    assert_eq!(root1, root);
}

/// Tests bucket capacity expansion and contraction within the same subtree level.
///
/// This test verifies that the trie correctly handles bucket capacity changes
/// when those changes don't change the bucket subtree's root.
///
/// The test uses capacities 512, 4096, and 1024, all of which require a Level 3
/// subtree root, ensuring the trie structure remains stable during resizing.
///
/// # Test Flow
/// 1. **Initial Setup**: Create bucket with capacity 512 and one key-value pair
/// 2. **Expansion**: Increase capacity to 4096, add a key at a high slot
/// 3. **Contraction**: Reduce capacity to 1024, remove the out-of-bounds key
///
/// # Verification Strategy
/// After each operation, the test:
/// - Updates the trie incrementally using `update_fin()`
/// - Rebuilds the entire trie from scratch using `rebuild()`
/// - Verifies both methods produce identical root hashes
///
/// This ensures incremental updates correctly maintain trie integrity
/// during capacity changes that don't alter the subtree structure.
#[test]
fn expansion_and_contraction_at_same_level() {
    let store = MemStore::new();
    let mut trie = StateRoot::new(&store);

    // Use data bucket 65540 (NUM_META_BUCKETS + 4)
    // Data buckets start at 65536, so this is the 5th data bucket
    let bid = KV_BUCKET_OFFSET as BucketId + 4;
    let meta_key = bucket_metadata_key(bid);

    // Define test phases: (old_capacity, new_capacity, slot_changes)
    // All capacities (512, 4096, 1024) require Level 3 as subtree root:
    // - 512 > 256 but < 65,536: needs 2 Level 4 nodes (512/256 = 2)
    // - 4096 < 65,536: needs 16 Level 4 nodes (4096/256 = 16)
    // - 1024 < 65,536: needs 4 Level 4 nodes (1024/256 = 4)
    // The subtree root stays at Level 3 throughout, hence "same level"
    let phases = [
        // Phase 1: Initialize with capacity 512, add key at slot 1
        // Creates subtree with 2 Level 4 nodes under Level 3 root
        (None, 512, vec![(1, None, Some([1; 32]))]),
        // Phase 2: Expand to 4096, add key at slot 4090 near end of range
        // Expands subtree to 16 Level 4 nodes, root still at Level 3
        (Some(512), 4096, vec![(4090, None, Some([2; 32]))]),
        // Phase 3: Contract to 1024, remove key now out of bounds
        // Contracts subtree to 4 Level 4 nodes, root remains at Level 3
        (Some(4096), 1024, vec![(4090, Some([2; 32]), None)]),
    ];

    for (phase, (old_cap, new_cap, slot_changes)) in phases.iter().enumerate() {
        // Build metadata update for capacity change
        let mut updates = vec![(
            meta_key,
            (
                // Old metadata: either previous capacity or default (256)
                old_cap
                    .map(|c| bucket_meta(0, c).into())
                    .or(Some(BucketMeta::default().into())),
                // New metadata: target capacity
                Some(bucket_meta(0, *new_cap).into()),
            ),
        )];

        // Add slot-level changes (insertions/deletions)
        for (slot, old_val, new_val) in slot_changes {
            updates.push((
                (bid, *slot).into(),
                (
                    old_val.map(|v| SaltValue::new(&v, &v)),
                    new_val.map(|v| SaltValue::new(&v, &v)),
                ),
            ));
        }

        let state_updates = StateUpdates {
            data: updates.into_iter().collect(),
        };

        // Apply incremental updates and verify against full rebuild
        let (root, trie_updates) = trie.update_fin(&state_updates).unwrap();
        store.update_state(state_updates);
        store.update_trie(trie_updates);

        // Ensure incremental update matches full trie reconstruction
        let (rebuilt_root, _) = StateRoot::rebuild(&store).unwrap();
        assert_eq!(root, rebuilt_root, "Phase {} root mismatch", phase + 1);
    }
}

#[test]
fn expansion_and_contraction_small() {
    let store = MemStore::new();
    let mut trie = StateRoot::new(&store);
    let bid = KV_BUCKET_OFFSET as BucketId + 4;
    let salt_key = bucket_metadata_key(bid);
    // initialize the trie
    let initialize_state_updates = StateUpdates {
        data: vec![
            (
                (bid, 3).into(),
                (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
            ),
            (
                (bid, 5).into(),
                (None, Some(SaltValue::new(&[2; 32], &[2; 32]))),
            ),
        ]
        .into_iter()
        .collect(),
    };

    let (initialize_root, initialize_trie_updates) =
        trie.update_fin(&initialize_state_updates).unwrap();
    store.update_state(initialize_state_updates);
    store.update_trie(initialize_trie_updates);
    let (root, mut init_trie_updates) = StateRoot::rebuild(&store).unwrap();
    sort_unstable_by!(init_trie_updates, |(a, _), (b, _)| b.cmp(a));
    assert_eq!(root, initialize_root);

    // expand capacity and add kvs
    let new_capacity = 131072;
    let expand_state_updates = StateUpdates {
        data: vec![
            (
                salt_key,
                (
                    Some(BucketMeta::default().into()),
                    Some(bucket_meta(0, new_capacity).into()),
                ),
            ),
            (
                (bid, 3).into(),
                (Some(SaltValue::new(&[1; 32], &[1; 32])), None),
            ),
            (
                (bid, 2049).into(),
                (None, Some(SaltValue::new(&[3; 32], &[3; 32]))),
            ),
            (
                (bid, new_capacity - 259).into(),
                (None, Some(SaltValue::new(&[4; 32], &[4; 32]))),
            ),
            (
                (bid, new_capacity - 1).into(),
                (None, Some(SaltValue::new(&[5; 32], &[5; 32]))),
            ),
        ]
        .into_iter()
        .collect(),
    };
    let (expansion_root, trie_updates) = trie.update_fin(&expand_state_updates).unwrap();
    store.update_state(expand_state_updates);
    store.update_trie(trie_updates);
    let (root, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root, expansion_root);
    // update expansion bucket
    let expand_state_updates = StateUpdates {
        data: vec![(
            (bid, new_capacity - 1).into(),
            (
                Some(SaltValue::new(&[5; 32], &[5; 32])),
                Some(SaltValue::new(&[5; 32], &[6; 32])),
            ),
        )]
        .into_iter()
        .collect(),
    };
    let (expansion_root, trie_updates) = trie.update_fin(&expand_state_updates).unwrap();
    store.update_state(expand_state_updates);
    store.update_trie(trie_updates);
    let (root, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root, expansion_root);

    // contract capacity and remove kvs
    let contract_state_updates = StateUpdates {
        data: vec![
            (
                salt_key,
                (
                    Some(bucket_meta(0, new_capacity).into()),
                    Some(bucket_meta(0, 1024).into()),
                ),
            ),
            (
                (bid, 3).into(),
                (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
            ),
            (
                (bid, 2049).into(),
                (Some(SaltValue::new(&[3; 32], &[3; 32])), None),
            ),
            (
                (bid, new_capacity - 259).into(),
                (Some(SaltValue::new(&[4; 32], &[4; 32])), None),
            ),
            (
                (bid, new_capacity - 1).into(),
                (Some(SaltValue::new(&[5; 32], &[6; 32])), None),
            ),
        ]
        .into_iter()
        .collect(),
    };
    let (contraction_root, trie_updates) = trie.update_fin(&contract_state_updates).unwrap();
    store.update_state(contract_state_updates);
    store.update_trie(trie_updates);
    let (root, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root, contraction_root);

    let contract_state_updates = StateUpdates {
        data: vec![(
            salt_key,
            (
                Some(bucket_meta(0, 1024).into()),
                Some(bucket_meta(0, 256).into()),
            ),
        )]
        .into_iter()
        .collect(),
    };
    let (contraction_root, _) = trie.update_fin(&contract_state_updates).unwrap();
    assert_eq!(initialize_root, contraction_root);
}

#[test]
fn expansion_and_contraction_large() {
    let store = MemStore::new();
    let mut trie = StateRoot::new(&store);
    let mut state_updates = StateUpdates::default();

    for bid in KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 10000 {
        for slot_id in 0..128 {
            state_updates.data.insert(
                (bid as BucketId, slot_id).into(),
                (
                    None,
                    Some(SaltValue::new(&[slot_id as u8; 32], &[slot_id as u8; 32])),
                ),
            );
        }
    }

    let (root, trie_updates) = trie.update_fin(&state_updates).unwrap();
    store.update_state(state_updates);
    store.update_trie(trie_updates);
    let (root1, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root, root1);

    // extend the trie
    let expand_capacity = 131072;
    let mut state_updates = StateUpdates::default();
    for bid in KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 100 {
        let salt_key: SaltKey = (
            bid as BucketId >> MIN_BUCKET_SIZE_BITS,
            bid as SlotId % MIN_BUCKET_SIZE as SlotId,
        )
            .into();
        state_updates.data.insert(
            salt_key,
            (
                Some(BucketMeta::default().into()),
                Some(bucket_meta(0, expand_capacity).into()),
            ),
        );
        for slot_id in 200..300 {
            state_updates.data.insert(
                (bid as BucketId, slot_id).into(),
                (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
            );
        }
        let start = expand_capacity - 200;
        for slot_id in start..start + 100 {
            state_updates.data.insert(
                (bid as BucketId, slot_id).into(),
                (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
            );
        }
    }

    let (extended_root, trie_updates) = trie.update_fin(&state_updates).unwrap();
    store.update_state(state_updates);
    store.update_trie(trie_updates);
    let (root2, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root2, extended_root);

    // contract the trie
    let mut state_updates = StateUpdates::default();
    for bid in KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 10 {
        let salt_key: SaltKey = (
            bid as BucketId >> MIN_BUCKET_SIZE_BITS,
            bid as SlotId % MIN_BUCKET_SIZE as SlotId,
        )
            .into();
        state_updates.data.insert(
            salt_key,
            (
                Some(bucket_meta(0, expand_capacity).into()),
                Some(BucketMeta::default().into()),
            ),
        );
        for slot_id in 200..300 {
            state_updates.data.insert(
                (bid as BucketId, slot_id).into(),
                (Some(SaltValue::new(&[1; 32], &[1; 32])), None),
            );
        }

        let start = expand_capacity - 200;
        for slot_id in start..start + 100 {
            state_updates.data.insert(
                (bid as BucketId, slot_id).into(),
                (Some(SaltValue::new(&[1; 32], &[1; 32])), None),
            );
        }
    }
    let (contraction_root, trie_updates) = trie.update_fin(&state_updates).unwrap();
    store.update_state(state_updates);
    store.update_trie(trie_updates);
    let (root3, _) = StateRoot::rebuild(&store).unwrap();
    assert_eq!(root3, contraction_root);
}

/// Helper function to test incremental updates with a specific deferred_levels value.
/// Tests bucket expansion, updates to expanded buckets, and incremental vs batch consistency.
fn incremental_update_small_with_level(deferred_levels: usize) {
    // set expansion bucket metadata and check update with expanded bucket
    let update_bid = KV_BUCKET_OFFSET as BucketId + 2;
    let extend_bid = KV_BUCKET_OFFSET as BucketId + 3;
    let meta = bucket_meta(0, 65536 * 2);

    let state_updates1 = StateUpdates {
        data: vec![
            (
                (KV_BUCKET_OFFSET as BucketId + 1, 1).into(),
                (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
            ),
            (
                (KV_BUCKET_OFFSET as BucketId + 65538, 2).into(),
                (None, Some(SaltValue::new(&[2; 32], &[2; 32]))),
            ),
        ]
        .into_iter()
        .collect(),
    };

    let state_updates2 = StateUpdates {
        data: vec![
            (
                (KV_BUCKET_OFFSET as BucketId + 65538, 2).into(),
                (
                    Some(SaltValue::new(&[2; 32], &[2; 32])),
                    Some(SaltValue::new(&[3; 32], &[3; 32])),
                ),
            ),
            (
                (KV_BUCKET_OFFSET as BucketId + 65538, 3).into(),
                (None, Some(SaltValue::new(&[3; 32], &[3; 32]))),
            ),
            // keys for expand bucket
            (
                bucket_metadata_key(extend_bid),
                (
                    Some(BucketMeta::default().into()),
                    Some(bucket_meta(0, 512).into()),
                ),
            ),
            (
                (extend_bid, 333).into(),
                (None, Some(SaltValue::new(&[44; 32], &[44; 32]))),
            ),
            // keys for update expanded bucket
            (
                bucket_metadata_key(update_bid),
                (
                    Some(BucketMeta::default().into()),
                    Some(SaltValue::from(meta)),
                ),
            ),
            (
                (update_bid, 258).into(),
                (None, Some(SaltValue::new(&[66; 32], &[66; 32]))),
            ),
            (
                (update_bid, 1023).into(),
                (None, Some(SaltValue::new(&[77; 32], &[77; 32]))),
            ),
        ]
        .into_iter()
        .collect(),
    };

    let trie_reader = &EmptySalt;
    let mut state_updates = StateUpdates::default();
    let mut trie = StateRoot::new(trie_reader).with_deferred_levels(deferred_levels);
    trie.update(&state_updates1).unwrap();
    state_updates.merge(state_updates1);
    trie.update(&state_updates2).unwrap();
    state_updates.merge(state_updates2);
    let (root, mut trie_updates) = trie.finalize().unwrap();

    let cmp_state_updates = StateUpdates {
        data: vec![
            (
                (KV_BUCKET_OFFSET as BucketId + 1, 1).into(),
                (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
            ),
            (
                (KV_BUCKET_OFFSET as BucketId + 65538, 2).into(),
                (None, Some(SaltValue::new(&[3; 32], &[3; 32]))),
            ),
            (
                (KV_BUCKET_OFFSET as BucketId + 65538, 3).into(),
                (None, Some(SaltValue::new(&[3; 32], &[3; 32]))),
            ),
            // keys for expand bucket
            (
                bucket_metadata_key(extend_bid),
                (
                    Some(BucketMeta::default().into()),
                    Some(bucket_meta(0, 512).into()),
                ),
            ),
            (
                bucket_metadata_key(update_bid),
                (
                    Some(BucketMeta::default().into()),
                    Some(SaltValue::from(meta)),
                ),
            ),
            (
                (extend_bid, 333).into(),
                (None, Some(SaltValue::new(&[44; 32], &[44; 32]))),
            ),
            // keys for update expanded bucket
            (
                (update_bid, 258).into(),
                (None, Some(SaltValue::new(&[66; 32], &[66; 32]))),
            ),
            (
                (update_bid, 1023).into(),
                (None, Some(SaltValue::new(&[77; 32], &[77; 32]))),
            ),
        ]
        .into_iter()
        .collect(),
    };
    assert_eq!(cmp_state_updates, state_updates);

    let mut trie = StateRoot::new(trie_reader).with_deferred_levels(deferred_levels);
    let (cmp_root, mut cmp_trie_updates) = trie.update_fin(&cmp_state_updates).unwrap();
    assert_eq!(root, cmp_root);
    sort_unstable_by!(trie_updates, |(a, _), (b, _)| a.cmp(b));
    sort_unstable_by!(cmp_trie_updates, |(a, _), (b, _)| a.cmp(b));
    assert_eq!(trie_updates, cmp_trie_updates);
}

#[test]
fn incremental_update_small() {
    for deferred_levels in [1, 2, 3] {
        incremental_update_small_with_level(deferred_levels);
    }
}

#[test]
fn incremental_updates_large() {
    let kvs = create_random_kvs(10000);
    let mock_db = MemStore::new();
    let mut state = EphemeralSaltState::new(&mock_db);
    let mut trie = StateRoot::new(&mock_db);
    let total_state_updates = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
    let (root, total_trie_updates) = trie.update_fin(&total_state_updates).unwrap();

    let sub_kvs = kvs.chunks(1000).collect::<Vec<_>>();

    let mut state = EphemeralSaltState::new(&mock_db);
    let mut trie = StateRoot::new(&mock_db);
    let mut final_state_updates = StateUpdates::default();
    for kvs in &sub_kvs {
        let state_updates = state.update(kvs.iter().map(|(k, v)| (k, v))).unwrap();
        trie.update(&state_updates).unwrap();
        final_state_updates.merge(state_updates);
    }
    let (final_root, final_trie_updates) = trie.finalize().unwrap();

    assert_eq!(root, final_root);
    assert_eq!(total_state_updates, final_state_updates);

    let minified_final_updates = minify_trie_updates(final_trie_updates);
    let minified_total_updates = minify_trie_updates(total_trie_updates);
    assert_eq!(minified_total_updates, minified_final_updates);
}
