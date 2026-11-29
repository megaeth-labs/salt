use super::*;

/// Tests `update_bucket_subtrees` correctly handles bucket rehashing by inserting
/// `n` keys into a single bucket, rehashing it, and verifying root consistency.
#[test]
fn test_update_bucket_subtrees_bucket_rehash() {
    let n = 800;
    let kvs = create_random_kvs(n);
    let store = MemStore::new();
    let bucket = (NUM_META_BUCKETS + 1) as BucketId;

    // Helper: Apply state and trie updates, return root
    let apply = |updates: StateUpdates| {
        let (root, trie) = StateRoot::new(&store).update_fin(&updates).unwrap();
        store.update_state(updates);
        store.update_trie(trie);
        root
    };

    // Insert n keys into the bucket
    let mut state = EphemeralSaltState::new(&store);
    let mut updates = StateUpdates::default();
    for (key, val) in &kvs {
        state
            .shi_upsert(bucket, key, val.as_ref().unwrap(), &mut updates)
            .unwrap();
    }
    apply(updates);

    // Rehash bucket and verify root consistency with rebuild
    let root = apply(
        EphemeralSaltState::new(&store)
            .set_nonce(bucket, 42)
            .unwrap(),
    );
    assert_eq!(root, StateRoot::rebuild(&store).unwrap().0);
}

/// Helper function to test rebuild with a specific deferred_levels value.
/// Tests that a trie built with specific deferred_levels produces the same root as rebuild.
fn test_rebuild_small_with_level(deferred_levels: usize) {
    let mock_db = MemStore::new();
    let mut trie = StateRoot::new(&mock_db).with_deferred_levels(deferred_levels);
    let mut state_updates = StateUpdates::default();

    let bid = KV_BUCKET_OFFSET as BucketId;
    let salt_key: SaltKey = bucket_metadata_key(bid);
    // bucket meta changes at bucket[bid]
    state_updates.data.insert(
        salt_key,
        (
            Some(SaltValue::from(BucketMeta::default())),
            Some(SaltValue::from(bucket_meta(15, 512))),
        ),
    );

    state_updates.data.insert(
        (bid, 1).into(),
        (None, Some(SaltValue::new(&[1; 32], &[1; 32]))),
    );
    state_updates.data.insert(
        (bid, 2).into(),
        (None, Some(SaltValue::new(&[2; 32], &[2; 32]))),
    );
    state_updates.data.insert(
        (bid + 1, 111).into(),
        (None, Some(SaltValue::new(&[2; 32], &[2; 32]))),
    );
    state_updates.data.insert(
        (bid + 65536, 55).into(),
        (None, Some(SaltValue::new(&[3; 32], &[3; 32]))),
    );

    let (root0, _) = trie.update_fin(&state_updates).unwrap();
    mock_db.update_state(state_updates);
    let (root1, trie_updates) = StateRoot::rebuild(&mock_db).unwrap();

    let node_id = bid as NodeId / (MIN_BUCKET_SIZE * MIN_BUCKET_SIZE) as NodeId;
    let c = rebuild_subtrie_without_expanded_buckets(node_id, &mock_db);
    mock_db.update_trie(trie_updates);
    assert_eq!(c, mock_db.commitment(node_id).unwrap());

    assert_eq!(root0, root1);
}

#[test]
fn test_rebuild_small() {
    for deferred_levels in [1, 2, 3] {
        test_rebuild_small_with_level(deferred_levels);
    }
}

#[test]
fn test_rebuild_large() {
    let mock_db = MemStore::new();
    let mut trie = StateRoot::new(&mock_db);
    let mut state_updates = StateUpdates::default();

    // bucket nonce changes
    state_updates.data.insert(
        (256, 0).into(),
        (
            Some(SaltValue::from(BucketMeta::default())),
            Some(SaltValue::from(bucket_meta(10, MIN_BUCKET_SIZE as SlotId))),
        ),
    );

    state_updates.data.insert(
        (65535, 255).into(),
        (
            Some(SaltValue::from(BucketMeta::default())),
            Some(SaltValue::from(bucket_meta(11, MIN_BUCKET_SIZE as SlotId))),
        ),
    );

    // key-value pairs changes
    for i in KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 1000 {
        for j in 0..256 {
            state_updates.data.insert(
                (i as BucketId, j).into(),
                (None, Some(SaltValue::new(&[j as u8; 32], &[j as u8; 32]))),
            );
        }
    }

    let (root0, _) = trie.update_fin(&state_updates).unwrap();
    mock_db.update_state(state_updates);
    let (root1, _) = StateRoot::rebuild(&mock_db).unwrap();

    assert_eq!(root0, root1);
}

/// Tests bucket capacity expansion and complete state reversibility.
///
/// **Note**: This test is most effective when run with `NUM_DATA_BUCKETS=1` and
/// `BUCKET_RESIZE_LOAD_FACTOR_PCT=1`. These settings make bucket expansion occur
/// with a few insertions, allowing the test to verify expansion and reversion behavior.
///
/// This test verifies that:
/// 1. Inserting keys triggers automatic bucket capacity expansion
/// 2. All capacity changes are properly tracked in StateUpdates metadata
/// 3. State can be completely reverted by deleting keys and reversing capacity changes
///
/// # Test Phases
///
/// **Phase 1**: Insert n keys to establish baseline state with root₁
///
/// **Phase 2**: Insert n more keys, triggering bucket expansions. Records which
/// buckets were resized (bucket_id, old_nonce, old_capacity) for later reversal.
///
/// **Phase 3**: Delete the n keys from Phase 2 and reverse all bucket capacity
/// changes by calling `shi_rehash` with original parameters. Proves complete
/// reversibility by verifying root₃ == root₁.
#[test]
fn test_bucket_huge_expansion() {
    let n = 1000;
    let kvs = create_random_kvs(2 * n);
    let store = MemStore::new();

    // Phase 1: Insert first n kvs
    let mut state = EphemeralSaltState::new(&store);
    let updates = state
        .update_fin(kvs[..n].iter().map(|(k, v)| (k, v)))
        .unwrap();
    let (root1, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
    store.update_state(updates);
    store.update_trie(trie_updates);
    assert_eq!(
        root1,
        StateRoot::rebuild(&store).unwrap().0,
        "Phase 1 mismatch"
    );

    // Phase 2: Insert second n kvs and detect resizes
    let updates = state
        .update_fin(kvs[n..].iter().map(|(k, v)| (k, v)))
        .unwrap();
    let resizes: Vec<_> = updates
        .data
        .range(METADATA_KEYS_RANGE)
        .filter_map(|(key, (old, new))| {
            let old_meta = BucketMeta::try_from(old.as_ref()?).ok()?;
            let new_meta = BucketMeta::try_from(new.as_ref()?).ok()?;
            (old_meta.capacity != new_meta.capacity).then(|| {
                let bid = bucket_id_from_metadata_key(*key);
                (bid, old_meta.nonce, old_meta.capacity)
            })
        })
        .collect();

    let (root2, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
    store.update_state(updates);
    store.update_trie(trie_updates);
    assert_eq!(
        root2,
        StateRoot::rebuild(&store).unwrap().0,
        "Phase 2 mismatch"
    );

    // Phase 3: Delete last n kvs and reverse resizes
    let none: Option<Vec<u8>> = None;
    let mut updates = state
        .update_fin(kvs[n..].iter().map(|(k, _)| (k, &none)))
        .unwrap();
    for (bid, nonce, cap) in resizes {
        let mut rehash_updates = StateUpdates::default();
        state
            .shi_rehash(bid, nonce, cap, &mut rehash_updates)
            .unwrap();
        updates.merge(rehash_updates);
    }

    let (root3, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
    store.update_state(updates);
    store.update_trie(trie_updates);
    assert_eq!(
        hex::encode(root3),
        hex::encode(StateRoot::rebuild(&store).unwrap().0),
        "Phase 3 mismatch"
    );
    assert_eq!(
        hex::encode(root1),
        hex::encode(root3),
        "Reversion failed: Phase 3 ≠ Phase 1"
    );
}

/// Tests that witness creation and verification remain functional after bucket
/// rehashing with various non-power-of-two capacity multipliers, including
/// edge cases with different multiplier combinations.
#[test]
fn test_bucket_rehash_non_power_of_two_multiplier() {
    use crate::Witness;

    let test_cases = vec![(512, 257), (257, 129), (513, 257), (321, 123), (999, 3)];

    for (expansion_multiplier, contraction_multiplier) in test_cases {
        let n = 5;
        let kvs = create_random_kvs(n);
        let store = MemStore::new();

        // Step 1: Insert kvs and collect bucket IDs
        let mut state = EphemeralSaltState::new(&store);
        let updates = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
        let bids: HashSet<_> = kvs
            .iter()
            .map(|(key, _)| crate::hasher::bucket_id(key))
            .collect();

        // Helper to perform rehash on all buckets and verify witness
        let mut rehash_and_verify = |mut updates: StateUpdates, capacity_multiplier: u64| {
            for bid in &bids {
                let meta = store.metadata(*bid).unwrap();
                let mut rehash_updates = StateUpdates::default();
                state
                    .shi_rehash(
                        *bid,
                        meta.nonce,
                        MIN_BUCKET_SIZE as u64 * capacity_multiplier,
                        &mut rehash_updates,
                    )
                    .unwrap();
                updates.merge(rehash_updates);
            }
            store.update_state(updates.clone());
            let (root, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
            store.update_trie(trie_updates);

            let lookups = vec![kvs[0].0.clone(), b"non_existent_key".to_vec()];
            let witness = Witness::create([], &lookups, &BTreeMap::new(), &store).unwrap();
            assert_eq!(root, witness.state_root().unwrap());
            assert!(witness.verify().is_ok());
        };

        // Step 2: Mock expansion
        rehash_and_verify(updates, expansion_multiplier);

        // Step 3: Mock contraction
        rehash_and_verify(StateUpdates::default(), contraction_multiplier);
    }
}

#[test]
fn test_add_commitment_deltas() {
    let store = EmptySalt;
    let elements: Vec<Element> = create_commitments(11)
        .iter()
        .map(|c| Element::from_bytes_unchecked_uncompressed(*c))
        .collect();
    let binding = EmptySalt;
    let trie = StateRoot::new(&binding);
    let task_size = 3;
    let c_deltas = vec![
        (0, elements[0]),
        (1, elements[1]),
        (1, elements[2]),
        (2, elements[3]),
        (2, elements[4]),
        (2, elements[5]),
        (2, elements[6]),
        (3, elements[7]),
        (3, elements[8]),
        (4, elements[9]),
        (4, elements[10]),
    ];

    // expected ranges[(0,3), (3,7), (7,11)]
    let ranges = get_delta_ranges(&c_deltas, task_size);
    assert_eq!(vec![(0, 3), (3, 7), (7, 11)], ranges);

    let updates = trie
        .add_commitment_deltas(c_deltas.clone(), task_size)
        .unwrap();

    let exp_id_vec = [0 as NodeId, 1, 2, 3, 4];
    assert_eq!(exp_id_vec.len(), updates.len());
    updates
        .iter()
        .zip(exp_id_vec.iter())
        .for_each(|((id, (old_c, new_c)), exp_id)| {
            assert_eq!(*id, *exp_id);
            let cmp_old_c = store.commitment(*id).unwrap();
            assert_eq!(cmp_old_c, *old_c);

            let delta: Element = c_deltas
                .iter()
                .filter(|(i, _)| *i == *id)
                .map(|(_, e)| *e)
                .sum();

            let cmp_new_c = (Element::from_bytes_unchecked_uncompressed(cmp_old_c) + delta)
                .to_bytes_uncompressed();
            assert_eq!(cmp_new_c, *new_c);
        });
}

#[test]
fn trie_update_leaf_nodes() {
    let store = MemStore::new();
    let mut trie = StateRoot::new(&store);
    let mut state_updates = StateUpdates::default();
    let key = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let value = [100u8; 32];
    let bottom_level = MAIN_TRIE_LEVELS - 1;
    let bottom_level_start = STARTING_NODE_ID[bottom_level];
    let kv_none = kv_hash(&None);

    // Add the kv state updates
    state_updates.add(
        (KV_BUCKET_OFFSET as BucketId + 1, 1).into(),
        None,
        Some(SaltValue::new(&key[0], &value)),
    );
    state_updates.add(
        (KV_BUCKET_OFFSET as BucketId + 1, 2).into(),
        None,
        Some(SaltValue::new(&key[1], &value)),
    );
    // Add the bucket meta state updates
    state_updates.add(
        (4, 1).into(),
        Some(SaltValue::from(BucketMeta::default())),
        Some(SaltValue::from(bucket_meta(5, MIN_BUCKET_SIZE as SlotId))),
    );

    let salt_updates = trie.update_bucket_subtrees(&state_updates).unwrap();

    let bottom_meta_c = default_commitment(STARTING_NODE_ID[bottom_level]);
    let bottom_data_c =
        default_commitment(STARTING_NODE_ID[bottom_level] + NUM_META_BUCKETS as NodeId);
    let c1 = add_deltas(
        &trie.committer,
        bottom_meta_c,
        &[(
            1,
            kv_hash(&Some(SaltValue::from(BucketMeta::default()))),
            kv_hash(&Some(SaltValue::from(bucket_meta(
                5,
                MIN_BUCKET_SIZE as SlotId,
            )))),
        )],
    )
    .to_bytes_uncompressed();
    let c2 = add_deltas(
        &trie.committer,
        bottom_data_c,
        &[
            (1, kv_none, kv_hash(&Some(SaltValue::new(&key[0], &value)))),
            (2, kv_none, kv_hash(&Some(SaltValue::new(&key[1], &value)))),
        ],
    )
    .to_bytes_uncompressed();

    assert_eq!(
        salt_updates,
        vec![
            (4 + bottom_level_start, (bottom_meta_c, c1)),
            (
                bottom_level_start + KV_BUCKET_OFFSET + 1,
                (bottom_data_c, c2)
            )
        ]
    );
}

#[test]
fn trie_update_internal_nodes() {
    let bottom_level = MAIN_TRIE_LEVELS - 1;
    let trie = StateRoot::new(&EmptySalt);
    let committer = &trie.committer;
    let bottom_meta_c = default_commitment(STARTING_NODE_ID[bottom_level]);
    let bottom_data_c =
        default_commitment(STARTING_NODE_ID[bottom_level] + NUM_META_BUCKETS as NodeId);
    //let (zero, nonce_c) = (zero_commitment(), bottom_meta_c);
    let bottom_level_start = STARTING_NODE_ID[bottom_level];
    let cs = create_commitments(3);

    let updates = vec![
        (bottom_level_start + 1, (bottom_meta_c, cs[0])),
        (
            bottom_level_start + KV_BUCKET_OFFSET + 1,
            (bottom_data_c, cs[1]),
        ),
        (
            bottom_level_start + KV_BUCKET_OFFSET + 2,
            (bottom_data_c, cs[2]),
        ),
    ];

    // Check and handle the commitment updates of the bottom-level node
    let cur_level = bottom_level - 1;
    let unprocess_updates = trie.update_internal_nodes(updates).unwrap();

    let bytes_indices =
        Element::hash_commitments(&[bottom_data_c, bottom_meta_c, cs[0], cs[1], cs[2]]);
    let l3_meta_c = default_commitment(STARTING_NODE_ID[cur_level]);
    let l3_data_c = default_commitment(STARTING_NODE_ID[cur_level] + 256);
    let c1 = add_deltas(
        committer,
        l3_meta_c,
        &[(1, bytes_indices[1], bytes_indices[2])],
    )
    .to_bytes_uncompressed();

    let c2 = add_deltas(
        committer,
        l3_data_c,
        &[
            (1, bytes_indices[0], bytes_indices[3]),
            (2, bytes_indices[0], bytes_indices[4]),
        ],
    )
    .to_bytes_uncompressed();

    assert_eq!(
        unprocess_updates,
        vec![(257, (l3_meta_c, c1)), (513, (l3_data_c, c2))]
    );

    // Check and handle the commitment updates of the second-level node
    let cur_level = cur_level - 1;
    let unprocess_updates = trie.update_internal_nodes(unprocess_updates).unwrap();

    let bytes_indices = Element::hash_commitments(&[l3_data_c, l3_meta_c, c1, c2]);
    let l2_meta_c = default_commitment(STARTING_NODE_ID[cur_level]);
    let l2_data_c = default_commitment(STARTING_NODE_ID[cur_level] + 1);
    let c3 = add_deltas(
        committer,
        l2_meta_c,
        &[(0, bytes_indices[1], bytes_indices[2])],
    )
    .to_bytes_uncompressed();
    let c4 = add_deltas(
        committer,
        l2_data_c,
        &[(0, bytes_indices[0], bytes_indices[3])],
    )
    .to_bytes_uncompressed();

    assert_eq!(
        unprocess_updates,
        vec![(1, (l2_meta_c, c3)), (2, (l2_data_c, c4))]
    );

    let cur_level = cur_level - 1;
    let unprocess_updates = trie.update_internal_nodes(unprocess_updates).unwrap();
    let bytes_indices = Element::hash_commitments(&[l2_data_c, l2_meta_c, c3, c4]);
    let l1_c = default_commitment(STARTING_NODE_ID[cur_level]);
    let c5 = add_deltas(
        committer,
        l1_c,
        &[
            (0, bytes_indices[1], bytes_indices[2]),
            (1, bytes_indices[0], bytes_indices[3]),
        ],
    )
    .to_bytes_uncompressed();
    assert_eq!(unprocess_updates, vec![(0, (l1_c, c5))]);
}

#[test]
fn trie_calculate_inner() {
    let mut trie = StateRoot::new(&EmptySalt);

    let mut state_updates = StateUpdates::default();
    let kv1 = Some(SaltValue::new(&[1; 32], &[1; 32]));
    let kv2 = Some(SaltValue::new(&[2; 32], &[2; 32]));
    let fr1 = kv_hash(&kv1);
    let fr2 = kv_hash(&kv2);
    let kv_none = kv_hash(&None);
    let default_bucket_data = default_commitment(bucket_root_node_id(NUM_META_BUCKETS as BucketId));

    // Prepare the state updates
    let bucket_ids = [
        KV_BUCKET_OFFSET as BucketId + 257,
        KV_BUCKET_OFFSET as BucketId + 65536,
    ];
    state_updates.add((bucket_ids[0], 1).into(), None, kv1.clone());
    state_updates.add((bucket_ids[0], 9).into(), None, kv2.clone());
    state_updates.add((bucket_ids[1], 9).into(), kv1, kv2);

    let (_, mut trie_updates) = trie.update_fin(&state_updates).unwrap();
    sort_unstable_by!(trie_updates, |(a, _), (b, _)| b.cmp(a));

    // Check the commitment updates of the bottom-level node
    let committer = &trie.committer;
    let c1 = add_deltas(committer, default_bucket_data, &[(9, fr1, fr2)]).to_bytes_uncompressed();
    let c2 = add_deltas(
        committer,
        default_bucket_data,
        &[(1, kv_none, fr1), (9, kv_none, fr2)],
    )
    .to_bytes_uncompressed();
    assert_eq!(
        trie_updates[0..2],
        vec![
            (
                bucket_root_node_id(bucket_ids[1]),
                (default_bucket_data, c1)
            ),
            (
                bucket_root_node_id(bucket_ids[0]),
                (default_bucket_data, c2)
            ),
        ]
    );

    // Check the commitment updates of the TRIE_LEVELS - 2 level node
    let default_l3_c = default_commitment(STARTING_NODE_ID[2] + 256);
    let bytes_indices = Element::hash_commitments(&[default_bucket_data, c1, c2]);
    let c3 = add_deltas(
        committer,
        default_l3_c,
        &[(0, bytes_indices[0], bytes_indices[1])],
    )
    .to_bytes_uncompressed();
    let c4 = add_deltas(
        committer,
        default_l3_c,
        &[(1, bytes_indices[0], bytes_indices[2])],
    )
    .to_bytes_uncompressed();
    assert_eq!(
        trie_updates[2..4],
        vec![
            (
                STARTING_NODE_ID[MAIN_TRIE_LEVELS - 2] + bucket_ids[1] as NodeId / 256,
                (default_l3_c, c3)
            ),
            (
                STARTING_NODE_ID[MAIN_TRIE_LEVELS - 2] + bucket_ids[0] as NodeId / 256,
                (default_l3_c, c4)
            ),
        ]
    );

    // Check the commitment updates of the TRIE_LEVELS - 3 level node
    let default_l2_c = default_commitment(STARTING_NODE_ID[1] + 1);
    let bytes_indices = Element::hash_commitments(&[default_l3_c, c3, c4]);
    let c5 = add_deltas(
        committer,
        default_l2_c,
        &[(0, bytes_indices[0], bytes_indices[1])],
    )
    .to_bytes_uncompressed();
    let c6 = add_deltas(
        committer,
        default_l2_c,
        &[(1, bytes_indices[0], bytes_indices[2])],
    )
    .to_bytes_uncompressed();
    assert_eq!(
        trie_updates[4..6],
        vec![
            (
                STARTING_NODE_ID[MAIN_TRIE_LEVELS - 3] + bucket_ids[1] as NodeId / 65536,
                (default_l2_c, c5)
            ),
            (
                STARTING_NODE_ID[MAIN_TRIE_LEVELS - 3] + bucket_ids[0] as NodeId / 65536,
                (default_l2_c, c6)
            ),
        ]
    );

    // Check the commitment updates of the last level node
    let default_l1_c = default_commitment(STARTING_NODE_ID[0]);
    assert_eq!(trie_updates[6].0, 0);
    let bytes_indices = Element::hash_commitments(&[default_l2_c, c5, c6]);
    let c7 = add_deltas(
        committer,
        default_l1_c,
        &[
            (2, bytes_indices[0], bytes_indices[1]),
            (1, bytes_indices[0], bytes_indices[2]),
        ],
    )
    .to_bytes_uncompressed();
    assert_eq!(trie_updates[6], (0, (default_l1_c, c7)));
}

/// Checks if the default commitment is correct
#[test]
fn trie_level_default_committment() {
    let zero = Element::zero_commitment();
    let mut default_committment_vec = vec![(zero, zero); MAIN_TRIE_LEVELS];
    let len_vec = [1, MIN_BUCKET_SIZE, MIN_BUCKET_SIZE, MIN_BUCKET_SIZE];

    let store = MemStore::new();
    let c = rebuild_subtrie_without_expanded_buckets(260, &store);
    assert_eq!(c, default_commitment(STARTING_NODE_ID[2]));
    let c = rebuild_subtrie_without_expanded_buckets(260 + STARTING_NODE_ID[2], &store);
    assert_eq!(c, default_commitment(STARTING_NODE_ID[3] - 1));

    // default commitments of main trie like this
    //  C0_0_META_KV
    //  C1_0_META C1_1_KV...
    //  C2_0_META ... C2_255_META C2_256_KV...
    //  C3_0_META ... C3_65535_META C3_65536_KV...

    for i in (0..MAIN_TRIE_LEVELS).rev() {
        let (meta_delta_indices, data_delta_indices) = if i == MAIN_TRIE_LEVELS - 1 {
            let meta_delta_indices = (0..len_vec[i])
                .map(|i| (i, Fr::zero(), kv_hash(&Some(BucketMeta::default().into()))))
                .collect();
            let data_delta_indices = (0..len_vec[i])
                .map(|i| (i, Fr::zero(), kv_hash(&None)))
                .collect();
            (meta_delta_indices, data_delta_indices)
        } else if i == 0 {
            let mut hash_bytes =
                Element::hash_commitments(&vec![default_committment_vec[i + 1].0; len_vec[i]]);
            hash_bytes.extend(Element::hash_commitments(&vec![
                default_committment_vec
                    [i + 1]
                    .1;
                MIN_BUCKET_SIZE - len_vec[i]
            ]));
            let delta_indices = hash_bytes
                .into_iter()
                .enumerate()
                .map(|(i, e)| (i, Fr::zero(), e))
                .collect::<Vec<_>>();
            (delta_indices.clone(), delta_indices)
        } else {
            let meta_hash_bytes =
                Element::hash_commitments(&vec![default_committment_vec[i + 1].0; len_vec[i]]);
            let meta_delta_indices = meta_hash_bytes
                .into_iter()
                .enumerate()
                .map(|(i, e)| (i, Fr::zero(), e))
                .collect();
            let data_hash_bytes =
                Element::hash_commitments(&vec![default_committment_vec[i + 1].1; len_vec[i]]);
            let data_delta_indices = data_hash_bytes
                .into_iter()
                .enumerate()
                .map(|(i, e)| (i, Fr::zero(), e))
                .collect();
            (meta_delta_indices, data_delta_indices)
        };

        default_committment_vec[i].0 =
            add_deltas(SHARED_COMMITTER.as_ref(), zero, &meta_delta_indices)
                .to_bytes_uncompressed();
        default_committment_vec[i].1 =
            add_deltas(SHARED_COMMITTER.as_ref(), zero, &data_delta_indices)
                .to_bytes_uncompressed();

        assert_eq!(
            default_committment_vec[i].0,
            default_commitment(STARTING_NODE_ID[i]),
            "The default commitment of the level {i} should be equal to the constant value"
        );

        assert_eq!(
            default_committment_vec[i].1,
            default_commitment(STARTING_NODE_ID[i + 1] - 1),
            "The default commitment of the level {i} should be equal to the constant value"
        )
    }

    // Check the default commitments of subtrie
    let mut default_subtrie_c_vec = vec![zero; MAX_SUBTREE_LEVELS];
    let bucket_id = (65536 as NodeId) << BUCKET_SLOT_BITS as NodeId;
    for i in (0..MAX_SUBTREE_LEVELS).rev() {
        let data_delta_indices = if i == MAX_SUBTREE_LEVELS - 1 {
            (0..MIN_BUCKET_SIZE)
                .map(|i| (i, Fr::zero(), kv_hash(&None)))
                .collect::<Vec<_>>()
        } else {
            let data_hash_bytes =
                Element::hash_commitments(&[default_subtrie_c_vec[i + 1]; MIN_BUCKET_SIZE]);

            data_hash_bytes
                .into_iter()
                .enumerate()
                .map(|(i, e)| (i, Fr::zero(), e))
                .collect::<Vec<_>>()
        };

        default_subtrie_c_vec[i] = add_deltas(SHARED_COMMITTER.as_ref(), zero, &data_delta_indices)
            .to_bytes_uncompressed();

        assert_eq!(
            default_subtrie_c_vec[i],
            default_commitment(bucket_id + STARTING_NODE_ID[i]),
            "The subtrie default commitment of the level {i} should be equal to the constant value"
        );
    }
}

#[test]
fn test_compute_contraction_ops() {
    // Old: Subtree level[3, 4] with bottom level node IDs [0,256),
    // New: Subtree level[4] only
    // Expect: level 4, updates[0, 256), extract end at 0
    let bundles = compute_contraction_ops(65536, 256);
    assert_eq!(
        bundles,
        vec![LevelContractionOp {
            level: 4,
            update_range: (0, 256),
            immediate_boundary: 0,
        }]
    );

    // Old: Subtree level[3, 4] with bottom level node IDs [0, 256),
    // New: Subtree level[3, 4] with bottom level node IDs [0, 2)
    // Old and New Subtree root at Level 3, no need to update
    // Expect: level 4, updates[2, 256), extract end at 256
    let bundles = compute_contraction_ops(65535, 512);
    assert_eq!(
        bundles,
        vec![LevelContractionOp {
            level: 4,
            update_range: (2, 256),
            immediate_boundary: 256,
        }]
    );

    // Old: Subtree level[2, 4] with bottom level node IDs [0..257),
    // New: Subtree level[3, 4] with bottom level node IDs [0,3)
    // Expect:
    //   - level 4: updates[3, 257), extract end at 256
    //   - level 3: updates[0, 2), extract end at 0
    let bundles = compute_contraction_ops(65537, 513);
    assert_eq!(
        bundles,
        vec![
            LevelContractionOp {
                level: 4,
                update_range: (3, 257),
                immediate_boundary: 256,
            },
            LevelContractionOp {
                level: 3,
                update_range: (0, 2),
                immediate_boundary: 0,
            }
        ]
    );

    // Old: Subtree level[2, 4] with bottom level node IDs [0, 65536),
    // New: Subtree level[3, 4] with bottom level node IDs [0, 2)
    // Expect:
    //   - level 4: updates[2, 65536), extract end at 256
    //   - level 3: updates[0, 256), extract end at 0
    let bundles = compute_contraction_ops(16777216, 257);
    assert_eq!(
        bundles,
        vec![
            LevelContractionOp {
                level: 4,
                update_range: (2, 65536),
                immediate_boundary: 256,
            },
            LevelContractionOp {
                level: 3,
                update_range: (0, 256),
                immediate_boundary: 0,
            }
        ]
    );

    // Old: Subtree level[1, 4] with bottom level node IDs [0, 65537),
    // New: Subtree level[3, 4] with bottom level node IDs[0, 2)
    // Expect:
    //   - level 4: updates[2, 65537), extract end at 256
    //   - level 3: updates[0, 257), extract end at 0
    //   - level 2: updates[0, 2], extract end at 0
    let bundles = compute_contraction_ops(16777217, 512);
    assert_eq!(
        bundles,
        vec![
            LevelContractionOp {
                level: 4,
                update_range: (2, 65537),
                immediate_boundary: 256,
            },
            LevelContractionOp {
                level: 3,
                update_range: (0, 257),
                immediate_boundary: 0,
            },
            LevelContractionOp {
                level: 2,
                update_range: (0, 2),
                immediate_boundary: 0,
            }
        ]
    );
}
