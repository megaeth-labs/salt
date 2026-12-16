use super::*;

/// Test helper: Updates a commitment by applying delta changes.
///
/// Computes `old_commitment + Σ (new[i] - old[i]) * G[i]` for each delta.
fn add_deltas(
    committer: &Committer,
    old_commitment: [u8; 64],
    delta_indices: &[(usize, Fr, Fr)],
) -> Element {
    let mut old = Element::from_bytes_unchecked_uncompressed(old_commitment);
    delta_indices
        .iter()
        .for_each(|&(tb_i, old_fr, new_fr)| old += committer.mul_index(&(new_fr - old_fr), tb_i));
    old
}

/// Rebuilds a main trie node commitment from storage for testing purposes.
///
/// **WARNING: This method does NOT handle expanded buckets (capacity > 256).**
/// It assumes all buckets have the default capacity of 256 slots and will
/// produce incorrect results for buckets that have been resized.
///
/// # Purpose
///
/// This is a test-only helper method used to verify that incremental trie updates
/// produce the same commitments as computing from scratch. It should NOT be used
/// in production code.
///
/// # Algorithm
///
/// 1. **Range Calculation**: Determines all bucket IDs that are descendants
///    of the given node by expanding the range level by level
/// 2. **Default State Setup**: Creates default commitments for meta and data buckets
/// 3. **Bucket Processing**: For each bucket in the range:
///    - Reads all KV pairs from storage
///    - Computes deltas from default state to actual state
///    - Generates bucket-level commitment
/// 4. **Bottom-Up Aggregation**: Iteratively computes parent commitments
///    from child commitments until reaching the target node level
///
/// # Arguments
///
/// * `node_id` - The node whose subtree commitment should be computed
/// * `store` - Storage reader to fetch KV pairs from
///
/// # Returns
///
/// The commitment bytes for the specified node
fn rebuild_subtrie_without_expanded_buckets<S: StateReader>(
    node_id: NodeId,
    store: &S,
) -> CommitmentBytes {
    let node_level = get_bfs_level(node_id);
    let committer = SHARED_COMMITTER.as_ref();
    let zero_commitment = Element::zero_commitment();

    // ========== Step 1: Calculate descendant bucket range ==========
    // For a node at a given level, calculate all bucket IDs in its subtree.
    // Example: Node at level 2, position 5 within that level:
    //   -> Level 3: covers buckets [5*256, 6*256) = [1280, 1536)
    //   -> Level 4: covers buckets [1280*256, 1536*256) = [327680, 393216)
    let node_position_in_level = node_id - STARTING_NODE_ID[node_level];
    let mut bucket_range_start = node_position_in_level;
    let mut bucket_range_end = node_position_in_level + 1;

    // Expand range through each level below until reaching leaf buckets
    for _ in node_level + 1..MAIN_TRIE_LEVELS {
        bucket_range_start *= MIN_BUCKET_SIZE as NodeId;
        bucket_range_end *= MIN_BUCKET_SIZE as NodeId;
    }

    // ========== Step 2: Look up default bucket commitments ==========
    // These represent empty buckets and serve as the base for delta computation.
    // Meta buckets default to containing BucketMeta::default() in all slots.
    // Data buckets default to being completely empty (None in all slots).

    let default_bucket_meta = default_commitment(bucket_root_node_id(0));
    let default_bucket_data = default_commitment(bucket_root_node_id(NUM_META_BUCKETS as BucketId));

    // ========== Step 3: Compute bucket commitments in parallel ==========
    // For each bucket in the range: read KV pairs, compute deltas from default
    // state, and generate the final bucket commitment.

    let mut level_commitments = into_iter!((bucket_range_start..bucket_range_end))
        .map(|bucket_index| {
            let bucket_id = bucket_index as BucketId;

            // Read all KV pairs for this bucket
            let kv_pairs = store
                .entries(SaltKey::bucket_range(bucket_id, bucket_id))
                .unwrap();

            // Choose the appropriate default commitment based on bucket type
            let default_commitment = if bucket_id < NUM_META_BUCKETS as BucketId {
                default_bucket_meta // Meta bucket
            } else {
                default_bucket_data // Data bucket
            };

            // If bucket is empty, use default commitment
            if kv_pairs.is_empty() {
                return (bucket_index as usize, default_commitment);
            }

            // Build delta indices: (slot_index, old_hash, new_hash)
            let delta_indices = kv_pairs
                .into_iter()
                .map(|(key, value)| {
                    // Determine old value hash based on bucket type
                    let old_value_hash = if key.is_in_meta_bucket() {
                        kv_hash(&Some(BucketMeta::default().into())) // Meta bucket default
                    } else {
                        kv_hash(&None) // Data bucket default (empty)
                    };

                    let slot_index = key.slot_id() as usize % MIN_BUCKET_SIZE;
                    let new_value_hash = kv_hash(&Some(value));

                    (slot_index, old_value_hash, new_value_hash)
                })
                .collect::<Vec<_>>();

            // Apply deltas to get final bucket commitment
            let bucket_commitment =
                add_deltas(committer, default_commitment, &delta_indices).to_bytes_uncompressed();

            (bucket_index as usize, bucket_commitment)
        })
        .collect::<Vec<_>>();

    // ========== Step 4: Bottom-up aggregation to target node ==========
    // Iteratively combine child commitments into parent commitments,
    // working our way up the tree until we reach the target node level.

    for _ in (node_level + 1..MAIN_TRIE_LEVELS).rev() {
        // Group child nodes by their parent node
        // Map structure: parent_index -> (child_slot_indices, child_commitments)
        let mut parent_to_children = BTreeMap::new();

        for (child_node_index, child_commitment) in level_commitments {
            let parent_node_index = child_node_index / MIN_BUCKET_SIZE;
            let child_slot_in_parent = child_node_index % MIN_BUCKET_SIZE;

            let parent_entry = parent_to_children
                .entry(parent_node_index)
                .or_insert((vec![], vec![]));
            parent_entry.0.push(child_slot_in_parent);
            parent_entry.1.push(child_commitment);
        }

        // Compute parent commitments from their children
        level_commitments = into_iter!(parent_to_children)
            .map(|(parent_index, (child_slot_indices, child_commitments))| {
                // Hash the child commitments to get elements for delta computation
                let hashed_children = Element::hash_commitments(&child_commitments);

                // Create delta indices: (slot_index, old_hash, new_hash)
                let parent_delta_indices = hashed_children
                    .into_iter()
                    .zip(child_slot_indices)
                    .map(|(child_hash, slot_index)| {
                        let old_value = Fr::zero();
                        (slot_index, old_value, child_hash)
                    })
                    .collect::<Vec<_>>();

                // Compute parent commitment by applying deltas to zero commitment
                let parent_commitment =
                    add_deltas(committer, zero_commitment, &parent_delta_indices)
                        .to_bytes_uncompressed();

                (parent_index, parent_commitment)
            })
            .collect();
    }

    // At this point, we should have exactly one commitment: our target node
    assert!(
        !level_commitments.is_empty(),
        "Should have at least one commitment after aggregation"
    );
    level_commitments[0].1
}

fn create_commitments(l: usize) -> Vec<CommitmentBytes> {
    let committer = SHARED_COMMITTER.as_ref();
    (0..l)
        .map(|i| {
            committer
                .mul_index(&Fr::from((i + 1) as u8), 0)
                .to_bytes_uncompressed()
        })
        .collect()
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

#[test]
fn test_add_commitment_deltas() {
    let store = EmptySalt;
    let elements: Vec<Element> = create_commitments(11)
        .iter()
        .map(|c| Element::from_bytes_unchecked_uncompressed(*c))
        .collect();
    let trie = StateRoot::new(&store);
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

    assert_eq!(
        trie.create_node_aligned_chunks(&c_deltas, task_size),
        vec![0..3, 3..7, 7..11]
    );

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
    let meta_key =
        bucket_metadata_key(KV_BUCKET_OFFSET as BucketId + 4 * MIN_BUCKET_SIZE as BucketId + 1);
    state_updates.add(
        meta_key,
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
            (
                meta_key.bucket_id() as NodeId + bottom_level_start,
                (bottom_meta_c, c1)
            ),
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
fn test_kv_hash_empty_is_pinned_and_distinct() {
    let empty_hash = kv_hash(&None);
    let value_hash = kv_hash(&Some(SaltValue::new(&[1; 20], &[2; 32])));

    assert_eq!(empty_hash, Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH));
    assert_ne!(empty_hash, Fr::zero());
    assert_ne!(empty_hash, value_hash);
}
