use super::*;

/// Test insertion order independence with small bucket and no resize.
///
/// Verifies that a hash table produces identical final state regardless of the
/// insertion order of key-value pairs. Uses a small bucket (capacity=8) with
/// 5 key-value pairs to stay well below the resize threshold, and tests 10
/// different random insertion orders.
#[test]
fn test_insertion_order_independence_small_bucket() {
    test_insertion_order_independence(8, 5, 10);
}

/// Test insertion order independence when bucket resize is triggered.
///
/// Verifies that a hash table maintains insertion order independence even when
/// bucket resizing occurs during insertion. Uses a small bucket (capacity=8) with
/// 10 key-value pairs to exceed the 80% load factor threshold and trigger resize
/// to capacity=16. Tests 10 different random insertion orders.
#[test]
fn test_insertion_order_independence_with_resize() {
    test_insertion_order_independence(8, 10, 10);
}

/// Test history independence with mixed insert, update, and delete operations.
///
/// ## Test Scenario
/// This test verifies that a hash table produces identical final state regardless
/// of the order in which mixed operations (insert, update, delete) are performed.
///
/// ## Initial State
/// - Bucket capacity: 10 slots (smaller capacity to create more collisions)
/// - Pre-populated with 6 key-value pairs:
///   - Key 1 → Value 11
///   - Key 2 → Value 12
///   - Key 3 → Value 13
///   - Key 4 → Value 14
///   - Key 5 → Value 15
///   - Key 6 → Value 16
///
/// ## Operations Applied (in various orders)
/// 1. **Delete operations**: Remove keys 3 and 6
/// 2. **Update operations**:
///    - Update key 1 from value 11 to 100
///    - Update key 4 from value 14 to 200
/// 3. **Insert operations**: Add new keys:
///    - Key 7 → Value 17
///    - Key 8 → Value 18
///    - Key 9 → Value 19
///
/// ## Expected Final State (after all operations)
/// - Key 1 → Value 100 (updated)
/// - Key 2 → Value 12 (unchanged)
/// - Key 4 → Value 200 (updated)
/// - Key 5 → Value 15 (unchanged)
/// - Key 7 → Value 17 (newly inserted)
/// - Key 8 → Value 18 (newly inserted)
/// - Key 9 → Value 19 (newly inserted)
/// - Keys 3, 6 → Not present (deleted)
///
/// ## Verification Strategy
/// 1. Apply operations in reference order to create baseline state
/// 2. For 100 iterations, shuffle operations randomly and apply to fresh state
/// 3. Verify that each key exists in same slot with same value across all orderings
/// 4. Verify that deleted keys are absent in all states
///
/// This comprehensive test ensures the SHI (Strongly History-Independent) property
/// holds for real-world scenarios involving all types of hash table operations.
#[test]
fn test_history_independence_with_mixed_operations() {
    use rand::seq::SliceRandom;

    const BUCKET_CAPACITY: u64 = 10;

    #[derive(Clone, Debug)]
    enum Op {
        Delete(u8),
        Update(u8, u8),
        Insert(u8, u8),
    }

    // Initial data: keys 1-6 with values 11-16
    let initial_data: Vec<(u8, u8)> = (1..=6).zip(11..=16).collect();

    // Operations: delete keys 3,6; update keys 1,4; insert keys 7-9
    let operations = vec![
        Op::Delete(3),
        Op::Delete(6),
        Op::Update(1, 100),
        Op::Update(4, 200),
        Op::Insert(7, 17),
        Op::Insert(8, 18),
        Op::Insert(9, 19),
    ];

    // Create a MemStore with custom bucket capacity
    let store = MemStore::new();
    let mut setup_state = EphemeralSaltState::new(&store);
    let mut setup_updates = StateUpdates::default();
    setup_state
        .shi_rehash(TEST_BUCKET, 0, BUCKET_CAPACITY, &mut setup_updates)
        .unwrap();
    store.update_state(setup_updates);

    // Create reference state
    let mut ref_state = EphemeralSaltState::new(&store);
    let mut ref_updates = StateUpdates::default();
    for (k, v) in &initial_data {
        ref_state
            .shi_upsert(TEST_BUCKET, &[*k; 32], &[*v; 32], &mut ref_updates)
            .unwrap();
    }
    for op in &operations {
        match op {
            Op::Delete(k) => {
                ref_state
                    .shi_delete(TEST_BUCKET, &[*k; 32], &mut ref_updates)
                    .unwrap();
            }
            Op::Update(k, v) | Op::Insert(k, v) => {
                ref_state
                    .shi_upsert(TEST_BUCKET, &[*k; 32], &[*v; 32], &mut ref_updates)
                    .unwrap();
            }
        }
    }
    let ref_meta = ref_state.metadata(TEST_BUCKET, false).unwrap();
    let _ = ref_state.canonicalize().unwrap();

    // Verify reference state has all expected final key-value pairs
    let expected_keys: Vec<Vec<u8>> = vec![
        vec![1; 32],
        vec![2; 32],
        vec![4; 32],
        vec![5; 32],
        vec![7; 32],
        vec![8; 32],
        vec![9; 32],
    ];
    let expected_values: Vec<Vec<u8>> = vec![
        vec![100; 32],
        vec![12; 32],
        vec![200; 32],
        vec![15; 32],
        vec![17; 32],
        vec![18; 32],
        vec![19; 32],
    ];
    verify_all_keys_present(
        &mut ref_state,
        TEST_BUCKET,
        0,
        ref_meta.capacity,
        &expected_keys,
        &expected_values,
    );

    // Test 100 random operation orders
    for iteration in 0..100 {
        let mut shuffled = operations.clone();
        shuffled.shuffle(&mut rand::rng());

        let mut test_state = EphemeralSaltState::new(&store);
        let mut test_updates = StateUpdates::default();
        for (k, v) in &initial_data {
            test_state
                .shi_upsert(TEST_BUCKET, &[*k; 32], &[*v; 32], &mut test_updates)
                .unwrap();
        }
        for op in &shuffled {
            match op {
                Op::Delete(k) => {
                    test_state
                        .shi_delete(TEST_BUCKET, &[*k; 32], &mut test_updates)
                        .unwrap();
                }
                Op::Update(k, v) | Op::Insert(k, v) => {
                    test_state
                        .shi_upsert(TEST_BUCKET, &[*k; 32], &[*v; 32], &mut test_updates)
                        .unwrap();
                }
            }
        }
        let _ = test_state.canonicalize().unwrap();

        // Expected final keys: 1(100), 2(12), 4(200), 5(15), 7(17), 8(18), 9(19)
        for (k, _) in [
            (1, 100),
            (2, 12),
            (4, 200),
            (5, 15),
            (7, 17),
            (8, 18),
            (9, 19),
        ] {
            let key = vec![k; 32];
            let ref_find = ref_state
                .shi_find(TEST_BUCKET, 0, ref_meta.capacity, &key)
                .unwrap();
            let test_find = test_state
                .shi_find(TEST_BUCKET, 0, ref_meta.capacity, &key)
                .unwrap();
            assert_eq!(
                ref_find, test_find,
                "Iteration {}: Key {} mismatch",
                iteration, k
            );
        }

        // Verify deleted keys don't exist
        for k in [3, 6] {
            let key = vec![k; 32];
            assert_eq!(
                ref_state
                    .shi_find(TEST_BUCKET, 0, ref_meta.capacity, &key)
                    .unwrap(),
                None
            );
            assert_eq!(
                test_state
                    .shi_find(TEST_BUCKET, 0, ref_meta.capacity, &key)
                    .unwrap(),
                None
            );
        }
    }
}

/// Tests shi_upsert when the bucket usage count is unknown (incomplete witness).
#[test]
fn test_shi_upsert_without_usage_count() {
    use crate::proof::salt_witness::create_witness;

    // Create SaltWitness with incomplete metadata (used: None)
    let key_to_insert = [1u8; 32];
    let hashed = hasher::hash_with_nonce(&key_to_insert, 0);
    let slots = vec![(probe(hashed, 0, 4), None)];

    let witness = create_witness(
        TEST_BUCKET,
        Some(BucketMeta {
            nonce: 0,
            capacity: 4,
            used: None,
        }),
        slots,
    );

    let mut state = EphemeralSaltState::new(&witness);
    let mut updates = StateUpdates::default();

    // This should take the else branch with metadata.used = None
    let result = state.shi_upsert(TEST_BUCKET, &key_to_insert, &[2u8; 32], &mut updates);
    assert!(
        result.is_ok(),
        "Insert should succeed despite unknown usage count"
    );

    // Verify the value is retrievable from state
    let salt_key = SaltKey::from((TEST_BUCKET, probe(hashed, 0, 4)));
    let retrieved = state.value(salt_key).unwrap().unwrap();
    assert_eq!(retrieved.value(), [2u8; 32].as_slice());

    // Verify side effects: delta tracked (insertion happened), no resize
    assert_eq!(state.usage_count_delta.get(&TEST_BUCKET), Some(&1));
    assert_eq!(state.metadata(TEST_BUCKET, false).unwrap().capacity, 4);
}

/// Tests that shi_upsert recovery correctly handles displaced keys when bucket is full.
#[test]
fn test_shi_upsert_recovery_when_bucket_full() {
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let mut updates = StateUpdates::default();
    let keys = [100u8, 101, 102, 103, 104];

    // Insert first 4 keys, then set capacity to 4 to ensure bucket is full
    for &key in &keys[..4] {
        state
            .shi_upsert(TEST_BUCKET, &[key; 32], &[], &mut updates)
            .unwrap();
    }
    state.shi_rehash(TEST_BUCKET, 0, 4, &mut updates).unwrap();

    // Insert 5th key (largest value) - triggers displacement, then bucket-full recovery
    state
        .shi_upsert(TEST_BUCKET, &[keys[4]; 32], &[], &mut updates)
        .unwrap();

    // Verify capacity increased and all keys are retrievable
    let metadata = state.metadata(TEST_BUCKET, false).unwrap();
    assert!(
        metadata.capacity > 4,
        "Bucket should have been expanded during recovery"
    );

    for &key in &keys {
        let (_, found) = state
            .shi_find(TEST_BUCKET, metadata.nonce, metadata.capacity, &[key; 32])
            .unwrap()
            .unwrap_or_else(|| panic!("Key {} missing", key));
        assert_eq!(found.value(), &[] as &[u8]);
    }
}

/// Tests shi_delete when the bucket usage count is unknown (incomplete witness).
#[test]
fn test_shi_delete_without_usage_count() {
    use crate::proof::salt_witness::create_witness;

    // Create a witness with two known slots: an existing key and an empty
    // slot next to it
    let existing_key = [1u8; 32];
    let hashed = hasher::hash_with_nonce(&existing_key, 0);
    let slot = probe(hashed, 0, 4);

    let witness = create_witness(
        TEST_BUCKET,
        Some(BucketMeta {
            nonce: 0,
            capacity: 4,
            used: None,
        }),
        vec![
            (slot, Some(SaltValue::new(&existing_key, &[2u8; 32]))),
            ((slot + 1) % 4, None),
        ],
    );

    let mut state = EphemeralSaltState::new(&witness);
    let mut updates = StateUpdates::default();

    // shi_delete algorithm should complete successfully
    assert!(state
        .shi_delete(TEST_BUCKET, &existing_key, &mut updates)
        .is_ok());

    // Deletion should always create a -1 delta entry
    assert_eq!(state.usage_count_delta.get(&TEST_BUCKET), Some(&-1));
}

/// Comprehensive test for shi_rehash method covering various scenarios.
#[test]
#[cfg(not(feature = "test-bucket-resize"))]
fn test_shi_rehash() {
    // Test cases: (old_nonce, old_capacity, new_nonce, new_capacity, num_entries)
    let test_cases = [
        (0, 8, 0, 8, 0),  // Empty bucket, no change
        (0, 8, 1, 8, 5),  // Nonce change only
        (0, 8, 0, 16, 6), // Capacity expansion
        (0, 16, 0, 8, 5), // Capacity contraction (reduced entries to fit)
        (0, 16, 0, 8, 9), // Capacity contraction (insufficient space)
        (0, 8, 1, 16, 6), // Both nonce and capacity change
        (0, 8, 0, 8, 6),  // Near-full bucket
    ];

    for (old_nonce, old_capacity, new_nonce, new_capacity, num_entries) in test_cases {
        verify_rehash(
            old_nonce,
            old_capacity,
            new_nonce,
            new_capacity,
            num_entries,
        );
    }
}

#[test]
#[should_panic(expected = "Invalid bucket capacity")]
fn test_shi_rehash_rejects_capacity_above_max() {
    // An empty witness fails the first read, so a check that wrongly accepted
    // this capacity returns an error here instead of walking 2^41 slots.
    let reader = crate::proof::salt_witness::create_witness(TEST_BUCKET, None, vec![]);
    let mut state = EphemeralSaltState::new(&reader);
    let mut updates = StateUpdates::default();
    // One doubling past the largest addressable capacity.
    let _ = state.shi_rehash(
        TEST_BUCKET,
        0,
        MAX_BUCKET_SIZE * BUCKET_RESIZE_MULTIPLIER,
        &mut updates,
    );
}

/// A zero capacity would be written into the bucket's metadata, and every later
/// read of that metadata would then fail to decode.
#[test]
#[should_panic(expected = "Invalid bucket capacity")]
fn test_shi_rehash_rejects_zero_capacity() {
    let reader = EmptySalt;
    let mut state = EphemeralSaltState::new(&reader);
    let mut updates = StateUpdates::default();
    let _ = state.shi_rehash(TEST_BUCKET, 0, 0, &mut updates);
}

/// The capacity check admits exactly `MAX_BUCKET_SIZE`, the capacity one doubling
/// above 2^39 that the old `BUCKET_SLOT_ID_MASK` bound rejected.
///
/// A rehash to 2^40 cannot be run to completion in a test, because it walks every
/// slot. So the store is an empty witness, which fails the first read: reaching
/// that read means the check passed, while a bound one slot too low would panic
/// before it.
#[test]
fn test_shi_rehash_accepts_max_capacity() {
    let reader = crate::proof::salt_witness::create_witness(TEST_BUCKET, None, vec![]);
    let mut state = EphemeralSaltState::new(&reader);
    let mut updates = StateUpdates::default();

    let result = state.shi_rehash(TEST_BUCKET, 0, MAX_BUCKET_SIZE, &mut updates);

    assert!(matches!(result, Err(SaltError::NotInWitness { .. })));
    assert!(updates.data.is_empty());
}

#[test]
fn test_shi_rehash_too_small_capacity_has_no_side_effects() {
    let reader = EmptySalt;
    let mut state = EphemeralSaltState::new(&reader);
    let mut setup_updates = StateUpdates::default();

    state
        .shi_rehash(TEST_BUCKET, 0, 4, &mut setup_updates)
        .unwrap();
    for i in 0..3 {
        let key = vec![i as u8; 32];
        let value = vec![i as u8 + 10; 32];
        state
            .shi_upsert(TEST_BUCKET, &key, &value, &mut setup_updates)
            .unwrap();
    }

    let metadata_before = state.metadata(TEST_BUCKET, false).unwrap();
    let cache_before = state.cache.clone();
    let usage_delta_before = state.usage_count_delta.clone();
    let rehashed_before = state.rehashed_buckets.clone();

    let mut rehash_updates = StateUpdates::default();
    state
        .shi_rehash(TEST_BUCKET, 99, 2, &mut rehash_updates)
        .unwrap();

    assert!(rehash_updates.data.is_empty());
    assert_eq!(state.metadata(TEST_BUCKET, false).unwrap(), metadata_before);
    assert_eq!(state.cache, cache_before);
    assert_eq!(state.usage_count_delta, usage_delta_before);
    assert_eq!(state.rehashed_buckets, rehashed_before);
}

/// Comprehensive test for shi_find method with high bucket occupancy.
///
/// This test exercises all code paths in shi_find by using a high number of keys
/// in a single bucket, which naturally creates various collision scenarios and
/// probe sequences. The test verifies finding existing keys, handling deleted
/// keys, and different termination conditions.
#[test]
fn test_shi_find() {
    use hashbrown::HashSet;
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let mut updates = StateUpdates::default();
    state
        .shi_rehash(TEST_BUCKET, 0, MIN_BUCKET_SIZE as u64, &mut updates)
        .unwrap();

    // Insert 203 keys (79% of 256) to avoid triggering resize
    let num_keys = (MIN_BUCKET_SIZE as u64 * get_bucket_resize_threshold() / 100 - 1) as usize;
    let test_data: Vec<(Vec<u8>, Vec<u8>)> = (1..=num_keys)
        .map(|i| (vec![i as u8; 32], vec![(i + 99) as u8; 32]))
        .collect();

    // Insert all keys
    for (k, v) in &test_data {
        state.shi_upsert(TEST_BUCKET, k, v, &mut updates).unwrap();
    }

    // Verify all keys can be found
    for (i, (k, v)) in test_data.iter().enumerate() {
        let (_, found) = state
            .shi_find(TEST_BUCKET, 0, MIN_BUCKET_SIZE as u64, k)
            .unwrap()
            .unwrap_or_else(|| panic!("Key {} missing", i));
        assert_eq!(found.key(), k);
        assert_eq!(found.value(), v);
    }

    // Delete every 10th key
    let deleted: HashSet<usize> = (0..num_keys).step_by(10).collect();
    for &i in &deleted {
        state
            .shi_delete(TEST_BUCKET, &test_data[i].0, &mut updates)
            .unwrap();
        assert_eq!(
            state
                .shi_find(TEST_BUCKET, 0, MIN_BUCKET_SIZE as u64, &test_data[i].0)
                .unwrap(),
            None
        );
    }

    // Verify remaining keys still found
    for (i, (k, v)) in test_data.iter().enumerate() {
        if !deleted.contains(&i) {
            let (_, found) = state
                .shi_find(TEST_BUCKET, 0, MIN_BUCKET_SIZE as u64, k)
                .unwrap()
                .unwrap_or_else(|| panic!("Key {} missing after deletion", i));
            assert_eq!(found.key(), k);
            assert_eq!(found.value(), v);
        }
    }

    // Test non-existent keys
    for key in [vec![0u8; 32], vec![255u8; 32], vec![50; 4]] {
        assert_eq!(
            state
                .shi_find(TEST_BUCKET, 0, MIN_BUCKET_SIZE as u64, &key)
                .unwrap(),
            None
        );
    }
}

/// Tests that `shi_next` correctly identifies displaced entries that should
/// move closer to their ideal position.
///
/// **Behavior under test**: The core SHI hashing invariant where entries
/// with higher displacement (rank) from their ideal position get priority
/// for movement during deletion operations.
///
/// **Setup**: Entry at slot 2 that ideally belongs at slot 0 (displacement = 2)
/// **Action**: Delete slot 1 (between ideal and current position)
/// **Expected**: Returns the displaced entry because rank(current=2) > rank(del_slot=1)
/// from ideal position 0
///
/// **Invariant verified**:
/// `rank(hashed_key, current_slot, capacity) > rank(hashed_key, del_slot, capacity)`
/// implies the entry should be moved to del_slot for better positioning.
#[test]
fn test_shi_next_finds_displaced_entry() {
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let capacity = 4;
    let nonce = 0;

    // Create a key that ideally belongs at slot 0
    let key_a = create_key_for_slot(0, nonce, capacity);
    let value_a = vec![0xFF; 32];

    // Place it at slot 2 (displaced by 2 positions)
    setup_bucket_layout(
        &mut state,
        TEST_BUCKET,
        vec![(2, Some(SaltValue::new(&key_a, &value_a)))],
    );

    // Test deletion at slot 1
    let result = state.shi_next(TEST_BUCKET, 1, nonce, capacity).unwrap();

    // Should find the displaced entry at slot 2
    assert!(result.is_some());
    let (found_slot, found_value) = result.unwrap();
    assert_eq!(found_slot, 2);
    assert_eq!(found_value.key(), &key_a);

    // Verify rank calculation: rank(hashed_key, 2, 4) > rank(hashed_key, 1, 4)
    let hashed_key = hasher::hash_with_nonce(&key_a, nonce);
    assert!(rank(hashed_key, 2, capacity) > rank(hashed_key, 1, capacity));
}

/// Tests that `shi_next` properly terminates when encountering an empty slot
/// during linear probing.
///
/// **Behavior under test**: Stop searching when an empty slot is found, since
/// no qualified entries can exist beyond the first empty slot in a properly
/// maintained SHI table.
///
/// **Setup**: Entry at slot 0, empty slot at 1, entry at slot 3
/// **Action**: Delete slot 0 (probe sequence: 1, 2, 3...)
/// **Expected**: Returns None because probe stops at empty slot 1, never reaching slot 3
#[test]
fn test_shi_next_stops_at_empty_slot() {
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let capacity = 4;
    let nonce = 0;

    // Create keys for specific slots
    let key_a = create_key_for_slot(0, nonce, capacity);
    let key_b = create_key_for_slot(2, nonce, capacity);

    // Setup: entry at slot 0, empty at slot 1, entry at slot 3 that ideally belongs at slot 2
    setup_bucket_layout(
        &mut state,
        TEST_BUCKET,
        vec![
            (0, Some(SaltValue::new(&key_a, &[0x01; 32]))),
            (1, None), // empty slot
            (3, Some(SaltValue::new(&key_b, &[0x02; 32]))),
        ],
    );

    // Delete slot 0, which should probe slot 1 first
    let result = state.shi_next(TEST_BUCKET, 0, nonce, capacity).unwrap();

    // Should return None because probe stops at empty slot 1
    assert_eq!(result, None);
}

/// Tests that `shi_next` correctly handles probe sequence wraparound at bucket boundaries.
///
/// **Behavior under test**: Circular probing behavior where the linear probe sequence wraps
/// from the end of the bucket (slot capacity-1) back to the beginning (slot 0).
///
/// **Setup**: Entry at slot 0 that ideally belongs at slot 3 (wrapped during original insertion)
/// **Action**: Delete slot 3 (the entry's ideal position)
/// **Expected**: Finds entry at slot 0 because it would prefer to be at the deleted slot 3
///
/// **Invariant verified**: Wraparound probing maintains consistent rank calculations across
/// bucket boundaries, ensuring `rank(hashed_key, 0, capacity) > rank(hashed_key, 3, capacity)`
/// when the ideal position is slot 3.
#[test]
fn test_shi_next_wraparound_at_boundary() {
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let capacity = 4;
    let nonce = 0;

    // Create a key that ideally belongs at slot 3
    let key_a = create_key_for_slot(3, nonce, capacity);
    let value_a = vec![0xFF; 32];

    // Place it at slot 0 (it wrapped around when originally inserted)
    setup_bucket_layout(
        &mut state,
        TEST_BUCKET,
        vec![(0, Some(SaltValue::new(&key_a, &value_a)))],
    );

    // Delete slot 3 (its ideal position)
    let result = state.shi_next(TEST_BUCKET, 3, nonce, capacity).unwrap();

    // Should find the entry at slot 0 since it wants to be at slot 3
    assert!(result.is_some());
    let (found_slot, found_value) = result.unwrap();
    assert_eq!(found_slot, 0);
    assert_eq!(found_value.key(), &key_a);

    // Verify: rank from slot 0 to ideal 3 > rank from slot 3 to ideal 3
    let hashed_key = hasher::hash_with_nonce(&key_a, nonce);
    assert!(rank(hashed_key, 0, capacity) > rank(hashed_key, 3, capacity));
}

/// Tests that `shi_next` correctly skips over entries that wouldn't benefit
/// from movement.
///
/// **Behavior under test**: `shi_next` examines multiple entries during linear
/// probing but only returns those that would improve their positioning by moving
/// to the deletion slot.
///
/// **Setup**:
/// - Slot 2: Entry with ideal position 2 (already optimal, rank=0)
/// - Slot 3: Entry with ideal position 0 (displaced by 3, rank=3)
///   **Action**: Delete slot 1 (probe sequence: 2 → 3 → 0...)
///   **Expected**: Skips slot 2 (no rank improvement: 0 vs 3) and returns slot 3 (rank improves: 3 → 1)
#[test]
fn test_shi_next_skips_non_suitable_entries() {
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let capacity = 4;
    let nonce = 0;

    // Create keys with specific ideal positions
    let key_optimal = create_key_for_slot(2, nonce, capacity); // wants slot 2 (optimal)
    let key_displaced = create_key_for_slot(0, nonce, capacity); // wants slot 0 (displaced)

    // Setup bucket:
    // - Slot 2: Entry at its ideal position (rank=0, won't benefit from move to slot 1)
    // - Slot 3: Entry displaced from ideal slot 0 (rank=3, will benefit from move to slot 1)
    setup_bucket_layout(
        &mut state,
        TEST_BUCKET,
        vec![
            (2, Some(SaltValue::new(&key_optimal, &[0x02; 32]))),
            (3, Some(SaltValue::new(&key_displaced, &[0x03; 32]))),
        ],
    );

    // Delete slot 1 (probe sequence: 2 → 3 → 0...)
    let result = state.shi_next(TEST_BUCKET, 1, nonce, capacity).unwrap();

    // Should skip slot 2 (already optimal) and return slot 3 (benefits from move)
    assert!(result.is_some());
    let (found_slot, found_value) = result.unwrap();
    assert_eq!(found_slot, 3);
    assert_eq!(found_value.key(), &key_displaced);

    // Verify rank calculations:
    // - Slot 2 entry: rank(2->2)=0, rank(1->2)=3, no benefit (0 <= 3)
    // - Slot 3 entry: rank(3->0)=3, rank(1->0)=1, benefits (3 > 1)
    let optimal_hashed = hasher::hash_with_nonce(&key_optimal, nonce);
    let displaced_hashed = hasher::hash_with_nonce(&key_displaced, nonce);

    assert!(rank(optimal_hashed, 2, capacity) <= rank(optimal_hashed, 1, capacity));
    assert!(rank(displaced_hashed, 3, capacity) > rank(displaced_hashed, 1, capacity));
}

/// Tests that `shi_next` exhaustively scans all remaining slots when no suitable
/// candidate is found.
///
/// **Behavior under test**: Complete traversal behavior ensuring the algorithm
/// doesn't miss potential candidates and correctly terminates with None after
/// checking all possible positions.
///
/// **Setup**: Full bucket where every entry is at its exact ideal position (perfect hash distribution)
/// **Action**: Delete any slot (testing with slot 1)
/// **Expected**: Returns None after scanning all remaining slots (0, 2, 3)
///
/// **Invariant verified**: When `rank(hashed_key, current_slot, capacity) <=
/// rank(hashed_key, del_slot, capacity)` for all entries, no movement should occur.
#[test]
fn test_shi_next_scans_all_slots() {
    let mut state = EphemeralSaltState::new(&EmptySalt);
    let capacity = 4;
    let nonce = 0;

    // Fill bucket with entries at their ideal positions
    let keys: Vec<_> = (0..capacity as SlotId)
        .map(|slot| create_key_for_slot(slot, nonce, capacity))
        .collect();

    let layout: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(slot, key)| (slot as SlotId, Some(SaltValue::new(key, &[slot as u8; 32]))))
        .collect();

    setup_bucket_layout(&mut state, TEST_BUCKET, layout);

    // Delete any slot (let's use slot 1)
    let result = state.shi_next(TEST_BUCKET, 1, nonce, capacity).unwrap();

    // Should return None after checking all remaining slots
    // because all entries are at their ideal positions
    assert_eq!(result, None);
}

/// Tests the `update_value` method for correct state tracking and cache updates.
///
/// Verifies that `update_value` properly handles all value transition scenarios:
/// - Insert (None → Some): Records new entry in StateUpdates
/// - Update (Some → Some): Tracks value changes with original old_value
/// - Delete (Some → None): Completes insert/delete roundtrip by removing from StateUpdates
/// - No-ops (None → None, Some → Same): Skips recording when values are identical
#[test]
fn test_update_value() {
    let reader = EmptySalt;
    let mut state = EphemeralSaltState::new(&reader);
    let mut updates = StateUpdates::default();
    let key = (TEST_BUCKET, 1).into();
    let val1 = Some(SaltValue::new(&[1; 32], &[2; 32]));
    let val2 = Some(SaltValue::new(&[3; 32], &[4; 32]));

    // None → Some (insert)
    state.update_value(&mut updates, key, None, val1.clone());
    assert_eq!(updates.data.get(&key), Some(&(None, val1.clone())));
    assert_eq!(state.usage_count_delta.get(&TEST_BUCKET), Some(&1));

    // Some → Some different (update)
    state.update_value(&mut updates, key, val1.clone(), val2.clone());
    assert_eq!(updates.data.get(&key), Some(&(None, val2.clone())));
    assert_eq!(state.usage_count_delta.get(&TEST_BUCKET), Some(&1));

    // Some → None (delete)
    state.update_value(&mut updates, key, val2, None);
    assert_eq!(updates.data.get(&key), None); // Full roundtrip
    assert_eq!(state.usage_count_delta.get(&TEST_BUCKET), Some(&0));

    // No-op cases (no updates recorded)
    let prev_len = updates.data.len();
    state.update_value(&mut updates, key, None, None);
    state.update_value(&mut updates, key, val1.clone(), val1);
    assert_eq!(updates.data.len(), prev_len);
    assert_eq!(state.usage_count_delta.get(&TEST_BUCKET), Some(&0));
}

#[test]
fn debug_formats_entries_and_handles_malformed_value_without_panicking() {
    let reader = EmptySalt;
    let mut state = EphemeralSaltState::new(&reader);

    let meta_key = bucket_metadata_key(TEST_BUCKET);
    let data_key = SaltKey::from((TEST_BUCKET, 1));
    let deleted_key = SaltKey::from((TEST_BUCKET, 2));
    let malformed_key = SaltKey::from((TEST_BUCKET, 3));

    state
        .cache
        .insert(meta_key, Some(BucketMeta::default().into()));
    state
        .cache
        .insert(data_key, Some(SaltValue::new(b"k", b"v")));
    state.cache.insert(deleted_key, None);
    // Header claims 200 + 200 bytes (> MAX_SALT_VALUE_BYTES); Debug must not panic.
    let mut malformed = SaltValue::new(b"x", b"y");
    malformed.data[0] = 200;
    malformed.data[1] = 200;
    state.cache.insert(malformed_key, Some(malformed));

    let output = format!("{state:?}");
    assert!(output.contains("[METADATA]"), "{output}");
    assert!(output.contains("Plain Key: \"k\""), "{output}");
    assert!(output.contains("-> DELETED"), "{output}");
    assert!(
        output.contains("[MALFORMED] key_len: 200, value_len: 200"),
        "{output}"
    );
}
