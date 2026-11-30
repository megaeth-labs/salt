use super::*;
use crate::proof::salt_witness::create_witness;
use rand::seq::SliceRandom;

/// Common helper function to test insertion order independence.
///
/// Tests that a hash table produces identical results regardless of key
/// insertion order. Supports testing both with and without bucket resizing.
///
/// # Arguments
/// * `initial_capacity` - Starting bucket capacity
/// * `num_keys` - Number of key-value pairs to insert
/// * `num_iterations` - Number of different insertion orders to test
fn test_insertion_order_independence(
    initial_capacity: u64,
    num_keys: usize,
    num_iterations: usize,
) {
    // Create reference state
    let reader = EmptySalt;
    let mut ref_state = EphemeralSaltState::new(&reader);
    let mut ref_updates = StateUpdates::default();

    // Set up bucket with specified capacity
    ref_state
        .shi_rehash(TEST_BUCKET, 0, initial_capacity, &mut ref_updates)
        .unwrap();

    // Create test key-value pairs
    let keys: Vec<Vec<u8>> = (1..=num_keys).map(|i| vec![i as u8; 32]).collect();
    let vals: Vec<Vec<u8>> = (11..=11 + num_keys - 1)
        .map(|i| vec![i as u8; 32])
        .collect();

    // Insert in original order to create reference state
    for i in 0..keys.len() {
        ref_state
            .shi_upsert(TEST_BUCKET, &keys[i], &vals[i], &mut ref_updates)
            .unwrap();
    }

    // Verify the final capacity matches expectation
    let final_meta = ref_state.metadata(TEST_BUCKET, false).unwrap();
    let final_capacity = compute_resize_capacity(initial_capacity, num_keys as u64);
    assert_eq!(
        final_meta.capacity, final_capacity,
        "Expected capacity {} after inserting {} keys into bucket with initial capacity {}",
        final_capacity, num_keys, initial_capacity
    );

    // Verify all key-value pairs are present in reference state with correct values
    verify_all_keys_present(
        &mut ref_state,
        TEST_BUCKET,
        0,
        final_meta.capacity,
        &keys,
        &vals,
    );

    // Test multiple different random insertion orders
    for iteration in 0..num_iterations {
        let reader = EmptySalt;
        let mut test_state = EphemeralSaltState::new(&reader);
        let mut test_updates = StateUpdates::default();

        // Set up bucket with same initial capacity
        test_state
            .shi_rehash(TEST_BUCKET, 0, initial_capacity, &mut test_updates)
            .unwrap();

        // Create shuffled order of indices
        let mut indices: Vec<usize> = (0..keys.len()).collect();
        indices.shuffle(&mut rand::rng());

        // Insert in shuffled order
        for &i in &indices {
            test_state
                .shi_upsert(TEST_BUCKET, &keys[i], &vals[i], &mut test_updates)
                .unwrap();
        }

        // Verify final metadata matches reference state exactly
        let test_meta = test_state.metadata(TEST_BUCKET, false).unwrap();
        assert_eq!(
            test_meta, final_meta,
            "Iteration {}: Final metadata should match reference state",
            iteration
        );

        // Verify all keys are accessible with correct values and locations
        for (i, key) in keys.iter().enumerate() {
            let ref_find = ref_state
                .shi_find(TEST_BUCKET, 0, final_meta.capacity, key)
                .unwrap();
            let test_find = test_state
                .shi_find(TEST_BUCKET, 0, final_meta.capacity, key)
                .unwrap();
            assert_eq!(
                ref_find, test_find,
                "Iteration {}: Key {} should be found in same location with same value",
                iteration, i
            );
        }
    }
}

/// Helper function to verify shi_rehash behavior for a specific configuration.
#[cfg(not(feature = "test-bucket-resize"))]
fn verify_rehash(
    old_nonce: u32,
    old_capacity: u64,
    new_nonce: u32,
    new_capacity: u64,
    num_entries: usize,
) {
    let reader = EmptySalt;
    let mut state = EphemeralSaltState::new(&reader);
    let mut updates = StateUpdates::default();

    // Initialize bucket with old configuration
    state
        .shi_rehash(TEST_BUCKET, old_nonce, old_capacity, &mut updates)
        .unwrap();

    // Create test data - deterministic for reproducibility
    let keys: Vec<Vec<u8>> = (1..=num_entries).map(|i| vec![i as u8; 32]).collect();
    let vals: Vec<Vec<u8>> = (100..=100 + num_entries - 1)
        .map(|i| vec![i as u8; 32])
        .collect();

    // Insert test entries
    for i in 0..num_entries {
        state
            .shi_upsert(TEST_BUCKET, &keys[i], &vals[i], &mut updates)
            .unwrap();
    }

    // Verify initial state before rehash
    let old_meta = state.metadata(TEST_BUCKET, false).unwrap();
    assert_eq!(old_meta.nonce, old_nonce);
    assert_eq!(old_meta.capacity, old_capacity);

    // Perform rehash
    let mut rehash_updates = StateUpdates::default();
    state
        .shi_rehash(TEST_BUCKET, new_nonce, new_capacity, &mut rehash_updates)
        .unwrap();

    // Verify metadata after rehash
    let new_meta = state.metadata(TEST_BUCKET, false).unwrap();
    if new_capacity < num_entries as u64 {
        assert!(rehash_updates.data.is_empty());
        assert_eq!(old_meta, new_meta, "Metadata should stay unchanged");
    } else {
        assert_eq!(new_meta.nonce, new_nonce, "Nonce should be updated");
        assert_eq!(
            new_meta.capacity, new_capacity,
            "Capacity should be updated"
        );
    }

    // Verify all entries are preserved with correct values
    verify_all_keys_present(
        &mut state,
        TEST_BUCKET,
        new_meta.nonce,
        new_meta.capacity,
        &keys,
        &vals,
    );

    // Verify StateUpdates contains metadata change
    if old_nonce != new_meta.nonce || old_capacity != new_meta.capacity {
        let meta_key = bucket_metadata_key(TEST_BUCKET);
        assert!(
            rehash_updates.data.contains_key(&meta_key),
            "Rehash should update metadata in StateUpdates"
        );
    }
}

/// Helper to create a key that hashes to a specific slot for testing.
/// Uses a simple approach: tries incrementing key values until finding one
/// that hashes to the desired slot.
fn create_key_for_slot(ideal_slot: SlotId, nonce: u32, capacity: u64) -> Vec<u8> {
    for i in 0..1000u32 {
        let key = i.to_le_bytes().to_vec();
        let hashed_key = hasher::hash_with_nonce(&key, nonce);
        if probe(hashed_key, 0, capacity) == ideal_slot {
            return key;
        }
    }
    panic!(
        "Could not find key for slot {} with nonce {} capacity {}",
        ideal_slot, nonce, capacity
    );
}

/// Helper to set up a bucket with specific entry placements for testing.
fn setup_bucket_layout(
    state: &mut EphemeralSaltState<impl StateReader>,
    bucket_id: BucketId,
    layout: Vec<(SlotId, Option<SaltValue>)>,
) {
    for (slot, value) in layout {
        let salt_key = (bucket_id, slot).into();
        state.cache.insert(salt_key, value);
    }
}

/// Tests the fundamental inverse relationship between probe and rank functions.
///
/// Verifies that for any valid probe distance i:
///   rank(probe(key, i, capacity), capacity) == i.
/// Also tests boundary conditions, various capacities, and large hash values.
#[test]
fn probe_and_rank_inverse_relationship() {
    let test_cases = [
        // Basic cases with MIN_BUCKET_SIZE
        (123456u64, MIN_BUCKET_SIZE as u64),
        (0u64, MIN_BUCKET_SIZE as u64),
        (100u64, MIN_BUCKET_SIZE as u64), // Test boundaries
        // Different capacities
        (42u64, 256u64),
        (1234567890u64, 512u64),
        (999u64, 1024u64),
        // Maximum hash value to test overflow safety
        (u64::MAX, 256u64),
        // Non-power-of-2 capacities to test arbitrary capacity support
        (42u64, 12u64),
        (100u64, 15u64),
        (1000u64, 25u64),
        (12345u64, 13u64), // Prime capacity
    ];

    for (hashed_key, capacity) in test_cases {
        for i in 0..capacity {
            let slot_id = probe(hashed_key, i, capacity);

            // Verify slot is always within bounds
            assert!(
                slot_id < capacity,
                "Probe result out of bounds: key={}, i={}, slot={}, capacity={}",
                hashed_key,
                i,
                slot_id,
                capacity
            );

            // Verify inverse relationship
            let rank_result = rank(hashed_key, slot_id, capacity);
            assert_eq!(
                i, rank_result as u64,
                "probe-rank inverse failed: key={}, capacity={}, i={}, slot_id={}, rank={}",
                hashed_key, capacity, i, slot_id, rank_result
            );
        }
    }
}

/// Tests wraparound behavior when probe sequence wraps from end to beginning of bucket.
///
/// Focuses specifically on the wraparound mechanics using modulo arithmetic
/// to ensure correct slot calculation when probe goes beyond capacity.
#[test]
fn probe_and_rank_wraparound() {
    let capacity = 256u64;

    // Test hash key that places initial position near the end
    let hashed_key = capacity - 5; // Should start at position 251 in a 256-slot bucket

    let first_slot = probe(hashed_key, 0, capacity);
    assert_eq!(first_slot, 251, "First slot should be at position 251");

    // Test explicit wraparound behavior
    let test_cases = [
        (0, 251), // i=0 -> slot 251
        (1, 252), // i=1 -> slot 252
        (2, 253), // i=2 -> slot 253
        (3, 254), // i=3 -> slot 254
        (4, 255), // i=4 -> slot 255
        (5, 0),   // i=5 -> wraps to slot 0
        (6, 1),   // i=6 -> wraps to slot 1
        (7, 2),   // i=7 -> wraps to slot 2
    ];

    for (probe_distance, expected_slot) in test_cases {
        let actual_slot = probe(hashed_key, probe_distance, capacity);
        assert_eq!(
            actual_slot, expected_slot,
            "Wraparound failed at i={}: expected slot {}, got {}",
            probe_distance, expected_slot, actual_slot
        );
    }
}

/// Tests the `compute_resize_capacity` function.
#[test]
#[cfg(not(feature = "test-bucket-resize"))]
fn test_compute_resize_capacity() {
    let test_cases = [
        (100, 81, 200),  // Single multiplication
        (100, 80, 100),  // Exactly at threshold
        (100, 320, 400), // Multiple multiplications needed
    ];

    for (capacity, used, expected) in test_cases {
        assert_eq!(compute_resize_capacity(capacity, used), expected);
    }
}

#[test]
#[cfg(not(feature = "test-bucket-resize"))]
fn test_compute_resize_capacity_exact_thresholds() {
    assert_eq!(compute_resize_capacity(256, 204), 256);
    assert_eq!(compute_resize_capacity(256, 205), 512);
    assert_eq!(compute_resize_capacity(256, 410), 1024);
}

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
    const BUCKET_CAPACITY: u64 = 10;

    #[derive(Clone, Debug)]
    enum Op {
        Delete(u8),
        Update(u8, u8),
        Insert(u8, u8),
    }

    fn apply(state: &mut EphemeralSaltState<'_, MemStore>, ops: &[Op], updates: &mut StateUpdates) {
        for op in ops {
            match op {
                Op::Delete(k) => {
                    state.shi_delete(TEST_BUCKET, &[*k; 32], updates).unwrap();
                }
                Op::Update(k, v) | Op::Insert(k, v) => {
                    state
                        .shi_upsert(TEST_BUCKET, &[*k; 32], &[*v; 32], updates)
                        .unwrap();
                }
            }
        }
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
    apply(&mut ref_state, &operations, &mut ref_updates);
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
        apply(&mut test_state, &shuffled, &mut test_updates);
        let _ = test_state.canonicalize().unwrap();

        for key in &expected_keys {
            let ref_find = ref_state
                .shi_find(TEST_BUCKET, 0, ref_meta.capacity, key)
                .unwrap();
            let test_find = test_state
                .shi_find(TEST_BUCKET, 0, ref_meta.capacity, key)
                .unwrap();
            assert_eq!(
                ref_find, test_find,
                "Iteration {}: Key {} mismatch",
                iteration, key[0]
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

/// Load-bearing check for the two `shi_upsert` equivalence suppressions
/// (`> with >=` and `/ with %`), both of which assume a same-capacity +
/// same-nonce `shi_rehash` produces no net observable state change. Pinning
/// that invariant here means a future drift in `shi_rehash` internals turns
/// this test red instead of being silently absorbed by those suppressions.
/// (Troublor, PR #145)
#[test]
fn same_cap_same_nonce_rehash_is_observably_net_empty() {
    let store = MemStore::new();
    let kvs = create_same_bucket_test_data(3);
    let updates = EphemeralSaltState::new(&store)
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    store.update_state(updates);

    let bucket_id = hasher::bucket_id(&kvs[0].0);
    let meta = store.metadata(bucket_id).unwrap();

    // Full observable-state snapshot (state kvs + trie) before the rehash.
    let before = format!("{store:?}");

    let mut state = EphemeralSaltState::new(&store);
    let mut rehash_updates = StateUpdates::default();
    state
        .shi_rehash(bucket_id, meta.nonce, meta.capacity, &mut rehash_updates)
        .unwrap();
    store.update_state(rehash_updates);

    assert_eq!(
        before,
        format!("{store:?}"),
        "same-cap same-nonce shi_rehash must leave observable state unchanged"
    );
}

/// The shi_upsert resize trigger `used > capacity * PCT / 100` must fire only
/// *strictly above* the load factor. At/below it, `compute_resize_capacity`
/// keeps the same capacity, so the committed state is unchanged either way —
/// but a spurious `shi_rehash` still marks the bucket in the public
/// `rehashed_buckets` set. `> -> >=` fires it at exactly the threshold, and
/// `/ -> %` collapses the threshold (to `capacity * PCT % 100`) so it fires
/// far too early. Filling a bucket to exactly the threshold with `update()`
/// (no canonicalize, which would clear the set) must leave it unmarked.
/// (codex, PR #145)
// Depends on the production load-factor threshold (80%); the
// `test-bucket-resize` feature swaps it for a 1% env-driven value, so gate
// it out there, matching the other threshold-sensitive tests. The mutation
// gate runs with `--features parallel`, so this still kills the mutants.
#[cfg(not(feature = "test-bucket-resize"))]
#[test]
fn shi_upsert_does_not_rehash_at_the_load_factor_threshold() {
    use crate::constant::BUCKET_RESIZE_LOAD_FACTOR_PCT;
    let threshold = MIN_BUCKET_SIZE as u64 * BUCKET_RESIZE_LOAD_FACTOR_PCT / 100;
    let kvs = create_same_bucket_test_data(threshold as usize);
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    state.update(kvs.iter().map(|(k, v)| (k, v))).unwrap();

    assert!(
        state.rehashed_buckets.is_empty(),
        "a bucket at exactly the load-factor threshold must not be rehashed"
    );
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
