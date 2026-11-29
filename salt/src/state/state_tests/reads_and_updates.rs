use super::*;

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

/// Comprehensive test for plain_value() method covering all key scenarios.
///
/// Tests: non-existent keys, successful retrieval with hash collisions,
/// and caching behavior with cache_read enabled/disabled.
#[test]
fn test_plain_value() {
    // Test non-existent key returns None
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    assert_eq!(state.plain_value(b"missing").unwrap(), None);

    // Setup test data with collision-prone keys
    let kvs = create_same_bucket_test_data(3);
    let updates = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
    store.update_state(updates);

    // Test successful retrieval (validates collision handling)
    for (key, expected) in &kvs {
        assert_eq!(
            EphemeralSaltState::new(&store).plain_value(key).unwrap(),
            expected.clone()
        );
    }

    // Test cache behavior: without cache_read should not populate cache
    let mut no_cache_state = EphemeralSaltState::new(&store);
    no_cache_state.plain_value(&kvs[0].0).unwrap();
    assert!(no_cache_state.cache.is_empty());

    // Test cache behavior: with cache_read should populate cache
    let mut cache_state = EphemeralSaltState::new(&store).cache_read();
    cache_state.plain_value(&kvs[0].0).unwrap();
    cache_state.plain_value(&kvs[1].0).unwrap();
    assert_eq!(
        cache_state.cache.len(),
        3,
        "Cache should contain exactly 3 entries: bucket metadata + 2 key-value pairs"
    );
    assert!(
        cache_state.usage_count_delta.is_empty(),
        "Usage count delta should remain empty"
    );
}

#[test]
fn test_direct_find_ignores_mismatched_fast_lookup_key() {
    let store = MemStore::new();
    let target_key = b"target-key".to_vec();
    let target_value = b"target-value".to_vec();
    let wrong_key = b"wrong-key".to_vec();
    let wrong_value = b"wrong-value".to_vec();
    let kvs = BTreeMap::from([
        (target_key.clone(), Some(target_value.clone())),
        (wrong_key.clone(), Some(wrong_value)),
    ]);

    let mut seed_state = EphemeralSaltState::new(&store);
    let updates = seed_state.update_fin(&kvs).unwrap();
    let wrong_salt_key = updates
        .data
        .iter()
        .find_map(|(salt_key, (_, new_value))| {
            new_value
                .as_ref()
                .filter(|value| value.key() == wrong_key)
                .map(|_| *salt_key)
        })
        .expect("wrong key must be inserted");
    store.update_state(updates);

    let fast_store = FastLookupStore {
        inner: store,
        fast_key: wrong_salt_key,
    };
    let mut state = EphemeralSaltState::new(&fast_store);

    assert_eq!(state.plain_value(&target_key).unwrap(), Some(target_value));
}

#[test]
fn test_deleted_cache_marker_blocks_store_resurrection() {
    let store = MemStore::new();
    let plain_key = b"delete-me".to_vec();
    let plain_value = b"stored-value".to_vec();
    let kvs = BTreeMap::from([(plain_key.clone(), Some(plain_value))]);

    let mut seed_state = EphemeralSaltState::new(&store);
    let updates = seed_state.update_fin(&kvs).unwrap();
    store.update_state(updates);

    let deletion = BTreeMap::from([(plain_key.clone(), None)]);
    let mut state = EphemeralSaltState::new(&store);
    state.update(deletion.iter()).unwrap();

    assert_eq!(state.plain_value(&plain_key).unwrap(), None);
}

/// The metadata read-cache must preserve non-default metadata: caching a
/// "default" marker for a re-nonced or resized bucket would make every
/// later lookup probe with the wrong nonce or capacity. The two keys are
/// chosen so that the wrong metadata provably probes a different slot.
#[test]
fn test_cached_metadata_keeps_non_default_meta() {
    // Nonce case: set_nonce(7), then read twice through a cache_read
    // state; the second read is served from the metadata cache.
    let store = MemStore::new();
    let plain_key = b"nonce-case-0".to_vec();
    let plain_value = b"nonce-value".to_vec();
    let kvs = BTreeMap::from([(plain_key.clone(), Some(plain_value.clone()))]);
    let mut seed_state = EphemeralSaltState::new(&store);
    let updates = seed_state.update_fin(&kvs).unwrap();
    store.update_state(updates);
    let bucket_id = hasher::bucket_id(&plain_key);
    let mut admin = EphemeralSaltState::new(&store);
    let updates = admin.set_nonce(bucket_id, 7).unwrap();
    store.update_state(updates);

    let mut state = EphemeralSaltState::new(&store).cache_read();
    for _ in 0..2 {
        assert_eq!(
            state.plain_value(&plain_key).unwrap(),
            Some(plain_value.clone())
        );
    }

    // Capacity case: rehash to 512 slots with nonce 0; the key's probe
    // position differs between capacity 512 and the default 256.
    let store = MemStore::new();
    let plain_key = b"capacity-case-0".to_vec();
    let plain_value = b"capacity-value".to_vec();
    let kvs = BTreeMap::from([(plain_key.clone(), Some(plain_value.clone()))]);
    let mut seed_state = EphemeralSaltState::new(&store);
    let updates = seed_state.update_fin(&kvs).unwrap();
    store.update_state(updates);
    let bucket_id = hasher::bucket_id(&plain_key);
    // Guard against the test silently becoming a tautology: the capacity
    // case only discriminates the `is_default -> false` mutant if the key
    // probes a *different* slot at capacity 512 than at the default 256.
    // If a future hash-seed change made the two collide, the second cached
    // read would succeed under either metadata and the mutant would survive
    // here unnoticed. probe(hk, 0, cap) == hk % cap, and the bucket is
    // rehashed with nonce 0. (Troublor, PR #145)
    let probe_key = hasher::hash_with_nonce(&plain_key, 0);
    debug_assert_ne!(
        probe(probe_key, 0, 256),
        probe(probe_key, 0, 512),
        "capacity-case key must probe different slots at 256 vs 512 for this test to discriminate"
    );
    let mut admin = EphemeralSaltState::new(&store);
    let mut rehash_updates = StateUpdates::default();
    admin
        .shi_rehash(bucket_id, 0, 512, &mut rehash_updates)
        .unwrap();
    store.update_state(rehash_updates);

    let mut state = EphemeralSaltState::new(&store).cache_read();
    for _ in 0..2 {
        assert_eq!(
            state.plain_value(&plain_key).unwrap(),
            Some(plain_value.clone())
        );
    }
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

/// A default bucket (nonce 0, MIN_BUCKET_SIZE capacity) persists no metadata
/// slot, so `is_default()` gates its read cache entry to the missing-key
/// marker (None). Because `value()` serves from the same cache, an
/// `is_default -> false` mutation caches a materialized Some and makes a
/// later raw `value(metadata_key)` return a value the store never stored.
/// (codex, PR #145)
// The `test-bucket-resize` feature drops the load factor to 1%, so the few
// inserts here would resize the bucket and it would no longer be default;
// gate it out there (the mutation gate runs with `--features parallel`).
#[cfg(not(feature = "test-bucket-resize"))]
#[test]
fn default_bucket_metadata_caches_as_absent() {
    use crate::types::bucket_metadata_key;
    let kvs = create_same_bucket_test_data(2);
    let store = MemStore::new();
    let updates = EphemeralSaltState::new(&store)
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    store.update_state(updates);

    let bucket_id = hasher::bucket_id(&kvs[0].0);
    assert!(
        store.metadata(bucket_id).unwrap().is_default(),
        "precondition: the bucket must be default"
    );

    // An update in cache_read mode calls self.metadata(), which caches the
    // default bucket's metadata as the None marker (is_default => None).
    let mut state = EphemeralSaltState::new(&store).cache_read();
    let more = create_same_bucket_test_data(3);
    state.update(more.iter().map(|(k, v)| (k, v))).unwrap();

    // The store persists no metadata slot for a default bucket, so a raw
    // read must stay None — not the Some(default) cached under
    // is_default -> false.
    assert_eq!(state.value(bucket_metadata_key(bucket_id)).unwrap(), None);
}

#[test]
fn test_plain_state_provider_plain_value() {
    let store = MemStore::new();
    let kvs = create_same_bucket_test_data(2);
    let updates = EphemeralSaltState::new(&store)
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    store.update_state(updates);

    let provider = PlainStateProvider::new(&store);
    let (key, value) = &kvs[0];
    let bucket_id = hasher::bucket_id(key);

    // Test successful retrieval
    assert_eq!(provider.plain_value(key, None).unwrap(), value.clone());

    // Test with correct hint
    assert_eq!(
        provider.plain_value(key, Some(bucket_id)).unwrap(),
        value.clone()
    );

    // Test with wrong hint
    assert_eq!(
        provider.plain_value(key, Some(bucket_id + 1)).unwrap(),
        None
    );

    // Test non-existent key
    assert_eq!(provider.plain_value(b"missing", None).unwrap(), None);
}

#[test]
fn test_plain_state_provider_plain_value_and_slot() {
    let store = MemStore::new();
    let kvs = create_same_bucket_test_data(1);
    let updates = EphemeralSaltState::new(&store)
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    store.update_state(updates);

    let provider = PlainStateProvider::new(&store);
    let (key, value) = &kvs[0];
    let bucket_id = hasher::bucket_id(key);

    // Successful lookup returns the slot and a SaltValue whose value() matches.
    let (slot, salt_val) = provider.plain_value_and_slot(key, None).unwrap().unwrap();
    assert_eq!(salt_val.value(), value.as_deref().unwrap());

    // Returned slot must be the slot the entry was actually stored at.
    let stored = store.value((bucket_id, slot).into()).unwrap().unwrap();
    assert_eq!(stored, salt_val);

    // Wrong hint short-circuits to None without touching the right bucket.
    assert_eq!(
        provider
            .plain_value_and_slot(key, Some(bucket_id + 1))
            .unwrap(),
        None
    );

    // Non-existent key returns None.
    assert_eq!(
        provider.plain_value_and_slot(b"missing", None).unwrap(),
        None
    );
}

/// Tests cache hit and miss behavior in the value() method.
///
/// Validates that the caching logic correctly handles:
/// - Cache misses that fetch from store
/// - Cache hits from previous writes
/// - Cache population behavior based on cache_read setting
#[test]
fn test_salt_value() {
    let store = MemStore::new();
    let test_key = SaltKey(42);
    let test_value = SaltValue::new(&[1u8; 32], &[2u8; 32]);

    // Populate store with test data
    store.update_state(StateUpdates {
        data: [(test_key, (None, Some(test_value.clone())))].into(),
    });

    // Test cache miss without cache_read - should fetch from store but not cache
    let mut state = EphemeralSaltState::new(&store);
    let value = state.value(test_key).unwrap();
    assert_eq!(value.as_ref(), Some(&test_value));
    assert!(
        state.cache.is_empty(),
        "Should not cache reads without cache_read"
    );

    // Test cache miss with cache_read - should fetch and cache
    let mut cached_state = EphemeralSaltState::new(&store).cache_read();
    let value = cached_state.value(test_key).unwrap();
    assert_eq!(value.as_ref(), Some(&test_value));
    assert!(
        cached_state.cache.contains_key(&test_key),
        "Should cache reads with cache_read"
    );

    // Test write operations always populate cache
    let write_key = SaltKey(43);
    state.cache.insert(write_key, Some(test_value.clone()));
    let write_value = state.value(write_key).unwrap();
    assert_eq!(write_value.as_ref(), Some(&test_value));
    assert!(
        state.cache.contains_key(&write_key),
        "Writes should always be cached"
    );

    // Test cache hit - access of the write_key should use cached value
    assert_eq!(state.value(write_key).unwrap().as_ref(), Some(&test_value));
}

/// Comprehensive test for the update() method covering all operation types.
///
/// This test validates the update() method through a sequence of realistic operations:
/// 1. Empty batch handling
/// 2. Batch insertion of new keys
/// 3. Mixed operations (update, delete, insert in single batch)
/// 4. Batch deletion
/// 5. Duplicate key handling (last value wins)
///
/// Uses a reference BTreeMap to track expected state and verify consistency after each phase.
#[test]
fn test_update_operations() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);

    // Reference map to track expected state
    let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    // Helper to verify state matches expected
    let verify_state = |expected: &BTreeMap<Vec<u8>, Vec<u8>>| {
        let mut verify = EphemeralSaltState::new(&store);

        // Check all expected keys exist with correct values
        for (key, value) in expected {
            assert_eq!(
                verify.plain_value(key).unwrap(),
                Some(value.clone()),
                "Key {:?} should have value {:?}",
                std::str::from_utf8(key).unwrap_or("(non-UTF8)"),
                std::str::from_utf8(value).unwrap_or("(non-UTF8)")
            );
        }

        // Count elements in the target bucket to verify total count
        if !expected.is_empty() {
            // Get bucket ID from first key (all keys should hash to same bucket)
            let first_key = expected.keys().next().unwrap();
            let target_bucket = hasher::bucket_id(first_key);

            // Count actual elements in this bucket
            let mut actual_count = 0;
            if let Ok(meta) = verify.metadata(target_bucket, false) {
                for slot in 0..meta.capacity {
                    let salt_key = SaltKey::from((target_bucket, slot));
                    if verify.value(salt_key).unwrap().is_some() {
                        actual_count += 1;
                    }
                }
            }

            assert_eq!(
                actual_count,
                expected.len(),
                "Bucket {} should contain exactly {} elements, found {}",
                target_bucket,
                expected.len(),
                actual_count
            );
        }
    };

    // Get test data - all keys hash to same bucket
    let test_data = create_same_bucket_test_data(15);

    // Helper to apply updates and store them
    let apply_updates = |state: &mut EphemeralSaltState<_>,
                         batch: BTreeMap<Vec<u8>, Option<Vec<u8>>>| {
        let updates = state.update_fin(&batch).unwrap();
        store.update_state(updates);
    };

    // Phase 1: Empty batch handling
    assert!(state.update_fin(&BTreeMap::new()).unwrap().data.is_empty());
    verify_state(&expected);

    // Phase 2: Batch insertion of new keys
    let insert_batch: BTreeMap<_, _> = test_data[0..10]
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in &insert_batch {
        expected.insert(k.clone(), v.as_ref().unwrap().clone());
    }
    apply_updates(&mut state, insert_batch);
    verify_state(&expected);

    // Phase 3: Mixed operations (update, delete, insert)
    let mixed_batch: BTreeMap<_, _> = [
        (test_data[0].0.clone(), Some(b"updated_value".to_vec())), // Update
        (test_data[1].0.clone(), None),                            // Delete
        (test_data[10].0.clone(), test_data[10].1.clone()),        // Insert new
    ]
    .into_iter()
    .collect();

    expected.insert(test_data[0].0.clone(), b"updated_value".to_vec());
    expected.remove(&test_data[1].0);
    expected.insert(
        test_data[10].0.clone(),
        test_data[10].1.as_ref().unwrap().clone(),
    );

    apply_updates(&mut state, mixed_batch);
    verify_state(&expected);

    // Phase 4: Batch deletion
    let delete_batch: BTreeMap<_, _> = test_data[2..6]
        .iter()
        .map(|(k, _)| (k.clone(), None))
        .collect();
    for k in delete_batch.keys() {
        expected.remove(k);
    }
    apply_updates(&mut state, delete_batch);
    verify_state(&expected);

    // Phase 5: Duplicate key handling (last value wins)
    let mut dup_batch = BTreeMap::new();
    dup_batch.insert(test_data[11].0.clone(), Some(b"first_value".to_vec()));
    dup_batch.insert(test_data[11].0.clone(), Some(b"second_value".to_vec())); // BTreeMap keeps last
    expected.insert(test_data[11].0.clone(), b"second_value".to_vec());

    apply_updates(&mut state, dup_batch);
    verify_state(&expected);
}

/// Verifies that canonicalize() works properly when no shrinking is needed.
#[test]
fn test_canonicalize_no_shrink() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let n = 210;
    let keys: Vec<Vec<u8>> = (1..=n).map(|i| vec![i as u8; 32]).collect();
    let vals: Vec<Vec<u8>> = (1..=n).map(|i| vec![(i + 99) as u8; 32]).collect();

    let mut updates = StateUpdates::default();

    // Phase 1: Insert `n` keys to force bucket expansion beyond MIN_BUCKET_SIZE
    for i in 0..keys.len() {
        state
            .shi_upsert(TEST_BUCKET, &keys[i], &vals[i], &mut updates)
            .unwrap();
    }
    let expanded_capacity = state.metadata(TEST_BUCKET, false).unwrap().capacity;
    assert!(expanded_capacity > MIN_BUCKET_SIZE as u64);

    // Phase 2: Canonicalize maintains expanded capacity since keys are present
    updates.merge(state.canonicalize().unwrap());
    let metadata = state.metadata(TEST_BUCKET, false).unwrap();
    assert_eq!(
        metadata.capacity, expanded_capacity,
        "Canonicalize should maintain expanded capacity when keys are present"
    );

    // Verify all keys remain accessible
    for i in 0..keys.len() {
        let found = state
            .shi_find(TEST_BUCKET, metadata.nonce, metadata.capacity, &keys[i])
            .unwrap();
        let (_, salt_value) = found.unwrap();
        assert_eq!(salt_value.value(), &vals[i]);
    }

    assert!(state.rehashed_buckets.is_empty());
    assert_eq!(state.usage_count(TEST_BUCKET).unwrap(), keys.len() as u64);
}

/// Verifies that canonicalize() reverts premature bucket expansions
/// that occur during incremental updates.
#[test]
fn test_canonicalize_shrink_capacity() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let n = 210;
    let keys: Vec<Vec<u8>> = (1..=n).map(|i| vec![i as u8; 32]).collect();
    let vals: Vec<Vec<u8>> = (1..=n).map(|i| vec![(i + 99) as u8; 32]).collect();

    let mut updates = StateUpdates::default();

    // Phase 1: Insert `n` keys to force bucket expansion beyond MIN_BUCKET_SIZE
    for i in 0..keys.len() {
        state
            .shi_upsert(TEST_BUCKET, &keys[i], &vals[i], &mut updates)
            .unwrap();
    }
    let expanded_capacity = state.metadata(TEST_BUCKET, false).unwrap().capacity;
    assert!(expanded_capacity > MIN_BUCKET_SIZE as u64);

    // Phase 2: Delete all keys (but capacity remains expanded unfortunately)
    for key in &keys {
        state.shi_delete(TEST_BUCKET, key, &mut updates).unwrap();
    }
    assert_eq!(
        state.metadata(TEST_BUCKET, false).unwrap().capacity,
        expanded_capacity
    );
    assert!(updates.len() == 1, "Bucket remained expanded");

    // Phase 3: Canonicalize reverts the premature expansion
    // - Pending updates from insert/delete cancel out (merge to empty)
    // - Bucket capacity resets to MIN_BUCKET_SIZE
    // - Rehashed buckets cleared
    updates.merge(state.canonicalize().unwrap());
    assert!(updates.is_empty());
    assert_eq!(
        state.metadata(TEST_BUCKET, false).unwrap().capacity,
        MIN_BUCKET_SIZE as u64
    );
    assert!(state.rehashed_buckets.is_empty());
    assert_eq!(state.usage_count(TEST_BUCKET).unwrap(), 0);
}

/// Verifies that canonicalize() correctly maintains the bucket state
/// after multiple rounds of random key-value updates.
#[test]
fn test_canonicalize_random_kvs() {
    use rand::rngs::StdRng;
    use rand::seq::IndexedRandom;
    use rand::SeedableRng;

    const N: usize = 100; // Total number of keys
    const M: usize = 10; // Number of rounds
    const K: usize = 20; // Keys to update per round

    let mut rng = StdRng::seed_from_u64(42);

    // Pre-generate all keys with human-readable format
    let all_keys: Vec<Vec<u8>> = (0..N)
        .map(|i| format!("key_{:04}", i).into_bytes())
        .collect();

    // Track expected plain key -> plain value mappings
    let mut expected: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();

    let store = MemStore::new();
    for round in 0..M {
        let mut state = EphemeralSaltState::new(&store);

        // Randomly select k keys and generate values for this round
        let batch: BTreeMap<_, _> = (0..N)
            .collect::<Vec<_>>()
            .choose_multiple(&mut rng, K)
            .map(|&idx| {
                let key = all_keys[idx].clone();
                let value = format!("value_r{:02}_k{:04}", round, idx).into_bytes();
                expected.insert(key.clone(), value.clone());
                (key, Some(value))
            })
            .collect();

        // Apply updates and canonicalize
        let updates = state.update_fin(&batch).unwrap();
        store.update_state(updates);

        // Verify all expected keys are present with correct values
        let mut verify_state = EphemeralSaltState::new(&store);
        for (key, expected_value) in &expected {
            let actual_value = verify_state.plain_value(key).unwrap();
            assert_eq!(
                actual_value,
                Some(expected_value.clone()),
                "Round {}: Key '{}' should have value '{}', got {:?}",
                round,
                String::from_utf8_lossy(key),
                String::from_utf8_lossy(expected_value),
                actual_value.as_ref().map(|v| String::from_utf8_lossy(v))
            );
        }

        // Verify sum of bucket usage counts equals total number of keys
        assert_eq!(
            expected
                .keys()
                .map(|k| hasher::bucket_id(k))
                .collect::<HashSet<_>>()
                .into_iter()
                .map(|id| verify_state.usage_count(id).unwrap())
                .sum::<u64>(),
            expected.len() as u64,
            "Round {}: sum of bucket usage counts should equal key count",
            round
        );
    }
}

/// Tests that canonicalize() correctly maintains bucket usage counts.
///
/// Verifies that after canonicalization, the bucket usage count accurately
/// reflects the number of keys stored in the bucket, even when the bucket
/// has been marked as rehashed and has undergone replay of all entries.
#[test]
fn test_canonicalize_bucket_usage_count() {
    let store = MemStore::new();

    // Set up store with one kv in TEST_BUCKET
    let mut state = EphemeralSaltState::new(&store);
    let key1 = b"key1";
    let val1 = b"value1";
    let mut updates = StateUpdates::default();
    state
        .shi_upsert(TEST_BUCKET, key1, val1, &mut updates)
        .unwrap();
    store.update_state(updates);

    //Insert one more kv and manually add to rehashed_buckets
    let mut state = EphemeralSaltState::new(&store);
    let key2 = b"key2";
    let val2 = b"value2";
    let mut updates = StateUpdates::default();
    state
        .shi_upsert(TEST_BUCKET, key2, val2, &mut updates)
        .unwrap();
    state.rehashed_buckets.insert(TEST_BUCKET);

    // Canonicalize and verify usage count equals 2
    updates.merge(state.canonicalize().unwrap());
    assert_eq!(
        state.usage_count(TEST_BUCKET).unwrap(),
        2,
        "Bucket usage count should reflect actual number of keys after canonicalize"
    );
}

/// Tests that set_nonce preserves all key-value pairs while changing bucket layout.
///
/// Verifies that changing nonce values causes slot reassignments but maintains
/// data integrity, and that returning to the original nonce restores the exact
/// original layout.
#[test]
fn test_set_nonce() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let kvs = create_same_bucket_test_data(5);
    let bucket_id = hasher::bucket_id(&kvs[0].0);
    let updates = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
    store.update_state(updates);

    // Take a snapshot of the original bucket layout
    let original_meta = state.metadata(bucket_id, true).unwrap();
    let original_layout = (0..original_meta.capacity)
        .map(|slot| {
            let salt_key = SaltKey::from((bucket_id, slot));
            (slot, state.value(salt_key).unwrap())
        })
        .collect::<BTreeMap<_, _>>();

    // Test multiple nonce values including returning to the original
    let test_nonces = [5, 10, 0]; // Last value should be original nonce
    for &test_nonce in &test_nonces {
        // Set nonce to the test value
        let nonce_updates = state.set_nonce(bucket_id, test_nonce).unwrap();
        store.update_state(nonce_updates.clone());

        // Verify metadata was updated with new nonce
        let meta_key = bucket_metadata_key(bucket_id);
        assert!(nonce_updates.data.contains_key(&meta_key));
        let updated_meta = state.metadata(bucket_id, true).unwrap();
        assert_eq!(updated_meta.nonce, test_nonce);
        assert_eq!(updated_meta.capacity, original_meta.capacity);
        assert_eq!(updated_meta.used, original_meta.used);

        // Verify all key-value pairs are still accessible
        for (key, expected_value) in &kvs {
            let found_value = state.plain_value(key).unwrap();
            assert_eq!(found_value, *expected_value);
        }

        // Take a snapshot of the current bucket layout
        let current_layout = (0..updated_meta.capacity)
            .map(|slot| {
                let salt_key = SaltKey::from((bucket_id, slot));
                (slot, state.value(salt_key).unwrap())
            })
            .collect::<BTreeMap<_, _>>();

        // Verify that the number of key-value pairs hasn't changed
        assert_eq!(
            kvs.len(),
            current_layout.values().filter(|v| v.is_some()).count()
        );

        if test_nonce == original_meta.nonce {
            // When we return to the original nonce, layout should match exactly
            assert_eq!(
                original_layout, current_layout,
                "Bucket layout should be restored when nonce is set back to original"
            );
        }
    }
}

/// Tests the usage_count() method covering all delta scenarios.
#[test]
fn test_usage_count() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);

    // Test 1: Empty bucket (base=0, delta=0) → 0
    assert_eq!(state.usage_count(TEST_BUCKET).unwrap(), 0);

    // Test 2: Add base data (base=1, delta=0) → 1
    let test_key = SaltKey::from((TEST_BUCKET, 0u64));
    store.update_state(StateUpdates {
        data: [(
            test_key,
            (None, Some(SaltValue::new(&[1u8; 32], &[2u8; 32]))),
        )]
        .into(),
    });
    assert_eq!(state.usage_count(TEST_BUCKET).unwrap(), 1);

    // Test 3: Positive delta (base=1, delta=+5) → 6
    state.usage_count_delta.insert(TEST_BUCKET, 5);
    assert_eq!(state.usage_count(TEST_BUCKET).unwrap(), 6);

    // Test 4: Negative delta within bounds (base=1, delta=-1) → 0
    state.usage_count_delta.insert(TEST_BUCKET, -1);
    assert_eq!(state.usage_count(TEST_BUCKET).unwrap(), 0);
}

/// Tests that usage_count() panics when the result would be negative.
#[test]
#[should_panic(expected = "Bucket usage count became negative")]
fn test_usage_count_negative_panic() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);

    state.usage_count_delta.insert(TEST_BUCKET, -1); // base=0, delta=-1 → panic
    let _ = state.usage_count(TEST_BUCKET);
}

/// Comprehensive test for the metadata() method covering all scenarios.
///
/// - **Default metadata**: Tests retrieval when no metadata is stored (returns `BucketMeta::default()`)
/// - **Usage count behavior**: Validates `need_used=false` (no usage) vs `need_used=true` (populates usage)
/// - **Stored metadata**: Tests custom metadata retrieval (nonce=123, capacity=512)
/// - **Non-zero usage counting**: Adds data to bucket and verifies usage count reflects actual entries
/// - **Cache behavior**: Tests that `usage_count_delta` is used in usage calculations
/// - **Used field reset**: Verifies `used` field is reset to `None` when `need_used=false`, even if store has it populated
#[test]
fn test_metadata() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);

    // Test 1: Default metadata (no stored metadata, need_used=false)
    let meta = state.metadata(TEST_BUCKET, false).unwrap();
    assert_eq!(meta, BucketMeta::default());
    assert!(meta.used.is_none());

    // Test 2: Default metadata with need_used=true (should call bucket_used_slots)
    let meta = state.metadata(TEST_BUCKET, true).unwrap();
    assert_eq!(meta.nonce, 0);
    assert_eq!(meta.capacity, MIN_BUCKET_SIZE as u64);
    assert_eq!(meta.used, Some(0)); // Empty bucket has 0 used slots

    // Test 3: Stored metadata retrieval with need_used=true
    let stored_meta = BucketMeta {
        nonce: 123,
        capacity: 512,
        used: None,
    };
    let meta_key = bucket_metadata_key(TEST_BUCKET);
    store.update_state(StateUpdates {
        data: [(meta_key, (None, Some(stored_meta.into())))].into(),
    });

    let meta = state.metadata(TEST_BUCKET, true).unwrap();
    assert_eq!(meta.nonce, 123);
    assert_eq!(meta.capacity, 512);
    assert_eq!(meta.used, Some(0)); // Still empty

    // Test 4: Add some data to the bucket to test non-zero usage count
    let test_key = SaltKey::from((TEST_BUCKET, 1));
    let test_value = SaltValue::new(&[1u8; 32], &[2u8; 32]);
    store.update_state(StateUpdates {
        data: [(test_key, (None, Some(test_value)))].into(),
    });

    let meta = state.metadata(TEST_BUCKET, true).unwrap();
    assert_eq!(meta.nonce, 123);
    assert_eq!(meta.capacity, 512);
    assert_eq!(meta.used, Some(1)); // Now has 1 slot used
    assert!(state.usage_count_delta.is_empty());

    // Test 5: Usage count delta (should use base count + delta)
    state.usage_count_delta.insert(TEST_BUCKET, 99); // +99 delta on top of existing 1

    let meta = state.metadata(TEST_BUCKET, true).unwrap();
    assert_eq!(meta.nonce, 123);
    assert_eq!(meta.capacity, 512);
    assert_eq!(meta.used, Some(100)); // 1 (base) + 99 (delta) = 100

    // Test 6: Verify used field is always cleared when need_used=false
    let store_meta = store.metadata(TEST_BUCKET).unwrap();
    assert_eq!(store_meta.used, Some(1));

    let meta_without_used = state.metadata(TEST_BUCKET, false).unwrap();
    assert!(meta_without_used.used.is_none());
}
