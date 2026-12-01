use super::*;
use crate::{
    constant::{MIN_BUCKET_SIZE, NUM_META_BUCKETS},
    empty_salt::EmptySalt,
    mem_store::*,
};
use std::{format, string::String, vec};

mod reads_and_updates;
mod shi_and_rehashing;

const TEST_BUCKET: BucketId = NUM_META_BUCKETS as BucketId + 1;

/// Helper function to verify all key-value pairs are present with correct values.
fn verify_all_keys_present<S: StateReader>(
    state: &mut EphemeralSaltState<S>,
    bucket_id: BucketId,
    nonce: u32,
    capacity: u64,
    keys: &[Vec<u8>],
    vals: &[Vec<u8>],
) {
    for i in 0..keys.len() {
        let find_result = state
            .shi_find(bucket_id, nonce, capacity, &keys[i])
            .unwrap();
        assert!(find_result.is_some(), "Key {} should be found in state", i);
        let (_, found_value) = find_result.unwrap();
        assert_eq!(
            found_value.value(),
            &vals[i],
            "Key {} should have correct value",
            i
        );
    }
}

/// Creates test key-value pairs that hash to the same bucket for collision testing.
///
/// This utility function generates test data specifically designed to stress-test
/// the SHI hash table's collision handling mechanisms. Uses pre-computed keys
/// from the hasher test module that are guaranteed to hash to the same bucket,
/// creating scenarios where linear probing and key swapping logic are exercised.
/// Essential for validating bucket layout algorithms under high collision scenarios.
///
/// Returns: Vector of (key, Some(value)) pairs ready for update() calls
fn create_same_bucket_test_data(count: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let keys = hasher::tests::get_same_bucket_test_keys();
    if count > keys.len() {
        panic!(
            "Requested {} keys but only {} available from get_same_bucket_test_keys",
            count,
            keys.len()
        );
    }
    keys.into_iter()
        .take(count)
        .enumerate()
        .map(|(i, key)| (key, Some(format!("value_{}", i).into_bytes())))
        .collect()
}
