use super::*;
use crate::{
    constant::{MIN_BUCKET_SIZE, NUM_META_BUCKETS},
    empty_salt::EmptySalt,
    mem_store::*,
};
use std::{format, vec};

mod reads_and_updates;
mod shi_and_rehashing;

const TEST_BUCKET: BucketId = NUM_META_BUCKETS as BucketId + 1;

fn verify_all_keys_present<S: StateReader>(
    state: &mut EphemeralSaltState<S>,
    bucket_id: BucketId,
    nonce: u32,
    capacity: u64,
    keys: &[Vec<u8>],
    vals: &[Vec<u8>],
) {
    for (i, (k, v)) in keys.iter().zip(vals).enumerate() {
        let (_, found) = state
            .shi_find(bucket_id, nonce, capacity, k)
            .unwrap()
            .unwrap_or_else(|| panic!("Key {i} should be found in state"));
        assert_eq!(
            found.value(),
            v.as_slice(),
            "Key {i} should have correct value"
        );
    }
}

fn create_same_bucket_test_data(count: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let keys = hasher::tests::get_same_bucket_test_keys();
    assert!(
        count <= keys.len(),
        "Requested {count} keys but only {} available",
        keys.len()
    );
    keys.into_iter()
        .take(count)
        .enumerate()
        .map(|(i, key)| (key, Some(format!("value_{i}").into_bytes())))
        .collect()
}
