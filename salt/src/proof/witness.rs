//! Witness generation and verification for plain (user-provided) keys.
//!
//! This module implements a high-level proof system that allows clients to prove
//! the existence or non-existence of plain keys without requiring access to the
//! full state. It acts as an abstraction layer over the lower-level `SaltWitness`
//! proof system.

use crate::types::{bucket_id_from_metadata_key, METADATA_KEYS_RANGE};
use crate::{
    constant::{MIN_BUCKET_SIZE, NUM_META_BUCKETS},
    proof::salt_witness::SaltWitness,
    proof::subtrie::NodePolyRefresh,
    proof::ProofError,
    state::{hasher, state::EphemeralSaltState},
    traits::{StateReader, TrieReader},
    types::*,
};
use core::ops::{Range, RangeInclusive};
use hashbrown::HashMap;
use std::{collections::BTreeMap, format, vec, vec::Vec};

/// A cryptographic witness enabling stateless validation and execution.
///
/// The `Witness` allows stateless validators to:
/// - Re-execute transactions by providing necessary state data through
///   the `StateReader` trait
/// - Compute the new state root after transaction execution
///
/// Critically, the witness contains the minimal partial trie with all internal nodes
/// necessary to recompute the state root after applying state updates. This enables
/// stateless nodes to not only re-execute transactions but also produce new state roots.
#[derive(Clone, Debug)]
pub struct Witness {
    /// Direct mapping from plain keys to their salt key locations.
    /// Only contains keys that exist.
    pub(crate) direct_lookup_tbl: HashMap<Vec<u8>, SaltKey>,

    /// The underlying cryptographic witness containing:
    /// - All salt keys needed for inclusion/exclusion proofs
    /// - Their values (or None for empty slots)
    /// - Cryptographic commitments proving authenticity
    ///
    /// Do not change it on a built witness: `used_slots` is taken from it when the
    /// witness is built and does not follow a later change.
    pub salt_witness: SaltWitness,

    /// The used-slot count of every bucket whose slots are all witnessed, taken when the
    /// witness is built from a [`SaltWitness`].
    ///
    /// Counting a bucket visits every slot of it. Replaying a block that resizes a
    /// bucket asks for that bucket's count once for every key it reinserts, so the count
    /// is taken once, ahead of the replay.
    ///
    /// A bucket without an entry is counted by [`SaltWitness::bucket_used_slots`] on
    /// each call. That covers a bucket that is not fully witnessed, where the count
    /// fails, and every bucket of a witness from [`Witness::create`], which takes no
    /// counts because its builder does not replay on it.
    used_slots: HashMap<BucketId, u64>,
}

impl PartialEq for Witness {
    fn eq(&self, other: &Self) -> bool {
        // `used_slots` follows from `salt_witness`, so it is left out.
        self.direct_lookup_tbl == other.direct_lookup_tbl && self.salt_witness == other.salt_witness
    }
}

/// Takes the used-slot count of every fully witnessed bucket from a witness's
/// key-values, fed their data keys in order.
struct UsedSlotCounter<'a> {
    kvs: &'a BTreeMap<SaltKey, Option<SaltValue>>,
    counts: HashMap<BucketId, u64>,
    /// The bucket of the last key. Before the first key it is a bucket without slots,
    /// which `close_bucket` passes over.
    bucket: BucketId,
    /// How many of the bucket's slots were seen.
    slots: u64,
    /// How many of those hold a value.
    used: u64,
    /// The highest of those slots.
    last_slot: SlotId,
}

impl<'a> UsedSlotCounter<'a> {
    fn new(kvs: &'a BTreeMap<SaltKey, Option<SaltValue>>) -> Self {
        Self {
            kvs,
            counts: HashMap::new(),
            bucket: 0,
            slots: 0,
            used: 0,
            last_slot: 0,
        }
    }

    /// Takes in the next data key, and whether its slot holds a value.
    #[inline]
    fn observe(&mut self, key: SaltKey, used: bool) {
        if key.bucket_id() != self.bucket {
            self.close_bucket();
            (self.bucket, self.slots, self.used) = (key.bucket_id(), 0, 0);
        }
        self.slots += 1;
        self.used += u64::from(used);
        self.last_slot = key.slot_id();
    }

    /// Closes the last bucket and returns the counts.
    fn finish(mut self) -> HashMap<BucketId, u64> {
        self.close_bucket();
        self.counts
    }

    /// Records the count of the bucket just walked, if every slot of it was seen.
    #[inline]
    fn close_bucket(&mut self) {
        // No bucket is smaller than `MIN_BUCKET_SIZE`, so fewer slots cannot be all of
        // one. The usual bucket, of which a block touches a few slots, stops here
        // without a metadata lookup, and so does the bucket without slots that stands
        // in before the first key.
        if self.slots >= MIN_BUCKET_SIZE as u64 {
            if let Some(count) = self.count_if_complete() {
                self.counts.insert(self.bucket, count);
            }
        }
    }

    /// The used-slot count of the bucket just walked if every slot of it was seen,
    /// which is when [`SaltWitness::bucket_used_slots`] can count it.
    ///
    /// The witness may not be verified yet, so this must not panic. It reads the
    /// metadata from `kvs` itself, not through [`SaltWitness::metadata`]: metadata that
    /// is missing, empty or undecodable gives no count.
    fn count_if_complete(&self) -> Option<u64> {
        let metadata = self.kvs.get(&bucket_metadata_key(self.bucket))?.as_ref()?;
        let capacity = BucketMeta::try_from(metadata).ok()?.capacity;
        // The slots are distinct and in order: `capacity` of them, the last being
        // `capacity - 1`, are exactly the slots `0..capacity`.
        (self.slots == capacity && self.last_slot + 1 == capacity).then_some(self.used)
    }
}

impl From<SaltWitness> for Witness {
    /// Reconstructs a Witness from a SaltWitness by extracting plain keys.
    ///
    /// This enables transmitting only the SaltWitness over the network, avoiding
    /// redundant storage of plain keys. The direct_lookup_tbl is rebuilt by:
    /// - Extracting plain keys from SaltValue data (where they're already stored)
    /// - Skipping metadata entries (which don't contain plain key-value pairs)
    fn from(salt_witness: SaltWitness) -> Self {
        let mut direct_lookup_tbl = HashMap::new();
        let mut counter = UsedSlotCounter::new(&salt_witness.kvs);
        for (&salt_key, value) in salt_witness
            .kvs
            .range(SaltKey::from((NUM_META_BUCKETS as BucketId, 0))..)
        {
            counter.observe(salt_key, value.is_some());

            if let Some(salt_value) = value {
                if salt_value.data_len() <= MAX_SALT_VALUE_BYTES {
                    let plain_key = salt_value.key().to_vec();
                    direct_lookup_tbl.insert(plain_key, salt_key);
                }
            }
        }
        let used_slots = counter.finish();

        Witness {
            direct_lookup_tbl,
            salt_witness,
            used_slots,
        }
    }
}

impl Witness {
    /// Creates a comprehensive cryptographic witness for stateless validators.
    ///
    /// This method generates a witness that enables stateless validators to both
    /// re-execute transactions (using the lookup keys) and update the state root
    /// afterwards (using the state updates). It generates inclusion proofs for
    /// existing keys and exclusion proofs for non-existing keys.
    ///
    /// # Deterministic Ordering
    ///
    /// The `updates` parameter uses `BTreeMap` to enforece deterministic key ordering.
    /// When producer and validator process keys in the same order, correctness becomes
    /// straightforward to verify.
    ///
    /// # Arguments
    /// * `bucket_ids` - Buckets whose metadata are read during execution
    /// * `lookups` - Plain keys to be read during execution
    /// * `updates` - Plain keys to be inserted, deleted, or updated during execution.
    ///   Each entry is (plain_key, optional_value) where:
    ///   - Some(value) indicates an insert or update
    ///   - None indicates deletion
    /// * `store` - The storage backend providing access to both state data
    ///   (key-value pairs) and trie data (cryptographic commitments).
    ///
    /// # Returns
    /// A `Witness` containing:
    /// - The minimal set of SALT key-value pairs needed for transaction execution
    /// - A minimal SALT subtrie needed for updating the state root post-execution
    /// - A cryptographic proof that proves the authenticity of these data
    ///
    /// # Errors
    /// Returns `ProofError::StateReadError` if:
    /// - Unable to read bucket metadata
    /// - Unable to perform SHI search operations
    /// - Unable to access required state data
    /// - Witness creation fails
    pub fn create<'b, Store>(
        bucket_ids: impl IntoIterator<Item = BucketId>,
        lookups: impl IntoIterator<Item = &'b Vec<u8>>,
        updates: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        store: &Store,
    ) -> Result<Witness, ProofError>
    where
        Store: StateReader + TrieReader,
    {
        Self::create_with_refresh(bucket_ids, lookups, updates, store, None)
    }

    /// [`Self::create`], additionally advancing the process-wide node-polynomial cache to the
    /// witnessed block's post-state.
    ///
    /// The witness proves the parent state, and `refresh` is the block's own transition (its
    /// `TrieUpdates` and `StateUpdates`, as `StateRoot::update_fin` produced them from that
    /// parent state). After this witness's own lookups, the cache entries of every node the
    /// block changed are advanced to the post-state, so the next block's witness hits instead
    /// of rebuilding them from storage. Entries stay validated by commitment, so a stale or
    /// foreign entry is only ever a miss; and the witness returned here is the same with or
    /// without a refresh.
    pub fn create_with_refresh<'b, Store>(
        bucket_ids: impl IntoIterator<Item = BucketId>,
        lookups: impl IntoIterator<Item = &'b Vec<u8>>,
        updates: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        store: &Store,
        refresh: Option<&NodePolyRefresh<'_>>,
    ) -> Result<Witness, ProofError>
    where
        Store: StateReader + TrieReader,
    {
        let mut witnessed_keys = vec![];

        witnessed_keys.extend(bucket_ids.into_iter().map(bucket_metadata_key));

        (|| -> Result<(), <Store as StateReader>::Error> {
            // We use two separate state instances to collect witness data:
            // - 'state': For performing lookups to determine if keys exist
            // - 'recorder': For recording slot accesses during non-existence
            //   proofs and key insertion/deletion
            let mut state = EphemeralSaltState::new(store);
            let mut recorder = EphemeralSaltState::new(store).cache_read();

            for plain_key in lookups {
                let bucket_id = hasher::bucket_id(plain_key);
                let metadata = store.metadata(bucket_id)?;

                if let Some((slot_id, _)) =
                    state.shi_find(bucket_id, metadata.nonce, metadata.capacity, plain_key)?
                {
                    // Key exists: directly witness the salt key for inclusion proof
                    let salt_key = SaltKey::from((bucket_id, slot_id));
                    witnessed_keys.push(salt_key);
                } else {
                    // Key doesn't exist: Perform a full search to capture all
                    // slots checked during the SHI lookup. These slots form the
                    // exclusion proof.
                    recorder.plain_value(plain_key)?;
                }
            }

            // Separate update operations from insert/delete operations
            let inserts_or_deletes: Vec<_> = updates
                .iter()
                .filter_map(|(plain_key, new_value)| {
                    let bucket_id = hasher::bucket_id(plain_key);
                    let metadata = store.metadata(bucket_id).ok()?;

                    match state
                        .shi_find(bucket_id, metadata.nonce, metadata.capacity, plain_key)
                        .ok()?
                    {
                        Some((slot_id, _)) if new_value.is_some() => {
                            // Update operation: witness the old state (same as lookups)
                            let salt_key = SaltKey::from((bucket_id, slot_id));
                            witnessed_keys.push(salt_key);
                            None
                        }
                        _ => Some((plain_key, new_value)), // Insert or delete operation
                    }
                })
                .collect();

            let state_updates = recorder.update(inserts_or_deletes)?;

            // Extract old capacities from buckets that had capacity changes
            let old_capacities: HashMap<_, _> = state_updates
                .data
                .range(METADATA_KEYS_RANGE)
                .filter_map(|(key, (old_val, _))| {
                    old_val
                        .as_ref()
                        .and_then(|v| BucketMeta::try_from(v).ok())
                        .map(|meta| (bucket_id_from_metadata_key(*key), meta.capacity))
                })
                .collect();

            // Filter out keys that exceed old capacities (this can happen after bucket expansion)
            witnessed_keys.extend(recorder.into_accessed_keys().filter(|key| {
                old_capacities
                    .get(&key.bucket_id())
                    .is_none_or(|&old_cap| key.slot_id() < old_cap)
            }));

            Ok(())
        })()
        .map_err(|e| ProofError::StateReadError {
            reason: format!("{e:?}"),
        })?;

        let salt_witness = SaltWitness::create_with_refresh(&witnessed_keys, store, refresh)?;
        let direct_lookup_tbl = salt_witness
            .kvs
            .range(SaltKey::from((NUM_META_BUCKETS as BucketId, 0))..)
            .filter_map(|(&salt_key, val)| val.as_ref().map(|v| (v.key().to_vec(), salt_key)))
            .collect();

        Ok(Witness {
            direct_lookup_tbl,
            salt_witness,
            used_slots: HashMap::new(),
        })
    }

    /// Returns the state root computed from the witness's root commitment.
    ///
    /// # Returns
    /// - `Ok(ScalarBytes)` - The 32-byte state root
    /// - `Err(ProofError)` - If the root commitment is not in the witness
    pub fn state_root(&self) -> Result<ScalarBytes, ProofError> {
        self.salt_witness.state_root()
    }

    /// Verifies the proof's integrity and validates key locations.
    ///
    /// 1. Verifies the underlying [`SaltWitness`] proof, key/level bounds, metadata validity, and
    ///    capacity binding.
    /// 2. Verifies that every non-meta occupied slot holds a plain key hashing to that bucket and
    ///    forms a strict bijection with `direct_lookup_tbl` (rejecting wrong buckets, duplicate
    ///    plain keys, and missing/extra lookup entries).
    ///
    /// # Security Warning
    ///
    /// Leaf commitments hash `key || value` without a length delimiter (`kv_hash = blake3(key ||
    /// value)`). If an adversarial witness provider finds a re-split `SaltValue(key', rem || val)`
    /// with `bucket_id(key') == bucket_id(key)` (a 24-bit collision), it passes this method while
    /// hiding `key` or fabricating a prefix entry.
    ///
    /// Security-sensitive callers **must** use [`Witness::verify_with`] with a split-unambiguous
    /// `(key_len, value_len)` policy — for example, EVM's
    /// `matches!((k.len(), v.len()), (20, 40 | 72) | (52, 32))` — or enforce an equivalent check
    /// before consuming the witness.
    pub fn verify(&self) -> Result<(), ProofError> {
        self.verify_with(|_, _| true)
    }

    /// Verifies the proof's integrity, key locations, and a caller-supplied plain key/value policy.
    ///
    /// Performs the same checks as [`Witness::verify`] and additionally invokes
    /// `plain_kv_policy(plain_key, plain_val)` for every occupied data slot, returning
    /// [`ProofError::StateReadError`] if the policy returns `false`.
    ///
    /// Pass a split-unambiguous shape predicate (such as EVM's `(20, 40 | 72) | (52, 32)`) to
    /// prevent `kv_hash = blake3(key || value)` re-splitting attacks.
    pub fn verify_with<F>(&self, mut plain_kv_policy: F) -> Result<(), ProofError>
    where
        F: FnMut(&[u8], &[u8]) -> bool,
    {
        self.salt_witness.verify_proof()?;

        let mut count = 0usize;
        for (&salt_key, val) in self
            .salt_witness
            .kvs
            .range(SaltKey::from((NUM_META_BUCKETS as BucketId, 0))..)
        {
            let Some(salt_val) = val else {
                continue;
            };
            let plain_key = salt_val.key();
            if hasher::bucket_id(plain_key) != salt_key.bucket_id()
                || self.direct_lookup_tbl.get(plain_key) != Some(&salt_key)
            {
                return Err(ProofError::InvalidLookupTable {
                    reason: format!("Invalid lookup table entry for {salt_key:?}"),
                });
            }
            let plain_val = salt_val.value();
            if !plain_kv_policy(plain_key, plain_val) {
                return Err(ProofError::StateReadError {
                    reason: format!(
                        "Plain key/value at {salt_key:?} (key_len={}, value_len={}) rejected by policy",
                        plain_key.len(),
                        plain_val.len()
                    ),
                });
            }
            count += 1;
        }
        if self.direct_lookup_tbl.len() != count {
            return Err(ProofError::InvalidLookupTable {
                reason: format!(
                    "Direct lookup table has {} entries, expected {count}",
                    self.direct_lookup_tbl.len()
                ),
            });
        }

        Ok(())
    }
}

// Implementation of StateReader trait for Witness
// This allows the proof to be used as a state reader during verification,
// providing only the data that was included in the proof
impl StateReader for Witness {
    type Error = SaltError;

    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, <Self as StateReader>::Error> {
        self.salt_witness.value(key)
    }

    fn entries(
        &self,
        range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        self.salt_witness.entries(range)
    }

    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        self.salt_witness.metadata(bucket_id)
    }

    fn get_subtree_levels(&self, bucket_id: BucketId) -> Result<usize, Self::Error> {
        self.salt_witness.get_subtree_levels(bucket_id)
    }

    /// Answers from `used_slots` where the count was taken when the witness was built,
    /// and counts as [`SaltWitness`] does otherwise.
    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        match self.used_slots.get(&bucket_id) {
            Some(&count) => Ok(count),
            None => self.salt_witness.bucket_used_slots(bucket_id),
        }
    }

    fn plain_value_fast(&self, plain_key: &[u8]) -> Result<SaltKey, Self::Error> {
        match self.direct_lookup_tbl.get(plain_key) {
            Some(salt_key) => Ok(*salt_key),
            None => Err(SaltError::NotInWitness { what: "Plain key" }),
        }
    }
}

impl TrieReader for Witness {
    type Error = SaltError;

    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.salt_witness.commitment(node_id)
    }

    fn node_entries(
        &self,
        range: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        self.salt_witness.node_entries(range)
    }
}

#[cfg(test)]
#[allow(clippy::cloned_ref_to_slice_refs)]
mod tests {
    use super::*;
    use crate::{
        empty_salt::EmptySalt,
        mem_store::MemStore,
        proof::{
            salt_witness::{create_mock_proof, SaltWitness},
            test_utils::*,
        },
        state::updates::StateUpdates,
        trie::trie::StateRoot,
        types::{bucket_metadata_key, BucketMeta, SaltKey, SaltValue},
    };
    use hashbrown::{HashMap, HashSet};
    use rand::{rngs::StdRng, SeedableRng};
    use std::collections::BTreeMap;
    use std::vec::Vec;

    /// Extracts all values from a witness in the order of its lookup table keys.
    #[cfg(not(feature = "test-bucket-resize"))]
    pub fn extract_witness_values(witness: &Witness) -> Vec<Option<Vec<u8>>> {
        let mut state = EphemeralSaltState::new(witness);
        witness
            .direct_lookup_tbl
            .keys()
            .map(|key| state.plain_value(key).unwrap())
            .collect()
    }

    /// Selects specific test keys by their indices from the predefined set.
    fn select_test_keys(indices: Vec<usize>) -> Vec<Vec<u8>> {
        indices
            .into_iter()
            .map(|i| test_keys_with_known_mappings()[i].clone())
            .collect()
    }

    /// Sets up state with given keys and returns the computed state root.
    fn setup_state_with_keys(keys: Vec<Vec<u8>>, store: &MemStore) -> [u8; 32] {
        let kvs: HashMap<_, _> = keys
            .iter()
            .map(|k| (k.clone(), Some(k[0..20].to_vec())))
            .collect();
        let updates = EphemeralSaltState::new(store).update_fin(&kvs).unwrap();
        store.update_state(updates.clone());
        let (root, trie_updates) = StateRoot::new(store).update_fin(&updates).unwrap();
        store.update_trie(trie_updates);
        root
    }

    /// Provides 10 test keys with predetermined bucket/slot mappings.
    ///
    /// When all keys are inserted, their storage locations are:
    /// ```
    /// Index:    [0,       1,       2,       3,       4,       5,       6,       7,       8,       9]
    /// Bucket:   [2448221, 2448221, 2448221, 2448221, 2448221, 2448221, 2448221, 4030087, 4030087, 4030087]
    /// Slot:     [1,       2,       3,       4,       5,       6,       7,       0,       1,       255]
    /// ```
    ///
    /// Insertion conflicts (keys that need comparison during insertion):
    /// - key[2]: compares with slots 2,3
    /// - key[4]: compares with slots 4,5
    /// - key[6]: compares with slots 1,2,3,4,5,6,7
    /// - key[7]: compares with slots 255,0
    /// - key[8]: compares with slots 255,0,1
    fn test_keys_with_known_mappings() -> Vec<Vec<u8>> {
        vec![
            vec![
                48, 1, 62, 32, 116, 157, 191, 48, 139, 176, 173, 251, 201, 192, 82, 146, 212, 212,
                72, 62, 42, 70, 230, 98, 153, 254, 5, 225, 54, 96, 119, 133, 13, 215, 150, 9, 239,
                78, 219, 57, 82, 47, 114, 62, 236, 212, 57, 81, 129, 32, 94, 28,
            ],
            vec![
                154, 221, 159, 18, 92, 229, 18, 12, 78, 44, 173, 46, 157, 25, 86, 74, 216, 124,
                123, 179, 73, 164, 70, 136, 156, 92, 251, 144, 116, 127, 24, 118, 238, 22, 158,
                125, 220, 88, 65, 208, 178, 202, 229, 44, 56, 87, 12, 136, 239, 134, 175, 120,
            ],
            vec![
                52, 220, 58, 90, 110, 77, 173, 74, 122, 102, 155, 171, 25, 2, 104, 65, 76, 187,
                122, 62,
            ],
            vec![
                164, 97, 20, 34, 94, 46, 59, 72, 254, 212, 177, 227, 38, 87, 20, 201, 80, 119, 63,
                148, 109, 7, 147, 15, 168, 242, 212, 100, 160, 114, 171, 80, 130, 82, 98, 215, 183,
                116, 78, 225, 48, 74, 210, 145, 191, 5, 202, 254, 206, 141, 251, 140,
            ],
            vec![
                37, 229, 167, 117, 247, 21, 40, 63, 212, 58, 225, 130, 62, 135, 163, 144, 210, 234,
                213, 243, 231, 221, 164, 152, 71, 179, 252, 229, 81, 170, 6, 206, 191, 153, 67,
                182, 67, 89, 82, 210, 22, 233, 56, 198, 208, 249, 164, 178, 27, 240, 162, 215,
            ],
            vec![
                179, 236, 188, 23, 90, 152, 46, 106, 112, 142, 244, 94, 214, 218, 253, 19, 104,
                147, 240, 226, 229, 175, 205, 249, 122, 208, 184, 248, 71, 252, 137, 173, 130, 37,
                47, 60, 197, 229, 225, 64, 209, 91, 80, 107, 188, 104, 249, 49, 219, 252, 212, 177,
            ],
            vec![
                2, 13, 181, 123, 127, 242, 138, 79, 226, 65, 186, 108, 10, 174, 161, 222, 31, 234,
                49, 177, 125, 148, 69, 98, 190, 26, 78, 124, 211, 119, 56, 133, 8, 197, 31, 181,
                53, 116, 123, 38, 95, 216, 90, 175, 5, 20, 221, 160, 98, 197, 192, 6,
            ],
            vec![
                149, 45, 146, 81, 212, 25, 86, 33, 50, 177, 251, 62, 110, 80, 177, 245, 126, 152,
                112, 52, 48, 128, 16, 227, 225, 129, 23, 220, 122, 36, 0, 26, 162, 51, 114, 163,
                100, 158, 146, 215, 211, 73, 30, 181, 160, 174, 176, 38, 52, 169, 255, 10,
            ],
            vec![
                66, 233, 111, 188, 160, 150, 80, 85, 10, 41, 149, 150, 89, 107, 41, 216, 5, 8, 255,
                4, 206, 232, 49, 88, 39, 218, 35, 43, 73, 131, 95, 92, 236, 144, 32, 159, 181, 216,
                21, 171, 177, 129, 249, 202, 223, 90, 237, 11, 55, 229, 229, 12,
            ],
            vec![
                159, 161, 59, 17, 118, 13, 243, 71, 32, 130, 21, 45, 24, 198, 214, 98, 137, 205,
                191, 172, 198, 20, 132, 194, 250, 133, 217, 69, 40, 45, 250, 235, 159, 64, 10, 79,
                142, 17, 252, 205, 83, 197, 51, 40, 108, 213, 83, 79, 193, 236, 57, 140,
            ],
        ]
    }

    /// Test serialization and deserialization of SaltWitness and that Witness
    /// can be reconstructed from the deserialized SaltWitness.
    #[test]
    fn test_witness_serde() {
        // Create test account data
        let mut rng = StdRng::seed_from_u64(42);
        let kvs: HashMap<_, _> = [(mock_data(&mut rng, 20), Some(mock_data(&mut rng, 40)))]
            .iter()
            .cloned()
            .collect();

        // Insert into Salt storage and update the trie
        let store = MemStore::new();
        let updates = EphemeralSaltState::new(&store).update_fin(&kvs).unwrap();
        store.update_state(updates.clone());

        let (root, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
        store.update_trie(trie_updates);

        // Generate a witness for the inserted key
        let witness = Witness::create([], kvs.keys(), &BTreeMap::new(), &store).unwrap();

        // Test serialization round-trip of the underlying SaltWitness
        let serialized = encode_salt_witness(&witness);
        let (deserialized, _): (SaltWitness, _) =
            bincode::serde::decode_from_slice(&serialized, bincode::config::legacy()).unwrap();

        // Reconstruct the Witness from the deserialized SaltWitness
        let reconstructed = Witness::from(deserialized);

        // Verify the reconstructed witness is identical and still valid
        assert_eq!(witness, reconstructed);
        assert_eq!(root, reconstructed.state_root().unwrap());
        assert!(reconstructed.verify().is_ok());
    }

    #[test]
    fn test_plain_value_fast_unknown_key_is_not_in_witness() {
        let witness = witness_of(BTreeMap::new());

        assert_eq!(
            witness.plain_value_fast(b"unknown"),
            Err(SaltError::NotInWitness { what: "Plain key" })
        );
    }

    /// A witness built for a block whose replay itself expands a bucket must
    /// carry everything the stateless re-execution needs: the old-capacity
    /// filter on recorded reads has to keep exactly the pre-state slots.
    #[test]
    #[cfg(not(feature = "test-bucket-resize"))]
    fn test_witness_replay_across_replay_triggered_expansion() {
        use crate::state::hasher::tests::get_same_bucket_test_keys;

        let keys = get_same_bucket_test_keys();
        let store = MemStore::new();
        let initial: BTreeMap<_, _> = keys[..200]
            .iter()
            .map(|k| (k.clone(), Some(k.clone())))
            .collect();
        let mut state = EphemeralSaltState::new(&store);
        let updates = state.update_fin(&initial).unwrap();
        store.update_state(updates.clone());
        let mut trie = StateRoot::new(&store);
        let (_, trie_updates) = trie.update_fin(&updates).unwrap();
        store.update_trie(trie_updates);

        // 60 more inserts push the bucket past the 80% load factor, so the
        // replay performed during witness creation expands it to 512 slots.
        let block_updates: BTreeMap<_, _> = keys[200..]
            .iter()
            .map(|k| (k.clone(), Some(k.clone())))
            .collect();
        let lookups = vec![keys[0].clone(), b"witness-missing-key".to_vec()];
        let witness = Witness::create([], &lookups, &block_updates, &store).unwrap();
        witness.verify().unwrap();

        let mut full_state = EphemeralSaltState::new(&store).cache_read();
        let full_updates = full_state.update_fin(block_updates.iter()).unwrap();
        let mut witness_state = EphemeralSaltState::new(&witness).cache_read();
        let witness_updates = witness_state.update_fin(block_updates.iter()).unwrap();
        assert_eq!(witness_updates, full_updates);

        let (full_root, _) = StateRoot::new(&store).update_fin(&full_updates).unwrap();
        let (witness_root, _) = StateRoot::new(&witness)
            .update_fin(&witness_updates)
            .unwrap();
        assert_eq!(witness_root, full_root);
    }

    #[test]
    fn test_witness_from_salt_witness_excludes_metadata_direct_lookup() {
        let bucket_id = NUM_META_BUCKETS as BucketId;
        let metadata_key = bucket_metadata_key(bucket_id);
        let data_key = SaltKey::from((bucket_id, 7));
        let plain_key = b"plain-key".to_vec();
        let mut kvs = BTreeMap::new();
        kvs.insert(metadata_key, Some(BucketMeta::default().into()));
        kvs.insert(data_key, Some(SaltValue::new(&plain_key, b"value")));

        let witness = Witness::from(SaltWitness {
            kvs,
            proof: crate::proof::salt_witness::create_mock_proof(),
        });

        assert_eq!(witness.direct_lookup_tbl.len(), 1);
        assert_eq!(witness.direct_lookup_tbl[&plain_key], data_key);
        let metadata_bytes = BucketMeta::default().to_bytes().to_vec();
        assert!(!witness.direct_lookup_tbl.contains_key(&metadata_bytes));
    }

    #[test]
    fn test_verify_rejects_tampered_direct_lookup_slot() {
        let store = MemStore::new();
        let plain_key = test_keys_with_known_mappings()[0].clone();
        setup_state_with_keys(vec![plain_key.clone()], &store);
        let mut witness =
            Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();
        let salt_key = witness.direct_lookup_tbl[&plain_key];

        witness.direct_lookup_tbl.insert(
            plain_key,
            SaltKey::from((salt_key.bucket_id(), salt_key.slot_id() + 1)),
        );

        assert!(matches!(
            witness.verify(),
            Err(ProofError::InvalidLookupTable { .. })
        ));
    }

    #[test]
    #[cfg(not(feature = "test-bucket-resize"))]
    fn test_witness_exist_or_not_exist() {
        // Tests three main scenarios for plain key proof generation:
        //
        // Case 1: Key exists - final slot contains the exact key
        // Test: Insert keys [0..=6], prove key [6]
        //
        // Case 2: Key doesn't exist - final slot contains different key with lower priority
        // Test 2.1: Insert key [6], prove key [0] (higher priority, would displace [6])
        // Test 2.2: Insert keys [6,0], prove key [1] (higher priority than [6])
        // Test 2.3: Insert keys [6,0,2], prove key [1] (higher priority than [2])
        //
        // Case 3: Key doesn't exist - final slot is empty
        // Test 3.1: No insertions, prove key [0]
        // Test 3.2: Insert keys [0..=5], prove key [6] (lands in empty slot)

        // case 1
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![0, 1, 2, 3, 4, 5, 6]), &store);

        let plain_key = test_keys_with_known_mappings()[6].clone();
        let proof = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let mut proof_state = EphemeralSaltState::new(&proof);
        let proof_value = proof_state.plain_value(&plain_key).unwrap();
        let proof_values = extract_witness_values(&proof);

        assert!(proof_value.is_some());

        let plain_value = EphemeralSaltState::new(&store)
            .plain_value(&plain_key)
            .unwrap();

        assert_eq!(plain_value, proof_value);
        assert_eq!(proof_values, vec![proof_value]);

        // case 2.1
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![6]), &store);

        let plain_key = test_keys_with_known_mappings()[0].clone();
        let proof = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let mut proof_state = EphemeralSaltState::new(&proof);
        let proof_value = proof_state.plain_value(&plain_key).unwrap();
        assert!(proof_value.is_none());

        let plain_value = EphemeralSaltState::new(&store)
            .plain_value(&plain_key)
            .unwrap();
        assert_eq!(plain_value, proof_value);

        let bucket_id: BucketId = 2448221;
        let slot_id: SlotId = 1;
        let salt_key = SaltKey::from((bucket_id, slot_id));

        // the salt_key stores the test_keys_with_known_mappings()[6]'s salt_value
        let salt_value = proof.value(salt_key).unwrap().unwrap();
        // test_keys_with_known_mappings()[0] has a high priority than the test_keys_with_known_mappings()[6]
        assert!(test_keys_with_known_mappings()[0] > test_keys_with_known_mappings()[6]);
        assert_eq!(salt_value.key(), test_keys_with_known_mappings()[6]);

        let meta = proof.metadata(bucket_id).unwrap();

        let mut proof_state = EphemeralSaltState::new(&proof);
        // can't find the test_keys_with_known_mappings()[0]
        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[0],
            )
            .unwrap();
        assert!(find_res.is_none());

        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[6],
            )
            .unwrap();
        assert_eq!(find_res, Some((slot_id, salt_value)));

        // case 2.2
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![6, 0]), &store);

        let plain_key = test_keys_with_known_mappings()[1].clone();
        let proof = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let mut proof_state = EphemeralSaltState::new(&proof);
        let proof_value = proof_state.plain_value(&plain_key).unwrap();
        assert!(proof_value.is_none());

        let plain_value = EphemeralSaltState::new(&store)
            .plain_value(&plain_key)
            .unwrap();
        assert_eq!(plain_value, proof_value);

        let bucket_id: BucketId = 2448221;
        let slot_id: SlotId = 2;
        let salt_key = SaltKey::from((bucket_id, slot_id));

        // the salt_key stores the test_keys_with_known_mappings()[6]'s salt_value
        let salt_value = proof.value(salt_key).unwrap().unwrap();
        assert_eq!(salt_value.key(), test_keys_with_known_mappings()[6]);
        // test_keys_with_known_mappings()[1] has a high priority than the test_keys_with_known_mappings()[6]
        assert!(test_keys_with_known_mappings()[1] > salt_value.key().to_vec());

        let meta = proof.metadata(bucket_id).unwrap();

        let mut proof_state = EphemeralSaltState::new(&proof).cache_read();
        // can't find the test_keys_with_known_mappings()[1]
        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[1],
            )
            .unwrap();
        assert!(find_res.is_none());

        let mut related_keys: Vec<SaltKey> = proof_state
            .cache
            .keys()
            .filter_map(|k| (k.bucket_id() > NUM_META_BUCKETS as u32).then_some(*k))
            .collect();

        related_keys.sort_unstable();
        assert_eq!(related_keys, vec![SaltKey::from((bucket_id, 2))]);

        // case 2.3
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![6, 0, 2]), &store);

        let plain_key = test_keys_with_known_mappings()[1].clone();
        let proof = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let mut proof_state = EphemeralSaltState::new(&proof);
        let proof_value = proof_state.plain_value(&plain_key).unwrap();
        assert!(proof_value.is_none());

        let plain_value = EphemeralSaltState::new(&store)
            .plain_value(&plain_key)
            .unwrap();
        assert_eq!(plain_value, proof_value);

        let bucket_id: BucketId = 2448221;
        let slot_id: SlotId = 2;
        let salt_key = SaltKey::from((bucket_id, slot_id));

        // the salt_key stores the test_keys_with_known_mappings()[2]'s salt_value
        let salt_value = proof.value(salt_key).unwrap().unwrap();
        assert_eq!(salt_value.key(), test_keys_with_known_mappings()[2]);
        // test_keys_with_known_mappings()[1] has a high priority than the test_keys_with_known_mappings()[6]
        assert!(test_keys_with_known_mappings()[1] > salt_value.key().to_vec());

        let meta = proof.metadata(bucket_id).unwrap();

        let mut proof_state = EphemeralSaltState::new(&store);
        // can't find the test_keys_with_known_mappings()[1]
        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[1],
            )
            .unwrap();
        assert!(find_res.is_none());

        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[2],
            )
            .unwrap();
        assert_eq!(find_res, Some((slot_id, salt_value)));

        // case 3.1
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![]), &store);

        let plain_key = test_keys_with_known_mappings()[0].clone();
        let proof = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let mut proof_state = EphemeralSaltState::new(&proof);
        let proof_value = proof_state.plain_value(&plain_key).unwrap();
        assert!(proof_value.is_none());

        let plain_value = EphemeralSaltState::new(&store)
            .plain_value(&plain_key)
            .unwrap();
        assert_eq!(plain_value, proof_value);

        let bucket_id: BucketId = 2448221;
        let slot_id: SlotId = 1;
        let salt_key = SaltKey::from((bucket_id, slot_id));

        // the salt_key stores none value
        let salt_value = proof.value(salt_key).unwrap();
        assert!(salt_value.is_none());

        let meta = proof.metadata(bucket_id).unwrap();

        let mut proof_state = EphemeralSaltState::new(&store);
        // can't find the test_keys_with_known_mappings()[0]
        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[0],
            )
            .unwrap();
        assert!(find_res.is_none());

        // case 3.2
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![0, 1, 2, 3, 4, 5]), &store);

        let plain_key = test_keys_with_known_mappings()[6].clone();
        let proof = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let mut proof_state = EphemeralSaltState::new(&proof);
        let proof_value = proof_state.plain_value(&plain_key).unwrap();
        assert!(proof_value.is_none());

        let plain_value = EphemeralSaltState::new(&store)
            .plain_value(&plain_key)
            .unwrap();
        assert_eq!(plain_value, proof_value);

        let bucket_id: BucketId = 2448221;
        let slot_id: SlotId = 7;
        let salt_key = SaltKey::from((bucket_id, slot_id));

        // the salt_key stores the test_keys_with_known_mappings()[6]'s salt_value
        let salt_value = proof.value(salt_key).unwrap();
        assert!(salt_value.is_none());

        let meta = proof.metadata(bucket_id).unwrap();

        let mut proof_state = EphemeralSaltState::new(&proof).cache_read();
        // can't find the test_keys_with_known_mappings()[1]
        let find_res = proof_state
            .shi_find(
                bucket_id,
                meta.nonce,
                meta.capacity,
                &test_keys_with_known_mappings()[6],
            )
            .unwrap();
        assert!(find_res.is_none());

        let mut related_keys: Vec<SaltKey> = proof_state
            .cache
            .keys()
            .filter_map(|k| (k.bucket_id() > NUM_META_BUCKETS as u32).then_some(*k))
            .collect();

        related_keys.sort_unstable();

        assert_eq!(
            related_keys,
            vec![
                SaltKey::from((bucket_id, 1)),
                SaltKey::from((bucket_id, 2)),
                SaltKey::from((bucket_id, 3)),
                SaltKey::from((bucket_id, 4)),
                SaltKey::from((bucket_id, 5)),
                SaltKey::from((bucket_id, 6)),
                SaltKey::from((bucket_id, 7)),
            ]
        );
    }

    #[test]
    #[cfg(not(feature = "test-bucket-resize"))]
    fn test_witness_in_loop_slot_id() {
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![9]), &store);

        let key = test_keys_with_known_mappings()[7].clone();

        let proof = Witness::create([], &[key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        let bucket_id = 4030087;
        let salt_key = SaltKey::from((bucket_id, 0));

        let salt_value = proof.value(salt_key).unwrap();
        assert!(salt_value.is_none());

        let meta = proof.metadata(bucket_id).unwrap();

        let mut proof_state = EphemeralSaltState::new(&proof).cache_read();
        // can't find the test_keys_with_known_mappings()[1]
        let find_res = proof_state
            .shi_find(bucket_id, meta.nonce, meta.capacity, &key)
            .unwrap();
        assert!(find_res.is_none());

        let mut related_keys: Vec<SaltKey> = proof_state
            .cache
            .keys()
            .filter_map(|k| (k.bucket_id() > NUM_META_BUCKETS as u32).then_some(*k))
            .collect();

        related_keys.sort_unstable();

        assert_eq!(
            related_keys,
            vec![
                SaltKey::from((bucket_id, 0)),
                SaltKey::from((bucket_id, 255))
            ]
        );

        // another case
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![7, 8, 9]), &store);

        let key = test_keys_with_known_mappings()[8].clone();

        let proof = Witness::create([], &[key.clone()], &BTreeMap::new(), &store).unwrap();

        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        assert_eq!(proof.direct_lookup_tbl.keys().next().unwrap(), &key);

        let salt_key = SaltKey::from((bucket_id, 1));
        let salt_value = proof.value(salt_key).unwrap().unwrap();

        let salt_val = store.value(salt_key).unwrap().unwrap();

        assert_eq!(salt_value, salt_val);
    }

    /// Test that Witness correctly implements StateReader trait.
    /// Verifies that the proof contains the same data as the original state.
    #[test]
    fn test_witness_state_reader_trait() {
        let l = 100;
        let mut rng = StdRng::seed_from_u64(42);
        let mut kvs = HashMap::new();

        // Generate shorter keys/values for half the test cases
        (0..l / 2).for_each(|_| {
            let pk = mock_data(&mut rng, 20);
            let pv = Some(mock_data(&mut rng, 40));
            kvs.insert(pk, pv);
        });

        // Generate longer keys/values for the other half
        (l / 2..l).for_each(|_| {
            let pk = mock_data(&mut rng, 52);
            let pv = Some(mock_data(&mut rng, 32));
            kvs.insert(pk, pv);
        });

        let store = MemStore::new();
        let mut state = EphemeralSaltState::new(&store);
        let updates = state.update_fin(&kvs).unwrap();
        store.update_state(updates.clone());

        let (_, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();

        store.update_trie(trie_updates);

        let witness = Witness::create([], kvs.keys(), &BTreeMap::new(), &store).unwrap();

        for key in witness.salt_witness.kvs.keys() {
            let proof_value = witness.value(*key).unwrap();
            let mut state_value = state.value(*key).unwrap();
            if state_value.is_none() && key.is_in_meta_bucket() {
                state_value = Some(BucketMeta::default().into());
            }
            assert_eq!(proof_value, state_value);
        }
    }

    /// Verifies that witnesses for existing keys do not include bucket metadata.
    ///
    /// When creating a witness for keys that exist in storage, the witness should
    /// contain only the key-value pairs themselves, not the bucket metadata. This
    /// optimization reduces witness size since existing keys can be verified directly
    /// without needing bucket configuration (nonce, capacity) that's only required
    /// for non-existence proofs.
    #[test]
    fn test_existing_keys_witness_excludes_bucket_metadata() {
        // Setup: Insert 3 specific test keys into storage
        // These keys (indices 7,8,9) are chosen to test various bucket scenarios
        let store = MemStore::new();
        let root = setup_state_with_keys(select_test_keys(vec![7, 8, 9]), &store);

        // Create a witness for the same 3 keys that were inserted
        let keys = select_test_keys(vec![7, 8, 9]);
        let proof = Witness::create([], &keys, &BTreeMap::new(), &store).unwrap();

        // Verify the witness is valid against the state root
        assert_eq!(root, proof.state_root().unwrap());
        assert!(proof.verify().is_ok());

        // Verify witness contains exactly 3 entries (no metadata included)
        assert_eq!(proof.direct_lookup_tbl.len(), 3);
        assert_eq!(proof.salt_witness.kvs.len(), 3);

        // Verify both structures contain the same salt keys (no extra metadata)
        let witness_keys: HashSet<_> = proof.salt_witness.kvs.keys().collect();
        let lookup_values: HashSet<_> = proof.direct_lookup_tbl.values().collect();
        assert_eq!(witness_keys, lookup_values);
    }

    /// Verifies that `Witness::get_subtree_levels` does not use the default
    /// implementation. It delegates to `SaltWitness::get_subtree_levels`.
    #[test]
    fn test_witness_get_subtree_levels() {
        let bucket_id = 100_000;
        let mut proof = create_mock_proof();
        proof.levels.insert(bucket_id, 3);

        let salt_witness = SaltWitness {
            kvs: BTreeMap::new(),
            proof,
        };
        let witness = Witness::from(salt_witness);

        assert_eq!(witness.get_subtree_levels(bucket_id).unwrap(), 3);
    }

    /// Verifies that `Witness::bucket_used_slots` does not use the default
    /// implementation. Every slot of this bucket is witnessed, so the answer is the
    /// count `Witness::from` took.
    #[test]
    fn test_witness_bucket_used_slots() {
        let bucket_id = 100_000;
        let meta_key = bucket_metadata_key(bucket_id);

        // SaltWitness::bucket_used_slots must know the bucket capacity
        let mut kvs = BTreeMap::new();
        kvs.insert(meta_key, Some(BucketMeta::default().into()));

        // Initialize every bucket slot so SaltWitness::bucket_used_slots can
        // scan and count the number of used slots.
        for i in 0..MIN_BUCKET_SIZE {
            kvs.insert(SaltKey::from((bucket_id, i as u64)), None);
        }
        let used_slots = 3;
        for i in 0..used_slots {
            let val = SaltValue::new(&[1u8; 32], &[2u8; 32]);
            kvs.insert(SaltKey::from((bucket_id, i)), Some(val));
        }

        let salt_witness = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };
        let witness = Witness::from(salt_witness);

        assert_eq!(witness.bucket_used_slots(bucket_id).unwrap(), used_slots);
    }

    /// Adds one bucket to a witness's key-values: its metadata with `capacity`, the given
    /// `slots`, and a value in every one of them below `used`.
    fn witness_bucket(
        kvs: &mut BTreeMap<SaltKey, Option<SaltValue>>,
        bucket_id: BucketId,
        capacity: u64,
        slots: impl IntoIterator<Item = u64>,
        used: u64,
    ) {
        let metadata = BucketMeta {
            capacity,
            ..BucketMeta::default()
        };
        kvs.insert(bucket_metadata_key(bucket_id), Some(metadata.into()));
        for slot in slots {
            let value = (slot < used).then(|| SaltValue::new(&slot.to_le_bytes(), &[2u8; 32]));
            kvs.insert(SaltKey::from((bucket_id, slot)), value);
        }
    }

    fn witness_of(kvs: BTreeMap<SaltKey, Option<SaltValue>>) -> Witness {
        Witness::from(SaltWitness {
            kvs,
            proof: create_mock_proof(),
        })
    }

    /// The smallest bucket capacity, as a slot count.
    const MIN: u64 = MIN_BUCKET_SIZE as u64;

    /// A witness of one fully witnessed bucket of the smallest capacity, 3 of its slots
    /// used.
    fn full_bucket_witness(bucket_id: BucketId) -> Witness {
        let mut kvs = BTreeMap::new();
        witness_bucket(&mut kvs, bucket_id, MIN, 0..MIN, 3);
        witness_of(kvs)
    }

    /// `Witness::from` takes the count of a bucket exactly when every slot of it is
    /// witnessed, and each bucket answers as a scan of the witness does.
    #[test]
    fn test_from_takes_the_count_of_every_fully_witnessed_bucket() {
        let mut kvs = BTreeMap::new();

        // Fully witnessed, at the smallest capacity and at a larger one. The two are
        // neighbours in key order.
        witness_bucket(&mut kvs, 100_000, MIN, 0..MIN, 3);
        witness_bucket(&mut kvs, 100_001, 2 * MIN, 0..2 * MIN, 300);
        // One slot short.
        witness_bucket(&mut kvs, 100_002, MIN, 0..MIN - 1, 3);
        // As many slots as the capacity, but one of them lies past it.
        witness_bucket(&mut kvs, 200_000, MIN, (0..MIN - 1).chain([300]), 3);
        // The highest slot is witnessed, but slots below it are missing.
        witness_bucket(&mut kvs, 200_001, 2 * MIN, (0..MIN).chain([2 * MIN - 1]), 3);
        // Fully witnessed and empty, as the last bucket of the witness.
        witness_bucket(&mut kvs, 300_000, MIN, 0..MIN, 0);

        let witness = witness_of(kvs);

        assert_eq!(
            witness.used_slots,
            HashMap::from([(100_000, 3), (100_001, 300), (300_000, 0)])
        );
        let unknown = Err(SaltError::NotInWitness { what: "Key" });
        for (bucket_id, expected) in [
            (100_000, Ok(3)),
            (100_001, Ok(300)),
            (100_002, unknown.clone()),
            (200_000, unknown.clone()),
            (200_001, unknown),
            (300_000, Ok(0)),
        ] {
            assert_eq!(witness.bucket_used_slots(bucket_id), expected);
            assert_eq!(
                witness.salt_witness.bucket_used_slots(bucket_id),
                expected,
                "a scan of bucket {bucket_id}"
            );
        }
    }

    /// `Witness::from` runs before the witness is verified. Metadata that is missing,
    /// empty or undecodable must leave the bucket out, without a panic.
    #[test]
    fn test_from_leaves_out_a_bucket_without_usable_metadata() {
        let (missing, empty, undecodable) = (100_000, 200_000, 300_000);
        let mut kvs = BTreeMap::new();
        for bucket_id in [missing, empty, undecodable] {
            witness_bucket(&mut kvs, bucket_id, MIN, 0..MIN, 3);
        }
        kvs.remove(&bucket_metadata_key(missing));
        kvs.insert(bucket_metadata_key(empty), None);
        kvs.insert(
            bucket_metadata_key(undecodable),
            Some(SaltValue::new(&[9u8; 3], &[])),
        );

        let witness = witness_of(kvs);

        assert!(witness.used_slots.is_empty());
        // The count then fails as it does on a `SaltWitness`.
        assert_eq!(
            witness.bucket_used_slots(missing),
            Err(SaltError::NotInWitness { what: "Metadata" })
        );
        assert!(matches!(
            witness.bucket_used_slots(undecodable),
            Err(SaltError::InvalidFormat { .. })
        ));
    }

    /// A count taken when the witness was built is the answer; the slots are not
    /// counted again.
    #[test]
    fn test_bucket_used_slots_answers_from_the_taken_count() {
        let bucket_id = 100_000;
        let mut witness = full_bucket_witness(bucket_id);

        // A count that the slots themselves would not give shows where the answer
        // comes from.
        witness.used_slots.insert(bucket_id, 7);
        assert_eq!(witness.bucket_used_slots(bucket_id), Ok(7));
    }

    /// The counts are no part of a witness's value: two witnesses that differ only in
    /// them are equal, and each of the other fields alone decides the comparison.
    #[test]
    fn test_comparison_leaves_the_counts_out() {
        let bucket_id = 100_000;
        let witness = full_bucket_witness(bucket_id);
        assert!(!witness.used_slots.is_empty());

        let mut without_counts = witness.clone();
        without_counts.used_slots.clear();
        assert_eq!(without_counts, witness);

        let mut other_table = witness.clone();
        other_table
            .direct_lookup_tbl
            .insert(b"another key".to_vec(), SaltKey::from((bucket_id, 5)));
        assert_ne!(other_table, witness);

        let mut other_salt_witness = witness.clone();
        other_salt_witness.salt_witness.kvs.insert(
            bucket_metadata_key(bucket_id + 1),
            Some(BucketMeta::default().into()),
        );
        assert_ne!(other_salt_witness, witness);
    }

    /// Verifies that witnesses contain sufficient data to correctly compute new
    /// state roots, which is essential for stateless validation.
    #[test]
    fn test_witness_state_root_update() {
        let mut rng = StdRng::seed_from_u64(42);

        // Generate `n` random key-value pairs
        let n = 230;
        let kvs: HashMap<_, _> = (0..n)
            .map(|_| (mock_data(&mut rng, 32), Some(mock_data(&mut rng, 32))))
            .collect();

        // Both paths share the same starting point (empty MemStore in this case)
        let store = MemStore::new();

        // Create witness from initial state BEFORE any mutations
        let updates: BTreeMap<_, _> = kvs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let witness = Witness::create([], core::iter::empty(), &updates, &store).unwrap();

        // Pass 1: MemStore-based insertion (mutates store)
        let updates = EphemeralSaltState::new(&store).update_fin(&kvs).unwrap();
        store.update_state(updates.clone());
        let (store_root, _) = StateRoot::new(&store).update_fin(&updates).unwrap();

        // Pass 2: Witness-based insertion (using witness created from initial state)
        let witness_updates = EphemeralSaltState::new(&witness).update_fin(&kvs).unwrap();
        let (witness_root, _) = StateRoot::new(&witness)
            .update_fin(&witness_updates)
            .unwrap();

        // Both passes should produce identical roots
        assert_eq!(store_root, witness_root);
    }

    /// Verifie that Witness::create() should not canonicalize the bucket layouts before
    /// filtering out invalid keys.
    #[test]
    fn test_witness_create_should_not_canonicalize() {
        let mut rng = StdRng::seed_from_u64(42);

        // Inserts then deletes `n` random key-value pairs
        let n = 230;
        let inserts: HashMap<_, _> = (0..n)
            .map(|_| (mock_data(&mut rng, 32), Some(mock_data(&mut rng, 32))))
            .collect();

        let deletes: HashMap<_, _> = inserts.keys().map(|k| (k.clone(), None)).collect();

        // Salt proof creation should fail with an InvalidSaltKey error if Witness::create()
        // incorrectly uses update_fin() to eliminate the bucket capacity changes too early
        let combined: BTreeMap<_, _> = inserts
            .iter()
            .chain(deletes.iter())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let witness = Witness::create([], core::iter::empty(), &combined, &EmptySalt).unwrap();

        // Verify no keys should exist in witness
        let mut witness_state = EphemeralSaltState::new(&witness);
        for key in inserts.keys() {
            assert_eq!(
                witness_state.plain_value(key).unwrap(),
                None,
                "Key should be deleted in witness after insert+delete"
            );
        }
    }

    /// Verifies that Witness::create include bucket metadata for explicitly requested buckets.
    #[test]
    fn test_witness_create_bucket_ids() {
        // Test bucket IDs across the full 24-bit bucket ID space.
        let bucket_ids = [65536, 100_000, 1_000_000, 5_000_000, 16_777_215];
        let new_metadata = BucketMeta {
            capacity: (8 * MIN_BUCKET_SIZE) as u64,
            ..BucketMeta::default()
        };

        let meta_updates = StateUpdates {
            data: bucket_ids
                .iter()
                .map(|&id| {
                    (
                        bucket_metadata_key(id),
                        (
                            Some(BucketMeta::default().into()),
                            Some(new_metadata.into()),
                        ),
                    )
                })
                .collect(),
        };

        let store = MemStore::new();
        let (root, trie_updates) = StateRoot::new(&store).update_fin(&meta_updates).unwrap();
        store.update_state(meta_updates);
        store.update_trie(trie_updates);

        // Create witness with explicit bucket IDs (no plain keys)
        let witness = Witness::create(bucket_ids, [], &BTreeMap::new(), &store).unwrap();

        assert_eq!(witness.state_root().unwrap(), root);
        assert!(witness.verify().is_ok());
        assert!(bucket_ids
            .iter()
            .all(|&id| witness.metadata(id).unwrap() == new_metadata));
    }

    /// A block that resizes a bucket must give the same root through the witness as through the
    /// full store. `test-bucket-resize` maps keys into a few buckets and defaults to a 1% load
    /// factor, so resizes happen with a small state.
    #[cfg(feature = "test-bucket-resize")]
    #[test]
    fn resize_block_replayed_on_the_witness_matches_the_store() {
        let store = MemStore::new();
        let key = |i: u32| format!("key-{i:08}").into_bytes();
        let existing: BTreeMap<Vec<u8>, Option<Vec<u8>>> =
            (0..300).map(|i| (key(i), Some(vec![1u8; 8]))).collect();
        apply_block(
            &store,
            EphemeralSaltState::new(&store)
                .update_fin(&existing)
                .unwrap(),
        );

        let block: BTreeMap<Vec<u8>, Option<Vec<u8>>> =
            (300..1000).map(|i| (key(i), Some(vec![2u8; 8]))).collect();
        let expected = EphemeralSaltState::new(&store).update_fin(&block).unwrap();
        assert!(
            expected.data.keys().any(|k| k.is_in_meta_bucket()),
            "the block must resize"
        );
        let (expected_root, _) = StateRoot::new(&store).update_fin(&expected).unwrap();

        // The builder does not replay on its witness, and takes no counts.
        let created = Witness::create([], block.keys(), &block, &store).unwrap();
        assert!(created.used_slots.is_empty());

        // The validator's witness holds the store's count of every bucket the block
        // resizes, before the replay starts.
        let witness = Witness::from(created.salt_witness);
        for metadata_key in expected.data.keys().filter(|k| k.is_in_meta_bucket()) {
            let bucket_id = bucket_id_from_metadata_key(*metadata_key);
            assert_eq!(
                witness.used_slots.get(&bucket_id).copied(),
                Some(store.bucket_used_slots(bucket_id).unwrap())
            );
        }

        let replayed = EphemeralSaltState::new(&witness)
            .update_fin(&block)
            .unwrap();
        assert_eq!(replayed, expected);
        let (root, _) = StateRoot::new(&witness).update_fin(&replayed).unwrap();
        assert_eq!(root, expected_root);
    }

    /// The bytes of `witness`'s SALT witness, as the proof byte-identity tests compare them.
    fn encode_salt_witness(witness: &Witness) -> Vec<u8> {
        bincode::serde::encode_to_vec(&witness.salt_witness, bincode::config::legacy()).unwrap()
    }

    /// A node-polynomial cache hit must reproduce the miss byte for byte: the same inputs
    /// witnessed twice serialize identically (the second pass is served from the cache), and
    /// the witness still verifies.
    #[test]
    fn cached_node_polynomials_reproduce_the_witness_byte_for_byte() {
        let mut rng = StdRng::seed_from_u64(7);
        let kvs: HashMap<_, _> = (0..64)
            .map(|_| (mock_data(&mut rng, 20), Some(mock_data(&mut rng, 40))))
            .collect();
        let store = MemStore::new();
        apply_block(
            &store,
            EphemeralSaltState::new(&store).update_fin(&kvs).unwrap(),
        );

        let build = || Witness::create([], kvs.keys(), &BTreeMap::new(), &store).unwrap();
        let first = encode_salt_witness(&build());
        let second = encode_salt_witness(&build());
        assert_eq!(first, second, "a cache hit must not change the proof");
        build().verify().unwrap();
    }

    /// A witness built with its block's refresh verifies, and the next block's witness over
    /// the refreshed entries serializes identically when built twice and still verifies: a
    /// wrong refreshed entry on those paths would fail its verification.
    #[test]
    fn witness_over_refreshed_polynomials_verifies_and_is_stable() {
        let TwoBlocks {
            store,
            kvs_b,
            updates_b,
            trie_b,
        } = two_block_fixture(11);
        let plain_b: BTreeMap<_, _> = kvs_b
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        let refresh = NodePolyRefresh {
            trie_updates: &trie_b,
            state_updates: &updates_b,
        };
        let witness_b =
            Witness::create_with_refresh([], core::iter::empty(), &plain_b, &store, Some(&refresh))
                .unwrap();
        witness_b.verify().unwrap();

        store.update_state(updates_b);
        store.update_trie(trie_b);
        let build = || Witness::create([], kvs_b.keys(), &BTreeMap::new(), &store).unwrap();
        let first = encode_salt_witness(&build());
        let second = encode_salt_witness(&build());
        assert_eq!(first, second, "a refreshed entry must not change the proof");
        build().verify().unwrap();
    }

    #[test]
    fn test_verify_rejects_extra_and_missing_direct_lookup_entries() {
        let store = MemStore::new();
        let plain_key = test_keys_with_known_mappings()[0].clone();
        setup_state_with_keys(vec![plain_key.clone()], &store);
        let witness = Witness::create([], &[plain_key.clone()], &BTreeMap::new(), &store).unwrap();
        let salt_key = witness.direct_lookup_tbl[&plain_key];
        assert!(witness.verify().is_ok());

        let mut with_extra = witness.clone();
        with_extra
            .direct_lookup_tbl
            .insert(b"phantom".to_vec(), salt_key);
        assert!(matches!(
            with_extra.verify(),
            Err(ProofError::InvalidLookupTable { .. })
        ));

        let mut with_missing = witness;
        with_missing.direct_lookup_tbl.remove(&plain_key);
        assert!(matches!(
            with_missing.verify(),
            Err(ProofError::InvalidLookupTable { .. })
        ));
    }

    #[test]
    fn test_from_handles_malformed_salt_values_without_panic() {
        let bucket_id = 100_000;
        let max_val = SaltValue::new(&[1u8; 20], &[2u8; MAX_SALT_VALUE_BYTES - 22]);
        let mut key_len_overrun = SaltValue::new(&[3u8; 20], &[]);
        key_len_overrun.data[0] = u8::MAX;
        let mut value_len_overrun = SaltValue::new(&[2u8; 20], &[3u8; MAX_SALT_VALUE_BYTES - 22]);
        value_len_overrun.data[1] = 73;
        let mut overrun_meta = SaltValue::from(BucketMeta::default());
        overrun_meta.data[0] = (MAX_SALT_VALUE_BYTES - 1) as u8;

        let mut kvs: BTreeMap<SaltKey, Option<SaltValue>> = (0..MIN_BUCKET_SIZE as u64)
            .map(|slot| (SaltKey::from((bucket_id, slot)), None))
            .collect();
        kvs.insert(bucket_metadata_key(bucket_id), Some(overrun_meta));
        kvs.insert(
            SaltKey::from((NUM_META_BUCKETS as BucketId - 1, 0)),
            Some(SaltValue::new(&[9u8; 20], &[9u8; 32])),
        );
        let first_data_val = SaltValue::new(&[8u8; 20], &[8u8; 32]);
        let first_data_key = SaltKey::from((NUM_META_BUCKETS as BucketId, 0));
        kvs.insert(first_data_key, Some(first_data_val.clone()));
        kvs.insert(SaltKey::from((bucket_id, 0)), Some(max_val.clone()));
        kvs.insert(SaltKey::from((bucket_id, 1)), Some(key_len_overrun));
        kvs.insert(SaltKey::from((bucket_id, 2)), Some(value_len_overrun));

        let witness = witness_of(kvs);
        assert_eq!(witness.direct_lookup_tbl.len(), 2);
        assert_eq!(
            witness.direct_lookup_tbl.get(first_data_val.key()),
            Some(&first_data_key)
        );
        assert_eq!(
            witness.direct_lookup_tbl.get(max_val.key()),
            Some(&SaltKey::from((bucket_id, 0)))
        );
        assert!(witness.used_slots.is_empty());
    }
}
