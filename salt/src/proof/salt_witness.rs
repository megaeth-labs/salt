//! Salt witness implementation for stateless validation.
//!
//! This module provides the `SaltWitness` data structure, which contains a subset
//! of state data along with cryptographic proofs for stateless validation. The witness
//! enforces critical security properties to prevent state manipulation attacks.
use crate::{
    constant::{MAX_SUBTREE_LEVELS, META_BUCKET_SIZE, ROOT_NODE_ID},
    proof::{subtrie::NodePolyRefresh, ProofError, SaltProof},
    traits::{StateReader, TrieReader},
    types::*,
};
use core::ops::{Range, RangeInclusive};

use salt_macros::{iter, prelude::*};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, format, vec::Vec};

/// Salt witness for stateless validation with security guarantees.
///
/// A `SaltWitness` contains a curated subset of state data along with cryptographic
/// proofs that allow stateless validators to verify state transitions without having
/// access to the full state tree.
///
/// # Security Model
///
/// The witness enforces a critical distinction between three types of keys:
///
/// ## Key States
/// 1. **Witnessed Existing**: Key is in the witness with a value (`Some(Some(value))`)
/// 2. **Witnessed Non-existent**: Key is in the witness as absent (`Some(None)`)
/// 3. **Unknown**: Key is not included in the witness at all (`None`)
///
/// ## Security Properties
///
/// - **No State Hiding**: A malicious prover cannot make an existing key appear
///   as non-existent by omitting it from the witness. Unknown keys always return
///   errors, preventing confusion with proven non-existence.
///
/// - **Proof Integrity**: The cryptographic proof ensures that all witnessed data
///   (both existing and non-existent) is correctly authenticated against the state root.
///
/// - **No Range Manipulation**: Range queries are disabled to prevent selective
///   omission attacks where a prover hides some keys while including others in a range.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SaltWitness {
    /// All witnessed data in this proof, including both metadata and regular
    /// key-value pairs.
    /// - `Some(value)`: Key exists with the given value
    /// - `None`: Key does not exist
    /// - Missing key: Key not witnessed (unknown)
    ///
    /// Unlike regular data buckets, metadata bucket slots can never be empty.
    /// Default metadata is stored explicity as `Some(SaltValue)`, not `None`,
    /// to simplify the witness code.
    pub kvs: BTreeMap<SaltKey, Option<SaltValue>>,

    /// Cryptographic proof authenticating all witnessed data
    pub proof: SaltProof,
}

impl SaltWitness {
    /// Creates a salt witness for a given set of keys with their cryptographic proof.
    ///
    /// This method constructs a witness that includes the specified keys' data along
    /// with a cryptographic proof that authenticates the data against the state root.
    /// Every key is cryptographically proven to either exist (with its value) or not
    /// exist.
    ///
    /// # Arguments
    /// * `keys` - The set of salt keys to include in the witness
    /// * `store` - The storage backend providing access to state data
    ///
    /// # Returns
    /// * `Ok(SaltWitness)` - A witness containing the requested keys' data and their proof
    /// * `Err(ProofError)` - If reading any key fails or proof generation fails
    ///
    /// # Notes
    /// - For metadata keys, retrieves bucket metadata instead of regular values
    /// - For regular keys, retrieves their values (or None if non-existent)
    /// - The proof is generated for all requested keys to ensure completeness
    pub fn create<Store>(keys: &[SaltKey], store: &Store) -> Result<SaltWitness, ProofError>
    where
        Store: StateReader + TrieReader,
    {
        Self::create_with_refresh(keys, store, None)
    }

    /// [`Self::create`], additionally advancing the node-polynomial cache with `refresh`, the
    /// witnessed block's own transition, once this witness's polynomials are resolved (see
    /// [`NodePolyRefresh`]). The witness itself is the same with or without a refresh.
    pub fn create_with_refresh<Store>(
        keys: &[SaltKey],
        store: &Store,
        refresh: Option<&NodePolyRefresh<'_>>,
    ) -> Result<SaltWitness, ProofError>
    where
        Store: StateReader + TrieReader,
    {
        let kvs = iter!(keys)
            .map(|&salt_key| {
                let value = if salt_key.is_in_meta_bucket() {
                    let bucket_id = try_bucket_id_from_metadata_key(salt_key).ok_or(
                        ProofError::InvalidSaltKey {
                            key: salt_key,
                            capacity: META_BUCKET_SIZE as u64,
                        },
                    )?;
                    store.metadata(bucket_id).map(|meta| Some(meta.into()))
                } else {
                    // Handle regular data keys
                    store.value(salt_key)
                }
                .map_err(|e| ProofError::StateReadError {
                    reason: format!("Failed to read key: {e:?}"),
                })?;
                Ok((salt_key, value))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;

        let proof = SaltProof::create_with_refresh(kvs.keys().copied(), store, refresh)?;
        Ok(SaltWitness { kvs, proof })
    }

    /// Returns the state root computed from the witness's root commitment.
    ///
    /// # Returns
    /// - `Ok(ScalarBytes)` - The 32-byte state root
    /// - `Err(ProofError)` - If the root commitment is not in the witness
    pub fn state_root(&self) -> Result<ScalarBytes, ProofError> {
        let root_commitment = self
            .commitment(ROOT_NODE_ID)
            .map_err(|_| ProofError::MissingRootCommitment)?;
        Ok(hash_commitment(root_commitment))
    }

    /// Verify the salt witness against the internal state root.
    ///
    /// This method verifies that the witness correctly represents the state by
    /// checking the cryptographic proof. Importantly, it preserves the distinction
    /// between non-existent values (None) and existing values (Some) in the proof.
    ///
    /// # Security Note
    ///
    /// This verification ensures that:
    /// - All witnessed keys are correctly proven against the internal state root
    /// - Non-existent values (None) are properly verified as absent
    /// - The proof cannot be manipulated to hide or fabricate state
    pub fn verify_proof(&self) -> Result<(), ProofError> {
        let root = self.state_root()?;
        self.proof.check(&self.kvs, root)?;

        // Validate every witnessed metadata entry and bind it to `proof.levels` and slot bounds.
        for (&salt_key, opt_val) in self.kvs.range(METADATA_KEYS_RANGE) {
            let bucket_id =
                try_bucket_id_from_metadata_key(salt_key).ok_or(ProofError::InvalidSaltKey {
                    key: salt_key,
                    capacity: META_BUCKET_SIZE as u64,
                })?;
            let Some(meta) = opt_val.as_ref().and_then(|v| BucketMeta::try_from(v).ok()) else {
                return Err(ProofError::StateReadError {
                    reason: format!("Invalid metadata entry for key {salt_key:?}"),
                });
            };
            if let Some(&level) = self.proof.levels.get(&bucket_id) {
                let expected = (MAX_SUBTREE_LEVELS - subtree_root_level(meta.capacity)) as u8;
                if level != expected {
                    return Err(ProofError::StateReadError {
                        reason: format!(
                            "Bucket {bucket_id} level {level} != expected {expected} \
                             for capacity {}",
                            meta.capacity
                        ),
                    });
                }
                let (&key, _) = self
                    .kvs
                    .range(SaltKey::bucket_range(bucket_id, bucket_id))
                    .next_back()
                    .expect("verified proof.levels only contains buckets present in kvs");
                if key.slot_id() >= meta.capacity {
                    return Err(ProofError::InvalidSaltKey {
                        key,
                        capacity: meta.capacity,
                    });
                }
            }
        }

        Ok(())
    }
}

impl StateReader for SaltWitness {
    type Error = SaltError;

    /// Retrieves a state value by key from the witness.
    ///
    /// # Security Model
    ///
    /// This method enforces a critical distinction for stateless validation:
    /// - `Ok(Some(value))` - Key exists with the given value (witnessed)
    /// - `Ok(None)` - Key is proven to not exist (witnessed as absent)
    /// - `Err(_)` - Key was not included in the witness (unknown state)
    ///
    /// **Security Property**: A malicious prover cannot make an unknown key appear
    /// as non-existent by omitting it from the witness. Unknown keys will always
    /// return an error, preventing state manipulation attacks.
    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        match self.kvs.get(&key) {
            Some(Some(value)) => Ok(Some(value.clone())), // Key exists with value
            Some(None) => Ok(None),                       // Key witnessed as non-existent
            None => Err(SaltError::NotInWitness { what: "Key" }), // Unknown - not witnessed
        }
    }

    /// Range queries are not supported for SaltWitness.
    ///
    /// # Security Rationale
    ///
    /// Range queries cannot be safely implemented for witnesses because we cannot
    /// guarantee that all keys in the requested range are included in the witness.
    /// A malicious prover could selectively omit keys from the witness, making
    /// them appear as non-existent when they are actually unknown.
    ///
    /// **For stateless validation**: Use individual `value()` calls instead of
    /// range queries. This ensures proper distinction between unknown and
    /// non-existent keys.
    fn entries(
        &self,
        _range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "SaltWitness::Range queries",
        })
    }

    /// Retrieves metadata for a specific bucket from the witness.
    ///
    /// This method only provides metadata for buckets that were included in the
    /// proof during witness generation. The behavior depends on what was stored:
    ///
    /// - If explicit metadata was stored: returns that metadata as-is
    /// - If bucket was not included in proof: returns an error
    ///
    /// # Arguments
    /// * `bucket_id` - The ID of the bucket whose metadata to retrieve
    ///
    /// # Returns
    /// - `Ok(BucketMeta)` - The bucket's metadata if it was included in the proof
    /// - `Err(str)` - If the bucket was not included in the proof
    ///
    /// # Note
    /// This method will never fabricate metadata for unknown buckets, ensuring proof integrity.
    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        let metadata_key = bucket_metadata_key(bucket_id);
        match self.kvs.get(&metadata_key) {
            Some(Some(salt_value)) => {
                BucketMeta::try_from(salt_value).map_err(|_| SaltError::InvalidFormat {
                    message: "Failed to decode metadata from SaltValue",
                })
            }
            Some(None) => Err(SaltError::InvalidFormat {
                message: "Metadata entry in witness cannot be None",
            }),
            None => Err(SaltError::NotInWitness { what: "Metadata" }),
        }
    }

    /// Counts occupied slots in a bucket by checking every slot in the witness.
    ///
    /// This method provides an accurate count of occupied slots, but only if ALL slots
    /// in the bucket are included in the witness. If any slot is missing from the witness,
    /// this method returns an error to maintain security guarantees.
    ///
    /// # Security Model
    ///
    /// - **Complete coverage required**: Returns error if ANY slot in the bucket is not witnessed
    /// - **No partial counts**: Either counts ALL slots accurately or fails with error
    /// - **Malicious prover protection**: Cannot be tricked by selective slot omission
    ///
    /// # Arguments
    ///
    /// * `bucket_id` - The bucket ID to count slots for
    ///
    /// # Returns
    ///
    /// - `Ok(count)` - Number of occupied slots if all slots are witnessed
    /// - `Err(_)` - If bucket metadata is missing or any slot is not witnessed
    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        // Follow the convention of the default implementation
        if !is_valid_data_bucket(bucket_id) {
            return Ok(0);
        }

        // Get bucket metadata to determine capacity
        let metadata = self.metadata(bucket_id)?;
        let capacity = metadata.capacity;

        let mut used_count = 0u64;

        // Check every slot in the bucket
        for slot in 0..capacity {
            let salt_key = SaltKey::from((bucket_id, slot));
            // Returns error if any slot is not witnessed (`Err` from `value()`)
            if self.value(salt_key)?.is_some() {
                used_count += 1;
            }
        }

        Ok(used_count)
    }

    fn plain_value_fast(&self, _plain_key: &[u8]) -> Result<SaltKey, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "SaltWitness::plain_value_fast",
        })
    }

    /// Retrieves the number of subtree levels for a bucket from the witness proof.
    ///
    /// Unlike the default implementation which calculates levels from bucket metadata,
    /// this method directly returns pre-computed levels stored in the proof. This is
    /// necessary because witnesses only contain partial state information and do not
    /// always have access to the bucket capacity.
    ///
    /// # Returns
    ///
    /// - `Ok(levels)` if the bucket's level information is included in the witness
    /// - `Err("Bucket root not in witness")` if the bucket root is not witnessed
    fn get_subtree_levels(&self, bucket_id: BucketId) -> Result<usize, Self::Error> {
        self.proof
            .subtree_levels(bucket_id)
            .ok_or(SaltError::NotInWitness {
                what: "Bucket root",
            })
    }
}

impl TrieReader for SaltWitness {
    type Error = SaltError;

    /// Retrieves the commitment for a specific trie node from the witness.
    ///
    /// # Security Model
    ///
    /// This method enforces the same security properties as other SaltWitness methods:
    /// - Returns the commitment if the node is witnessed in the proof
    /// - Returns an error if the node is not included in the witness
    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.proof
            .node_commitment(node_id)
            .ok_or(SaltError::NotInWitness { what: "Trie node" })
    }

    /// Range queries are not supported for SaltWitness.
    ///
    /// **For stateless validation**: Use individual `commitment()` calls instead
    /// of range queries. This ensures proper distinction between unknown and
    /// default-valued nodes.
    fn node_entries(
        &self,
        _range: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "SaltWitness::Range queries",
        })
    }
}

#[cfg(test)]
/// Helper function to create a mock SaltProof for testing
pub fn create_mock_proof() -> SaltProof {
    use crate::{empty_salt::EmptySalt, proof::SaltProof};

    // Create a minimal real proof using EmptySalt
    SaltProof::create([SaltKey(0)], &EmptySalt).unwrap()
}

#[cfg(test)]
/// Helper function to create a SaltWitness for testing
pub fn create_witness(
    bucket_id: BucketId,
    metadata: Option<BucketMeta>,
    slots: Vec<(u64, Option<SaltValue>)>,
) -> SaltWitness {
    let mut kvs = BTreeMap::new();

    if let Some(meta) = metadata {
        let metadata_key = bucket_metadata_key(bucket_id);
        kvs.insert(metadata_key, Some(meta.into()));
    }

    for (slot, val) in slots {
        let salt_key = SaltKey::from((bucket_id, slot));
        kvs.insert(salt_key, val);
    }

    SaltWitness {
        kvs,
        proof: create_mock_proof(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::test_utils::*;
    use crate::{
        constant::{MIN_BUCKET_SIZE, NUM_META_BUCKETS},
        mem_store::MemStore,
        proof::SerdeCommitment,
        state::state::EphemeralSaltState,
        state::updates::StateUpdates,
        trie::trie::StateRoot,
    };
    use banderwagon::{Element, Fr};
    use hashbrown::HashMap;
    use rand::{rngs::StdRng, SeedableRng};
    use std::vec;

    #[test]
    fn get_mini_trie() {
        let kvs = create_random_kv_pairs(1000);

        let mem_store = MemStore::new();

        // 1. Initialize the state & trie to represent the origin state.
        let initial_updates = EphemeralSaltState::new(&mem_store)
            .update_fin(&kvs)
            .unwrap();
        mem_store.update_state(initial_updates.clone());

        let mut trie = StateRoot::new(&mem_store);
        let (old_trie_root, initial_trie_updates) = trie.update_fin(&initial_updates).unwrap();

        mem_store.update_trie(initial_trie_updates);

        // 2. Suppose that 100 new kv pairs need to be inserted
        // after the execution of the block.
        let new_kvs = create_random_kv_pairs(100);

        let mut state = EphemeralSaltState::new(&mem_store).cache_read();
        let state_updates = state.update_fin(&new_kvs).unwrap();

        // Update the trie with the new inserts
        let (new_trie_root, mut trie_updates) = trie.update_fin(&state_updates).unwrap();

        let min_sub_tree_keys = state.cache.keys().copied().collect::<Vec<_>>();
        let salt_witness = SaltWitness::create(&min_sub_tree_keys, &mem_store).unwrap();

        // 3.options in prover node
        // 3.1 verify the salt witness
        assert_eq!(old_trie_root, salt_witness.state_root().unwrap());
        assert!(salt_witness.verify_proof().is_ok());

        // 3.2 create EphemeralSaltState from salt witness
        let mut prover_state = EphemeralSaltState::new(&salt_witness);

        // 3.3 prover client execute the same blocks, and get the same new_kvs
        let prover_updates = prover_state.update_fin(&new_kvs).unwrap();

        assert_eq!(state_updates, prover_updates);

        let mut prover_trie = StateRoot::new(&salt_witness);
        let (prover_trie_root, mut prover_trie_updates) =
            prover_trie.update_fin(&prover_updates).unwrap();

        trie_updates.sort_unstable_by_key(|(a, _)| *a);
        prover_trie_updates.sort_unstable_by_key(|(a, _)| *a);

        assert_eq!(trie_updates, prover_trie_updates);

        assert_eq!(new_trie_root, prover_trie_root);
    }

    #[test]
    fn test_error() {
        let kvs = create_random_kv_pairs(100);

        // 1. Initialize the state & trie to represent the origin state.
        let mem_store = MemStore::new();

        let initial_updates = EphemeralSaltState::new(&mem_store)
            .update_fin(&kvs)
            .unwrap();
        mem_store.update_state(initial_updates.clone());

        let mut trie = StateRoot::new(&mem_store);
        let (root, initial_trie_updates) = trie.update_fin(&initial_updates).unwrap();

        mem_store.update_trie(initial_trie_updates);

        // 2. Suppose that 100 new kv pairs need to be inserted
        // after the execution of the block.
        let mut rng = StdRng::seed_from_u64(42);
        let pk = mock_data(&mut rng, 52);
        let pv = Some(mock_data(&mut rng, 32));

        let mut state = EphemeralSaltState::new(&mem_store);
        state.update_fin(vec![(&pk, &pv)]).unwrap();

        let min_sub_tree_keys = state.cache.keys().copied().collect::<Vec<_>>();
        let salt_witness_res = SaltWitness::create(&min_sub_tree_keys, &mem_store).unwrap();

        assert_eq!(root, salt_witness_res.state_root().unwrap());
        assert!(salt_witness_res.verify_proof().is_ok());
    }

    #[test]
    fn test_state_reader_for_witness() {
        let kvs = create_random_kv_pairs(1000);

        // 1. Initialize the state & trie to represent the origin state.
        let mem_store = MemStore::new();

        let initial_updates = EphemeralSaltState::new(&mem_store)
            .update_fin(&kvs)
            .unwrap();
        mem_store.update_state(initial_updates.clone());

        let mut trie = StateRoot::new(&mem_store);
        let (_, initial_trie_updates) = trie.update_fin(&initial_updates).unwrap();

        mem_store.update_trie(initial_trie_updates);

        // 2. Suppose that 100 new kv pairs need to be inserted
        // after the execution of the block.
        let new_kvs = create_random_kv_pairs(100);
        let mut state = EphemeralSaltState::new(&mem_store);
        state.update_fin(&new_kvs).unwrap();

        let min_sub_tree_keys = state.cache.keys().copied().collect::<Vec<_>>();

        let salt_witness = SaltWitness::create(&min_sub_tree_keys, &mem_store).unwrap();

        // use the old state
        for key in min_sub_tree_keys {
            let witness_value = salt_witness.value(key).unwrap();
            let state_value = mem_store.value(key).unwrap();
            assert_eq!(witness_value, state_value);
        }
    }

    fn create_random_kv_pairs(l: usize) -> HashMap<Vec<u8>, Option<Vec<u8>>> {
        let mut rng = StdRng::seed_from_u64(42);
        let mut res = HashMap::new();

        // Create shorter keys/values (simulating account-like data)
        (0..l / 2).for_each(|_| {
            let pk = mock_data(&mut rng, 20);
            let pv = Some(mock_data(&mut rng, 40));
            res.insert(pk, pv);
        });

        // Create longer keys/values (simulating storage-like data)
        (l / 2..l).for_each(|_| {
            let pk = mock_data(&mut rng, 52);
            let pv = Some(mock_data(&mut rng, 32));
            res.insert(pk, pv);
        });
        res
    }

    /// Test all three cases of the SaltWitness::metadata() method
    #[test]
    fn test_salt_witness_metadata_cases() {
        let mock_salt_value = SaltValue::new(&[1u8; 32], &[2u8; 32]);

        // Use valid data bucket IDs (>= NUM_META_BUCKETS)
        let bucket1 = NUM_META_BUCKETS as u32;
        let bucket2 = NUM_META_BUCKETS as u32 + 1;
        let bucket3 = NUM_META_BUCKETS as u32 + 2;

        // Test Case 1: Explicit metadata present (Some(Some(meta)))
        let explicit_meta = BucketMeta {
            nonce: 42,
            capacity: 512,
            ..Default::default()
        };

        let mut kvs = BTreeMap::new();
        let metadata_key = bucket_metadata_key(bucket1);
        kvs.insert(metadata_key, Some(explicit_meta.into()));

        let witness = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };

        let result = witness.metadata(bucket1).unwrap();
        assert_eq!(result.nonce, 42);
        assert_eq!(result.capacity, 512);

        // Test Case 2: Default metadata case
        let default_meta = BucketMeta::default();
        let mut kvs = BTreeMap::new();
        let metadata_key = bucket_metadata_key(bucket2);
        kvs.insert(metadata_key, Some(default_meta.into()));

        // Add some kvs for used count calculation
        kvs.insert(
            SaltKey::from((bucket2, 0u64)),
            Some(mock_salt_value.clone()),
        );
        kvs.insert(
            SaltKey::from((bucket2, 1u64)),
            Some(mock_salt_value.clone()),
        );
        kvs.insert(
            SaltKey::from((bucket2, 5u64)),
            Some(mock_salt_value.clone()),
        );

        let witness = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };

        let result = witness.metadata(bucket2).unwrap();
        assert_eq!(result.nonce, 0); // Default value
        assert_eq!(result.capacity, MIN_BUCKET_SIZE as u64); // Default value
        assert_eq!(result.used, None); // Cannot compute reliably from partial witness

        // Test Case 3: Bucket not in proof (None)
        let witness = SaltWitness {
            kvs: BTreeMap::new(), // Empty - bucket not in proof
            proof: create_mock_proof(),
        };

        let result = witness.metadata(bucket3);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            SaltError::NotInWitness { what: "Metadata" }
        );
    }

    /// Test that verifies the security properties of SaltWitness StateReader
    /// implementation.
    ///
    /// This test ensures that the witness correctly distinguishes between:
    /// - Witnessed existing values (Ok(Some(value)))
    /// - Witnessed non-existent values (Ok(None))
    /// - Unknown values not in witness (Err)
    ///
    /// This prevents state manipulation attacks where a malicious prover
    /// could make unknown values appear as non-existent.
    #[test]
    fn test_witness_state_reader_security() {
        // Setup test keys
        let key_exists = SaltKey::from((100000, 1)); // Will be witnessed as existing
        let key_nonexistent = SaltKey::from((100000, 2)); // Will be witnessed as non-existent
        let key_unknown = SaltKey::from((100000, 3)); // Will NOT be in witness (unknown)

        // Create witness with partial data
        let mut kvs = BTreeMap::new();
        kvs.insert(key_exists, Some(SaltValue::new(&[1; 32], &[2; 32]))); // Exists
        kvs.insert(key_nonexistent, None); // Proven non-existent
                                           // key_unknown is intentionally omitted (unknown)

        let witness = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };

        // Test witnessed existing key
        match witness.value(key_exists) {
            Ok(Some(_)) => {} // Correct: witnessed as existing
            other => panic!("Expected Ok(Some(_)), got {:?}", other),
        }

        // Test witnessed non-existent key
        match witness.value(key_nonexistent) {
            Ok(None) => {} // Correct: witnessed as non-existent
            other => panic!("Expected Ok(None), got {:?}", other),
        }

        // Test unknown key (not in witness) - CRITICAL SECURITY TEST
        match witness.value(key_unknown) {
            Err(_) => {}, // Correct: unknown key returns error
            Ok(None) => panic!("SECURITY VIOLATION: Unknown key returned Ok(None) - could be exploited by malicious prover!"),
            Ok(Some(_)) => panic!("SECURITY VIOLATION: Unknown key returned Ok(Some(_)) - impossible case!"),
        }

        // Test that range queries are disabled for security
        assert!(witness.entries(key_exists..=key_unknown).is_err());

        // Test that bucket_used_slots requires complete bucket witness
        assert!(witness.bucket_used_slots(100000).is_err());

        // Test metadata security properties
        let bucket_exists = 100000;
        let bucket_default = 100001;
        let bucket_unknown = 100002;

        let mut kvs = BTreeMap::new();
        let meta_key_exists = bucket_metadata_key(bucket_exists);
        kvs.insert(
            meta_key_exists,
            Some(
                BucketMeta {
                    nonce: 42,
                    capacity: 512,
                    used: Some(10),
                }
                .into(),
            ),
        );
        let meta_key_default = bucket_metadata_key(bucket_default);
        kvs.insert(meta_key_default, Some(BucketMeta::default().into())); // Default metadata
                                                                          // bucket_unknown intentionally omitted

        let witness_meta = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };

        // Existing metadata
        assert!(witness_meta.metadata(bucket_exists).is_ok());

        // Default metadata
        let default_meta = witness_meta.metadata(bucket_default).unwrap();
        assert_eq!(default_meta.nonce, 0);
        assert_eq!(default_meta.capacity, MIN_BUCKET_SIZE as u64);
        assert_eq!(default_meta.used, None); // Cannot compute from partial witness

        // Unknown metadata - should error
        assert!(witness_meta.metadata(bucket_unknown).is_err());
    }

    #[test]
    fn test_state_root_missing_root_commitment_errors() {
        let bucket_id = 100000;
        let mut witness = create_witness(
            bucket_id,
            Some(BucketMeta::default()),
            vec![(0, None), (1, None)],
        );
        witness.proof.parents_commitments.remove(ROOT_NODE_ID);

        assert!(matches!(
            witness.state_root(),
            Err(ProofError::MissingRootCommitment)
        ));
    }

    #[test]
    fn test_get_subtree_levels_missing_bucket_errors() {
        let witness = SaltWitness {
            kvs: BTreeMap::new(),
            proof: create_mock_proof(),
        };

        assert_eq!(
            witness
                .get_subtree_levels(NUM_META_BUCKETS as BucketId)
                .unwrap_err(),
            SaltError::NotInWitness {
                what: "Bucket root"
            }
        );
    }

    /// Contract pin: a witness must never claim direct-lookup ability; the
    /// caller falls back to the SHI search over witnessed slots.
    #[test]
    fn test_plain_value_fast_is_unsupported() {
        let witness = SaltWitness {
            kvs: BTreeMap::new(),
            proof: create_mock_proof(),
        };

        assert_eq!(
            witness.plain_value_fast(b"any-key"),
            Err(SaltError::UnsupportedOperation {
                operation: "SaltWitness::plain_value_fast"
            })
        );
    }

    #[test]
    fn test_bucket_used_slots_meta_bucket_returns_zero_without_metadata() {
        let witness = SaltWitness {
            kvs: BTreeMap::new(),
            proof: create_mock_proof(),
        };

        assert_eq!(
            witness
                .bucket_used_slots(NUM_META_BUCKETS as BucketId - 1)
                .unwrap(),
            0
        );
    }

    #[test]
    fn test_metadata_none_entry_returns_error() {
        let bucket_id = NUM_META_BUCKETS as BucketId;
        let mut kvs = BTreeMap::new();
        kvs.insert(bucket_metadata_key(bucket_id), None);
        let witness = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };

        assert_eq!(
            witness.metadata(bucket_id),
            Err(SaltError::InvalidFormat {
                message: "Metadata entry in witness cannot be None",
            })
        );
    }

    #[test]
    fn test_verify_proof_rejects_tampered_kv_value() {
        let mut rng = StdRng::seed_from_u64(99);
        let kvs: HashMap<_, _> = [(mock_data(&mut rng, 20), Some(mock_data(&mut rng, 40)))]
            .iter()
            .cloned()
            .collect();

        let store = MemStore::new();
        let updates = EphemeralSaltState::new(&store).update_fin(&kvs).unwrap();
        store.update_state(updates.clone());
        let (_, trie_updates) = StateRoot::new(&store).update_fin(&updates).unwrap();
        store.update_trie(trie_updates);

        let salt_key = *updates.data.keys().next().unwrap();
        let mut witness = SaltWitness::create(&[salt_key], &store).unwrap();
        witness
            .kvs
            .insert(salt_key, Some(SaltValue::new(&[0xaa; 20], &[0xbb; 40])));

        assert!(witness.verify_proof().is_err());
    }

    /// Comprehensive tests for the bucket_used_slots method.
    ///
    /// Tests all scenarios:
    /// - Error when bucket metadata is missing
    /// - Successful counting with fully witnessed bucket
    /// - Error when some slots are not witnessed
    /// - Correct counting with mix of occupied and empty slots
    /// - Handling of default metadata buckets
    #[test]
    fn test_bucket_used_slots() {
        let bucket_id = 100000;
        let val = SaltValue::new(&[1u8; 32], &[2u8; 32]);

        // Test 1: Missing metadata
        let witness = create_witness(bucket_id, None, vec![]);
        assert_eq!(
            witness.bucket_used_slots(bucket_id).unwrap_err(),
            SaltError::NotInWitness { what: "Metadata" }
        );

        // Test 2: Fully witnessed bucket
        let meta = BucketMeta {
            nonce: 0,
            capacity: 8,
            used: Some(3),
        };
        let slots = vec![
            (0, Some(val.clone())),
            (1, None),
            (2, Some(val.clone())),
            (3, None),
            (4, None),
            (5, Some(val.clone())),
            (6, None),
            (7, None),
        ];
        let witness = create_witness(bucket_id, Some(meta), slots);
        assert_eq!(witness.bucket_used_slots(bucket_id).unwrap(), 3);

        // Test 3: Partial witness (missing slots)
        let meta = BucketMeta {
            nonce: 0,
            capacity: 5,
            used: None,
        };
        let slots = vec![(0, Some(val.clone())), (1, None), (2, Some(val.clone()))];
        let witness = create_witness(bucket_id, Some(meta), slots);
        assert_eq!(
            witness.bucket_used_slots(bucket_id).unwrap_err(),
            SaltError::NotInWitness { what: "Key" }
        );

        // Test 4: Empty bucket
        let meta = BucketMeta {
            nonce: 0,
            capacity: 3,
            used: None,
        };
        let slots = vec![(0, None), (1, None), (2, None)];
        let witness = create_witness(bucket_id, Some(meta), slots);
        assert_eq!(witness.bucket_used_slots(bucket_id).unwrap(), 0);

        // Test 5: Default metadata bucket
        let mut kvs = BTreeMap::new();
        let metadata_key = bucket_metadata_key(bucket_id);
        kvs.insert(metadata_key, Some(BucketMeta::default().into()));
        for slot in 0..MIN_BUCKET_SIZE as u64 {
            let val_opt = if slot % 3 == 0 {
                Some(val.clone())
            } else {
                None
            };
            kvs.insert(SaltKey::from((bucket_id, slot)), val_opt);
        }
        let witness = SaltWitness {
            kvs,
            proof: create_mock_proof(),
        };
        let expected = (MIN_BUCKET_SIZE as u64).div_ceil(3);
        assert_eq!(witness.bucket_used_slots(bucket_id).unwrap(), expected);
    }

    /// Test that verifies the security properties of SaltWitness TrieReader
    /// implementation.
    ///
    /// This test ensures that the TrieReader correctly distinguishes between:
    /// - Witnessed nodes (returns commitment)
    /// - Unknown nodes not in witness (returns error)
    ///
    /// This prevents state manipulation attacks where a malicious prover
    /// could omit critical trie nodes to hide state modifications.
    #[test]
    fn test_witness_trie_reader_security() {
        // Build witness with two witnessed nodes
        let mut proof = create_mock_proof();
        let gen = Element::prime_subgroup_generator();
        let c1 = SerdeCommitment::from(gen * Fr::from(1u64));
        let c2 = SerdeCommitment::from(gen * Fr::from(2u64));
        proof.parents_commitments = [(12345, c1), (67890, c2)].into();

        let witness = SaltWitness {
            kvs: BTreeMap::new(),
            proof,
        };

        // Witnessed nodes return correct commitments
        assert_eq!(witness.commitment(12345).unwrap(), c1.as_bytes());
        assert_eq!(witness.commitment(67890).unwrap(), c2.as_bytes());

        // Unknown nodes must return errors (critical security test)
        assert!(
            witness.commitment(99999).is_err(),
            "SECURITY: Unknown node must return error, not default!"
        );

        // Range queries must be disabled
        assert!(
            witness.node_entries(0..1000).is_err(),
            "SECURITY: Range queries must be disabled!"
        );
    }

    #[test]
    fn test_default_bucket_meta_proof() {
        let mem_store = MemStore::new();

        let mut trie = StateRoot::new(&mem_store);
        let (root, _) = trie.update_fin(&StateUpdates::default()).unwrap();

        let bucket_id: BucketId = 100000;
        let salt_key = bucket_metadata_key(bucket_id);
        let witness = SaltWitness::create(&[salt_key], &mem_store).unwrap();
        assert_eq!(root, witness.state_root().unwrap());
        assert!(witness.verify_proof().is_ok());
    }

    #[test]
    fn test_salt_witness_create_rejects_invalid_metadata_keys() {
        let store = MemStore::new();
        for bad_key in [
            SaltKey::from((0u32, 0u64)),
            SaltKey::from((255u32, (META_BUCKET_SIZE - 1) as u64)),
            SaltKey::from((256u32, META_BUCKET_SIZE as u64)),
            SaltKey::from((256u32, (1u64 << 32) | 7)),
        ] {
            assert!(matches!(
                SaltWitness::create(&[bad_key], &store),
                Err(ProofError::InvalidSaltKey { key, capacity })
                    if key == bad_key && capacity == META_BUCKET_SIZE as u64
            ));
        }

        let first_valid_meta = SaltKey::from((256u32, 0u64));
        assert!(SaltWitness::create(&[first_valid_meta], &store).is_ok());
    }
}
