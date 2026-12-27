//! Prover for the Salt proof
use crate::{
    constant::{
        DOMAIN_SIZE, MAX_SUBTREE_LEVELS, METADATA_BUCKET_LEVEL, NUM_META_BUCKETS, TRIE_WIDTH_BITS,
    },
    proof::{
        shape::{connect_parent_id, logic_parent_id, sorted_parents_and_points},
        subtrie::create_sub_trie,
        ProofError, ProofResult,
    },
    traits::{StateReader, TrieReader},
    trie::{
        kv_hash_batch::{kv_hash_values_into, EMPTY_SLOT_FR},
        node_utils::get_child_node,
        trie::{shared_committer, DEFAULT_CRS},
    },
    types::{hash_commitment, CommitmentBytes, NodeId, SaltKey, SaltValue, MAX_SALT_VALUE_BYTES},
    BucketId, ScalarBytes,
};
use banderwagon::AffineElement;
use ipa_multipoint::{
    lagrange_basis::PrecomputedWeights,
    multiproof::{IndexedQuery, MultiPoint, MultiPointProof},
    transcript::Transcript,
};

use crate::Lazy;
use salt_macros::sort_unstable;
use serde::{
    de::{Error as _, MapAccess, Visitor},
    ser::SerializeMap,
    Deserialize, Deserializer, Serialize, Serializer,
};
use std::collections::BTreeMap;
use std::{format, string::ToString, vec::Vec};

use core::fmt;
use hashbrown::HashMap;
use rustc_hash::FxBuildHasher;
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

// The commitment types stay reachable at their paths in this module.
pub use crate::proof::commitments::{parents_commitments_serde, PathCommitments, SerdeCommitment};

/// Create a new CRS.
pub static PRECOMPUTED_WEIGHTS: Lazy<PrecomputedWeights> =
    Lazy::new(|| PrecomputedWeights::new(DOMAIN_SIZE));

/// Serde wrapper for `MultiPointProof`.
#[derive(Debug, Clone, PartialEq)]
pub struct SerdeMultiPointProof(pub MultiPointProof);

impl Serialize for SerdeMultiPointProof {
    /// Serializes the MultiPointProof to its byte representation.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0
            .to_bytes()
            .map_err(|e| serde::ser::Error::custom(e.to_string()))?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SerdeMultiPointProof {
    /// Deserializes from bytes back to MultiPointProof with the configured polynomial degree.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        MultiPointProof::from_bytes(&bytes, DOMAIN_SIZE)
            .map(SerdeMultiPointProof)
            .map_err(|e| serde::de::Error::custom(e.to_string()))
    }
}

/// Salt proof.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SaltProof {
    /// the node id of nodes in the path => node commitment
    pub parents_commitments: PathCommitments,

    /// the IPA proof
    pub proof: SerdeMultiPointProof,

    /// the level of the buckets trie
    /// used to let verifier determine the bucket trie level
    #[serde(with = "fx_hashmap_serde")]
    pub levels: FxHashMap<BucketId, u8>,
}

/// Hand-written (de)serialization for `levels` so the salt crate doesn't need
/// to enable `hashbrown/serde` (which transitively pulls in serde_core 1.0.221+
/// and breaks downstream alloy-tx-macros 1.0.23). Entries are emitted in
/// ascending key order to keep proof bytes deterministic across provers.
/// Also reused downstream (e.g. `stateless-core::LightWitness`) via `#[serde(with = "salt::fx_hashmap_serde")]`.
///
/// Deserialization rejects a duplicate `BucketId` and any level outside
/// `1..=MAX_SUBTREE_LEVELS`. A bucket at `MIN_BUCKET_SIZE` capacity has one
/// level (its single segment) and a bucket at `MAX_BUCKET_SIZE` has
/// `MAX_SUBTREE_LEVELS`, so no prover emits anything else, and the code that
/// turns a level back into a subtree shape (`parents_and_points`, and the
/// trie's `update_bucket_subtrees` via `get_subtree_levels`) is only defined on
/// that range.
///
/// It also rejects a metadata bucket whose level is not 1. Metadata buckets
/// never expand, so every prover emits 1 for them, and a larger level would
/// make `parents_and_points` address a subtree that cannot exist.
pub mod fx_hashmap_serde {
    use super::*;

    pub fn serialize<S: Serializer>(
        map: &FxHashMap<BucketId, u8>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut entries: Vec<(&BucketId, &u8)> = map.iter().collect();
        entries.sort_unstable_by_key(|(k, _)| **k);
        let mut m = s.serialize_map(Some(entries.len()))?;
        for (k, v) in entries {
            m.serialize_entry(k, v)?;
        }
        m.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<FxHashMap<BucketId, u8>, D::Error> {
        struct LevelsVisitor;

        impl<'de> Visitor<'de> for LevelsVisitor {
            type Value = FxHashMap<BucketId, u8>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(
                    f,
                    "a map of BucketId to a subtree level in 1..={MAX_SUBTREE_LEVELS}"
                )
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map: FxHashMap<BucketId, u8> = FxHashMap::default();
                while let Some((k, v)) = access.next_entry::<BucketId, u8>()? {
                    if !(1..=MAX_SUBTREE_LEVELS as u8).contains(&v) {
                        return Err(A::Error::custom(format!(
                            "level {v} for BucketId {k} is outside 1..={MAX_SUBTREE_LEVELS}"
                        )));
                    }
                    if k < NUM_META_BUCKETS as BucketId && v != METADATA_BUCKET_LEVEL {
                        return Err(A::Error::custom(format!(
                            "level {v} for metadata BucketId {k}: metadata buckets never \
                             expand, so their level is always {METADATA_BUCKET_LEVEL}"
                        )));
                    }
                    if map.insert(k, v).is_some() {
                        return Err(A::Error::custom("duplicate BucketId in levels"));
                    }
                }
                Ok(map)
            }
        }

        d.deserialize_map(LevelsVisitor)
    }
}

impl SaltProof {
    /// Returns the witnessed subtree level count for `bucket_id`, if present.
    pub(crate) fn subtree_levels(&self, bucket_id: BucketId) -> Option<usize> {
        self.levels.get(&bucket_id).copied().map(usize::from)
    }

    /// Returns the uncompressed commitment bytes for `node_id`, if present.
    pub(crate) fn node_commitment(&self, node_id: NodeId) -> Option<CommitmentBytes> {
        self.parents_commitments
            .get(node_id)
            .map(SerdeCommitment::as_bytes)
    }

    /// Create a new proof.
    pub fn create<Store, I>(keys: I, store: &Store) -> Result<SaltProof, ProofError>
    where
        I: IntoIterator<Item = SaltKey>,
        Store: StateReader + TrieReader,
    {
        let mut keys: Vec<_> = keys.into_iter().collect();
        // Check if the array is already sorted - returns true if sorted, false otherwise
        // Using any() to find the first out-of-order pair for efficiency
        let needs_sorting = keys.windows(2).any(|w| w[0] > w[1]);

        if needs_sorting {
            sort_unstable!(keys);
        }
        keys.dedup();

        let (prover_queries, parents_commitments, levels) = create_sub_trie(store, &keys)?;

        let mut transcript = Transcript::new(b"st");

        // Reuse the shared CRS (deriving it decompresses 257 points) and the
        // trie's fixed-base tables for all MSMs over the CRS generators.
        let proof = MultiPoint::open_with_committer(
            &DEFAULT_CRS,
            shared_committer(),
            &PRECOMPUTED_WEIGHTS,
            &mut transcript,
            prover_queries,
        );

        Ok(SaltProof {
            parents_commitments,
            proof: SerdeMultiPointProof(proof),
            levels,
        })
    }

    /// Check if the proof is valid.
    pub fn check(
        &self,
        data: &BTreeMap<SaltKey, Option<SaltValue>>,
        state_root: ScalarBytes,
    ) -> Result<(), ProofError> {
        let (commitments, queries) = self.create_indexed_queries(data)?;

        let root = self
            .parents_commitments
            .get(0)
            .ok_or(ProofError::MissingRootCommitment)?;

        let trie_root = hash_commitment(root.as_bytes());

        if state_root != trie_root {
            return Err(ProofError::RootMismatch {
                expected: trie_root,
                actual: state_root,
            });
        }

        let mut transcript = Transcript::new(b"st");

        // call MultiPointProof::check_indexed to verify the proof: the queries index the
        // proof's commitments, held once, instead of each carrying a copy of its node's
        if self.proof.0.check_indexed(
            &DEFAULT_CRS,
            &PRECOMPUTED_WEIGHTS,
            commitments,
            &queries,
            &mut transcript,
        ) {
            Ok(())
        } else {
            Err(ProofError::MultiPointProofFailed)
        }
    }

    /// The verifier's queries in the form [`MultiPointProof::check_indexed`] takes: the proof's
    /// commitments once, in `parents_commitments`' key order, and every query naming its node's
    /// commitment by index. A node's polynomial is opened at every child or
    /// slot the proof touches, so a query per opening that carried the node's 128-byte
    /// commitment held each commitment once per opening; here it is held once.
    pub(crate) fn create_indexed_queries(
        &self,
        kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
    ) -> ProofResult<(&[AffineElement], Vec<IndexedQuery>)> {
        if kvs.is_empty() {
            return Err(ProofError::StateReadError {
                reason: "kvs is empty".to_string(),
            });
        }

        // Validates that `self.levels` matches the buckets in `kvs`, every level is in range
        // (1 for metadata buckets, 1..=MAX_SUBTREE_LEVELS for data buckets), every key's slot
        // lies within `256^level`, and every SaltValue fits within `MAX_SALT_VALUE_BYTES` with
        // zero trailing padding (serialization hygiene only; `kv_hash` does not delimit `key`
        // from `value`, so split-ambiguity checks belong in `Witness::verify_with`).
        let mut key_buckets = 0usize;
        let mut previous_bucket = None;
        let mut current_max_slots = 0u64;
        for (&key, value) in kvs {
            let bucket_id = key.bucket_id();
            if previous_bucket != Some(bucket_id) {
                let &level =
                    self.levels
                        .get(&bucket_id)
                        .ok_or_else(|| ProofError::StateReadError {
                            reason: "buckets_top_level in proof contains unknown bucket level info"
                                .to_string(),
                        })?;
                let max_level = if key.is_in_meta_bucket() {
                    METADATA_BUCKET_LEVEL
                } else {
                    MAX_SUBTREE_LEVELS as u8
                };
                if !(1..=max_level).contains(&level) {
                    return Err(ProofError::StateReadError {
                        reason: format!(
                            "level {level} for BucketId {bucket_id} is outside 1..={max_level}"
                        ),
                    });
                }
                previous_bucket = Some(bucket_id);
                key_buckets += 1;
                current_max_slots = 1u64 << (usize::from(level) * TRIE_WIDTH_BITS);
            }
            if key.slot_id() >= current_max_slots {
                return Err(ProofError::InvalidSaltKey {
                    key,
                    capacity: current_max_slots,
                });
            }
            if value.as_ref().is_some_and(|val| {
                val.data_len() > MAX_SALT_VALUE_BYTES
                    || val.data[val.data_len()..].iter().any(|&b| b != 0)
            }) {
                return Err(ProofError::StateReadError {
                    reason: format!("Malformed SaltValue for salt_key: {key:?}"),
                });
            }
        }
        if key_buckets != self.levels.len() {
            return Err(ProofError::StateReadError {
                reason: "buckets_top_level in proof contains unknown bucket level info".to_string(),
            });
        }

        // Analyze the SALT tree structure to determine which parent nodes need verification
        // and what evaluation points (child indices or slot positions) are required: sorted
        // (node, position) pairs, the order the maps of `parents_and_points` are walked in.
        let (keys_to_verify, values): (Vec<SaltKey>, Vec<&Option<SaltValue>>) = kvs.iter().unzip();
        let (internal_nodes, leaf_nodes) = sorted_parents_and_points(&keys_to_verify, &self.levels);
        debug_assert_eq!(
            leaf_nodes.len(),
            keys_to_verify.len(),
            "validated keys map bijectively to leaf queries"
        );

        // Convert logical parent IDs to their commitment storage IDs and validate that the proof
        // contains and ONLY contains commitments for all required nodes.
        // The pairs are sorted by node, so each node's pairs are one run.
        let internal_runs = || internal_nodes.chunk_by(|a, b| a.0 == b.0);
        let leaf_runs = || leaf_nodes.chunk_by(|a, b| a.0 == b.0);
        let mut required_node_ids: Vec<NodeId> = internal_runs()
            .map(|run| run[0].0)
            .chain(leaf_runs().map(|run| run[0].0))
            .map(connect_parent_id)
            .collect();
        required_node_ids.sort_unstable();
        required_node_ids.dedup();
        if !self.parents_commitments.ids_eq(&required_node_ids) {
            return Err(ProofError::StateReadError {
                reason: "path_commitments in proof contains unknown node commitment".to_string(),
            });
        }

        // The commitments once, in key order; a query names its node by position in this list.
        let commitments = self.parents_commitments.points();
        let path_commitments = &self.parents_commitments;
        let mut queries = Vec::with_capacity(internal_nodes.len() + leaf_nodes.len());

        // Internal nodes: every child's commitment, in query order, mapped to the scalar field in
        // one batch; each query then takes its child's scalar by position.
        let children_commitments = internal_nodes
            .iter()
            .map(|&(encode_node, point)| {
                let child_id = get_child_node(&logic_parent_id(encode_node), point as usize);
                path_commitments
                    .index_of(child_id)
                    .map(|index| commitments[index as usize])
            })
            .collect::<ProofResult<Vec<_>>>()?;
        let mut children_frs =
            AffineElement::batch_map_to_scalar_field(&children_commitments).into_iter();
        for run in internal_runs() {
            let commitment = path_commitments.index_of(connect_parent_id(run[0].0))?;
            for (&(_, point), fr) in run.iter().zip(children_frs.by_ref()) {
                queries.push(IndexedQuery {
                    commitment,
                    point: point as u32,
                    result: fr,
                });
            }
        }

        // Leaf nodes: every validated key satisfies `slot_id < 256^level`, so each key maps
        // bijectively to its `(parent_node, point)` slot without collisions or drops.
        // Batch-hash all occupied leaf values (16-way AVX-512F on x86_64) in one pass.
        let mut occupied_vals: Vec<&SaltValue> = Vec::with_capacity(leaf_nodes.len());
        for &(_, _, key_index) in &leaf_nodes {
            if let Some(sv) = values[key_index as usize] {
                occupied_vals.push(sv);
            }
        }
        let empty_fr = *EMPTY_SLOT_FR;
        let mut occupied_frs = std::vec![empty_fr; occupied_vals.len()];
        kv_hash_values_into(&occupied_vals, &mut occupied_frs);
        let mut fr_idx = 0usize;

        for run in leaf_runs() {
            let commitment = path_commitments.index_of(connect_parent_id(run[0].0))?;
            for &(_, point, key_index) in run {
                let result = if values[key_index as usize].is_some() {
                    let v = occupied_frs[fr_idx];
                    fr_idx += 1;
                    v
                } else {
                    empty_fr
                };
                queries.push(IndexedQuery {
                    commitment,
                    point: point as u32,
                    result,
                });
            }
        }

        Ok((commitments, queries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::shape::parents_and_points;
    use crate::proof::subtrie::slot_to_field;
    use crate::proof::test_utils::*;
    use crate::{
        bucket_id_from_metadata_key, bucket_metadata_key,
        constant::{
            default_commitment, BUCKET_SLOT_ID_MASK, EMPTY_SLOT_HASH, META_BUCKET_SIZE,
            MIN_BUCKET_SIZE, MIN_BUCKET_SIZE_BITS, NUM_META_BUCKETS, STARTING_NODE_ID,
        },
        empty_salt::EmptySalt,
        hasher::tests::get_same_bucket_test_keys,
        mem_store::MemStore,
        state::{state::EphemeralSaltState, updates::StateUpdates},
        trie::{
            node_utils::{subtree_leaf_for_key, subtree_leaf_start_key},
            trie::StateRoot,
        },
        types::SlotId,
        BucketMeta,
    };
    use banderwagon::{CanonicalSerialize, Element, Fr, PrimeField};
    use ipa_multipoint::{crs::CRS, lagrange_basis::LagrangeBasis};
    use rand::{rngs::StdRng, SeedableRng};
    use salt_macros::{chunks, iter, prelude::*, thread_chunk_size};
    use std::collections::BTreeSet;
    use std::vec;

    /// The verifier's queries as `VerifierQuery`s, each carrying its node's commitment: the form
    /// of [`SaltProof::create_indexed_queries`] that [`MultiPointProof::check`] takes.
    impl SaltProof {
        /// Creates cryptographic verifier queries for SALT proof verification.
        ///
        /// This function transforms a proof's structural data into the specific polynomial evaluation
        /// queries needed by the IPA (Inner Product Argument) verifier. Each query specifies a
        /// commitment to verify, an evaluation point, and the expected result.
        ///
        /// # Process Overview
        ///
        /// 1. **Validate Inputs**: Ensures bucket level information matches the queried keys
        /// 2. **Analyze Tree Structure**: Determines parent nodes and evaluation points needed
        /// 3. **Generate Queries**: Creates verification queries for both leaf and internal nodes
        ///
        /// # Arguments
        ///
        /// * `path_commitments` - Map of node IDs to their cryptographic commitments from the proof
        /// * `kvs` - Key-value pairs to verify (already sorted and deduplicated). None values represent non-existent keys
        /// * `buckets_level` - Bucket expansion levels for determining subtree structure
        ///
        /// # Returns
        ///
        /// Vector of `VerifierQuery` objects ready for IPA polynomial verification
        ///
        /// # Errors
        ///
        /// * `ProofError::StateReadError` - If bucket level info or path commitments are inconsistent with the queried keys
        pub(crate) fn create_verifier_queries(
            &self,
            kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
        ) -> ProofResult<Vec<ipa_multipoint::multiproof::VerifierQuery>> {
            use ipa_multipoint::multiproof::VerifierQuery;
            let (commitments, queries) = self.create_indexed_queries(kvs)?;
            Ok(queries
                .into_iter()
                .map(|q| VerifierQuery {
                    commitment: commitments[q.commitment as usize].to_element(),
                    point: Fr::from(q.point),
                    result: q.result,
                })
                .collect())
        }
    }

    /// Creates verification queries for internal trie nodes using parallel processing.
    ///
    /// This function generates polynomial evaluation queries that verify parent-child relationships
    /// in the SALT trie structure. Each query checks that a parent node's polynomial correctly
    /// evaluates to its child's commitment at the specified index.
    ///
    /// # Arguments
    ///
    /// * `internal_nodes` - Map of parent node IDs to sets of child indices that need verification
    /// * `path_commitments` - Cryptographic commitments for all nodes in the proof
    ///
    /// # Returns
    ///
    /// `IndexedQuery`s for the internal nodes' openings, each naming its node's commitment by
    /// position in `path_commitments`
    ///
    /// The reference form of [`SaltProof::create_indexed_queries`]'s internal half, kept for its tests.
    fn create_internal_node_queries(
        internal_nodes: &BTreeMap<NodeId, BTreeSet<usize>>,
        path_commitments: &PathCommitments,
    ) -> ProofResult<Vec<IndexedQuery>> {
        // Distribute internal nodes across CPU threads for parallel processing
        let in_nodes: Vec<_> = internal_nodes.iter().collect();
        let chunk_size = thread_chunk_size!(in_nodes.len());
        let queries = chunks!(in_nodes, chunk_size)
            .map(|nodes| {
                // Step 1: Collect all child commitments needed by this thread's nodes
                // This enables efficient batch conversion to field elements
                let (children_ids, children_commitments) =
                    children_commitments_to_scalars(nodes, path_commitments)?;

                // Step 2: PERFORMANCE CRITICAL - Batch convert commitments to field elements
                let children_frs = AffineElement::batch_map_to_scalar_field(&children_commitments);
                let child_map: FxHashMap<NodeId, Fr> =
                    children_ids.into_iter().zip(children_frs).collect();

                // Step 3: Generate verification queries for each parent-child relationship
                Ok(nodes
                    .iter()
                    .map(|(&encode_node, points)| {
                        let mut queries = Vec::new();
                        // Get parent node's polynomial commitment (by position in the list)
                        let commitment =
                            path_commitments.index_of(connect_parent_id(encode_node))?;

                        // Create one query per child
                        for &point in points.iter() {
                            let child_id = get_child_node(&logic_parent_id(encode_node), point);
                            let fr = child_map.get(&child_id).ok_or_else(|| {
                                ProofError::StateReadError {
                                    reason: format!("Missing commitment for node ID {child_id}"),
                                }
                            })?;

                            queries.push(IndexedQuery {
                                commitment,          // Parent polynomial commitment
                                point: point as u32, // Child index (0-255)
                                result: *fr, // Expected result: child's commitment as field element
                            });
                        }

                        Ok(queries)
                    })
                    .collect::<ProofResult<Vec<_>>>()?
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>())
            })
            .collect::<ProofResult<Vec<_>>>()?;

        Ok(queries.into_iter().flatten().collect())
    }

    /// Extracts child node IDs and commitment bytes for batch processing.
    ///
    /// This helper function collects all child commitments needed by a set of parent nodes,
    /// enabling efficient batch conversion to field elements. It flattens the nested structure
    /// of parent nodes → child indices → child commitments into parallel vectors.
    ///
    /// # Arguments
    ///
    /// * `nodes` - Slice of parent nodes and their child indices from one thread's work chunk
    /// * `path_commitments` - Map of all node commitments in the proof
    ///
    /// # Returns
    ///
    /// Tuple of (child_node_ids, child_commitments) ready for batch field conversion
    fn children_commitments_to_scalars(
        nodes: &[(&NodeId, &BTreeSet<usize>)],
        path_commitments: &PathCommitments,
    ) -> ProofResult<(Vec<NodeId>, Vec<AffineElement>)> {
        // Flatten nested structure: parent_nodes → child_indices → (child_id, commitment)
        let (children_ids, children_commitments): (Vec<_>, Vec<_>) = nodes
            .iter()
            .map(|(&encode_node, points)| {
                // For each child index of this parent, get the child's node ID and commitment
                points
                    .iter()
                    .map(|&point| {
                        let child_id = get_child_node(&logic_parent_id(encode_node), point);
                        Ok((
                            child_id,
                            // Extract the affine point from SerdeCommitment
                            path_commitments
                                .get(child_id)
                                .ok_or_else(|| ProofError::StateReadError {
                                    reason: format!("Missing commitment for node ID {child_id}"),
                                })?
                                .0,
                        ))
                    })
                    .collect::<ProofResult<Vec<_>>>()
            })
            .collect::<ProofResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .unzip(); // Separate into parallel vectors for batch processing

        Ok((children_ids, children_commitments))
    }

    /// Creates verification queries for leaf trie nodes (data buckets) using parallel processing.
    ///
    /// This function generates polynomial evaluation queries that verify the actual key-value data
    /// stored in SALT trie buckets. Each query checks that a bucket's polynomial correctly evaluates
    /// to the stored value at the specified slot position.
    ///
    /// # Key Differences from Internal Nodes
    ///
    /// * **Data Verification**: Verifies actual stored values, not just structural commitments
    /// * **No Batch Conversion**: Values are converted individually via `slot_to_field()`
    /// * **Bucket Addressing**: Maps slot positions to actual `SaltKey` addresses
    /// * **Memory Efficient**: Returns lazy iterator to avoid materializing all queries
    ///
    /// # Bucket Types Handled
    ///
    /// * **Main Trie Buckets**: Regular buckets with predictable addressing
    /// * **Subtree Segments**: Expanded bucket segments with calculated start positions
    ///
    /// # Arguments
    ///
    /// * `leaf_nodes` - Map of bucket node IDs to sets of slot positions needing verification
    /// * `path_commitments` - Cryptographic commitments for bucket polynomials
    /// * `kvs` - Key-value data to verify against
    ///
    /// # Returns
    ///
    /// Lazy iterator of `IndexedQuery`s for the leaves' slots, each naming its node's commitment
    /// by position in `path_commitments`
    ///
    /// The reference form of [`SaltProof::create_indexed_queries`]'s leaf half, kept for its tests.
    fn create_leaf_node_queries(
        leaf_nodes: &BTreeMap<NodeId, BTreeSet<usize>>,
        path_commitments: &PathCommitments,
        kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
    ) -> ProofResult<impl Iterator<Item = IndexedQuery>> {
        // Process leaf nodes in parallel - each represents a data bucket
        let queries = iter!(leaf_nodes)
            .map(|(parent_node, evaluation_points)| {
                // Get the polynomial commitment for this bucket (by position in the list)
                let commitment = path_commitments.index_of(connect_parent_id(*parent_node))?;

                // Calculate the starting SaltKey address for this bucket/segment
                let salt_key_start = if *parent_node < BUCKET_SLOT_ID_MASK as NodeId {
                    // Main trie bucket: predictable addressing based on bucket ID
                    let bucket_id = (*parent_node - STARTING_NODE_ID[3]) as BucketId;
                    SaltKey::from((bucket_id, 0))
                } else {
                    // Subtree segment: use helper to calculate complex addressing
                    subtree_leaf_start_key(parent_node)
                };

                // Generate verification queries for each slot position in this bucket
                evaluation_points
                    .iter()
                    .map(|&point| {
                        // Convert slot position to actual SaltKey address
                        let salt_key = SaltKey(salt_key_start.0 + point as u64);

                        // Look up the actual stored value for this key
                        let salt_val =
                            kvs.get(&salt_key)
                                .ok_or_else(|| ProofError::StateReadError {
                                    reason: format!(
                                        "Missing key-value entry for salt_key: {salt_key:?}"
                                    ),
                                })?;

                        // Create query: verify bucket_polynomial(slot_position) == stored_value
                        Ok(IndexedQuery {
                            commitment,                      // Bucket polynomial commitment
                            point: point as u32,             // Slot position within bucket (0-255)
                            result: slot_to_field(salt_val), // Stored value converted to field element
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Return lazy iterator for memory efficiency - avoids materializing all queries at once
        Ok(queries.into_iter().flatten())
    }

    fn fr_to_le_bytes(fr: Fr) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        fr.serialize_compressed(&mut bytes[..])
            .expect("Failed to serialize scalar to bytes");
        bytes
    }

    const KV_BUCKET_OFFSET: NodeId = NUM_META_BUCKETS as NodeId;

    fn setup_single_key_proof_case() -> (MemStore, SaltKey, Option<SaltValue>, ScalarBytes) {
        let mut rng = StdRng::seed_from_u64(7);
        let key = mock_data(&mut rng, 52);
        let value = mock_data(&mut rng, 32);
        let initial_key_values: FxHashMap<_, _> = [(key, Some(value))].into_iter().collect();

        let store = MemStore::new();
        let mut state = EphemeralSaltState::new(&store);
        let updates = state.update_fin(&initial_key_values).unwrap();
        store.update_state(updates.clone());

        let mut trie = StateRoot::new(&store);
        let (trie_root, trie_updates) = trie.update_fin(&updates).unwrap();
        store.update_trie(trie_updates);

        let salt_key = *updates.data.keys().next().unwrap();
        let value = store.value(salt_key).unwrap();
        (store, salt_key, value, trie_root)
    }

    #[test]
    fn test_slot_to_field_none_is_empty_slot_hash() {
        let empty = slot_to_field(&None);
        let value = slot_to_field(&Some(SaltValue::new(&[1; 20], &[2; 32])));

        assert_eq!(empty, crate::trie::trie::kv_hash(&None));
        assert_ne!(empty, value);
    }

    /// Tests proof generation and verification for an empty trie.
    /// Manually computes commitments at each trie level (L0-L4) and verifies
    /// they match the expected default values. Then creates a proof for a
    /// metadata key and verifies it against the computed empty root.
    #[test]
    fn test_empty_trie_proof() {
        let salt = EmptySalt;

        let salt_key = bucket_metadata_key(NUM_META_BUCKETS as BucketId);
        let first_data_bucket_id = 131329;
        let default_fr = Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH);

        let crs = CRS::default();

        let meta_bucket_fr = slot_to_field(&Some(BucketMeta::default().into()));
        let meta_bucket_frs = vec![meta_bucket_fr; 256];
        let meta_bucket_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(meta_bucket_frs));

        assert_eq!(
            meta_bucket_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[3]))
        );

        let data_bucket_frs = vec![default_fr; 256];
        let data_bucket_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(data_bucket_frs));

        assert_eq!(
            data_bucket_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(first_data_bucket_id))
        );

        let l3_left_frs = vec![meta_bucket_commitment.map_to_scalar_field(); 256];
        let l3_left_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(l3_left_frs));
        assert_eq!(
            l3_left_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[2]))
        );

        let l3_right_frs = vec![data_bucket_commitment.map_to_scalar_field(); 256];
        let l3_right_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(l3_right_frs));
        assert_eq!(
            l3_right_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[3] - 1))
        );

        let l2_left_frs = vec![l3_left_commitment.map_to_scalar_field(); 256];
        let l2_left_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(l2_left_frs));
        assert_eq!(
            l2_left_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[1]))
        );

        let l2_right_frs = vec![l3_right_commitment.map_to_scalar_field(); 256];
        let l2_right_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(l2_right_frs));
        assert_eq!(
            l2_right_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[2] - 1))
        );

        let mut l1_frs = vec![l2_right_commitment.map_to_scalar_field(); 256];
        l1_frs[0] = l2_left_commitment.map_to_scalar_field();

        let l1_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(l1_frs));
        assert_eq!(
            l1_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[0]))
        );

        let sub_trie_l1_frs = vec![l2_right_commitment.map_to_scalar_field(); 256];
        let sub_trie_l1_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(sub_trie_l1_frs));
        assert_eq!(
            sub_trie_l1_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment((65536 << 40) + 1))
        );

        let sub_trie_l0_frs = vec![sub_trie_l1_commitment.map_to_scalar_field(); 256];
        let sub_trie_l0_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(sub_trie_l0_frs));
        assert_eq!(
            sub_trie_l0_commitment,
            Element::from_bytes_unchecked_uncompressed(default_commitment(65536 << 40))
        );

        let l0_fr = l1_commitment.map_to_scalar_field();
        let empty_root = fr_to_le_bytes(l0_fr);

        let proof = SaltProof::create([salt_key], &salt).unwrap();

        let value = salt
            .metadata(bucket_id_from_metadata_key(salt_key))
            .unwrap();

        let res = proof.check(&[(salt_key, Some(value.into()))].into(), empty_root);

        assert!(res.is_ok());
    }

    /// Tests basic proof creation and verification for a single key-value pair.
    /// Inserts one storage value into the trie, generates a proof for it,
    /// and verifies the proof matches the trie root.
    #[test]
    fn test_basic_proof_exist() {
        let mut rng = StdRng::seed_from_u64(42);

        let key = mock_data(&mut rng, 52);
        let value = mock_data(&mut rng, 32);

        let initial_key_values: FxHashMap<_, _> = [(key, Some(value))].into_iter().collect();

        let mem_store = MemStore::new();
        let mut state = EphemeralSaltState::new(&mem_store);
        let updates = state.update_fin(&initial_key_values).unwrap();
        mem_store.update_state(updates.clone());

        let mut trie = StateRoot::new(&mem_store);
        let (trie_root, trie_updates) = trie.update_fin(&updates).unwrap();
        mem_store.update_trie(trie_updates);

        let salt_key = *updates.data.keys().next().unwrap();
        let value = mem_store.value(salt_key).unwrap();

        let proof = SaltProof::create([salt_key], &mem_store).unwrap();

        let res = proof.check(&[(salt_key, value)].into(), trie_root);
        assert!(res.is_ok());
    }

    /// Verifies that the trie root commitment correctly corresponds to the scalar field.
    /// After inserting a single key-value pair, checks that converting the root
    /// commitment to scalar field and back yields the same trie root.
    #[test]
    fn test_single_insert_commmitment() {
        let mut rng = StdRng::seed_from_u64(42);

        let key = mock_data(&mut rng, 52);
        let value = mock_data(&mut rng, 32);

        let initial_key_values: FxHashMap<_, _> = [(key, Some(value))].into_iter().collect();

        let mem_store = MemStore::new();
        let mut state = EphemeralSaltState::new(&mem_store);
        let updates = state.update_fin(&initial_key_values).unwrap();

        mem_store.update_state(updates.clone());

        let mut trie = StateRoot::new(&mem_store);
        let (trie_root, trie_updates) = trie.update_fin(&updates).unwrap();

        mem_store.update_trie(trie_updates);

        let trie_root_commitment = mem_store.commitment(0).unwrap();

        let root_from_commitment = fr_to_le_bytes(
            Element::from_bytes_unchecked_uncompressed(trie_root_commitment).map_to_scalar_field(),
        );

        assert_eq!(trie_root.as_slice(), &root_from_commitment);
    }

    /// Tests proof generation with a large number of key-value pairs.
    /// Inserts 1000 random key-value pairs, then generates a proof that includes
    /// both existing keys and non-existent keys. Verifies that existing keys
    /// return their values and non-existent keys return None.
    #[test]
    fn test_multi_insert_proof() {
        let mut rng = StdRng::seed_from_u64(42);

        let initial_kvs = (0..1000)
            .map(|_| {
                let k = mock_data(&mut rng, 52);
                let v = mock_data(&mut rng, 32);
                (k, Some(v))
            })
            .collect::<FxHashMap<_, _>>();

        let mem_store = MemStore::new();
        let mut state = EphemeralSaltState::new(&mem_store);
        let updates = state.update_fin(&initial_kvs).unwrap();

        mem_store.update_state(updates.clone());

        let mut trie = StateRoot::new(&mem_store);
        let (trie_root, trie_updates) = trie.update_fin(&updates).unwrap();

        mem_store.update_trie(trie_updates.clone());

        let mut salt_keys = updates.data.keys().cloned().collect::<Vec<_>>();
        salt_keys.push((16777215, 1).into());
        salt_keys.push((16777215, 2).into());
        salt_keys.push((16777215, 255).into());

        let mut values = updates
            .data
            .values()
            .map(|(_, new)| new)
            .cloned()
            .collect::<Vec<_>>();
        values.push(None);
        values.push(None);
        values.push(None);

        let proof = SaltProof::create(salt_keys.iter().copied(), &mem_store).unwrap();

        let data: BTreeMap<_, _> = salt_keys.into_iter().zip(values).collect();
        let res = proof.check(&data, trie_root);

        assert!(res.is_ok());
    }

    #[test]
    fn test_empty_input() {
        let store = MemStore::new();

        let proof_res = SaltProof::create([], &store);

        assert!(proof_res.is_err());

        let proof = SaltProof::create([SaltKey::from((100, 42))], &store).unwrap();
        let (root, _) = StateRoot::rebuild(&store).unwrap();

        let res = proof.check(&Default::default(), root);
        assert!(res.is_err())
    }

    /// Tests proof generation during bucket capacity expansion.
    /// Initializes a trie with a single value, expands the bucket from default
    /// capacity (256) to 65536, and verifies that:
    /// - Commitments at various subtrie levels remain correct
    /// - Proofs for non-existent keys in the expanded bucket verify correctly
    #[test]
    fn salt_proof_in_bucket_expansion() {
        let store = MemStore::new();
        let mut trie = StateRoot::new(&store);
        let bid = KV_BUCKET_OFFSET as BucketId + 4; // 65540
        let slot_id = 3;
        let salt_key: SaltKey = (bid, slot_id).into();
        let salt_value = SaltValue::new(&[1; 32], &[1; 32]);
        let bucket_meta_salt_key = bucket_metadata_key(bid);

        // initialize the trie
        let initialize_state_updates = StateUpdates {
            data: vec![(salt_key, (None, Some(salt_value.clone())))]
                .into_iter()
                .collect(),
        };

        let (initialize_root, mut initialize_trie_updates) =
            trie.update_fin(&initialize_state_updates).unwrap();
        store.update_state(initialize_state_updates);
        store.update_trie(initialize_trie_updates.clone());

        let (root, mut init_trie_updates) = StateRoot::rebuild(&store).unwrap();
        initialize_trie_updates.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
        init_trie_updates.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
        assert_eq!(root, initialize_root);
        assert_eq!(init_trie_updates, initialize_trie_updates);

        // only expand bucket 65540 capacity.
        let new_capacity = 256 * 256;
        fn bucket_meta(nonce: u32, capacity: SlotId) -> BucketMeta {
            BucketMeta {
                nonce,
                capacity,
                ..Default::default()
            }
        }

        let expand_state_updates = StateUpdates {
            data: vec![(
                bucket_meta_salt_key,
                (
                    Some(BucketMeta::default().into()),
                    Some(bucket_meta(0, new_capacity).into()),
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

        let crs = CRS::default();
        let default_fr = Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH);
        let mut sub_bucket_frs = vec![default_fr; 256];
        sub_bucket_frs[3] = slot_to_field(&Some(salt_value));
        let sub_bucket_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(sub_bucket_frs));

        // sub trie L4
        assert_eq!(
            Element::from_bytes_unchecked_uncompressed(
                store.commitment(72_061_992_101_282_049).unwrap()
            ),
            sub_bucket_commitment
        );

        assert_eq!(
            Element::from_bytes_unchecked_uncompressed(
                store.commitment(72_061_992_101_282_057).unwrap()
            ),
            Element::from_bytes_unchecked_uncompressed(default_commitment(72_061_992_101_282_057))
        );

        let mut sub_trie_l3_frs = vec![
            Element::from_bytes_unchecked_uncompressed(
                store.commitment(72_061_992_101_282_050).unwrap()
            )
            .map_to_scalar_field();
            256
        ];
        sub_trie_l3_frs[0] = sub_bucket_commitment.map_to_scalar_field();
        let sub_trie_l3_commitment = crs.commit_lagrange_poly(&LagrangeBasis::new(sub_trie_l3_frs));

        // main trie L3
        assert_eq!(
            Element::from_bytes_unchecked_uncompressed(store.commitment(131333).unwrap()),
            sub_trie_l3_commitment
        );

        // sub trie L3
        assert_eq!(
            Element::from_bytes_unchecked_uncompressed(
                store.commitment(72_061_992_084_504_833).unwrap()
            ),
            Element::from_bytes_unchecked_uncompressed(default_commitment(72_061_992_084_504_833))
        );

        // sub trie L2
        let proof = SaltProof::create([SaltKey::from((bid, 2049))], &store).unwrap();

        let res = proof.check(&[(SaltKey::from((bid, 2049)), None)].into(), expansion_root);

        assert!(res.is_ok());
    }

    /// Tests proof correctness through multiple bucket capacity expansions.
    /// Performs two expansions (256 → 524288 → 536870912) while adding
    /// new key-value pairs at each stage. Verifies that proofs remain valid
    /// for both existing and non-existing keys throughout all expansion stages.
    #[test]
    fn salt_proof_in_bucket_expansion_2() {
        fn bucket_meta(nonce: u32, capacity: SlotId) -> BucketMeta {
            BucketMeta {
                nonce,
                capacity,
                ..Default::default()
            }
        }

        let store = MemStore::new();
        let mut trie = StateRoot::new(&store);
        let bid = KV_BUCKET_OFFSET as BucketId + 4; // 65540
        let salt_key: SaltKey = (
            bid >> MIN_BUCKET_SIZE_BITS,
            bid as SlotId % MIN_BUCKET_SIZE as SlotId,
        )
            .into();

        // initialize the trie, default bucket meta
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
        store.update_trie(initialize_trie_updates.clone());
        let (root, mut init_trie_updates) = StateRoot::rebuild(&store).unwrap();
        init_trie_updates.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
        assert_eq!(root, initialize_root);

        // expand capacity and add kvs
        let new_capacity = 8 * 256 * 256;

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
                    (bid, 2049).into(),
                    (None, Some(SaltValue::new(&[3; 32], &[3; 32]))),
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

        let proof = SaltProof::create(
            [
                (bid, 3).into(),
                (bid, 5).into(),
                (bid, 2049).into(),
                (bid, new_capacity - 1).into(),
            ],
            &store,
        )
        .unwrap();

        let res = proof.check(
            &[
                ((bid, 3).into(), Some(SaltValue::new(&[1; 32], &[1; 32]))),
                ((bid, 5).into(), Some(SaltValue::new(&[2; 32], &[2; 32]))),
                ((bid, 2049).into(), Some(SaltValue::new(&[3; 32], &[3; 32]))),
                ((bid, new_capacity - 1).into(), None),
            ]
            .into(),
            expansion_root,
        );

        assert!(res.is_ok());

        // expand capacity and add kvs
        let new_capacity2 = 256 * 256 * 256 * 32;

        let expand_state_updates = StateUpdates {
            data: vec![
                (
                    salt_key,
                    (
                        Some(bucket_meta(0, new_capacity).into()),
                        Some(bucket_meta(0, new_capacity2).into()),
                    ),
                ),
                (
                    (bid, new_capacity2 - 255).into(),
                    (None, Some(SaltValue::new(&[255; 32], &[255; 32]))),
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

        let proof = SaltProof::create(
            [
                (bid, 3).into(),
                (bid, 5).into(),
                (bid, 2049).into(),
                (bid, 256 * 256 * 256).into(),
                (bid, new_capacity - 1).into(),
                (bid, new_capacity2 - 255).into(),
                (bid, new_capacity2 - 1).into(),
            ],
            &store,
        )
        .unwrap();

        let res = proof.check(
            &[
                ((bid, 3).into(), Some(SaltValue::new(&[1; 32], &[1; 32]))),
                ((bid, 5).into(), Some(SaltValue::new(&[2; 32], &[2; 32]))),
                ((bid, 2049).into(), Some(SaltValue::new(&[3; 32], &[3; 32]))),
                ((bid, 256 * 256 * 256).into(), None),
                ((bid, new_capacity - 1).into(), None),
                (
                    (bid, new_capacity2 - 255).into(),
                    Some(SaltValue::new(&[255; 32], &[255; 32])),
                ),
                ((bid, new_capacity2 - 1).into(), None),
            ]
            .into(),
            expansion_root,
        );

        assert!(res.is_ok());
    }

    /// Tests proof generation and verification when automatic bucket expansion occurs.
    #[test]
    fn test_proof_in_auto_bucket_expansion() {
        let store = MemStore::new();
        let mut state = EphemeralSaltState::new(&store);

        // Use 260 keys that hash to same bucket - triggering expansion
        let kvs = get_same_bucket_test_keys()
            .iter()
            .enumerate()
            .take(260)
            .map(|(i, key)| (key.clone(), Some(i.to_be_bytes().to_vec())))
            .collect::<FxHashMap<Vec<u8>, Option<Vec<u8>>>>();

        // Update state and trie with expanded bucket
        let state_updates = state.update_fin(&kvs).unwrap();
        store.update_state(state_updates.clone());

        let (root_hash, trie_updates) = StateRoot::new(&store).update_fin(&state_updates).unwrap();
        store.update_trie(trie_updates);

        // Prepare data for proof verification
        let data = state_updates
            .data
            .iter()
            .map(|(key, (_, new))| (*key, new.clone()))
            .collect::<BTreeMap<_, _>>();

        // Create and verify proof works correctly after automatic expansion
        let proof = SaltProof::create(state_updates.data.keys().copied(), &store).unwrap();

        assert!(proof.check(&data, root_hash).is_ok());
        assert_indexed_queries_match_reference(&proof, &data);
    }

    /// The queries of the maps-and-sets form, in its order: internal nodes, then leaves.
    fn reference_indexed_queries(
        proof: &SaltProof,
        kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
    ) -> ProofResult<Vec<IndexedQuery>> {
        let keys: Vec<_> = kvs.keys().copied().collect();
        let (internal_nodes, leaf_nodes) = parents_and_points(&keys, &proof.levels);
        let mut queries =
            create_internal_node_queries(&internal_nodes, &proof.parents_commitments)?;
        queries.extend(create_leaf_node_queries(
            &leaf_nodes,
            &proof.parents_commitments,
            kvs,
        )?);
        Ok(queries)
    }

    fn assert_indexed_queries_match_reference(
        proof: &SaltProof,
        kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
    ) {
        let (commitments, queries) = proof.create_indexed_queries(kvs).unwrap();
        assert_eq!(commitments.len(), proof.parents_commitments.len());
        let reference = reference_indexed_queries(proof, kvs).unwrap();
        assert_eq!(queries.len(), reference.len());
        assert!(queries == reference);
    }

    /// The sorted-vector query builder equals the maps-and-sets form, query for query and in
    /// order (the transcript hashes them in order), on witnesses over many buckets, over an
    /// expanded bucket (subtree levels and the bridge), and with absent keys; and it refuses what
    /// the reference refuses.
    #[test]
    fn test_indexed_queries_match_reference_form() {
        let mut rng = StdRng::seed_from_u64(9);
        for n in [1usize, 2, 7, 64, 1000] {
            let initial_kvs = (0..n)
                .map(|_| (mock_data(&mut rng, 52), Some(mock_data(&mut rng, 32))))
                .collect::<FxHashMap<_, _>>();
            let mem_store = MemStore::new();
            let mut state = EphemeralSaltState::new(&mem_store);
            let updates = state.update_fin(&initial_kvs).unwrap();
            mem_store.update_state(updates.clone());
            let (trie_root, trie_updates) =
                StateRoot::new(&mem_store).update_fin(&updates).unwrap();
            mem_store.update_trie(trie_updates);

            let mut data: BTreeMap<_, _> = updates
                .data
                .iter()
                .map(|(key, (_, new))| (*key, new.clone()))
                .collect();
            for slot in [1, 2, 255] {
                data.insert((16777215, slot).into(), None);
            }
            let proof = SaltProof::create(data.keys().copied(), &mem_store).unwrap();
            assert!(proof.check(&data, trie_root).is_ok());
            assert_indexed_queries_match_reference(&proof, &data);

            // A key the proof was not built for: both forms refuse, with the same error kind.
            if let Some((&key, _)) = data.iter().next() {
                let mut other = data.clone();
                let moved = SaltKey(key.0 ^ 1);
                if !other.contains_key(&moved) {
                    let value = other.remove(&key).unwrap();
                    other.insert(moved, value);
                    let new = proof.create_indexed_queries(&other).map(|(_, q)| q);
                    let reference = reference_indexed_queries(&proof, &other);
                    match (new, reference) {
                        (Ok(a), Ok(b)) => assert!(a == b),
                        (Err(a), Err(b)) => assert_eq!(format!("{a:?}"), format!("{b:?}")),
                        (a, b) => panic!("forms disagree: {:?} vs {:?}", a.is_ok(), b.is_ok()),
                    }
                }
            }
        }
    }

    /// A key whose `slot_id` lies beyond the addressable range of its bucket's declared level
    /// must be rejected with `InvalidSaltKey` rather than aliased onto `slot_id & 0xFF` or
    /// silently dropped by `(node, position)` deduplication.
    #[test]
    fn indexed_queries_reject_out_of_range_slots() {
        let bucket_id: BucketId = 70_000;
        let far_key = SaltKey::from((bucket_id, 300));
        let near_key = SaltKey::from((bucket_id, 300 & 0xFF));
        let levels: FxHashMap<BucketId, u8> = [(bucket_id, 1)].into_iter().collect();

        let (internal_nodes, leaf_nodes) = parents_and_points(&[near_key], &levels);
        let mut proof = crate::proof::salt_witness::create_mock_proof();
        proof.parents_commitments = internal_nodes
            .keys()
            .chain(leaf_nodes.keys())
            .map(|node| (connect_parent_id(*node), mock_commitment()))
            .collect();
        proof.levels = levels;

        // Far key alone must be rejected with InvalidSaltKey (capacity = 256 for level 1).
        let mut kvs = BTreeMap::from([(far_key, Some(mock_salt_value()))]);
        let refused = proof.create_indexed_queries(&kvs);
        assert!(
            matches!(
                refused,
                Err(ProofError::InvalidSaltKey {
                    key,
                    capacity: 256
                }) if key == far_key
            ),
            "{refused:?}"
        );

        // Even when the colliding near key is also present, far_key must NOT be silently
        // dropped or aliased to near_key's slot — it must still be rejected.
        let near_value = Some(SaltValue::new(&[3u8; 32], &[4u8; 32]));
        kvs.insert(near_key, near_value);
        let refused_with_near = proof.create_indexed_queries(&kvs);
        assert!(
            matches!(
                refused_with_near,
                Err(ProofError::InvalidSaltKey {
                    key,
                    capacity: 256
                }) if key == far_key
            ),
            "{refused_with_near:?}"
        );
    }

    /// A proof whose root commitment (node 0) is swapped for another point is refused with
    /// `RootMismatch`.
    #[test]
    fn test_check_rejects_tampered_root_commitment() {
        let (store, salt_key, value, root) = setup_single_key_proof_case();
        let mut proof = SaltProof::create([salt_key], &store).unwrap();
        proof.parents_commitments.insert(0, mock_commitment());

        let data = [(salt_key, value)].into();
        assert!(matches!(
            proof.check(&data, root),
            Err(ProofError::RootMismatch { .. })
        ));
    }

    #[test]
    fn test_check_rejects_extra_parent_commitment() {
        let (store, salt_key, value, root) = setup_single_key_proof_case();
        let mut proof = SaltProof::create([salt_key], &store).unwrap();
        proof
            .parents_commitments
            .insert(NodeId::MAX, mock_commitment());

        let data = [(salt_key, value)].into();
        assert!(matches!(
            proof.check(&data, root),
            Err(ProofError::StateReadError { .. })
        ));
    }

    #[test]
    fn test_check_rejects_missing_bucket_level() {
        let (store, salt_key, value, root) = setup_single_key_proof_case();
        let mut proof = SaltProof::create([salt_key], &store).unwrap();
        proof.levels.remove(&salt_key.bucket_id());

        let data = [(salt_key, value)].into();
        assert!(matches!(
            proof.check(&data, root),
            Err(ProofError::StateReadError { .. })
        ));
    }

    #[test]
    fn test_create_sorts_and_deduplicates_keys() {
        let (store, salt_key, value, root) = setup_single_key_proof_case();
        let neighbor_slot = if salt_key.slot_id() == 0 {
            1
        } else {
            salt_key.slot_id() - 1
        };
        let neighbor_key = SaltKey::from((salt_key.bucket_id(), neighbor_slot));

        let unordered =
            SaltProof::create([neighbor_key, salt_key, neighbor_key, salt_key], &store).unwrap();
        let sorted = SaltProof::create([neighbor_key, salt_key], &store).unwrap();
        let data = [
            (neighbor_key, store.value(neighbor_key).unwrap()),
            (salt_key, value),
        ]
        .into();

        assert_eq!(unordered.parents_commitments, sorted.parents_commitments);
        assert_eq!(unordered.levels, sorted.levels);
        assert_eq!(
            unordered.create_verifier_queries(&data).unwrap().len(),
            sorted.create_verifier_queries(&data).unwrap().len()
        );
        assert!(unordered.check(&data, root).is_ok());
    }

    /// Contract pin: proof construction is canonical regardless of key
    /// order, including strictly descending input with no ascending pair.
    #[test]
    fn test_create_canonicalizes_descending_keys() {
        let (store, salt_key, value, root) = setup_single_key_proof_case();
        let neighbor_slot = if salt_key.slot_id() == 0 {
            1
        } else {
            salt_key.slot_id() - 1
        };
        let neighbor_key = SaltKey::from((salt_key.bucket_id(), neighbor_slot));
        let (high, low) = if salt_key > neighbor_key {
            (salt_key, neighbor_key)
        } else {
            (neighbor_key, salt_key)
        };

        let descending = SaltProof::create([high, low], &store).unwrap();
        let ascending = SaltProof::create([low, high], &store).unwrap();

        assert_eq!(
            descending.parents_commitments,
            ascending.parents_commitments
        );
        assert_eq!(descending.levels, ascending.levels);

        let data = [
            (neighbor_key, store.value(neighbor_key).unwrap()),
            (salt_key, value),
        ]
        .into();
        assert!(descending.check(&data, root).is_ok());
    }

    /// The first data bucket must be treated as a data bucket: once it is
    /// expanded, proofs over it need its real subtree level, not the fixed
    /// metadata-bucket level.
    #[test]
    fn test_proof_for_expanded_first_data_bucket_uses_subtree_levels() {
        let store = MemStore::new();
        let bucket_id = KV_BUCKET_OFFSET as BucketId;
        let mut state = EphemeralSaltState::new(&store);
        let mut rehash_updates = StateUpdates::default();
        state
            .shi_rehash(bucket_id, 0, 512, &mut rehash_updates)
            .unwrap();
        store.update_state(rehash_updates.clone());
        let mut trie = StateRoot::new(&store);
        let (root, trie_updates) = trie.update_fin(&rehash_updates).unwrap();
        store.update_trie(trie_updates);

        let key = SaltKey::from((bucket_id, 0));
        let proof = SaltProof::create([key], &store).unwrap();
        assert_eq!(proof.levels[&bucket_id], 2);

        let data = [(key, None)].into();
        assert!(proof.check(&data, root).is_ok());
    }

    /// A witness carries its proof as a byte vector of its own length: a vector that is not as
    /// long as a proof over the domain fails the decode with an error instead of a panic.
    #[test]
    fn test_serde_multi_point_proof_rejects_a_wrong_length() {
        let store = MemStore::new();
        let proof = SaltProof::create([SaltKey::from((100, 42))], &store)
            .unwrap()
            .proof;
        let bytes = proof.0.to_bytes().unwrap();
        let decode = |bytes: &[u8]| {
            let config = bincode::config::legacy();
            let wire = bincode::serde::encode_to_vec(bytes, config).unwrap();
            bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&wire, config)
                .map(|(proof, _)| proof)
        };

        assert_eq!(decode(&bytes).unwrap(), proof);
        let mut longer = bytes.clone();
        longer.push(0);
        for wrong in [&bytes[..0], &bytes[..bytes.len() - 1], &longer] {
            assert!(decode(wrong).is_err(), "{} bytes", wrong.len());
        }
    }

    /// Tests main function behavior with empty inputs (edge case).
    #[test]
    fn test_create_verifier_queries_empty() {
        let proof = SaltProof::create([SaltKey::from((100, 0))], &MemStore::new()).unwrap();
        // Setup: All inputs empty
        let result = proof.create_verifier_queries(&BTreeMap::new());

        // Should return error
        assert!(matches!(result, Err(ProofError::StateReadError { .. })));
    }

    /// Tests main function error handling for missing node commitments in proof.
    #[test]
    fn test_create_verifier_queries_commitment_mismatch() {
        // Setup: Valid bucket consistency but empty proof commitments
        let kvs = [(
            SaltKey::from((NUM_META_BUCKETS as u32, 0)),
            Some(mock_salt_value()),
        )]
        .into();
        let mut buckets_level: FxHashMap<_, _> = FxHashMap::default();
        buckets_level.insert(NUM_META_BUCKETS as u32, 0u8); // Bucket levels match

        let proof = SaltProof::create([SaltKey::from((100, 0))], &MemStore::new()).unwrap();

        let result = proof.create_verifier_queries(&kvs);
        // Should fail during commitment consistency validation
        assert!(matches!(result, Err(ProofError::StateReadError { .. })));
    }

    /// Tests the children_commitments_to_scalars helper function.
    #[test]
    fn test_children_commitments_to_scalars() {
        // Setup: Create mock nodes and commitments
        let node1 = 100u64;
        let node2 = 200u64;
        let points1 = [0usize, 1usize].into();
        let points2 = [2usize].into();
        let nodes = [(&node1, &points1), (&node2, &points2)];

        let mut path_commitments = PathCommitments::new();
        // Add commitments for child nodes that will be calculated
        let child1 = get_child_node(&logic_parent_id(node1), 0);
        let child2 = get_child_node(&logic_parent_id(node1), 1);
        let child3 = get_child_node(&logic_parent_id(node2), 2);

        path_commitments.insert(child1, mock_commitment());
        path_commitments.insert(child2, mock_commitment());
        path_commitments.insert(child3, mock_commitment());

        let result = children_commitments_to_scalars(&nodes, &path_commitments);

        // Should successfully extract child IDs and commitments
        assert!(result.is_ok());
        let (child_ids, commitments) = result.unwrap();
        assert_eq!(child_ids.len(), 3); // Two children from node1, one from node2
        assert_eq!(commitments.len(), 3);
        assert!(child_ids.contains(&child1));
        assert!(child_ids.contains(&child2));
        assert!(child_ids.contains(&child3));
    }

    /// Tests the children_commitments_to_scalars helper function with missing commitment.
    #[test]
    fn test_children_commitments_to_scalars_missing() {
        // Setup: Node with child but no commitment in proof
        let node1 = 100u64;
        let points1 = [0usize].into();
        let nodes = [(&node1, &points1)];
        let path_commitments = PathCommitments::new(); // Empty - missing child commitment

        let result = children_commitments_to_scalars(&nodes, &path_commitments);

        // Should fail due to missing child commitment
        assert!(matches!(result, Err(ProofError::StateReadError { .. })));
    }

    /// Tests create_internal_node_queries with valid data.
    #[test]
    fn test_create_internal_node_queries() {
        // Setup: Create internal node with children and their commitments
        let parent_node = 100u64;
        let child_points = [0usize, 1usize].into();
        let mut internal_nodes = BTreeMap::new();
        internal_nodes.insert(parent_node, child_points);

        let mut path_commitments = PathCommitments::new();
        // Add commitment for parent node
        path_commitments.insert(connect_parent_id(parent_node), mock_commitment());

        // Add commitments for child nodes
        let child1 = get_child_node(&logic_parent_id(parent_node), 0);
        let child2 = get_child_node(&logic_parent_id(parent_node), 1);
        path_commitments.insert(child1, mock_commitment());
        path_commitments.insert(child2, mock_commitment());

        let result = create_internal_node_queries(&internal_nodes, &path_commitments);

        // Should successfully create queries for both children
        assert!(result.is_ok());
        let queries = result.unwrap();
        assert_eq!(queries.len(), 2); // One query per child

        // Verify query structure
        assert_eq!(queries[0].point, 0);
        assert_eq!(queries[1].point, 1);
    }

    /// Tests create_leaf_node_queries with valid bucket data.
    #[test]
    fn test_create_leaf_node_queries() {
        // Setup: Create leaf node representing a bucket with key-value data
        let bucket_node = STARTING_NODE_ID[3] + 100; // Main trie bucket
        let slot_points = [0usize, 5usize].into();
        let mut leaf_nodes = BTreeMap::new();
        leaf_nodes.insert(bucket_node, slot_points);

        let mut path_commitments = PathCommitments::new();
        path_commitments.insert(connect_parent_id(bucket_node), mock_commitment());

        // Add key-value data for the slots
        let bucket_id = (bucket_node - STARTING_NODE_ID[3]) as BucketId;
        let key1 = SaltKey::from((bucket_id, 0));
        let key2 = SaltKey::from((bucket_id, 5));
        let mut kvs = BTreeMap::new();
        kvs.insert(key1, Some(mock_salt_value()));
        kvs.insert(key2, Some(mock_salt_value()));

        let result = create_leaf_node_queries(&leaf_nodes, &path_commitments, &kvs);

        // Should successfully create queries for both slots
        assert!(result.is_ok());
        let queries: Vec<_> = result.unwrap().collect();
        assert_eq!(queries.len(), 2); // One query per slot

        // Verify query structure
        assert_eq!(queries[0].point, 0);
        assert_eq!(queries[1].point, 5);
    }

    #[test]
    fn test_create_leaf_node_queries_subtree_leaf_start() {
        let start_key = SaltKey::from((NUM_META_BUCKETS as BucketId, MIN_BUCKET_SIZE as SlotId));
        let parent_node = subtree_leaf_for_key(&start_key);
        let first_key = subtree_leaf_start_key(&parent_node);
        let last_key = SaltKey(first_key.0 + 255);
        let value = mock_salt_value();

        let mut leaf_nodes = BTreeMap::new();
        leaf_nodes.insert(parent_node, [0usize, 255usize].into());

        let mut path_commitments = PathCommitments::new();
        path_commitments.insert(connect_parent_id(parent_node), mock_commitment());

        let mut kvs = BTreeMap::new();
        kvs.insert(first_key, None);
        kvs.insert(last_key, Some(value.clone()));

        let queries: Vec<_> = create_leaf_node_queries(&leaf_nodes, &path_commitments, &kvs)
            .unwrap()
            .collect();

        assert_eq!(first_key, start_key);
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[0].point, 0);
        assert_eq!(queries[0].result, slot_to_field(&None));
        assert_eq!(queries[1].point, 255);
        assert_eq!(queries[1].result, slot_to_field(&Some(value)));
    }

    /// Round-trip + determinism tests for the hand-rolled `fx_hashmap_serde`
    /// module. The module exists so we can drop the `hashbrown/serde` feature
    /// (which transitively pulls in `serde_core >= 1.0.221` and breaks
    /// downstream `alloy-tx-macros 1.0.23`); the sort-on-serialize is what
    /// keeps proof bytes identical across provers despite `FxHashMap`'s
    /// non-deterministic iteration order.
    mod fx_hashmap_serde_tests {
        use super::*;

        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct LevelsWrapper(#[serde(with = "fx_hashmap_serde")] FxHashMap<BucketId, u8>);

        fn levels_wrapper<I: IntoIterator<Item = (BucketId, u8)>>(entries: I) -> LevelsWrapper {
            let mut map: FxHashMap<BucketId, u8> = HashMap::with_hasher(FxBuildHasher);
            for (k, v) in entries {
                map.insert(k, v);
            }
            LevelsWrapper(map)
        }

        /// Serializing then deserializing must yield an equivalent map.
        #[test]
        fn round_trip_preserves_entries() {
            // Metadata buckets carry level 1; data buckets span the whole range,
            // starting at the first data bucket.
            let original = levels_wrapper([
                (0u32, 1u8),
                (NUM_META_BUCKETS as BucketId - 1, 1),
                (NUM_META_BUCKETS as BucketId, 2),
                (NUM_META_BUCKETS as BucketId + 42, 3),
                (1_000_000, 4),
                (BucketId::MAX, MAX_SUBTREE_LEVELS as u8),
            ]);

            let bytes =
                bincode::serde::encode_to_vec(&original, bincode::config::legacy()).unwrap();
            let (decoded, _): (LevelsWrapper, _) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::legacy()).unwrap();

            assert_eq!(original, decoded);
        }

        /// Empty map round-trips and serializes to a stable, non-empty map header.
        #[test]
        fn round_trip_empty() {
            let original = levels_wrapper([]);
            let bytes =
                bincode::serde::encode_to_vec(&original, bincode::config::legacy()).unwrap();
            let (decoded, _): (LevelsWrapper, _) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::legacy()).unwrap();
            assert_eq!(original, decoded);
            assert!(decoded.0.is_empty());
        }

        /// Two maps with identical entries inserted in different orders must
        /// serialize to identical bytes. Without the ascending-key sort in
        /// `fx_hashmap_serde::serialize`, `FxHashMap` iteration order would
        /// leak into proof bytes and silently diverge across provers.
        #[test]
        fn serialization_is_order_independent() {
            let entries: [(BucketId, u8); 6] = [
                (3, 1),
                (1, 1),
                (70_004, 3),
                (1_000_000, 4),
                (70_005, 5),
                (BucketId::MAX, 2),
            ];

            let forward = levels_wrapper(entries);
            // Reverse insertion order to perturb the FxHashMap's internal layout.
            let reverse = {
                let mut rev = entries;
                rev.reverse();
                levels_wrapper(rev)
            };

            // Sanity: the underlying maps are equal as maps...
            assert_eq!(forward, reverse);

            let forward_bytes =
                bincode::serde::encode_to_vec(&forward, bincode::config::legacy()).unwrap();
            let reverse_bytes =
                bincode::serde::encode_to_vec(&reverse, bincode::config::legacy()).unwrap();

            // ...and serialize to identical bytes regardless of insertion order.
            assert_eq!(forward_bytes, reverse_bytes);
        }

        /// Bincode (legacy config) bytes of a `levels` map, built by hand so a test
        /// can present entries no prover produces: a duplicate bucket, or a level
        /// outside the valid range (the serializer writes any u8 unchanged; only
        /// deserialization validates).
        fn levels_bytes(entries: &[(BucketId, u8)]) -> Vec<u8> {
            let mut bytes = (entries.len() as u64).to_le_bytes().to_vec();
            for (bucket_id, level) in entries {
                bytes.extend_from_slice(&bucket_id.to_le_bytes());
                bytes.push(*level);
            }
            bytes
        }

        fn decode(bytes: &[u8]) -> Result<LevelsWrapper, bincode::error::DecodeError> {
            bincode::serde::decode_from_slice(bytes, bincode::config::legacy())
                .map(|(decoded, _)| decoded)
        }

        #[test]
        fn rejects_duplicate_bucket_id() {
            assert!(
                decode(&levels_bytes(&[(7, 1), (7, 2)])).is_err(),
                "duplicate BucketId must be rejected"
            );
        }

        /// Levels outside `1..=MAX_SUBTREE_LEVELS` are refused; both ends of the
        /// range decode in `round_trip_preserves_entries`.
        #[test]
        fn rejects_out_of_range_levels() {
            for level in [0, MAX_SUBTREE_LEVELS as u8 + 1] {
                assert!(
                    decode(&levels_bytes(&[(7, level)])).is_err(),
                    "level {level} must be rejected"
                );
            }
        }

        /// A metadata bucket never expands, so any level but 1 is refused for it,
        /// while the first data bucket may carry every level.
        #[test]
        fn rejects_expanded_metadata_bucket() {
            let last_meta_bucket = NUM_META_BUCKETS as BucketId - 1;
            let first_data_bucket = NUM_META_BUCKETS as BucketId;

            for level in 2..=MAX_SUBTREE_LEVELS as u8 {
                for bucket_id in [0, 7, last_meta_bucket] {
                    assert!(
                        decode(&levels_bytes(&[(bucket_id, level)])).is_err(),
                        "level {level} must be rejected for metadata bucket {bucket_id}"
                    );
                }
                assert!(
                    decode(&levels_bytes(&[(first_data_bucket, level)])).is_ok(),
                    "level {level} must decode for data bucket {first_data_bucket}"
                );
            }
        }
    }

    /// Tests create_leaf_node_queries with missing key-value data.
    #[test]
    fn test_create_leaf_node_queries_missing_data() {
        // Setup: Leaf node with slot but no corresponding key-value data
        let bucket_node = STARTING_NODE_ID[3] + 100;
        let slot_points = [0usize].into();
        let mut leaf_nodes = BTreeMap::new();
        leaf_nodes.insert(bucket_node, slot_points);

        let mut path_commitments = PathCommitments::new();
        path_commitments.insert(connect_parent_id(bucket_node), mock_commitment());

        let kvs = BTreeMap::new(); // Empty - missing key-value data

        let result = create_leaf_node_queries(&leaf_nodes, &path_commitments, &kvs);

        // Should fail when trying to access missing key-value data
        assert!(result.is_err());
    }

    #[test]
    fn test_create_indexed_queries_validates_levels_bounds_and_values() {
        let data_bucket: BucketId = NUM_META_BUCKETS as BucketId + 10;
        let meta_bucket: BucketId = 256;

        let mock_proof_for = |key: SaltKey, level: u8| {
            let levels: FxHashMap<BucketId, u8> = [(key.bucket_id(), level)].into_iter().collect();
            let mut proof = crate::proof::salt_witness::create_mock_proof();
            if (1..=MAX_SUBTREE_LEVELS as u8).contains(&level)
                && (!key.is_in_meta_bucket() || level == METADATA_BUCKET_LEVEL)
            {
                let (internal, leaves) = parents_and_points(&[key], &levels);
                proof.parents_commitments = internal
                    .keys()
                    .chain(leaves.keys())
                    .map(|n| (connect_parent_id(*n), mock_commitment()))
                    .collect();
            }
            proof.levels = levels;
            proof
        };

        // Invalid data/meta levels (including shift-overflow levels) are rejected before any shift.
        for (bucket, bad_level) in [
            (data_bucket, 0u8),
            (data_bucket, MAX_SUBTREE_LEVELS as u8 + 1),
            (data_bucket, 8),
            (data_bucket, u8::MAX),
            (meta_bucket, 0),
            (meta_bucket, 2),
            (meta_bucket, u8::MAX),
        ] {
            let key = SaltKey::from((bucket, 0));
            let proof = mock_proof_for(key, bad_level);
            assert!(matches!(
                proof.create_indexed_queries(&BTreeMap::from([(key, None)])),
                Err(ProofError::StateReadError { reason }) if reason.contains("outside 1..=")
            ));
        }

        // Max valid level (5) with max 40-bit slot and max-size SaltValue (94B) succeeds,
        // while an extra `levels` entry, a 95B overrun, or non-zero trailing padding is rejected.
        let max_key = SaltKey::from((data_bucket, BUCKET_SLOT_ID_MASK));
        let proof_l5 = mock_proof_for(max_key, MAX_SUBTREE_LEVELS as u8);
        let max_val = SaltValue::new(&[1u8; 20], &[2u8; MAX_SALT_VALUE_BYTES - 22]);
        assert_eq!(max_val.data_len(), MAX_SALT_VALUE_BYTES);
        assert!(proof_l5
            .create_indexed_queries(&BTreeMap::from([(max_key, Some(max_val.clone()))]))
            .is_ok());

        let mut extra_level = proof_l5.clone();
        extra_level.levels.insert(data_bucket + 1, 1);
        assert!(matches!(
            extra_level.create_indexed_queries(&BTreeMap::from([(max_key, None)])),
            Err(ProofError::StateReadError { reason })
                if reason.contains("unknown bucket level info")
        ));

        let mut overrun = max_val;
        overrun.data[1] += 1;
        assert!(matches!(
            proof_l5.create_indexed_queries(&BTreeMap::from([(max_key, Some(overrun))])),
            Err(ProofError::StateReadError { reason }) if reason.contains("Malformed SaltValue")
        ));

        let padded_val = SaltValue::new(&[1u8; 20], &[2u8; 40]);
        assert!(proof_l5
            .create_indexed_queries(&BTreeMap::from([(max_key, Some(padded_val.clone()))]))
            .is_ok());
        for pad_idx in [padded_val.data_len(), MAX_SALT_VALUE_BYTES - 1] {
            let mut non_zero_pad = padded_val.clone();
            non_zero_pad.data[pad_idx] = 0xFF;
            assert!(matches!(
                proof_l5.create_indexed_queries(&BTreeMap::from([(max_key, Some(non_zero_pad))])),
                Err(ProofError::StateReadError { reason }) if reason.contains("Malformed SaltValue")
            ));
        }

        // Valid metadata key at the upper slot boundary succeeds.
        let valid_meta_key = SaltKey::from((meta_bucket, (META_BUCKET_SIZE - 1) as u64));
        let proof_meta = mock_proof_for(valid_meta_key, METADATA_BUCKET_LEVEL);
        assert!(proof_meta
            .create_indexed_queries(&BTreeMap::from([(
                valid_meta_key,
                Some(BucketMeta::default().into()),
            )]))
            .is_ok());

        // Out-of-range meta slots and level 2..=4 data slots return InvalidSaltKey.
        let cases = [
            (meta_bucket, METADATA_BUCKET_LEVEL, META_BUCKET_SIZE as u64),
            (meta_bucket, METADATA_BUCKET_LEVEL, (1u64 << 32) | 5),
            (data_bucket, 2, 1u64 << (2 * TRIE_WIDTH_BITS)),
            (data_bucket, 3, 1u64 << (3 * TRIE_WIDTH_BITS)),
            (data_bucket, 4, 1u64 << (4 * TRIE_WIDTH_BITS)),
        ];
        for (bucket, level, bad_slot) in cases {
            let bad_key = SaltKey::from((bucket, bad_slot));
            let expected_cap = 1u64 << (usize::from(level) * TRIE_WIDTH_BITS);
            let mut proof = crate::proof::salt_witness::create_mock_proof();
            proof.levels = [(bucket, level)].into_iter().collect();
            assert!(matches!(
                proof.create_indexed_queries(&BTreeMap::from([(bad_key, None)])),
                Err(ProofError::InvalidSaltKey { key, capacity })
                    if key == bad_key && capacity == expected_cap
            ));
        }
    }
}
