use super::*;
use crate::{
    mem_store::MemStore,
    state::{state::EphemeralSaltState, updates::StateUpdates},
    trie::trie::{kv_hash, StateRoot},
};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};

use crate::{
    constant::{
        default_commitment, EMPTY_SLOT_HASH, MAIN_TRIE_LEVELS, MAX_BUCKET_SIZE,
        MIN_BUCKET_SIZE_BITS, STARTING_NODE_ID,
    },
    empty_salt::EmptySalt,
};
use banderwagon::{Fr, PrimeField, Zero};
use std::{format, vec, vec::Vec};
const KV_BUCKET_OFFSET: NodeId = NUM_META_BUCKETS as NodeId;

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

    // ========== Step 2: Create default bucket commitments ==========
    // These represent empty buckets and serve as the base for delta computation.
    // Meta buckets default to containing BucketMeta::default() in all slots.
    // Data buckets default to being completely empty (None in all slots).

    let meta_delta_indices = (0..MIN_BUCKET_SIZE)
        .map(|slot_index| {
            let old_value = Fr::zero();
            let new_value = kv_hash(&Some(BucketMeta::default().into()));
            (slot_index, old_value, new_value)
        })
        .collect::<Vec<_>>();
    let data_delta_indices = (0..MIN_BUCKET_SIZE)
        .map(|slot_index| {
            let old_value = Fr::zero();
            let new_value = kv_hash(&None);
            (slot_index, old_value, new_value)
        })
        .collect::<Vec<_>>();

    let default_bucket_meta =
        add_deltas(committer, zero_commitment, &meta_delta_indices).to_bytes_uncompressed();
    let default_bucket_data =
        add_deltas(committer, zero_commitment, &data_delta_indices).to_bytes_uncompressed();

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

fn get_delta_ranges(c_deltas: &[(NodeId, Element)], task_size: usize) -> Vec<(usize, usize)> {
    // Split the elements into chunks of roughly the same size.
    let mut splits = vec![0];
    let mut next_split = task_size;
    while next_split < c_deltas.len() {
        // Check if the current position is an eligible split point: i.e.,
        // the next element must belong to a different parent node.
        if c_deltas[next_split].0 == c_deltas[next_split - 1].0 {
            next_split += 1;
        } else {
            splits.push(next_split);
            next_split += task_size;
        }
    }
    splits.push(c_deltas.len());
    let ranges: Vec<_> = splits
        .iter()
        .zip(splits.iter().skip(1))
        .map(|(&a, &b)| (a, b))
        .collect();

    ranges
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

fn create_random_kvs(l: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut rng = StdRng::seed_from_u64(42);
    let mut kvs: Vec<_> = (0..l)
        .map(|i| {
            (
                format!("key_{}", i).into_bytes(),
                Some(format!("value_{}", i).into_bytes()),
            )
        })
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect();
    kvs.shuffle(&mut rng);
    kvs
}

/// Converts trie updates into a canonical format, removing duplicates and no-ops.
///
/// Merges duplicate node IDs by chaining updates and removes updates where old == new.
fn minify_trie_updates(
    updates: TrieUpdates,
) -> BTreeMap<NodeId, (CommitmentBytes, CommitmentBytes)> {
    let mut result: BTreeMap<_, (CommitmentBytes, CommitmentBytes)> = BTreeMap::new();
    for (id, (old, new)) in updates {
        if let std::collections::btree_map::Entry::Vacant(entry) = result.entry(id) {
            if old != new {
                entry.insert((old, new));
            }
        }
    }
    result
}

fn bucket_meta(nonce: u32, capacity: SlotId) -> BucketMeta {
    BucketMeta {
        nonce,
        capacity,
        ..Default::default()
    }
}

mod incremental_and_expansion;
mod rebuild_and_commitments;
