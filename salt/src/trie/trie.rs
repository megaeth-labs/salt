//! State root computation and incremental trie updates.
//!
//! This module provides [`StateRoot`], the core engine for computing and maintaining
//! cryptographic commitments in SALT's authenticated trie. It implements an efficient
//! incremental update mechanism that minimizes redundant computation when processing
//! multiple state updates.
//!
//! # Incremental Updates
//!
//! - **Update phase**: Accumulates changes at the bucket level without propagating upward
//! - **Finalize phase**: Propagates all changes through the trie hierarchy to compute root
//!
//! This design allows batching multiple updates before expensive trie recomputation.
//!
//! # Key Operations
//!
//! - [`StateRoot::update`]: Accumulate state changes (can call multiple times)
//! - [`StateRoot::finalize`]: Complete computation and return root hash
//! - [`StateRoot::update_fin`]: Single-shot update and finalize
//! - [`StateRoot::rebuild`]: Reconstruct entire trie from storage

#[cfg(test)]
use crate::constant::EMPTY_SLOT_HASH;
pub(crate) use crate::trie::kv_hash_batch::kv_hash;
use crate::{
    constant::{
        default_commitment, BUCKET_SLOT_BITS, MAIN_TRIE_LEVELS, MAX_SUBTREE_LEVELS,
        META_BUCKET_SIZE, MIN_BUCKET_SIZE, NUM_BUCKETS, NUM_META_BUCKETS, STARTING_NODE_ID,
        TRIE_WIDTH,
    },
    empty_salt::EmptySalt,
    state::updates::StateUpdates,
    traits::*,
    trie::kv_hash_batch::{kv_hash_values_into, EMPTY_SLOT_FR},
    trie::node_utils::*,
    types::*,
};
#[cfg(test)]
use banderwagon::PrimeField;
use banderwagon::{platform, salt_committer::Committer, Element, Fr};
use ipa_multipoint::crs::CRS;
use salt_macros::prelude::*;
use salt_macros::{chunks, into_iter, iter, num_threads, sort_unstable_by, sort_unstable_by_key};

use crate::Lazy;
use hashbrown::{HashMap, HashSet};
use std::{collections::BTreeMap, vec::Vec};
use std::{sync::Arc, vec};

use core::{cmp::Ordering, ops::Range};

/// Shared default CRS. Constructing `CRS::default()` decompresses 257 points,
/// each costing a modular square root plus a subgroup check (several
/// milliseconds total), so it is done once per process and reused by the
/// shared committer and by every proof creation and verification.
pub(crate) static DEFAULT_CRS: Lazy<CRS> = Lazy::new(CRS::default);

/// Global shared instance of the Committer to avoid repeated expensive initialization
static SHARED_COMMITTER: Lazy<Arc<Committer>> = Lazy::new(|| Arc::new(build_shared_committer()));

/// The process-wide committer: fixed-base tables over the shared CRS.
pub(crate) fn shared_committer() -> &'static Committer {
    SHARED_COMMITTER.as_ref()
}

/// Builds the shared committer's precomputation tables.
///
/// With `parallel` enabled, the construction is fully isolated from the
/// global rayon pool (issue #146):
///
/// - the parallel table build runs in a dedicated short-lived pool, so its
///   completion never depends on the global pool making progress;
/// - the wait happens via `thread::join` on a fresh OS thread, never via a
///   rayon blocking primitive: the caller may itself be a global-pool worker,
///   and rayon makes blocked workers steal other jobs — stealing a job that
///   touches `SHARED_COMMITTER` would re-enter this initialization on the
///   same stack and deadlock.
fn build_shared_committer() -> Committer {
    let build = || DEFAULT_CRS.committer(platform::precomp_window_size());
    #[cfg(feature = "parallel")]
    {
        // Never run `build` inline here: under `parallel` it would par_iter
        // on the global pool and reopen both deadlock channels. And never
        // panic: that would poison the `LazyLock`, turning every later deref
        // into a cause-less panic — report and abort instead.
        let pool = rayon::ThreadPoolBuilder::new()
            .build()
            .unwrap_or_else(|e| abort_init(format_args!("thread pool build failed: {e}")));
        let handle = std::thread::Builder::new()
            .name("salt-committer-init".into())
            .spawn(move || pool.install(build))
            .unwrap_or_else(|e| abort_init(format_args!("thread spawn failed: {e}")));
        // Panics out of Committer::new are bugs — propagate them normally.
        handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
    #[cfg(not(feature = "parallel"))]
    {
        build()
    }
}

/// Reports a fatal committer-init failure and aborts, without ever panicking:
/// `eprintln!` panics on an unwritable stderr (EPIPE), which would poison the
/// lazy — the failure mode aborting here exists to avoid.
#[cfg(feature = "parallel")]
fn abort_init(cause: core::fmt::Arguments<'_>) -> ! {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "fatal: salt committer init: {cause}");
    std::process::abort()
}

/// Records updates to the internal commitment values of a SALT trie.
/// Stores the old and new commitment values of the trie nodes,
/// formatted as (`node_id`, (`old_commitment`, `new_commitment`)).
pub type TrieUpdates = Vec<(NodeId, (CommitmentBytes, CommitmentBytes))>;

/// List of commitment deltas to be applied to specific nodes.
type DeltaList = Vec<(NodeId, Element)>;

/// Reference to a state update entry: (key, (old_value, new_value))
type StateUpdateRef<'a> = (&'a SaltKey, &'a (Option<SaltValue>, Option<SaltValue>));

/// Describes a shrink operation for a single trie level during bucket contraction.
///
/// When bucket capacity shrinks, this specifies which nodes at a particular level
/// need their commitments reset to defaults, and how to process them efficiently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LevelContractionOp {
    /// The trie level being updated (0=root, 4=leaf)
    level: usize,

    /// Half-open range [start, end) of node indices requiring updates
    update_range: (u64, u64),

    /// Boundary separating nodes with complete children (below) from nodes with
    /// incomplete children (at/above). Nodes below are processed immediately
    /// during bottom-up traversal; nodes at/above are deferred to the end.
    immediate_boundary: u64,
}

/// Manages computation and incremental updates of SALT trie commitments.
///
/// `StateRoot` provides an efficient two-phase commit mechanism for updating the
/// cryptographic commitments in a SALT trie. It implements an incremental update
/// algorithm that:
///
/// 1. **Update Phase**: Accumulates state changes without immediately propagating
///    them to upper trie levels. Multiple `update()` calls can be batched together.
/// 2. **Finalize Phase**: Propagates all accumulated changes through the trie
///    hierarchy and computes the final state root.
///
/// The work split between phases is configurable via `with_deferred_levels()`.
/// By default (`deferred_levels=1`), `update()` handles the bottom three main trie
/// levels (L3→L2→L1), and `finalize()` handles only the root level (L0).
///
/// This design avoids redundant recomputation of upper-level node commitments when
/// processing multiple state updates in sequence. The struct maintains internal
/// caches to track both incremental changes and current commitment values during
/// the update process.
///
/// # Example Flow
/// - Call `update()` multiple times to accumulate state changes
/// - Call `finalize()` once to compute the final state root
/// - Alternatively, use `update_fin()` for single-shot update and finalization
#[derive(Debug)]
pub struct StateRoot<'a, Store> {
    /// Storage backend providing access to both trie nodes and state data.
    ///
    /// Must implement both `TrieReader` for accessing node commitments and
    /// `StateReader` for accessing bucket entries and metadata.
    store: &'a Store,

    /// Accumulates commitment changes during the update phase.
    ///
    /// This field tracks (old_commitment, new_commitment) pairs for each modified
    /// node. It's essential for the incremental update algorithm because:
    /// - `update()` only computes changes below the top `deferred_levels` levels
    /// - Upper trie levels remain unchanged until `finalize()` is called
    /// - This avoids redundant recomputation when processing multiple updates
    ///
    /// The map is cleared after `finalize()` or `update_fin()` completes.
    updates: HashMap<NodeId, (CommitmentBytes, CommitmentBytes)>,

    /// Maintains the latest commitment values for modified nodes.
    ///
    /// Unlike `updates` which tracks old->new transitions, this cache holds only
    /// the current commitment values. It persists across multiple `update()` calls
    /// within the same update session to ensure consistency when nodes are modified
    /// multiple times.
    cache: HashMap<NodeId, CommitmentBytes>,

    /// Maintains current bucket capacities during incremental update sequences.
    ///
    /// This map is critical for correctness during multi-step incremental updates.
    /// Since `store.get_subtree_levels()` returns stale information before storage
    /// is committed, this cache tracks the working state of bucket capacities
    /// to ensure consistent capacity lookups throughout the update process.
    bucket_capacity_cache: HashMap<BucketId, u64>,

    /// Shared IPA committer for computing vector commitments.
    ///
    /// Uses a globally shared instance with precomputed tables (the host's window, [`platform::precomp_window_size`])
    /// to accelerate cryptographic operations across all `StateRoot` instances.
    committer: Arc<Committer>,

    /// Minimum number of tasks per batch for parallel processing.
    ///
    /// Controls when to use parallel computation via rayon. Operations with fewer
    /// tasks than this threshold execute sequentially. Default: 64.
    min_par_batch_size: usize,

    /// Number of main trie levels to defer to the finalize phase.
    ///
    /// Controls work split: update() propagates (MAIN_TRIE_LEVELS - deferred_levels - 1) times,
    /// finalize() propagates from level (MAIN_TRIE_LEVELS - deferred_levels) to root.
    /// Default: 1 (defer L0 to finalize, update L3→L2→L1 in update)
    deferred_levels: usize,
}

impl<'a, Store> StateRoot<'a, Store>
where
    Store: TrieReader + StateReader<Error = <Store as TrieReader>::Error>,
{
    /// Create a [`StateRoot`] object with the given storage backend.
    pub fn new(store: &'a Store) -> Self {
        Self {
            store,
            updates: HashMap::new(),
            cache: HashMap::new(),
            bucket_capacity_cache: HashMap::new(),
            committer: Arc::clone(&SHARED_COMMITTER),
            min_par_batch_size: 64,
            deferred_levels: 1,
        }
    }

    /// Configure the minimum task batch size for parallel processing.
    pub fn with_min_par_batch_size(mut self, min_task_size: usize) -> Self {
        self.min_par_batch_size = min_task_size.max(1);
        self
    }

    /// Configure the number of main trie levels to defer to finalize phase.
    ///
    /// Controls work split between `update()` and `finalize()`:
    /// - Higher values: More work in finalize, faster updates
    /// - Lower values: More work in update, faster finalize
    ///
    /// Default is 1. Valid range: [1, MAIN_TRIE_LEVELS-1].
    ///
    /// # Panics
    /// Panics if `levels` is not in valid range [1, MAIN_TRIE_LEVELS-1].
    pub fn with_deferred_levels(mut self, levels: usize) -> Self {
        assert!(
            levels > 0 && levels < MAIN_TRIE_LEVELS,
            "deferred_levels must be in [1, {}), got {}",
            MAIN_TRIE_LEVELS,
            levels
        );
        self.deferred_levels = levels;
        self
    }

    /// Updates the trie incrementally without computing the final state root.
    ///
    /// This method implements the "update phase" of the two-phase commit algorithm.
    /// It processes state changes and propagates through a configurable number of
    /// main trie levels (controlled by `deferred_levels`), deliberately deferring
    /// upper levels. This lazy approach allows multiple `update()` calls to be
    /// batched together efficiently.
    ///
    /// Changes are accumulated internally until `finalize()` is called to complete
    /// the computation. This avoids redundant updates of upper-level node commitments
    /// when processing sequential state updates.
    ///
    /// By default (`deferred_levels=1`), updates main trie levels L3, L2, and L1.
    pub fn update(
        &mut self,
        state_updates: &StateUpdates,
    ) -> Result<(), <Store as TrieReader>::Error> {
        let subtree_updates = self.update_bucket_subtrees(state_updates)?;
        let mut level_updates = Self::drop_updates_below_level(&subtree_updates, MAIN_TRIE_LEVELS);
        self.apply_updates_to_caches(subtree_updates);

        // Propagate (MAIN_TRIE_LEVELS - deferred_levels - 1) times
        for _ in 0..MAIN_TRIE_LEVELS.saturating_sub(self.deferred_levels + 1) {
            level_updates = self.update_internal_nodes(level_updates)?;
            self.apply_updates_to_caches(level_updates.iter().copied());
        }

        Ok(())
    }

    /// Completes the two-phase commit and returns the final state root.
    ///
    /// This method implements the "finalize phase" by propagating all accumulated
    /// changes from the `updates` cache through the remaining main trie levels
    /// (as configured by `deferred_levels`) to compute the final state root commitment.
    ///
    /// By default (`deferred_levels=1`), propagates L1→L0.
    pub fn finalize(&mut self) -> Result<(ScalarBytes, TrieUpdates), <Store as TrieReader>::Error> {
        let mut trie_updates = core::mem::take(&mut self.updates).into_iter().collect();
        let root_hash = self.update_main_trie(&mut trie_updates, self.deferred_levels + 1)?;

        let deferred_updates = Self::drop_updates_below_level(&trie_updates, self.deferred_levels);
        for (node_id, (_, new)) in deferred_updates {
            self.cache.insert(node_id, new);
        }

        Ok((root_hash, trie_updates))
    }

    /// Convenience method that combines `update()` and `finalize()` in one call.
    ///
    /// This method is equivalent to calling `update(state_updates)` followed by
    /// `finalize()`. Use this for single-shot updates when you don't need to
    /// batch multiple state changes together.
    pub fn update_fin(
        &mut self,
        state_updates: &StateUpdates,
    ) -> Result<(ScalarBytes, TrieUpdates), <Store as TrieReader>::Error> {
        self.update(state_updates)?;
        self.finalize()
    }

    /// Propagates commitment updates through upper trie levels to compute the root.
    ///
    /// Processes main trie nodes level-by-level in bottom-up order, starting from
    /// level `start_level-1` and working toward the root (level 0).
    ///
    /// # Arguments
    /// * `acc_updates` - Commitment changes from the update phase (including all nodes
    ///   at or below `start_level`). Extended in-place with parent updates at each level
    ///   during propagation.
    /// * `start_level` - Propagation begins from level `level-1` upward to level 0.
    ///
    /// # Returns
    /// * `ScalarBytes` - The new root commitment hash
    fn update_main_trie(
        &self,
        acc_updates: &mut TrieUpdates,
        start_level: usize,
    ) -> Result<ScalarBytes, <Store as TrieReader>::Error> {
        let mut level_updates = Self::drop_updates_below_level(acc_updates, start_level);

        for _ in (0..start_level - 1).rev() {
            level_updates = self.update_internal_nodes(level_updates)?;
            acc_updates.extend(level_updates.iter());
        }

        // Extract the root commitment from the last update, or fetch from storage
        // if root wasn't modified
        let root_commitment = if let Some((0, (_, c))) = acc_updates.last() {
            *c
        } else {
            self.store.commitment(0)?
        };

        Ok(hash_commitment(root_commitment))
    }

    /// Applies trie updates to both the cache and updates map.
    ///
    /// This helper method ensures consistent state by:
    /// - Updating `self.cache` with the new commitment
    /// - Merging into `self.updates`, preserving the original old value if it exists
    fn apply_updates_to_caches(
        &mut self,
        updates: impl IntoIterator<Item = (NodeId, (CommitmentBytes, CommitmentBytes))>,
    ) {
        for (node_id, (old, new)) in updates {
            self.cache.insert(node_id, new);
            self.updates
                .entry(node_id)
                .and_modify(|change| change.1 = new)
                .or_insert((old, new));
        }
    }

    /// Drops updates at levels greater than or equal to the specified threshold.
    fn drop_updates_below_level(
        updates: &TrieUpdates,
        level: usize,
    ) -> Vec<(NodeId, (CommitmentBytes, CommitmentBytes))> {
        updates
            .iter()
            .filter(|(node_id, _)| *node_id < STARTING_NODE_ID[level])
            .copied()
            .collect()
    }

    /// Updates bucket subtree commitments in response to state changes.
    ///
    /// # Use Cases
    ///
    /// * **Data updates**: Key-value changes within expanded buckets
    /// * **Expansion**: Bucket capacity increases, creating new subtree levels
    /// * **Contraction**: Bucket capacity decreases, removing subtree levels
    /// * **Mixed updates**: Simultaneous data and capacity changes
    ///
    /// # Arguments
    /// * `state_updates` - State changes including:
    ///   - Key-value pair updates (insertions, modifications, deletions)
    ///   - Bucket metadata updates (capacity changes)
    ///   - Or both types together
    ///
    /// # Returns
    /// * `Ok(TrieUpdates)` - Commitment updates for all affected trie nodes
    /// * `Err` - On store failures or invalid metadata
    fn update_bucket_subtrees(
        &mut self,
        state_updates: &StateUpdates,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error> {
        let mut uncomputed_updates = vec![];
        let mut extra_updates = vec![vec![]; MAX_SUBTREE_LEVELS];
        let mut expansion_kvs: Vec<_> = Vec::with_capacity(state_updates.data.len());
        let mut non_expansion_kvs: Vec<_> = Vec::with_capacity(state_updates.data.len());

        // Step 1.1: Extract metadata changes from state updates
        let mut subtree_change_info: BTreeMap<BucketId, SubtrieChangeInfo> = state_updates
            .data
            .range(METADATA_KEYS_RANGE)
            .map(|(key, meta_change)| {
                let bucket_id = bucket_id_from_metadata_key(*key);
                let old_meta: BucketMeta = meta_change
                    .0
                    .clone()
                    .expect("old meta exist in updates")
                    .try_into()
                    .expect("old meta should be valid");
                let new_meta: BucketMeta = meta_change
                    .1
                    .clone()
                    .expect("new meta exist in updates")
                    .try_into()
                    .expect("new meta should be valid");
                (
                    bucket_id,
                    SubtrieChangeInfo::new(bucket_id, old_meta.capacity, new_meta.capacity),
                )
            })
            .collect();

        // Step 1.2: update capacities for next `update_bucket_subtrees` call
        for (ub_id, change) in &subtree_change_info {
            self.bucket_capacity_cache
                .insert(*ub_id, change.new_capacity);
        }

        // Step 1.3: Identify buckets that need subtree processing
        let mut need_handle_buckets = HashSet::new();
        let mut last_bucket_id = u32::MAX;
        let mut is_expanded_bucket = false;
        let mut cur_bucket_cap = MIN_BUCKET_SIZE as u64;

        for (key, value) in state_updates.data.iter() {
            let bucket_id = key.bucket_id();
            if last_bucket_id != bucket_id && bucket_id >= NUM_META_BUCKETS as BucketId {
                last_bucket_id = bucket_id;
                // Check if bucket has capacity changes or needs subtree handling
                if let Some(subtree_change) = subtree_change_info.get(&bucket_id) {
                    let bucket_root = self.commitment(subtree_change.root_id)?;
                    // The `old_top_id` commiment of curent subtree is `bucket_root`
                    self.cache.insert(subtree_change.old_top_id, bucket_root);
                    is_expanded_bucket = true;
                    cur_bucket_cap = subtree_change.new_capacity;
                    // Handle capacity changes
                    match subtree_change
                        .new_capacity
                        .cmp(&subtree_change.old_capacity)
                    {
                        Ordering::Greater => {
                            // When bucket expands, cache default commitments for new leaf segments
                            // and their ancestors. The underlying store doesn't have these yet.
                            let old_segments =
                                subtree_change.old_capacity.div_ceil(MIN_BUCKET_SIZE as u64);
                            let new_segments =
                                subtree_change.new_capacity.div_ceil(MIN_BUCKET_SIZE as u64);

                            // Track visited nodes to avoid redundant work when segments share ancestors
                            let mut visited = HashSet::new();

                            for segment_id in old_segments..new_segments {
                                let mut node = ((bucket_id as NodeId) << BUCKET_SLOT_BITS)
                                    + STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1]
                                    + segment_id;

                                // Walk up from leaf, stopping at existing commitments or new_top_id
                                while !visited.contains(&node) && self.commitment(node).is_err() {
                                    visited.insert(node);
                                    self.cache.insert(node, default_commitment(node));
                                    if node == subtree_change.new_top_id {
                                        break;
                                    }
                                    node = get_parent_node(&node);
                                }
                            }

                            // Will be handled in subtree processing
                            let level = MAX_SUBTREE_LEVELS - subtree_change.old_top_level;
                            let level_capacity = (MIN_BUCKET_SIZE as u64).pow(level as u32);
                            if key.slot_id() < level_capacity {
                                need_handle_buckets.insert(bucket_id);
                            }
                        }
                        Ordering::Less => {
                            // Will be handled in subtree processing
                            let level = MAX_SUBTREE_LEVELS - subtree_change.new_top_level;
                            let level_capacity = (MIN_BUCKET_SIZE as u64).pow(level as u32);
                            if key.slot_id() < level_capacity {
                                need_handle_buckets.insert(bucket_id);
                            }
                        }
                        Ordering::Equal => {
                            is_expanded_bucket =
                                subtree_change.new_capacity > MIN_BUCKET_SIZE as u64;
                            if is_expanded_bucket {
                                need_handle_buckets.insert(bucket_id);
                            }
                        }
                    }
                } else {
                    cur_bucket_cap =
                        if let Some(capacity) = self.bucket_capacity_cache.get(&bucket_id) {
                            *capacity
                        } else {
                            let level = self.store.get_subtree_levels(bucket_id)?;
                            (TRIE_WIDTH as NodeId).pow(level as u32)
                        };

                    is_expanded_bucket = cur_bucket_cap > MIN_BUCKET_SIZE as u64;
                    if is_expanded_bucket {
                        // KV changes in expanded bucket (capacity unchanged)
                        need_handle_buckets.insert(bucket_id);
                        let subtree_change =
                            SubtrieChangeInfo::new(bucket_id, cur_bucket_cap, cur_bucket_cap);
                        let bucket_root = self.commitment(subtree_change.root_id)?;
                        self.cache.insert(subtree_change.old_top_id, bucket_root);
                        subtree_change_info.insert(bucket_id, subtree_change);
                    }
                }
            }

            if !is_expanded_bucket {
                non_expansion_kvs.push((key, value));
            } else if key.slot_id() < cur_bucket_cap {
                expansion_kvs.push((key, value));
            }
        }

        // Initialize trigger levels for later processing
        let mut trigger_levels = (0..MAX_SUBTREE_LEVELS)
            .map(|_| HashMap::new())
            .collect::<Vec<_>>();

        // Step 2: Update leaf node commitments for non-expansion buckets
        let mut trie_updates = self.update_leaf_nodes(&mut non_expansion_kvs, |salt_key| {
            salt_key.bucket_id() as NodeId + STARTING_NODE_ID[MAIN_TRIE_LEVELS - 1]
        })?;

        // Helper closure for expansion without KV changes
        let add_expansion_update =
            |extra_updates: &mut Vec<Vec<_>>, subtree_change: &SubtrieChangeInfo| {
                let default_c = default_commitment(subtree_change.old_top_id);
                let bucket_root = self.commitment(subtree_change.root_id)?;
                extra_updates[subtree_change.old_top_level]
                    .push((subtree_change.old_top_id, (default_c, bucket_root)));
                Ok(())
            };

        // Helper closure for contraction without KV changes
        let add_contraction_update =
            |uncomputed_updates: &mut Vec<_>, subtree_change: &SubtrieChangeInfo| {
                uncomputed_updates.push((
                    subtree_change.root_id,
                    (
                        self.commitment(subtree_change.root_id)?,
                        self.commitment(subtree_change.new_top_id)?,
                    ),
                ));
                Ok(())
            };

        // Step 3: Optimize contracted buckets by resetting unused nodes to defaults
        for (bucket_id, subtree_change) in &subtree_change_info {
            if subtree_change.new_capacity >= subtree_change.old_capacity {
                continue;
            }
            let bucket_id = (*bucket_id as NodeId) << BUCKET_SLOT_BITS as NodeId;
            // Iterate through each contraction level with its update range and extraction endpoint
            for op in
                compute_contraction_ops(subtree_change.old_capacity, subtree_change.new_capacity)
            {
                let (updates_start, updates_end) = op.update_range;
                let extract_end = op.immediate_boundary + bucket_id + STARTING_NODE_ID[op.level];
                let updates = into_iter!((updates_start..updates_end))
                    .filter_map(|i| {
                        let node_id = bucket_id + i + STARTING_NODE_ID[op.level];
                        let old_c = self.commitment(node_id).expect("node should exist in trie");
                        let new_c = default_commitment(node_id);
                        (new_c != old_c).then_some((node_id, (old_c, new_c)))
                    })
                    .collect::<Vec<_>>();

                let split_point = updates.partition_point(|node| node.0 < extract_end);
                uncomputed_updates.extend(updates[split_point..].iter());

                extra_updates[op.level].extend(updates[0..split_point].iter());
            }
        }
        // Step 4: Set up triggers and handle capacity-only changes
        for (bucket_id, subtree_change) in &subtree_change_info {
            if need_handle_buckets.contains(bucket_id) {
                trigger_levels[subtree_change.new_top_level]
                    .insert(*bucket_id, subtree_change.clone());
                if subtree_change.old_top_level > subtree_change.new_top_level {
                    // Expansion: handle both old and new levels
                    trigger_levels[subtree_change.old_top_level]
                        .insert(*bucket_id, subtree_change.clone());
                }
            } else {
                // Handle capacity-only changes (no KV updates)
                match subtree_change
                    .old_top_level
                    .cmp(&subtree_change.new_top_level)
                {
                    Ordering::Greater => {
                        // Expansion: update old subtree root
                        add_expansion_update(&mut extra_updates, subtree_change)?;
                        need_handle_buckets.insert(*bucket_id);
                        // Also handle both top level
                        trigger_levels[subtree_change.old_top_level]
                            .insert(*bucket_id, subtree_change.clone());
                        trigger_levels[subtree_change.new_top_level]
                            .insert(*bucket_id, subtree_change.clone());
                    }
                    Ordering::Less => {
                        // Contraction: new root equals bucket commitment
                        add_contraction_update(&mut uncomputed_updates, subtree_change)?;
                    }
                    Ordering::Equal => {}
                }
            }
        }
        // Step 5: Extract subtree nodes for hierarchical processing
        let mut subtree_commitmens = if need_handle_buckets.is_empty() {
            vec![]
        } else {
            self.update_leaf_nodes(&mut expansion_kvs, |salt_key| {
                ((salt_key.bucket_id() as NodeId) << BUCKET_SLOT_BITS)
                    + (salt_key.slot_id() >> 8) as NodeId
                    + STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1]
            })?
        };
        // Step 6: Process subtree levels bottom-up
        for level in (0..MAX_SUBTREE_LEVELS).rev() {
            // Handle subtree triggers at this level (if any)
            if !trigger_levels[level].is_empty() {
                let (subtrie_updates, subtrie_roots): (Vec<_>, Vec<_>) =
                    into_iter!(subtree_commitmens)
                        .map(|(node_id, (old_commitment, new_commitment))| {
                            let current_bucket_id =
                                (node_id >> BUCKET_SLOT_BITS as NodeId) as BucketId;

                            if let Some(subtree_change) =
                                trigger_levels[level].get(&current_bucket_id)
                            {
                                if subtree_change.new_top_level == level {
                                    // Handle the new top level, subtree update is done
                                    assert_eq!(subtree_change.new_top_id, node_id);
                                    let root_commitment = self
                                        .commitment(subtree_change.root_id)
                                        .expect("root node should exist in trie");
                                    return (
                                        vec![],
                                        vec![(
                                            subtree_change.root_id,
                                            (root_commitment, new_commitment),
                                        )],
                                    );
                                }

                                // Expansion - new level going up, need to compute
                                (
                                    vec![(
                                        node_id,
                                        (
                                            default_commitment(subtree_change.old_top_id),
                                            new_commitment,
                                        ),
                                    )],
                                    vec![],
                                )
                            } else {
                                (vec![(node_id, (old_commitment, new_commitment))], vec![])
                            }
                        })
                        .unzip();

                // Add the new subtree root updates to the main trie updates
                trie_updates.extend(subtrie_roots.into_iter().flatten());
                subtree_commitmens = subtrie_updates.into_iter().flatten().collect();
            }

            // Add level-specific updates
            subtree_commitmens.extend(extra_updates[level].iter());
            trie_updates.extend(subtree_commitmens.iter());

            // Early exit optimization
            let total_remaining_triggers: usize = trigger_levels
                .iter()
                .take(level)
                .map(|triggers| triggers.len())
                .sum();
            if total_remaining_triggers == 0 || level == 0 {
                break;
            }

            // Propagate updates to next level up
            subtree_commitmens = self
                .update_internal_nodes(subtree_commitmens)
                .expect("update internal nodes for subtrie failed");
        }

        trie_updates.extend(uncomputed_updates.iter());
        Ok(trie_updates)
    }

    /// Updates leaf node commitments in the trie based on state key-value changes.
    ///
    /// When key-value pairs in the underlying state change, this method efficiently
    /// updates the commitments stored in the trie's leaf nodes using a delta approach.
    ///
    /// # Vector Commitment Model
    /// Each leaf node stores: `C = Σ(G[i] * hash(kv[i]))` for `i` in `0..256`
    /// When `kv[j]` changes: `new_C = old_C + G[j] * (hash(new_kv[j]) - hash(old_kv[j]))`
    /// This delta approach avoids recomputing the entire 256-element sum.
    ///
    /// # Arguments
    /// * `state_updates` - Key-value changes in the underlying state. These K-V pairs
    ///   are not part of the trie itself but are committed to by the trie's leaf nodes.
    /// * `to_node_id` - Maps `SaltKey` to its corresponding `NodeId`.
    ///
    /// # Returns
    /// * `TrieUpdates` - Commitment updates for the affected leaf nodes
    fn update_leaf_nodes<N>(
        &self,
        state_updates: &mut [StateUpdateRef],
        to_node_id: N,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error>
    where
        N: Fn(&SaltKey) -> NodeId + Sync + Send,
    {
        // Sort the state updates by slot IDs
        sort_unstable_by!(state_updates, |(a, _), (b, _)| {
            (a.slot_id() % TRIE_WIDTH as SlotId).cmp(&(b.slot_id() % TRIE_WIDTH as SlotId))
        });

        // Compute the commitment deltas to be applied to the parent nodes: one fixed-base
        // multiplication per update, issued per chunk so that the committer can run them in lanes.
        let batch_size = self.par_batch_size(state_updates.len());
        let c_deltas: DeltaList = chunks!(state_updates, batch_size)
            .map(|updates| {
                // Batch-hash all occupied old/new SaltValues in this chunk (16-way AVX-512F on x86_64).
                let mut to_hash: Vec<&SaltValue> = Vec::with_capacity(updates.len() * 2);
                for (_, (old_value, new_value)) in updates {
                    if let Some(sv) = old_value {
                        to_hash.push(sv);
                    }
                    if let Some(sv) = new_value {
                        to_hash.push(sv);
                    }
                }
                let empty_fr = *EMPTY_SLOT_FR;
                let mut hashed = vec![empty_fr; to_hash.len()];
                kv_hash_values_into(&to_hash, &mut hashed);
                let mut h_idx = 0usize;

                let mut scalars = Vec::with_capacity(updates.len());
                let mut positions = Vec::with_capacity(updates.len());
                for (salt_key, (old_value, new_value)) in updates {
                    let old_fr = if old_value.is_some() {
                        let v = hashed[h_idx];
                        h_idx += 1;
                        v
                    } else {
                        empty_fr
                    };
                    let new_fr = if new_value.is_some() {
                        let v = hashed[h_idx];
                        h_idx += 1;
                        v
                    } else {
                        empty_fr
                    };
                    scalars.push(new_fr - old_fr);
                    positions.push((salt_key.slot_id() % TRIE_WIDTH as SlotId) as usize);
                }
                updates
                    .iter()
                    .map(|(salt_key, _)| to_node_id(salt_key))
                    .zip(self.committer.mul_index_batch(&scalars, &positions))
                    .collect::<Vec<_>>()
            })
            // per chunk into its slot, then one serial copy: a parallel `flat_map` would split
            // every chunk's vector again across the pool
            .collect::<Vec<_>>()
            .into_iter()
            .flatten()
            .collect();

        self.add_commitment_deltas(c_deltas, batch_size)
    }

    /// Propagates commitment updates from child nodes to their parent nodes.
    ///
    /// Similar to `update_leaf_nodes`, this method uses the delta-based approach to
    /// efficiently update parent commitments when their children change. It processes
    /// a single trie level, computing new parent commitments based on child updates.
    ///
    /// # Arguments
    /// * `child_updates` - Commitment changes from child nodes that need to be
    ///   propagated to their parents.
    ///
    /// # Returns
    /// * `TrieUpdates` - Commitment updates for the parent nodes
    ///
    /// # Delta Computation
    /// For each child update, computes: `delta = G[child_index] * (new_child - old_child)`
    /// where child_index is the child's position (0-255) within its parent's vector commitment.
    /// All deltas for the same parent are accumulated to produce the parent's new commitment.
    ///
    /// See `update_leaf_nodes` for the vector commitment model details.
    fn update_internal_nodes(
        &self,
        mut child_updates: TrieUpdates,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error> {
        // Sort by position within parent vector commitments for cache locality
        sort_unstable_by!(child_updates, |(a, _), (b, _)| {
            vc_position_in_parent(a).cmp(&vc_position_in_parent(b))
        });

        let batch_size = self.par_batch_size(child_updates.len());
        let delta_list = chunks!(child_updates, batch_size)
            .map(|c_updates| {
                // Interleave old and new commitments for efficient batch hashing
                let hashes = Element::hash_commitments(
                    &c_updates
                        .iter()
                        .flat_map(|(_, (old_c, new_c))| [*old_c, *new_c])
                        .collect::<Vec<_>>(),
                );

                let (scalars, positions): (Vec<Fr>, Vec<usize>) = c_updates
                    .iter()
                    .zip(hashes.chunks_exact(2))
                    .map(|((id, _), h)| (h[1] - h[0], vc_position_in_parent(id)))
                    .unzip();
                c_updates
                    .iter()
                    .map(|(id, _)| get_parent_node(id))
                    .zip(self.committer.mul_index_batch(&scalars, &positions))
                    .collect::<Vec<_>>()
            })
            // per chunk into its slot, then one serial copy: a parallel `flat_map` would split
            // every chunk's vector again across the pool
            .collect::<Vec<_>>()
            .into_iter()
            .flatten()
            .collect();

        self.add_commitment_deltas(delta_list, batch_size)
    }

    /// Computes a resonable batch size for parallel processing to balance workload
    /// and overhead.
    ///
    /// This method determines how to divide tasks among parallel threads to maximize
    /// performance. It aims to create enough batches for good work distribution while
    /// avoiding the overhead of too many small batches.
    ///
    /// # Arguments
    /// * `num_tasks` - Total number of tasks to be processed in parallel
    ///
    /// # Returns
    /// The batch size to use for parallel chunks, guaranteed to be at least `min_par_batch_size`
    fn par_batch_size(&self, num_tasks: usize) -> usize {
        // Factor of 10 provides a sweet spot for most workloads
        let num_batches = 10 * num_threads!();
        self.min_par_batch_size.max(num_tasks.div_ceil(num_batches))
    }

    /// Applies cryptographic commitment deltas to trie nodes efficiently in parallel.
    ///
    /// This method takes a list of commitment changes (deltas) for various nodes and
    /// applies them atomically, returning the old and new commitment values for each
    /// affected node.
    ///
    /// # Arguments
    /// * `commitment_deltas` - Vector of (NodeId, Element) pairs representing commitment
    ///   changes. Multiple deltas for the same NodeId will be summed together.
    /// * `task_size` - Target chunk size for parallel processing.
    ///
    /// # Returns
    /// `TrieUpdates` - Vector of (NodeId, (old_commitment, new_commitment)) tuples.
    ///
    /// # Algorithm
    /// 1. Sorts deltas by NodeId to group changes for the same node
    /// 2. Creates chunks for parallel processing, never splitting deltas for the same node
    /// 3. Processes each chunk in parallel: accumulates deltas, applies to old commitments
    /// 4. Uses batch cryptographic operations for efficiency
    ///
    /// # Example
    /// ```ignore
    /// // Input: deltas for nodes 1 and 2
    /// let deltas = vec![(1, δ1), (1, δ2), (2, δ3)];
    /// let updates = trie.add_commitment_deltas(deltas, 64)?;
    /// // Output: [(1, (old_c1, old_c1 + δ1 + δ2)), (2, (old_c2, old_c2 + δ3))]
    /// ```
    fn add_commitment_deltas(
        &self,
        mut commitment_deltas: DeltaList,
        task_size: usize,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error> {
        // Sort deltas by NodeId to group changes for the same node together
        // This enables efficient accumulation and ensures deterministic ordering
        sort_unstable_by_key!(commitment_deltas, |&(node_id, _)| node_id);

        // Create node-aligned chunks for parallel processing
        let chunks = self.create_node_aligned_chunks(&commitment_deltas, task_size);

        // Process each chunk in parallel and collect results
        let results: Result<Vec<_>, _> = iter!(chunks)
            .map(|chunk_range| self.accumulate_chunk_deltas(&commitment_deltas, chunk_range))
            .collect();

        // Flatten results from all chunks
        Ok(results?.into_iter().flatten().collect())
    }

    /// Helper for `par_update_node_commitments`: Creates chunks for parallel
    /// processing that never split commitment deltas for the same node.
    fn create_node_aligned_chunks(
        &self,
        deltas: &DeltaList,
        task_size: usize,
    ) -> Vec<Range<usize>> {
        let mut chunk_boundaries = Vec::with_capacity(deltas.len() / task_size + 2);
        chunk_boundaries.push(0);

        let mut next_boundary = task_size;
        while next_boundary < deltas.len() {
            // Find next valid boundary: must be at a node boundary
            // Extend chunk if current position would split a node's deltas
            while next_boundary < deltas.len()
                && deltas[next_boundary].0 == deltas[next_boundary - 1].0
            {
                next_boundary += 1;
            }

            if next_boundary < deltas.len() {
                chunk_boundaries.push(next_boundary);
                next_boundary += task_size;
            }
        }
        chunk_boundaries.push(deltas.len());

        // Convert boundaries to ranges
        chunk_boundaries
            .windows(2)
            .map(|window| window[0]..window[1])
            .collect()
    }

    /// Helper for `par_update_node_commitments`: Accumulates deltas for nodes
    /// in a single chunk, computing updated commitments.
    fn accumulate_chunk_deltas(
        &self,
        deltas: &DeltaList,
        chunk_range: &Range<usize>,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error> {
        let chunk_deltas = &deltas[chunk_range.clone()];
        let estimated_nodes = chunk_deltas.len().min(chunk_range.len());
        let mut accumulated_elements = Vec::with_capacity(estimated_nodes);
        let mut nodes_with_old_commitments = Vec::with_capacity(estimated_nodes);
        let mut current_node_id = NodeId::MAX;

        // Accumulate deltas for each node in this chunk
        for &(node_id, delta) in chunk_deltas {
            if node_id == current_node_id {
                // Same node: accumulate delta with previous deltas
                if let Some(last_element) = accumulated_elements.last_mut() {
                    *last_element += delta;
                }
            } else {
                // New node: start fresh accumulation
                let old_commitment = self.commitment(node_id)?;
                let new_element =
                    Element::from_bytes_unchecked_uncompressed(old_commitment) + delta;

                accumulated_elements.push(new_element);
                nodes_with_old_commitments.push((node_id, old_commitment));
                current_node_id = node_id;
            }
        }

        // Batch convert all accumulated elements to commitment bytes
        let new_commitments = Element::batch_to_commitments(&accumulated_elements);

        // Combine into final (NodeId, (old_commitment, new_commitment)) format
        Ok(nodes_with_old_commitments
            .into_iter()
            .zip(new_commitments)
            .map(|((node_id, old_commitment), new_commitment)| {
                (node_id, (old_commitment, new_commitment))
            })
            .collect())
    }

    /// Retrieves the commitment of a node from the trie or the cache.
    #[inline(always)]
    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, <Store as TrieReader>::Error> {
        if let Some(c) = self.cache.get(&node_id) {
            Ok(*c)
        } else {
            self.store.commitment(node_id)
        }
    }
}

impl StateRoot<'_, EmptySalt> {
    /// Reconstructs the entire trie from scratch using data stored in the database.
    ///
    /// This method reads all bucket metadata and key-value pairs from storage and
    /// rebuilds the complete trie structure, including proper handling of expanded
    /// buckets (capacity > 256).
    ///
    /// # Algorithm
    ///
    /// 1. Processes data buckets in chunks for compute efficiency
    /// 2. For each chunk:
    ///    - Reads metadata from meta buckets, simulating changes from default values
    ///    - Reads key-value pairs from data buckets as insertions
    ///    - Updates bucket subtree structure, automatically triggering expansion logic
    ///    - Computes the bucket commitment
    /// 3. Computes commitments for all main trie nodes above the leaves
    ///
    /// # Expanded Buckets Handling
    ///
    /// The key insight for handling buckets with capacity > 256 is setting metadata
    /// old values to `BucketMeta::default()` (capacity=256). When `update_leaf_nodes`
    /// sees this "change" from default to actual capacity, it automatically triggers
    /// the expansion logic, creating the proper multi-level bucket subtree structure.
    ///
    /// # Returns
    ///
    /// * `Ok((root_commitment, trie_updates))` - Root hash and all node updates
    /// * `Err(S::Error)` - If reading from storage fails
    pub fn rebuild<S: StateReader>(reader: &S) -> Result<(ScalarBytes, TrieUpdates), S::Error> {
        // Warm up the shared committer before fanning out. Not required for
        // correctness — build_shared_committer is safe to force from any
        // thread, including pool workers — but it keeps the first wave of
        // chunk jobs from all parking on the one-time initialization.
        Lazy::force(&SHARED_COMMITTER);

        // Process data buckets in chunks (chunk size must be multiples of 256)
        const CHUNK_SIZE: usize = META_BUCKET_SIZE;

        let all_trie_updates = into_iter!((NUM_META_BUCKETS..NUM_BUCKETS))
            .step_by(CHUNK_SIZE)
            .map(|chunk_start| -> Result<TrieUpdates, S::Error> {
                let chunk_end = NUM_BUCKETS.min(chunk_start + CHUNK_SIZE) - 1;

                // Step 1: Read metadata for all buckets in this chunk
                let meta_bucket_start = (chunk_start / META_BUCKET_SIZE) as BucketId;
                let meta_bucket_end = (chunk_end / META_BUCKET_SIZE) as BucketId;
                let mut chunk_updates = reader
                    .entries(SaltKey::bucket_range(meta_bucket_start, meta_bucket_end))?
                    .into_iter()
                    .map(|(key, actual_metadata)| {
                        // Simulate metadata change: default -> actual
                        (
                            key,
                            (Some(BucketMeta::default().into()), Some(actual_metadata)),
                        )
                    })
                    .collect::<BTreeMap<_, _>>();

                // Step 2: Read all key-value pairs for buckets in this chunk
                // Treat as insertions since we're rebuilding from scratch
                chunk_updates.extend(
                    reader
                        .entries(SaltKey::bucket_range(
                            chunk_start as BucketId,
                            chunk_end as BucketId,
                        ))?
                        .into_iter()
                        .map(|(key, value)| (key, (None, Some(value)))),
                );

                // Step 3: Apply updates to trie, handling expansion automatically
                // `update_bucket_subtrees` detects metadata capacity changes and creates
                // appropriate subtrie structures without special handling
                StateRoot::new(&EmptySalt)
                    .update_bucket_subtrees(&StateUpdates {
                        data: chunk_updates,
                    })
                    .map_err(|_| unreachable!("EmptySalt never returns errors"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut all_trie_updates = all_trie_updates.into_iter().flatten().collect::<Vec<_>>();

        // Step 4: Compute commitments for all internal nodes in the main trie
        let root_hash = StateRoot::new(&EmptySalt)
            .update_main_trie(&mut all_trie_updates, MAIN_TRIE_LEVELS)
            .map_err(|_| unreachable!("EmptySalt never returns errors"))?;
        Ok((root_hash, all_trie_updates))
    }
}

// Calculate the bundles needed when contracting (reducing) trie capacity
fn compute_contraction_ops(old_capacity: u64, new_capacity: u64) -> Vec<LevelContractionOp> {
    debug_assert!(old_capacity > new_capacity);

    let old_top_level = subtree_root_level(old_capacity);
    let new_top_level = subtree_root_level(new_capacity);
    let min_bucket_size = MIN_BUCKET_SIZE as u64;

    let mut start = new_capacity;
    let mut end = old_capacity;
    let mut bundles = Vec::with_capacity(MAX_SUBTREE_LEVELS - old_top_level - 1);

    // Process each level from bottom to top, computing update ranges
    for level in (old_top_level + 1..MAX_SUBTREE_LEVELS).rev() {
        end = end.div_ceil(min_bucket_size);
        let extract_end = if level > new_top_level {
            start = start.div_ceil(min_bucket_size);
            (start.saturating_sub(1).div_ceil(min_bucket_size) * min_bucket_size).min(end)
        } else {
            start = 0;
            0
        };
        bundles.push(LevelContractionOp {
            level,
            update_range: (start, end),
            immediate_boundary: extract_end,
        });
    }

    bundles
}

/// The information of subtrie change.
#[derive(Debug, Clone)]
struct SubtrieChangeInfo {
    /// The capacity of the old subtrie.
    old_capacity: u64,
    /// The top level of the old subtrie.
    old_top_level: usize,
    /// The root id in the old subtrie.
    old_top_id: NodeId,
    /// The capacity of the new subtrie.
    new_capacity: u64,
    /// The top level of the new subtrie.
    new_top_level: usize,
    /// The root id in the new subtrie.
    new_top_id: NodeId,
    /// The root id in the main trie.
    root_id: NodeId,
}

impl SubtrieChangeInfo {
    fn new(bucket_id: BucketId, old_capacity: u64, new_capacity: u64) -> Self {
        let old_top_level = subtree_root_level(old_capacity);
        let new_top_level = subtree_root_level(new_capacity);
        let old_top_id =
            ((bucket_id as NodeId) << BUCKET_SLOT_BITS as NodeId) + STARTING_NODE_ID[old_top_level];
        let new_top_id =
            ((bucket_id as NodeId) << BUCKET_SLOT_BITS as NodeId) + STARTING_NODE_ID[new_top_level];
        let root_id = bucket_root_node_id(bucket_id);
        Self {
            old_capacity,
            old_top_level,
            old_top_id,
            new_capacity,
            new_top_level,
            new_top_id,
            root_id,
        }
    }
}

// An explicit path avoids the default `trie/trie/tests/` directory.
#[cfg(test)]
#[path = "trie_tests/mod.rs"]
mod tests;
