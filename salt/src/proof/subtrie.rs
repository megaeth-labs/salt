#![allow(unexpected_cfgs)]
//! Subtrie creation module for SALT proof generation.
//!
//! This module provides the core functionality for creating minimal subtries and generating
//! IPA (Inner Product Argument) proofs for SALT's authenticated key-value store. The main
//! function `create_sub_trie` constructs the authentication paths needed to prove the
//! existence or non-existence of specified keys.
//!
//! # Architecture
//!
//! The proof generation process follows these steps:
//! 1. Extract and deduplicate bucket IDs from input keys
//! 2. Determine trie levels for each bucket (metadata vs dynamic data buckets)
//! 3. Build minimal node hierarchy using `parents_and_points`
//! 4. Read the commitment of every parent node
//! 5. Resolve every parent's polynomial, from the process-wide node-polynomial cache or storage
//! 6. Generate IPA prover queries for leaf nodes (bucket contents) and internal nodes (child commitments)
//! 7. Optionally advance the process-wide node-polynomial cache to the witnessed block's
//!    post-state from the block's own transition ([`NodePolyRefresh`])
use crate::{
    constant::{
        default_commitment, BUCKET_SLOT_BITS, BUCKET_SLOT_ID_MASK, DOMAIN_SIZE, MAX_SUBTREE_LEVELS,
        METADATA_BUCKET_LEVEL, META_BUCKET_SIZE, NUM_META_BUCKETS, ROOT_NODE_ID, STARTING_NODE_ID,
    },
    proof::{
        commitments::{PathCommitments, SerdeCommitment},
        shape::{connect_parent_id, logic_parent_id, parents_and_points, slot_position},
        ProofError, ProofResult,
    },
    state::updates::StateUpdates,
    traits::{StateReader, TrieReader},
    trie::{
        node_utils::{
            bucket_root_node_id, get_child_node, get_parent_node, subtree_leaf_for_key,
            subtree_leaf_start_key, vc_position_in_parent,
        },
        trie::{kv_hash, shared_committer},
    },
    types::{
        get_bfs_level, get_local_number, subtree_root_level, try_bucket_id_from_metadata_key,
        BucketId, BucketMeta, CommitmentBytes, NodeId, SaltKey, SaltValue, METADATA_KEYS_RANGE,
    },
    SlotId,
};
use banderwagon::{multi_scalar_mul, Element, Fr, Zero};
use ipa_multipoint::{lagrange_basis::LagrangeBasis, multiproof::ProverQuery};

use salt_macros::prelude::*;
use salt_macros::{chunks, iter, reduce, thread_chunk_size};
use std::collections::BTreeSet;
use std::{format, string::ToString, sync::Arc, vec, vec::Vec};

use hashbrown::HashMap;
#[cfg(not(kani))]
use hashbrown::HashSet;
use rustc_hash::FxBuildHasher;
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
#[cfg(not(kani))]
type CacheMap<K, V> = FxHashMap<K, V>;
#[cfg(not(kani))]
type CacheSet<K> = HashSet<K, FxBuildHasher>;
#[cfg(not(kani))]
type PatchPositions = Vec<(usize, Fr)>;
#[cfg(kani)]
use kani_proofs::{KaniMap as CacheMap, KaniSet as CacheSet, KaniVec as PatchPositions};

/// Process-wide cache of node polynomials, keyed by node id and validated by the node's
/// commitment.
///
/// A commitment binds the node's children, so a node whose commitment is unchanged since its
/// polynomial was last built has the same 256 child scalars (internal node) or slot scalars
/// (leaf node), and the store reads plus scalar conversions that produce them can be skipped.
/// Consecutive blocks share most of their authentication paths, which is what makes the hit
/// rate worth the memory: by default at most 32,768 polynomials of 8 KiB each, 256 MiB
/// ([`NodePolyCache::set_capacity`]). A full shard evicts one polynomial per new node and
/// passes over those used since it last considered them, so the paths that proof after
/// proof walks outlive the leaves a single proof touched.
///
/// The commitment key only holds if the polynomial really opens to that commitment, which a
/// store that is not a consistent snapshot (commitments and children or slots from different
/// states) does not guarantee. Callers should still keep the store unchanged while a proof is
/// created, since such a proof will not verify; but an inconsistent store must not poison the
/// cache for consistent ones, so a rebuilt polynomial is cached only once it is shown to open
/// to the commitment it was read at: one check for all the polynomials a call rebuilds
/// ([`batch_opens`]), and one per polynomial only when that fails. One that does not open is
/// used for this proof and dropped.
///
/// Because [`batch_opens`] runs a variable-base MSM of size `misses.len()`, a single miss
/// burst exceeding [`NodePolyCache::max_insert_batch`] skips both [`batch_opens`] and cache
/// insertion and returns the rebuilt polynomials directly.
mod node_poly_cache {
    #[cfg(kani)]
    use super::kani_proofs::KaniRwLock as RwLock;
    use super::*;
    use crate::Lazy;
    #[cfg(not(kani))]
    use crate::RwLock;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    pub(super) const SHARDS: usize = 64;

    /// One cached polynomial, with the node it belongs to and the commitment it was built
    /// for.
    struct Slot {
        node: NodeId,
        commitment: CommitmentBytes,
        poly: Arc<LagrangeBasis>,
        /// Set when the polynomial is served or the node is cached again, cleared when the
        /// eviction hand passes: a polynomial is evicted only when the hand comes round and
        /// finds it unused since.
        used: AtomicBool,
    }

    /// One shard: its polynomials, which slot holds which node, and the slot the next
    /// eviction considers first (taken modulo the number of slots).
    #[derive(Default)]
    struct Shard {
        slots: Vec<Slot>,
        index: CacheMap<NodeId, usize>,
        hand: usize,
    }

    /// The cache of node polynomials that proof and witness creation share across calls: see
    /// [`NodePolyCache::global`] for the one instance a process has.
    ///
    /// A cached polynomial saves the store reads and scalar conversions that rebuild it, and
    /// costs 8 KiB while it is kept.
    ///
    /// # Sizing Guidance
    ///
    /// SALT's static main trie has `1 + 256 + 65,536 = 65,793` internal nodes across levels
    /// 0–2 (~514 MiB at 8 KiB per polynomial), above up to `16,777,216` bucket roots at
    /// level 3.
    ///
    /// - [`DEFAULT_CAPACITY`](Self::DEFAULT_CAPACITY) (`32,768` polynomials, 256 MiB) is a
    ///   conservative library default for tests, light tools, and memory-constrained hosts.
    ///   Callers that build a single proof or cannot spare the memory can lower it or turn the
    ///   cache off with [`set_capacity`](Self::set_capacity).
    /// - Dedicated mainnet replayers and witness producers should size the cache to at least
    ///   `262,144` entries (2 GiB) via `NodePolyCache::global().set_capacity(262_144)` so all
    ///   65,793 main-trie internal nodes stay resident without L2 thrashing alongside ~196k
    ///   hot bucket leaves, and pass [`NodePolyRefresh`] via `create_with_refresh` to keep
    ///   modified paths warm across consecutive blocks.
    ///
    /// # Large-Miss Bypass Guard
    ///
    /// Every cache miss batch inserted during proof creation is validated against the store's
    /// commitments using a variable-base MSM of size `misses.len()` (`batch_opens`), preventing
    /// inconsistent stores from poisoning the cache. On monster stress blocks that miss tens of
    /// thousands of parents in one pass, running that variable-base MSM only to immediately
    /// evict the cache regresses witness throughput. When a single resolution pass misses more
    /// than [`max_insert_batch`](Self::max_insert_batch) polynomials (defaulting to
    /// `min(capacity / 2, DEFAULT_MAX_INSERT_BATCH)` = `8,192`), `batch_opens` and cache
    /// insertion are skipped automatically and the rebuilt polynomials are used directly for
    /// the proof.
    pub struct NodePolyCache {
        shards: Vec<RwLock<Shard>>,
        max_per_shard: AtomicUsize,
        max_insert_batch: AtomicUsize,
    }

    static CACHE: Lazy<NodePolyCache> =
        Lazy::new(|| NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY));

    impl NodePolyCache {
        /// The conservative default bound a cache starts with: 32,768 polynomials (256 MiB).
        ///
        /// Dedicated mainnet replayers should raise this to at least `262,144` (2 GiB) via
        /// [`set_capacity`](Self::set_capacity) so all 65,793 main-trie internal nodes
        /// (levels 0–2) stay resident without L2 thrashing.
        pub const DEFAULT_CAPACITY: usize = SHARDS * 512;

        /// Default upper bound on cache misses validated and inserted in a single resolution
        /// pass: 8,192 polynomials (64 MiB).
        ///
        /// Normal warm-up and steady-state blocks miss tens to a few thousand parents per
        /// pass and always populate the cache; monster stress blocks (20k–62k misses/block)
        /// exceed this ceiling and automatically bypass the variable-base `batch_opens` MSM
        /// and cache thrashing.
        pub const DEFAULT_MAX_INSERT_BATCH: usize = 8_192;

        /// The cache every proof and witness creation in this process reads and fills.
        pub fn global() -> &'static Self {
            &CACHE
        }

        /// The most polynomials the cache holds, at 8 KiB each.
        pub fn capacity(&self) -> usize {
            self.max_per_shard
                .load(Ordering::Relaxed)
                .saturating_mul(SHARDS)
        }

        /// Effective maximum number of misses validated (`batch_opens`) and inserted in a
        /// single proof resolution pass.
        ///
        /// Always clamped to `self.capacity() / 2` so one pass (internal nodes or leaves)
        /// cannot replace more than half the cache in a single shot, and returns `0` when
        /// the cache is turned off (`capacity() == 0`).
        pub fn max_insert_batch(&self) -> usize {
            self.max_insert_batch
                .load(Ordering::Relaxed)
                .min(self.capacity() / 2)
        }

        /// Configures the upper bound on misses validated and inserted per resolution pass.
        ///
        /// The effective threshold returned by [`max_insert_batch`](Self::max_insert_batch)
        /// is clamped to `self.capacity() / 2`. Setting `0` keeps the cache read-only on
        /// misses (existing entries still serve hits and refreshes, while misses skip
        /// `batch_opens` and are not inserted); passing
        /// [`DEFAULT_MAX_INSERT_BATCH`](Self::DEFAULT_MAX_INSERT_BATCH) restores the default
        /// ceiling.
        pub fn set_max_insert_batch(&self, limit: usize) {
            self.max_insert_batch.store(limit, Ordering::Relaxed);
        }

        /// Bounds the cache to `polynomials` entries, rounded up to a multiple of its 64
        /// shards (saturating at `usize::MAX`). Zero turns it off: nothing is cached, and
        /// proof creation skips the check that caching a polynomial needs. A shard that holds
        /// more than its new share is emptied.
        pub fn set_capacity(&self, polynomials: usize) {
            let max = polynomials.div_ceil(SHARDS);
            // Stored before the shards are trimmed: `insert` reads it under the shard lock,
            // so an insert that follows a shard's trim sees the new bound.
            self.max_per_shard.store(max, Ordering::Relaxed);
            for shard in &self.shards {
                let mut guard = shard.write();
                let trimmed = (guard.slots.len() > max).then(|| core::mem::take(&mut *guard));
                drop(guard);
                drop(trimmed);
            }
        }

        /// Drops every cached polynomial, each shard's after its lock is released.
        pub fn clear(&self) {
            for shard in &self.shards {
                let mut guard = shard.write();
                let dropped = core::mem::take(&mut *guard);
                drop(guard);
                drop(dropped);
            }
        }

        pub(super) fn with_capacity(polynomials: usize) -> Self {
            #[cfg(not(kani))]
            let shards = (0..SHARDS).map(|_| RwLock::new(Shard::default())).collect();
            #[cfg(kani)]
            let shards = super::kani_proofs::kani_empty_shards(|| RwLock::new(Shard::default()));
            Self {
                shards,
                max_per_shard: AtomicUsize::new(polynomials.div_ceil(SHARDS)),
                max_insert_batch: AtomicUsize::new(Self::DEFAULT_MAX_INSERT_BATCH),
            }
        }

        fn shard(&self, node: NodeId) -> &RwLock<Shard> {
            &self.shards[(node % SHARDS as NodeId) as usize]
        }

        /// The nodes the cache holds, in ascending order. Unlike `get`, looking does not
        /// count as a use.
        #[cfg(test)]
        pub(super) fn nodes(&self) -> Vec<NodeId> {
            let mut nodes: Vec<NodeId> = self
                .shards
                .iter()
                .flat_map(|shard| shard.read().index.keys().copied().collect::<Vec<_>>())
                .collect();
            nodes.sort_unstable();
            nodes
        }

        /// The cached polynomial of `node`, if it was built for exactly this commitment.
        pub(super) fn get(
            &self,
            node: NodeId,
            commitment: &CommitmentBytes,
        ) -> Option<Arc<LagrangeBasis>> {
            let shard = self.shard(node).read();
            let slot = &shard.slots[*shard.index.get(&node)?];
            if slot.commitment != *commitment {
                return None;
            }
            // Written only when it changes, so the readers of a polynomial every proof uses
            // do not pass its cache line back and forth.
            if !slot.used.load(Ordering::Relaxed) {
                slot.used.store(true, Ordering::Relaxed);
            }
            Some(Arc::clone(&slot.poly))
        }

        pub(super) fn insert(
            &self,
            node: NodeId,
            commitment: CommitmentBytes,
            poly: Arc<LagrangeBasis>,
        ) {
            let mut guard = self.shard(node).write();
            let max = self.max_per_shard.load(Ordering::Relaxed);
            if max == 0 {
                return;
            }
            let shard = &mut *guard;
            let slot = |used| Slot {
                node,
                commitment,
                poly,
                used: AtomicBool::new(used),
            };
            // Whatever the insert replaces or evicts is dropped after the lock is released,
            // so readers do not wait on the free.
            let dropped = if let Some(&at) = shard.index.get(&node) {
                // A node cached again was resolved again, which is a use.
                Some(core::mem::replace(&mut shard.slots[at], slot(true)))
            } else if shard.slots.len() < max {
                shard.index.insert(node, shard.slots.len());
                shard.slots.push(slot(false));
                None
            } else {
                // The hand passes over the polynomials used since its last visit, clearing
                // their mark, and takes the first one it finds unused: the one it started
                // at, after a full turn, if every mark was set.
                let len = shard.slots.len();
                let at = (0..=len)
                    .map(|step| (shard.hand + step) % len)
                    .find(|&at| !core::mem::take(shard.slots[at].used.get_mut()))
                    .expect("a full turn clears every mark");
                shard.hand = at + 1;
                let evicted = core::mem::replace(&mut shard.slots[at], slot(false));
                shard.index.remove(&evicted.node);
                shard.index.insert(node, at);
                Some(evicted)
            };
            drop(guard);
            drop(dropped);
        }
    }
}
pub use node_poly_cache::NodePolyCache;

/// One block's header-verified trie transition, used to advance the node-polynomial cache to
/// that block's post-state while the block's own witness is built.
///
/// The two fields are the pair [`StateRoot::update_fin`](crate::trie::trie::StateRoot::update_fin)
/// produced for the block: every node whose commitment changed with its pre- and post-state
/// commitment, and every slot that changed with its old and new value. The witness proves the
/// pre-state, so the validated polynomials it resolves are exactly the bases this transition
/// transforms; the refresh runs after the witness's own lookups, patches each changed node's
/// polynomial at its changed positions and inserts the result under the node's new commitment,
/// so the next block's witness hits instead of rebuilding from storage. Entries stay validated
/// by commitment, so a stale or foreign entry is only ever a miss, never a wrong witness.
///
/// The store the witness reads must be the transition's pre-state, the view `update_fin` ran
/// on; a parent the witness read at any other commitment is skipped. Applying one transition
/// again (a retried witness) derives the same polynomial from a base validated at the same
/// old commitment and inserts the same entry, so a refresh is idempotent.
pub struct NodePolyRefresh<'a> {
    /// The block's changed nodes as `(node, (old commitment, new commitment))`.
    pub trie_updates: &'a [(NodeId, (CommitmentBytes, CommitmentBytes))],
    /// The block's changed slots as `(key, (old value, new value))`.
    pub state_updates: &'a StateUpdates,
}

/// The changed positions of one parent's polynomial, with the parent's pre- and post-state
/// commitment.
struct ParentPatch {
    old: CommitmentBytes,
    new: CommitmentBytes,
    positions: PatchPositions,
}

/// Returns the bucket id encoded in a subtree node's upper 24 bits, or `None` for main-trie
/// nodes (whose upper 24 bits are zero).
fn subtree_bucket_id(node: NodeId) -> Option<BucketId> {
    let bucket = (node >> BUCKET_SLOT_BITS) as BucketId;
    (bucket != 0).then_some(bucket)
}

/// Extracts the validated bucket capacity from an optional metadata slot value.
fn bucket_meta_capacity(value: &Option<SaltValue>) -> Option<u64> {
    value
        .as_ref()
        .and_then(|value| BucketMeta::try_from(value).ok())
        .map(|meta| meta.capacity)
}

/// Derives, from the block's outputs alone, which position of which cached polynomial takes
/// which new scalar. Keys are physical node ids as the cache uses them
/// ([`connect_parent_id`]): a bucket whose subtree top changed is keyed by its main-trie
/// bucket root, like the witness keys it.
///
/// The plan is complete for every parent it emits: every node whose commitment
/// changed is in `trie_updates`, so a parent's unchanged positions keep the base's values and
/// its changed positions are exactly its changed children (internal node) or changed slots
/// (leaf). Shapes where a per-position patch is wrong under a valid commitment are excluded
/// whole: a bucket whose capacity changes is frozen and every patch inside it is dropped,
/// while the bucket root's position in its main-trie parent is still patched, because that
/// `(old, new)` pair is a true transition of the main-trie node.
fn refresh_plan(refresh: &NodePolyRefresh<'_>) -> CacheMap<NodeId, ParentPatch> {
    refresh_plan_from_iters(
        refresh.trie_updates,
        refresh.state_updates.data.range(METADATA_KEYS_RANGE),
        refresh.state_updates.data.iter(),
    )
}

/// Core implementation of [`refresh_plan`] parameterized over the metadata-range and
/// full-state update iterators (both supplied by `StateUpdates::data` in production).
fn refresh_plan_from_iters<'a>(
    trie_updates: &[(NodeId, (CommitmentBytes, CommitmentBytes))],
    meta_updates: impl Iterator<Item = (&'a SaltKey, &'a (Option<SaltValue>, Option<SaltValue>))>,
    all_state_updates: impl ExactSizeIterator<
        Item = (&'a SaltKey, &'a (Option<SaltValue>, Option<SaltValue>)),
    >,
) -> CacheMap<NodeId, ParentPatch> {
    // Fold duplicates to the first old and the last new commitment.
    let mut changed: CacheMap<NodeId, (CommitmentBytes, CommitmentBytes)> =
        CacheMap::with_capacity_and_hasher(trie_updates.len(), FxBuildHasher);
    for &(node, (old, new)) in trie_updates {
        changed
            .entry(node)
            .and_modify(|pair| pair.1 = new)
            .or_insert((old, new));
    }

    // Buckets whose capacity changes: the trie emits their old top with a default old
    // commitment and resets contracted nodes without their children, so nothing inside them
    // is patched.
    let frozen: CacheSet<BucketId> = meta_updates
        .filter(
            |(_, (old, new))| match (bucket_meta_capacity(old), bucket_meta_capacity(new)) {
                (Some(old), Some(new)) => old != new,
                _ => true,
            },
        )
        .filter_map(|(key, _)| try_bucket_id_from_metadata_key(*key))
        .collect();

    // A bucket is expanded when any of its subtree nodes changed; its slots then live in
    // subtree leaves rather than in the bucket root.
    let expanded: CacheSet<BucketId> = changed
        .keys()
        .filter_map(|&node| subtree_bucket_id(node))
        .collect();

    // Changed children, keyed by the physical id of the parent whose polynomial holds them.
    // A changed subtree node is recorded under its own id unless it is the top, which
    // the trie records under the bucket root; so a subtree child's parent is the top exactly
    // when the parent is absent from the transition.
    #[cfg(not(kani))]
    let mut child_patches: Vec<(NodeId, usize, CommitmentBytes)> =
        Vec::with_capacity(changed.len());
    #[cfg(kani)]
    let mut child_patches: Vec<(NodeId, usize, CommitmentBytes)> = Vec::with_capacity(4);
    for (&child, &(_, new)) in &changed {
        if child == ROOT_NODE_ID {
            continue;
        }
        let physical = if let Some(bucket) = subtree_bucket_id(child) {
            if frozen.contains(&bucket) {
                continue;
            }
            // A subtree node at local level 0 is always a top, never a child.
            if get_bfs_level(get_local_number(child)) == 0 {
                continue;
            }
            let logical = get_parent_node(&child);
            if changed.contains_key(&logical) {
                logical
            } else {
                debug_assert!(
                    changed.contains_key(&bucket_root_node_id(bucket)),
                    "subtree node {child} changed but neither its parent nor its bucket root did"
                );
                bucket_root_node_id(bucket)
            }
        } else {
            get_parent_node(&child)
        };
        child_patches.push((physical, vc_position_in_parent(&child), new));
    }

    // Changed slots, keyed by their leaf. A key whose leaf is absent from the transition
    // (a slot beyond the bucket's capacity, which the trie drops) is skipped, never
    // re-attributed to the bucket root.
    #[cfg(not(kani))]
    let mut leaf_patches: Vec<(NodeId, usize, Fr)> = Vec::with_capacity(all_state_updates.len());
    #[cfg(kani)]
    let mut leaf_patches: Vec<(NodeId, usize, Fr)> = Vec::with_capacity(4);
    for (key, (_, new)) in all_state_updates {
        let leaf = if key.is_in_meta_bucket() {
            bucket_root_node_id(key.bucket_id())
        } else {
            let bucket = key.bucket_id();
            if frozen.contains(&bucket) {
                continue;
            }
            if expanded.contains(&bucket) {
                let leaf = subtree_leaf_for_key(key);
                if !changed.contains_key(&leaf) {
                    continue;
                }
                leaf
            } else {
                bucket_root_node_id(bucket)
            }
        };
        // An emptied slot takes the bucket kind's default, as `leaf_polynomial` fills it.
        let scalar = match new {
            Some(_) => slot_to_field(new),
            None => empty_slot_scalar(key.bucket_id()),
        };
        leaf_patches.push((leaf, slot_position(key), scalar));
    }

    // One batch maps every changed child commitment to its scalar; it is the same map the
    // rebuild applies to a child read from storage.
    let child_commitments: Vec<CommitmentBytes> = child_patches
        .iter()
        .map(|(_, _, commitment)| *commitment)
        .collect();
    let child_scalars = Element::hash_commitments(&child_commitments);

    // Group by parent; a parent without an (old, new) pair of its own is not patched.
    let mut plan: CacheMap<NodeId, ParentPatch> = CacheMap::default();
    let patches = child_patches
        .iter()
        .zip(child_scalars)
        .map(|(&(parent, position, _), scalar)| (parent, position, scalar))
        .chain(leaf_patches);
    for (parent, position, scalar) in patches {
        let Some(&(old, new)) = changed.get(&parent) else {
            continue;
        };
        plan.entry(parent)
            .or_insert_with(|| ParentPatch {
                old,
                new,
                positions: PatchPositions::new(),
            })
            .positions
            .push((position, scalar));
    }
    plan
}

/// Applies a [`refresh_plan`] to `cache`: for every planned parent, copies a base polynomial
/// that is validated at the parent's old commitment, overwrites the changed positions and
/// inserts the result under the new commitment. Returns the number of entries inserted.
///
/// The base is the witness's validated in-hand polynomial when the witness read the parent at
/// exactly the old commitment, else the cached entry for the old commitment, else the parent
/// is skipped (an entry is only ever derived from a base validated at `old`). Every insert
/// goes through the shard write lock as a whole `(commitment, polynomial)` pair, so
/// concurrent witnesses can only ever replace an entry with another valid one.
fn apply_refresh(
    cache: &NodePolyCache,
    plan: CacheMap<NodeId, ParentPatch>,
    in_hand: &CacheMap<NodeId, (CommitmentBytes, Arc<LagrangeBasis>)>,
) -> usize {
    let mut refreshed = 0;
    for (physical, patch) in plan {
        let base = match in_hand.get(&physical) {
            Some((read, poly)) => {
                // The witness resolved this polynomial against the commitment it read, so
                // it is the pre-state base only if that commitment is the transition's old.
                let read_at_old = *read == patch.old;
                debug_assert!(
                    read_at_old,
                    "node {physical}: the witness read a commitment other than the refresh's pre-state"
                );
                if !read_at_old {
                    continue;
                }
                Arc::clone(poly)
            }
            None => match cache.get(physical, &patch.old) {
                Some(poly) => poly,
                None => continue,
            },
        };
        let mut values = base.values().to_vec();
        #[cfg(debug_assertions)]
        assert_patch_commits(physical, &patch, &values);
        for &(position, scalar) in &patch.positions {
            values[position] = scalar;
        }
        cache.insert(physical, patch.new, Arc::new(LagrangeBasis::new(values)));
        refreshed += 1;
    }
    refreshed
}

/// Debug-build self-check of one refreshed entry: the patched positions must carry the
/// parent's commitment from `old` to exactly `new`, `old + Σ G_i·(s_i − base_i) == new`,
/// which is how the trie produced `new`. The check reads no store and fails on a wrong
/// position, a wrong scalar, and a missing or extra position, which commitment validation
/// alone cannot see.
#[cfg(debug_assertions)]
fn assert_patch_commits(physical: NodeId, patch: &ParentPatch, base: &[Fr]) {
    let committer = shared_committer();
    let mut acc = Element::from_bytes_unchecked_uncompressed(patch.old);
    for &(position, scalar) in &patch.positions {
        acc += committer.mul_index(&(scalar - base[position]), position);
    }
    let got = Element::batch_to_commitments(&[acc])[0];
    assert_eq!(
        got, patch.new,
        "refreshed polynomial of node {physical} does not commit to its new commitment"
    );
}

// Constants for improved code readability
const ROOT_LEVEL_CHILD_START: NodeId = 1;

/// Information returned by the subtrie creation process
type SubTrieInfo = (Vec<ProverQuery>, PathCommitments, FxHashMap<BucketId, u8>);

/// Converts a bucket slot entry into a field element for IPA polynomial commitments.
///
/// This function maps key-value pairs (or empty slots) to field elements that serve
/// as polynomial evaluations in SALT's proof system.
///
/// # Arguments
/// * `entry` - Optional key-value pair from a bucket slot
///
/// # Returns
/// A field element (`Fr`) in the Banderwagon scalar field suitable for IPA polynomial
/// commitment schemes.
#[inline(always)]
pub(crate) fn slot_to_field(entry: &Option<SaltValue>) -> Fr {
    kv_hash(entry)
}

/// The polynomial of every internal node in `nodes` (logical ids), in order: its 256 child
/// commitments mapped to the scalar field, with the level's default commitment where a child
/// does not exist in storage (the root level's first child has its own default).
///
/// # Errors
///
/// Returns `ProofError::StateReadError` if unable to read child node commitments from storage.
fn internal_polynomials<Store>(store: &Store, nodes: &[NodeId]) -> ProofResult<Vec<LagrangeBasis>>
where
    Store: TrieReader,
{
    // Helper closure for concise element conversion
    let to_element = |bytes| Element::from_bytes_unchecked_uncompressed(bytes);

    // The trie is sparse, so most of a node's 256 children carry a default
    // commitment, of which only a handful of distinct values exist (one or two
    // per level). Mapping a commitment to the scalar field costs a field
    // inversion, so defaults are converted once and cached by value while only
    // the children that actually exist in storage are batch-converted.
    let mut default_scalars: FxHashMap<CommitmentBytes, Fr> = FxHashMap::default();
    let mut cached_default_scalar = |bytes: CommitmentBytes| {
        *default_scalars
            .entry(bytes)
            .or_insert_with(|| to_element(bytes).map_to_scalar_field())
    };

    let mut polys: Vec<Vec<Fr>> = Vec::with_capacity(nodes.len());
    // Children present in storage: `(node index, child index)`, and their commitments
    let mut real_positions: Vec<(usize, usize)> = Vec::new();
    let mut real_children: Vec<Element> = Vec::new();

    for (i, node_id) in nodes.iter().enumerate() {
        // Calculate starting index for this node's 256 children
        let child_idx = get_child_node(&logic_parent_id(*node_id), 0);

        // Load existing child commitments from storage
        let children = store
            .node_entries(child_idx..child_idx + DOMAIN_SIZE as NodeId)
            .map_err(|e| ProofError::StateReadError {
                reason: format!("Failed to load child nodes for parent {node_id}: {e:?}"),
            })?;

        // Initialize with appropriate default commitments
        let default_idx = if child_idx == ROOT_LEVEL_CHILD_START {
            child_idx + 1 // Root level: most children use child_idx + 1 as default
        } else {
            child_idx // Non-root levels: all use child_idx as default
        };
        let mut node_scalars =
            vec![cached_default_scalar(default_commitment(default_idx)); DOMAIN_SIZE];

        // Special case: root level first child uses different default
        if child_idx == ROOT_LEVEL_CHILD_START {
            node_scalars[0] = cached_default_scalar(default_commitment(child_idx));
        }

        // Record actual commitments to overwrite the defaults where they exist
        for (absolute_node_id, commitment_bytes) in children {
            // Subtract in u64 before narrowing: a 256-child range near the top of
            // a level-4 subtree straddles 2^32, so casting each id to a 32-bit
            // `usize` first would underflow.
            real_positions.push((i, (absolute_node_id - child_idx) as usize));
            real_children.push(to_element(commitment_bytes));
        }
        polys.push(node_scalars);
    }

    // Batch-convert the existing children and scatter them into place.
    let real_scalars = Element::batch_map_to_scalar_field(&real_children);
    for ((node, position), scalar) in real_positions.into_iter().zip(real_scalars) {
        polys[node][position] = scalar;
    }

    Ok(polys.into_iter().map(LagrangeBasis::new).collect())
}

/// One parent node of the subtrie: the logical id [`parents_and_points`] reports (which
/// encodes a bucket root's level), the physical id the store and the polynomial cache key by,
/// and its commitment as read for this proof.
struct ParentNode {
    logical: NodeId,
    physical: NodeId,
    bytes: CommitmentBytes,
    commitment: Element,
}

/// One resolved parent polynomial together with whether it has been validated against its
/// parent's commitment (either from a cache hit or via [`batch_opens`] / [`opens_to`]).
///
/// Only validated polynomials are eligible to seed [`apply_refresh`] bases.
struct ResolvedPoly {
    poly: Arc<LagrangeBasis>,
    validated: bool,
}

/// Creates IPA prover queries for a given commitment and evaluation points.
///
/// This helper function generates the cryptographic queries needed for IPA (Inner Product Argument)
/// multipoint proofs. Each query contains:
/// - The polynomial commitment (cryptographic hash)
/// - The polynomial coefficients in Lagrange basis form
/// - An evaluation point (child index within the polynomial)
/// - The result at that point
///
/// # Parameters
/// * `commitment` - The cryptographic commitment to the polynomial
/// * `poly` - The polynomial in Lagrange basis form (256 coefficients), shared by every query
/// * `points` - Set of evaluation points (child indices) to create queries for
///
/// # Returns
/// A vector of `ProverQuery` objects, one for each evaluation point
fn create_prover_queries(
    commitment: Element,
    poly: &Arc<LagrangeBasis>,
    points: &BTreeSet<usize>,
) -> Vec<ProverQuery> {
    points
        .iter()
        .map(|&i| ProverQuery {
            commitment,
            poly: Arc::clone(poly),
            point: i,
            result: poly.evaluate_in_domain(i),
        })
        .collect()
}

/// Creates subtrie information for IPA proofs for the given salt keys.
///
/// This function is the core of SALT's proof generation system. It constructs a minimal
/// subtrie containing all the authentication paths needed to prove the existence or
/// non-existence of the specified keys. The function generates prover queries that can
/// be used with the IPA (Inner Product Argument) multipoint proof system.
///
/// # Parameters
///
/// * `store` - Storage backend providing access to both trie commitments and bucket data
/// * `salt_keys` - Pre-sorted and deduplicated keys to generate proofs for
/// * `refresh` - The witnessed block's own transition, applied to the node-polynomial cache
///   once this proof's polynomials are resolved (see [`NodePolyRefresh`]); `None` leaves the
///   cache to the lookups and rebuild inserts alone
///
/// # Returns
///
/// Returns a tuple containing:
/// * `Vec<ProverQuery>` - IPA prover queries for all nodes in the authentication paths
/// * `PathCommitments` - Commitments for all parent nodes in the subtrie
/// * `FxHashMap<BucketId, u8>` - Mapping of bucket IDs to their trie levels
///
/// # Errors
///
/// Returns `ProofError::StateReadError` if unable to read bucket metadata or trie commitments.
/// Returns `ProofError::InvalidSaltKey` if any salt key has a slot_id that exceeds its bucket's capacity.
pub(crate) fn create_sub_trie<Store>(
    store: &Store,
    salt_keys: &[SaltKey],
    refresh: Option<&NodePolyRefresh<'_>>,
) -> ProofResult<SubTrieInfo>
where
    Store: StateReader + TrieReader,
{
    create_sub_trie_with_cache(store, salt_keys, refresh, NodePolyCache::global())
}

/// [`create_sub_trie`] parameterized by `cache` so tests can exercise cache behavior and
/// refreshes in isolation from [`NodePolyCache::global`].
fn create_sub_trie_with_cache<Store>(
    store: &Store,
    salt_keys: &[SaltKey],
    refresh: Option<&NodePolyRefresh<'_>>,
    cache: &NodePolyCache,
) -> ProofResult<SubTrieInfo>
where
    Store: StateReader + TrieReader,
{
    if salt_keys.is_empty() {
        return Err(ProofError::StateReadError {
            reason: "empty key set".to_string(),
        });
    }

    // Steps 1 & 2: Validate every key against its bucket capacity and record the trie level
    // of each bucket. Keys arrive sorted, so each bucket's keys form one run and its metadata
    // is read once.
    let mut buckets_level: FxHashMap<BucketId, u8> = FxHashMap::default();
    for bucket_keys in salt_keys.chunk_by(|a, b| a.bucket_id() == b.bucket_id()) {
        let bucket_id = bucket_keys[0].bucket_id();
        let (capacity, level) = if bucket_id < NUM_META_BUCKETS as BucketId {
            // Metadata buckets are always at level 1 (never expand into subtrees)
            (META_BUCKET_SIZE as u64, METADATA_BUCKET_LEVEL)
        } else {
            // Data buckets: read metadata to determine capacity and
            // subtree structure (higher capacity = higher level root)
            let meta = store
                .metadata(bucket_id)
                .map_err(|e| ProofError::StateReadError {
                    reason: format!("Failed to read metadata for bucket {bucket_id}: {e:?}"),
                })?;
            let level = MAX_SUBTREE_LEVELS - subtree_root_level(meta.capacity);
            (meta.capacity, level as u8)
        };
        buckets_level.insert(bucket_id, level);
        if let Some(key) = bucket_keys.iter().find(|key| key.slot_id() >= capacity) {
            return Err(ProofError::InvalidSaltKey {
                key: *key,
                capacity,
            });
        }
    }

    // Step 3: Build the minimal node hierarchy needed for authentication
    let (internal_nodes, leaf_nodes) = parents_and_points(salt_keys, &buckets_level);

    // Step 4: Read every parent's commitment in parallel, internal nodes first, then leaves;
    // steps 5 and 6 index this list instead of re-reading the store.
    let parents: Vec<ParentNode> = {
        let logical_ids: Vec<NodeId> = internal_nodes
            .keys()
            .chain(leaf_nodes.keys())
            .copied()
            .collect();
        // A store read is too short a task to split below one chunk per thread.
        iter!(logical_ids, thread_chunk_size!(logical_ids.len()))
            .map(|&logical| {
                let physical = connect_parent_id(logical);
                let bytes = store
                    .commitment(physical)
                    .map_err(|e| ProofError::StateReadError {
                        reason: format!("Failed to load commitment for node {physical}: {e:?}"),
                    })?;
                Ok(ParentNode {
                    logical,
                    physical,
                    bytes,
                    commitment: Element::from_bytes_unchecked_uncompressed(bytes),
                })
            })
            .collect::<ProofResult<_>>()?
    };
    let parents_commitments: PathCommitments = parents
        .iter()
        .map(|parent| (parent.physical, SerdeCommitment::from(parent.commitment)))
        .collect();

    // Step 5: Resolve the polynomial of every parent, internal nodes in parallel chunks and
    // leaves one per task.
    let (internal_parents, leaf_parents) = parents.split_at(internal_nodes.len());
    let internal_polys = resolve_polys(cache, internal_parents, |missing| {
        let chunk_size = thread_chunk_size!(missing.len());
        let chunks = chunks!(missing, chunk_size)
            .map(|nodes| internal_polynomials(store, nodes))
            .collect::<ProofResult<Vec<_>>>()?;
        Ok(chunks.into_iter().flatten().collect())
    })?;
    let leaf_polys = resolve_polys(cache, leaf_parents, |missing| {
        iter!(missing)
            .map(|&node| leaf_polynomial(store, node))
            .collect()
    })?;

    // Step 6: One IPA prover query per proven point, in node order.
    let polys: Vec<ResolvedPoly> = internal_polys.into_iter().chain(leaf_polys).collect();
    let points = internal_nodes.into_values().chain(leaf_nodes.into_values());
    let mut queries: Vec<ProverQuery> = Vec::new();
    for ((parent, points), resolved) in parents.iter().zip(points).zip(&polys) {
        queries.extend(create_prover_queries(
            parent.commitment,
            &resolved.poly,
            &points,
        ));
    }

    // Step 7: Advance the cache to the witnessed block's post-state. The queries above are
    // already built from the pre-state polynomials, so this proof is unaffected; it runs
    // here rather than after the proof so the entries land before the next block's witness
    // looks them up. Only validated polynomials seed `in_hand`, so unvalidated rebuilds
    // (inconsistent stores or large-miss bypass bursts) can never enter the cache through
    // refresh either.
    if let Some(refresh) = refresh {
        if cache.capacity() != 0 {
            let in_hand: CacheMap<NodeId, (CommitmentBytes, Arc<LagrangeBasis>)> = parents
                .iter()
                .zip(polys)
                .filter(|(_, resolved)| resolved.validated)
                .map(|(parent, resolved)| (parent.physical, (parent.bytes, resolved.poly)))
                .collect();
            apply_refresh(cache, refresh_plan(refresh), &in_hand);
        }
    }

    Ok((queries, parents_commitments, buckets_level))
}

/// The polynomial of every parent in `parents`, in order: query order is node order, which
/// the transcript hashes, so a cache hit must not reorder the proof. A parent whose polynomial
/// `cache` holds for the commitment it was read at skips `rebuild`; the misses are rebuilt
/// in one call (by logical id, one polynomial per miss) and cached under that commitment, but
/// only if the miss batch is within [`NodePolyCache::max_insert_batch`] and the polynomial
/// opens to its commitment.
fn resolve_polys(
    cache: &NodePolyCache,
    parents: &[ParentNode],
    rebuild: impl FnOnce(&[NodeId]) -> ProofResult<Vec<LagrangeBasis>>,
) -> ProofResult<Vec<ResolvedPoly>> {
    let hits: Vec<Option<Arc<LagrangeBasis>>> = parents
        .iter()
        .map(|parent| cache.get(parent.physical, &parent.bytes))
        .collect();
    let misses: Vec<&ParentNode> = parents
        .iter()
        .zip(&hits)
        .filter(|(_, hit)| hit.is_none())
        .map(|(parent, _)| parent)
        .collect();
    if misses.is_empty() {
        return Ok(hits
            .into_iter()
            .map(|hit| ResolvedPoly {
                poly: hit.expect("every parent hit when misses is empty"),
                validated: true,
            })
            .collect());
    }

    let missing: Vec<NodeId> = misses.iter().map(|parent| parent.logical).collect();
    let rebuilt: Vec<Arc<LagrangeBasis>> = rebuild(&missing)?.into_iter().map(Arc::new).collect();

    // A polynomial rebuilt from a store that does not match the commitment must not be cached
    // under it: the cache is process-wide, so every later proof reading that commitment would
    // reuse it. A consistent store passes the one check for the whole call; only a call that
    // fails it is gone through node by node, to cache the polynomials that do open.
    //
    // When `misses.len()` exceeds `cache.max_insert_batch()` (which is also `0` when the
    // cache is turned off), skip `batch_opens` and cache insertion: validating tens of
    // thousands of cold misses with a variable-base MSM only to immediately thrash the cache
    // regresses monster stress blocks without improving subsequent hit rates.
    let validated: Vec<bool> = if misses.len() <= cache.max_insert_batch() {
        let consistent: Vec<bool> = if batch_opens(&misses, &rebuilt) {
            vec![true; misses.len()]
        } else {
            iter!(misses)
                .zip(iter!(rebuilt))
                .map(|(parent, poly)| opens_to(poly, &parent.commitment))
                .collect()
        };
        for ((parent, poly), &consistent) in misses.iter().zip(&rebuilt).zip(&consistent) {
            if consistent {
                cache.insert(parent.physical, parent.bytes, Arc::clone(poly));
            }
        }
        consistent
    } else {
        vec![false; misses.len()]
    };

    let mut rebuilt = rebuilt.into_iter().zip(validated);
    Ok(hits
        .into_iter()
        .map(|hit| match hit {
            Some(poly) => ResolvedPoly {
                poly,
                validated: true,
            },
            None => {
                let (poly, validated) = rebuilt.next().expect("one rebuilt polynomial per miss");
                ResolvedPoly { poly, validated }
            }
        })
        .collect())
}

/// Whether every polynomial in `rebuilt` opens to the commitment its node was read at,
/// decided for all of them at once.
///
/// Checking a node on its own costs a 256-term fixed-base MSM ([`opens_to`]), and one per
/// miss is most of the work of a cold proof. Here every node gets a challenge `r_i`, and
/// `Σ r_i·poly_i` is committed once and compared with `Σ r_i·C_i`. The two are equal when
/// every polynomial opens to its commitment. When one does not, they are equal only if the
/// challenges cancel the differences, and the challenges are 128 bits drawn from a hash of
/// the very commitments and polynomials being checked ([`batch_challenges`]), so that happens
/// with probability about 2^-128.
fn batch_opens(misses: &[&ParentNode], rebuilt: &[Arc<LagrangeBasis>]) -> bool {
    let challenges = batch_challenges(misses, rebuilt);

    // Σ r_i·poly_i, one partial sum per thread.
    let chunk_size = thread_chunk_size!(rebuilt.len());
    let combined = reduce!(
        chunks!(rebuilt, chunk_size)
            .zip(chunks!(challenges, chunk_size))
            .map(|(polys, challenges)| {
                let mut sum = [Fr::zero(); DOMAIN_SIZE];
                for (poly, challenge) in polys.iter().zip(challenges) {
                    poly.add_scaled_into(*challenge, &mut sum);
                }
                sum
            }),
        || [Fr::zero(); DOMAIN_SIZE],
        |mut sum, part| {
            for (term, part) in sum.iter_mut().zip(part) {
                *term += part;
            }
            sum
        }
    );

    let commitments: Vec<Element> = misses.iter().map(|parent| parent.commitment).collect();
    shared_committer().msm_dense(&combined) == multi_scalar_mul(&commitments, &challenges)
}

/// One 128-bit challenge per miss, drawn from a hash of the whole batch: each node's
/// commitment bytes and the 256 evaluations of its polynomial, in node order.
fn batch_challenges(misses: &[&ParentNode], rebuilt: &[Arc<LagrangeBasis>]) -> Vec<Fr> {
    const SCALAR_BYTES: usize = 32;

    // Each node is hashed on its own, so the polynomials (8 KiB apiece) are absorbed in
    // parallel and the batch hash below only reads a digest per node.
    let digests: Vec<[u8; blake3::OUT_LEN]> = iter!(misses)
        .zip(iter!(rebuilt))
        .map(|(parent, poly)| {
            let mut evaluations = [0u8; DOMAIN_SIZE * SCALAR_BYTES];
            poly.write_le_bytes(&mut evaluations);
            let mut hasher = blake3::Hasher::new();
            hasher.update(&parent.bytes).update(&evaluations);
            *hasher.finalize().as_bytes()
        })
        .collect();

    let mut hasher = blake3::Hasher::new();
    for digest in &digests {
        hasher.update(digest);
    }
    let mut output = hasher.finalize_xof();
    digests
        .iter()
        .map(|_| {
            let mut challenge = [0u8; 16];
            output.fill(&mut challenge);
            Fr::from(u128::from_le_bytes(challenge))
        })
        .collect()
}

/// Whether `poly` commits to `commitment` under the shared CRS.
fn opens_to(poly: &LagrangeBasis, commitment: &Element) -> bool {
    poly.commit_with(shared_committer()) == *commitment
}

/// The 256-slot polynomial of a leaf node: every slot's value hashed to the field, with the
/// bucket kind's default for empty slots.
fn leaf_polynomial<Store>(store: &Store, parent: NodeId) -> ProofResult<LagrangeBasis>
where
    Store: StateReader,
{
    // Determine the starting slot and bucket ID for this leaf
    let (slot_start, bucket_id) = if parent < BUCKET_SLOT_ID_MASK as NodeId {
        // Main trie leaf: bucket ID derived from position in level 3
        let bucket_id = (parent - STARTING_NODE_ID[3]) as BucketId;
        (0, bucket_id)
    } else {
        // Subtree leaf: extract bucket ID and slot start from node ID encoding
        (
            subtree_leaf_start_key(&parent).slot_id(),
            (parent >> BUCKET_SLOT_BITS) as BucketId,
        )
    };

    let start_key = SaltKey::from((bucket_id, slot_start));
    let end_key = SaltKey::from((bucket_id, slot_start + DOMAIN_SIZE as SlotId - 1));

    let entries = store.entries(start_key..=end_key).map_err(|e| {
        ProofError::StateReadError {
            reason: format!(
                "Failed to load bucket entries for bucket {bucket_id}, slots {slot_start}-{}: {e:?}",
                slot_start + DOMAIN_SIZE as SlotId - 1
            ),
        }
    })?;

    // Initialize polynomial coefficients with appropriate default values
    let mut default_coefficients = vec![empty_slot_scalar(bucket_id); DOMAIN_SIZE];

    // Replace default values with actual key-value hashes where data exists
    for (key, value) in entries {
        default_coefficients[slot_position(&key)] = slot_to_field(&Some(value));
    }

    Ok(LagrangeBasis::new(default_coefficients))
}

/// The scalar of an empty slot in `bucket_id`: the default metadata's hash for a metadata
/// bucket, the empty slot's hash for a data bucket.
fn empty_slot_scalar(bucket_id: BucketId) -> Fr {
    if bucket_id < NUM_META_BUCKETS as BucketId {
        slot_to_field(&Some(BucketMeta::default().into()))
    } else {
        slot_to_field(&None)
    }
}

// An explicit path avoids the default `proof/subtrie/tests/` directory.
#[cfg(test)]
#[path = "subtrie_tests/mod.rs"]
mod tests;

#[cfg(kani)]
#[path = "subtrie_kani.rs"]
mod kani_proofs;
