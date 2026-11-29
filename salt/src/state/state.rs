//! SALT state management with plain key abstraction and ephemeral state view.
//!
//! This module provides the primary interface for working with SALT state data
//! through plain (unencoded) keys over the underlying SALT storage format.
//!
//! ## Core Functionalities
//!
//! 1. **Plain Key Access**: Translates plain keys into SALT's internal bucket-slot
//!    addressing scheme and provides key-value read/write operations against the
//!    current blockchain state stored in the storage backend.
//!
//! 2. **Ephemeral State Management**: Buffers modifications in memory without
//!    immediately persisting them, allowing for batch operations, rollbacks, and
//!    transactional semantics. All changes are accumulated as [`StateUpdates`]
//!    that can be applied atomically.
//!
//! ## SHI Hash Table Implementation
//!
//! The module also implements the SHI (Strongly History Independent) hash table
//! algorithm used by SALT buckets. The SHI hash table ensures that the same set
//! of key-value pairs always produces the same bucket layout, regardless of
//! insertion order.
//!
//! ### Key Features
//! - **History Independence**: Final layout depends only on the key-value pairs, not insertion order
//! - **Linear Probing**: Uses linear probing with key swapping for collision resolution
//! - **Dynamic Resizing**: Supports bucket expansion when load factor exceeds threshold
//!
//! ### Core Operations
//! - `upsert`: Insert or update a key-value pair
//! - `delete`: Remove a key-value pair
//! - `find`: Locate a key in the table
//! - `rehash`: Resize and reorganize the bucket
//!
//! ## References
//! This implementation is based on the work by Blelloch and Golovin.[^1]
//!
//! [^1]: Blelloch, G. E., & Golovin, D. (2007). Strongly History-Independent Hashing with Applications.
//! *In Proceedings of the 48th Annual IEEE Symposium on Foundations of Computer Science (FOCS '07)*, 272–282.
//! DOI: [10.5555/1333875.1334201](https://dl.acm.org/doi/10.5555/1333875.1334201)

use super::{hasher, updates::StateUpdates};
use crate::{
    constant::{BUCKET_RESIZE_MULTIPLIER, MAX_BUCKET_SIZE},
    traits::StateReader,
    types::*,
};
use core::cmp::Ordering;
use hashbrown::{hash_map::Entry, HashMap, HashSet};
use hex;
use std::collections::BTreeMap;
use std::{format, string::String, vec::Vec};

/// A non-persistent SALT state snapshot that buffers modifications in memory.
///
/// `EphemeralSaltState` provides a mutable view over an immutable storage backend,
/// allowing you to perform tentative state updates without modifying the underlying
/// store. All modifications are tracked as deltas and can be extracted as
/// [`StateUpdates`] for atomic application to persistent storage.
///
/// ## Caching Behavior
///
/// - **Writes**: Always cached to track modifications and provide consistent reads
/// - **Reads**: Only cached when explicitly enabled via [`cache_read()`] to avoid
///   memory overhead for read-heavy workloads
///
/// ## Use Cases
///
/// - **Transaction Processing**: Buffer all state changes during transaction execution,
///   then commit atomically or rollback on failure
/// - **Batch Operations**: Accumulate multiple updates before applying them to storage
/// - **Proof Generation**: Track all accessed state for cryptographic proof construction
///
/// [`cache_read()`]: EphemeralSaltState::cache_read
#[derive(Clone)]
pub struct EphemeralSaltState<'a, Store> {
    /// Storage backend to fetch data from.
    pub store: &'a Store,
    /// Cache for state entries accessed or modified during this session.
    ///
    /// Always caches writes to track modifications and provide read consistency.
    /// Optionally caches reads when [`cache_read`] is enabled. Each entry maps
    /// a [`SaltKey`] to its current value (`Some(value)`) or deletion marker (`None`).
    ///
    /// [`cache_read`]: EphemeralSaltState::cache_read
    pub cache: HashMap<SaltKey, Option<SaltValue>>,
    /// Tracks the net change in bucket usage counts relative to the base store.
    ///
    /// Each value represents the delta from the base store's bucket usage count:
    /// - +1 for each insertion, -1 for each deletion
    /// - Missing entries: no net change from base state
    ///
    /// This field is essential because when [`BucketMeta`] is serialized to [`SaltValue`],
    /// only the `nonce` and `capacity` fields are preserved - the usage count is dropped.
    /// Without this delta tracking, computing the current bucket occupancy would require
    /// reconciling the base store's usage count with all cached modifications.
    pub usage_count_delta: HashMap<BucketId, i64>,
    /// Tracks which buckets have had their metadata changed (rehashed) during this session.
    pub rehashed_buckets: HashSet<BucketId>,
    /// Whether to cache values read from the store for subsequent access
    pub cache_read: bool,
}

impl<'a, Store> EphemeralSaltState<'a, Store> {
    /// Consumes this state view and yields every key it read or wrote.
    pub fn into_accessed_keys(self) -> impl Iterator<Item = SaltKey> {
        self.cache.into_keys()
    }
}

impl<'a, Store> std::fmt::Debug for EphemeralSaltState<'a, Store> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "=== EphemeralSaltState Contents ===\n--- Cached State Entries ---"
        )?;

        writeln!(
            f,
            "Key-Value pairs in cache ({} entries):",
            self.cache.len()
        )?;

        // Collect and sort cache entries by key
        let mut sorted_entries: Vec<_> = self.cache.iter().collect();
        sorted_entries.sort_by_key(|(key, _)| key.0);

        for (key, value) in sorted_entries {
            let key_info = format!(
                "  Key: {} (bucket: {}, slot: {})",
                key.0,
                key.bucket_id(),
                key.slot_id()
            );
            match value {
                Some(val) => {
                    write!(f, "{}", key_info)?;
                    if key.is_in_meta_bucket() {
                        match BucketMeta::try_from(val) {
                            Ok(meta) => writeln!(
                                f,
                                " [METADATA]\n    Nonce: {}\n    Capacity: {}\n    Used: {:?}",
                                meta.nonce, meta.capacity, meta.used
                            )?,
                            Err(_) => writeln!(
                                f,
                                " [METADATA - DECODE ERROR]\n    Raw Value: {}",
                                hex::encode(&val.data[..val.data_len()])
                            )?,
                        }
                    } else {
                        writeln!(
                            f,
                            "\n    Raw Value: {}\n    Plain Key: {:?}\n    Plain Value: {:?}",
                            hex::encode(&val.data[..val.data_len()]),
                            String::from_utf8_lossy(val.key()),
                            String::from_utf8_lossy(val.value())
                        )?
                    }
                }
                None => writeln!(f, "{} -> DELETED", key_info)?,
            }
        }

        writeln!(
            f,
            "\n--- Bucket Usage Deltas ---\nBucket usage count changes ({} entries):",
            self.usage_count_delta.len()
        )?;
        for (bucket_id, delta) in &self.usage_count_delta {
            let sign = if *delta >= 0 { "+" } else { "" };
            writeln!(f, "  Bucket {}: {}{} slots", bucket_id, sign, delta)?;
        }

        writeln!(f, "\n--- Configuration ---")?;
        writeln!(f, "Cache read operations: {}", self.cache_read)?;
        writeln!(f, "Store reference: <Store>")?;

        writeln!(f, "=== End EphemeralSaltState Contents ===")
    }
}

impl<'a, Store: StateReader> EphemeralSaltState<'a, Store> {
    /// Creates a new ephemeral state view over the given storage backend.
    ///
    /// By default, only writes are cached. Read operations fetch values from
    /// the store on each access.
    pub fn new(store: &'a Store) -> Self {
        Self {
            store,
            cache: HashMap::new(),
            usage_count_delta: HashMap::new(),
            rehashed_buckets: HashSet::new(),
            cache_read: false,
        }
    }

    /// Enables caching of read values from the store.
    pub fn cache_read(self) -> Self {
        Self {
            cache_read: true,
            ..self
        }
    }

    /// Returns the salt key-value pair for the given plain key.
    ///
    /// # Arguments
    /// * `plain_key` - The plain key to look up
    ///
    /// # Returns
    /// * `Ok(Some((salt_key, salt_val)))` - The salt key and salt value if found
    /// * `Ok(None)` - If the key does not exist
    /// * `Err(error)` - If there was an error accessing the underlying storage
    pub fn find(&mut self, plain_key: &[u8]) -> Result<Option<(SaltKey, SaltValue)>, Store::Error> {
        // Step 1: Try direct lookup first (happy path for partial state storage
        // or optimization)
        if let Ok(Some(salt_kv)) = self.direct_find(plain_key) {
            return Ok(Some(salt_kv));
        }

        // Step 2: Fall through to standard SHI find algorithm
        let bucket_id = hasher::bucket_id(plain_key);
        let metadata = self.metadata(bucket_id, false)?;
        match self.shi_find(bucket_id, metadata.nonce, metadata.capacity, plain_key)? {
            Some((slot, salt_val)) => Ok(Some(((bucket_id, slot).into(), salt_val))),
            None => Ok(None),
        }
    }

    /// Retrieves a plain value by plain key.
    ///
    /// # Arguments
    /// * `plain_key` - The plain key to look up
    ///
    /// # Returns
    /// * `Ok(Some(value))` - The plain value if the key exists
    /// * `Ok(None)` - If the key does not exist
    /// * `Err(error)` - If there was an error accessing the underlying storage
    pub fn plain_value(&mut self, plain_key: &[u8]) -> Result<Option<Vec<u8>>, Store::Error> {
        // FIXME: too many memory copies on the read path currently
        // 1. find() has two internal paths:
        //    - Cache hit: 1 copy from cache
        //    - Cache miss: 1 copy from store, plus 1 more copy if cache_read=true
        // 2. salt_val.value().to_vec() copies the plain value bytes upon return

        match self.find(plain_key)? {
            Some((_, salt_val)) => Ok(Some(salt_val.value().to_vec())),
            None => Ok(None),
        }
    }

    /// Reads the state value for the given SALT key.
    ///
    /// Always checks the cache first before querying the underlying store.
    pub fn value(&mut self, key: SaltKey) -> Result<Option<SaltValue>, Store::Error> {
        let value = match self.cache.entry(key) {
            Entry::Occupied(cache_entry) => cache_entry.into_mut().clone(),
            Entry::Vacant(cache_entry) => {
                let value = self.store.value(key)?;
                if self.cache_read {
                    cache_entry.insert(value.clone());
                }
                value
            }
        };

        Ok(value)
    }

    /// Updates the SALT state with the given set of plain key-value pairs.
    ///
    /// Empty values (`None`) indicate deletions. Returns the resulting changes
    /// as [`StateUpdates`] that can be applied to persistent storage.
    ///
    /// ## Usage Pattern
    ///
    /// **CRITICAL**: For correctness, you must always complete the update sequence
    /// by calling either [`canonicalize()`] or [`update_fin()`]. Failing to do so
    /// may result in non-canonical bucket layouts.
    ///
    /// - **Single batch updates**: Use [`update_fin()`] for convenience (combines
    ///   `update()` + `canonicalize()` in one call)
    /// - **Incremental updates**: Call `update()` multiple times for different batches,
    ///   then call [`canonicalize()`] once at the end
    ///
    /// ## Example
    ///
    /// ```ignore
    /// // Incremental updates
    /// let mut state = EphemeralSaltState::new(&store);
    /// let updates1 = state.update(&batch1)?;
    /// let updates2 = state.update(&batch2)?;
    /// let updates3 = state.update(&batch3)?;
    /// let final_updates = state.canonicalize()?;  // Must call this!
    ///
    /// // Single batch (simpler)
    /// let mut state = EphemeralSaltState::new(&store);
    /// let updates = state.update_fin(&batch)?;  // Automatically canonicalized
    /// ```
    ///
    /// [`canonicalize()`]: Self::canonicalize
    /// [`update_fin()`]: Self::update_fin
    pub fn update<'b>(
        &mut self,
        kvs: impl IntoIterator<Item = (&'b Vec<u8>, &'b Option<Vec<u8>>)>,
    ) -> Result<StateUpdates, Store::Error> {
        let mut state_updates = StateUpdates::default();
        for (plain_key, plain_val) in kvs {
            let bucket_id = hasher::bucket_id(plain_key);
            match plain_val {
                Some(plain_val) => {
                    self.shi_upsert(
                        bucket_id,
                        plain_key.as_slice(),
                        plain_val.as_slice(),
                        &mut state_updates,
                    )?;
                }
                None => self.shi_delete(bucket_id, plain_key.as_slice(), &mut state_updates)?,
            }
        }
        Ok(state_updates)
    }

    /// Updates the SALT state and canonicalizes bucket layouts in one operation.
    ///
    /// This is a convenience method that combines [`update()`] and [`canonicalize()`].
    ///
    /// [`update()`]: Self::update
    /// [`canonicalize()`]: Self::canonicalize
    pub fn update_fin<'b>(
        &mut self,
        kvs: impl IntoIterator<Item = (&'b Vec<u8>, &'b Option<Vec<u8>>)>,
    ) -> Result<StateUpdates, Store::Error> {
        let mut updates = self.update(kvs)?;
        updates.merge(self.canonicalize()?);
        Ok(updates)
    }

    /// Prevents automatic, pre-mature bucket expansions caused by incremental updates.
    ///
    /// During incremental operations, buckets may expand to accommodate insertions
    /// but remain inflated even after subsequent deletions. This method replays all
    /// entries in rehashed buckets to apply more conservative expansion logic based
    /// on the final key-value changes.
    ///
    /// **Warning**: This method clears the effect of manual invocations of
    /// [`set_nonce`] or [`shi_rehash`]. If you need to modify bucket metadata
    /// manually, do so after calling `canonicalize()`.
    ///
    /// # Returns
    ///
    /// * `Ok(StateUpdates)` - State changes to revert premature bucket expansions
    /// * `Err(error)` - If store access fails
    ///
    /// [`set_nonce`]: Self::set_nonce
    /// [`shi_rehash`]: Self::shi_rehash
    pub fn canonicalize(&mut self) -> Result<StateUpdates, Store::Error> {
        let mut updates = StateUpdates::default();

        for bucket_id in core::mem::take(&mut self.rehashed_buckets) {
            let old_metadata = self.metadata(bucket_id, false)?;

            // Collect plain kv pairs and clear the bucket slots
            let mut kv_pairs = Vec::new();
            for slot in 0..old_metadata.capacity {
                let salt_key = SaltKey::from((bucket_id, slot));
                if let Some(value) = self.value(salt_key)? {
                    kv_pairs.push(value.clone());
                    self.cache.insert(salt_key, None);
                    updates.add(salt_key, Some(value), None);
                }
            }

            // Clear metadata from cache
            let metadata_key = bucket_metadata_key(bucket_id);
            self.cache.remove(&metadata_key);
            let new_metadata = self.metadata(bucket_id, false)?;
            updates.add(
                metadata_key,
                Some(SaltValue::from(old_metadata)),
                Some(SaltValue::from(new_metadata)),
            );

            // Clear usage count delta from cache
            *self.usage_count_delta.entry(bucket_id).or_insert(0) -= kv_pairs.len() as i64;

            // Re-insert plain kv pairs into the bucket based on the nonce and capacity
            // before any `update()`.
            for value in &kv_pairs {
                self.shi_upsert(bucket_id, value.key(), value.value(), &mut updates)?;
            }
        }

        self.rehashed_buckets.clear();

        Ok(updates)
    }

    /// Sets a new nonce for the specified bucket, triggering a manual rehash.
    ///
    /// Preserves all existing key-value pairs while changing their slot assignments.
    /// Returns the resulting changes as [`StateUpdates`] that can be applied to
    /// persistent storage.
    pub fn set_nonce(
        &mut self,
        bucket_id: BucketId,
        new_nonce: u32,
    ) -> Result<StateUpdates, Store::Error> {
        let metadata = self.metadata(bucket_id, false)?;
        let mut state_updates = StateUpdates::default();
        self.shi_rehash(bucket_id, new_nonce, metadata.capacity, &mut state_updates)?;

        Ok(state_updates)
    }

    /// Gets the current number of used slots in a bucket, accounting for cached modifications.
    ///
    /// **Important**: Always use this method instead of calling the store's `bucket_used_slots()`
    /// directly to avoid reading stale data. This method computes the current usage by adding
    /// any tracked deltas from `usage_count_delta` to the base count from the underlying store,
    /// ensuring you get the most up-to-date count that reflects all cached insertions and deletions.
    ///
    /// # Arguments
    /// * `bucket_id` - The bucket ID to get the usage count for
    ///
    /// # Returns
    /// * `Ok(count)` - The current number of used slots in the bucket
    /// * `Err(error)` - If the store query fails
    fn usage_count(&self, bucket_id: BucketId) -> Result<u64, Store::Error> {
        let base_count = self.store.bucket_used_slots(bucket_id)?;
        let result = base_count as i64 + self.usage_count_delta.get(&bucket_id).unwrap_or(&0);
        Ok(result
            .try_into()
            .expect("Bucket usage count became negative"))
    }

    /// Retrieves bucket metadata for the given bucket ID.
    ///
    /// # Arguments
    /// * `bucket_id` - The bucket ID to get metadata for
    /// * `need_used` - Whether to populate the `used` field. Setting this to `false`
    ///   avoids unnecessary `bucket_used_slots()` calls to the underlying storage
    ///   backend when the usage count is not needed (e.g., for read operations like
    ///   `plain_value` that only require `nonce` and `capacity`).
    ///
    /// # Invariant
    /// If `need_used` is `true`, the returned `BucketMeta.used` field is guaranteed
    /// to be `Some(_)`. If `need_used` is `false`, the `used` field will be `None`.
    fn metadata(
        &mut self,
        bucket_id: BucketId,
        need_used: bool,
    ) -> Result<BucketMeta, Store::Error> {
        let metadata_key = bucket_metadata_key(bucket_id);

        // Get nonce + capacity (either from cache or store)
        let mut meta = if let Some(cached_value) = self.cache.get(&metadata_key) {
            // Found in cache - decode it
            match cached_value {
                Some(v) => v.try_into().expect("Failed to decode bucket metadata"),
                None => BucketMeta::default(),
            }
        } else {
            // Common path: Not in cache, get from store (more efficient than self.value())
            let meta = self.store.metadata(bucket_id)?;

            // Cache the metadata only if requested
            if self.cache_read {
                self.cache.insert(
                    metadata_key,
                    if meta.is_default() {
                        None
                    } else {
                        Some(meta.into())
                    },
                );
            }
            meta
        };

        // Get usage count only if requested
        meta.used = if need_used {
            Some(self.usage_count(bucket_id)?)
        } else {
            // Clear `used` if not needed (must not return a stale base count)
            None
        };

        Ok(meta)
    }

    /// Inserts or updates a plain key-value pair using the SHI hash table algorithm.
    ///
    /// This method implements the strongly history-independent hash table insertion
    /// algorithm, which maintains deterministic storage layout regardless of insertion
    /// order. May trigger bucket resizing when load factor exceeds a certain threshold.
    ///
    /// # Required Information
    ///
    /// For this method to succeed, the underlying store must provide:
    /// - **Bucket metadata**: `nonce` and `capacity` for the target bucket
    /// - **Slot access**: Ability to read/write individual slots within the bucket
    /// - **Usage count**: Only needed for bucket resizing decisions when inserting
    ///   new keys. Updating existing keys does not require usage count information.
    pub(crate) fn shi_upsert(
        &mut self,
        bucket_id: BucketId,
        plain_key: &[u8],
        plain_val: &[u8],
        out_updates: &mut StateUpdates,
    ) -> Result<(), Store::Error> {
        // Start with the new key-value pair we want to insert
        let mut new_salt_val = SaltValue::new(plain_key, plain_val);

        // Step 1: Try direct lookup first
        if let Ok(Some((salt_key, old_salt_val))) = self.direct_find(plain_key) {
            self.update_value(
                out_updates,
                salt_key,
                Some(old_salt_val),
                Some(new_salt_val),
            );
            return Ok(());
        }

        // Step 2: Fall through to standard SHI upsert algorithm
        let metadata = self.metadata(bucket_id, false)?;
        let hashed_key = hasher::hash_with_nonce(plain_key, metadata.nonce);

        // Linear probe through the bucket, creating a displacement chain
        for step in 0..metadata.capacity {
            let salt_key = (bucket_id, probe(hashed_key, step, metadata.capacity)).into();
            if let Some(old_salt_val) = self.value(salt_key)? {
                match old_salt_val.key().cmp(new_salt_val.key()) {
                    Ordering::Equal => {
                        // Found the key - this is an update operation
                        self.update_value(
                            out_updates,
                            salt_key,
                            Some(old_salt_val),
                            Some(new_salt_val),
                        );
                        return Ok(());
                    }
                    Ordering::Less => {
                        // Key displacement: the existing key is smaller, so it gets displaced.
                        // Place our key here and continue inserting the displaced key.
                        // This creates a displacement chain that shi_delete will later retrace.
                        self.update_value(
                            out_updates,
                            salt_key,
                            Some(old_salt_val.clone()),
                            Some(new_salt_val),
                        );
                        new_salt_val = old_salt_val; // Continue inserting the displaced key
                    }
                    _ => (), // Existing key is larger, continue probing
                }
            } else {
                // Found empty slot - insert the key and complete
                self.update_value(out_updates, salt_key, None, Some(new_salt_val));

                if let Ok(used) = self.usage_count(bucket_id) {
                    // Resize the bucket if load factor threshold exceeded
                    if used > metadata.capacity * get_bucket_resize_threshold() / 100 {
                        let new_capacity = compute_resize_capacity(metadata.capacity, used);
                        self.shi_rehash(bucket_id, metadata.nonce, new_capacity, out_updates)?;
                    }
                } else {
                    // Bucket usage count is unavailable (metadata.used is None).
                    //
                    // This only occurs during stateless validation, where a bucket's
                    // count is known only if the witness covers every slot of it. The
                    // load-factor check is then skipped: neither approximated from the
                    // slots in view nor treated as an error, leaving the exhaustion
                    // case below as the only resize trigger.
                    //
                    // Every `Err` from the store's `bucket_used_slots` takes this
                    // branch, because `Store::Error` cannot tell "not witnessed" from
                    // a failed read. A store that is not a witness must therefore
                    // serve the count whenever it backs insertions; one that cannot
                    // would have its due resizes skipped here without any error.
                    //
                    // ## Why skipping is correct against a complete witness
                    // A witness builder includes every slot of any bucket the block's
                    // insertions resize, so the count is available exactly where a
                    // resize is due and this replay reaches the same decision the
                    // builder's replay did. An absent count means the builder's replay
                    // resized nothing here; witnessing the whole bucket for every other
                    // insertion would only inflate the witness.
                    //
                    // ## What a skipped resize costs
                    // Skipping cannot misplace an entry or admit a value that does not
                    // belong: every placement still follows the probe sequence, and the
                    // committed root still authenticates the bucket's true contents.
                    // What it breaks is the layout bound. A sequencer that skips a due
                    // resize commits the bucket at a capacity the load factor would have
                    // rejected, and nothing on the delta path corrects it:
                    // canonicalization rebuilds only buckets actually resized in the
                    // block, and nodes applying the block's deltas reproduce the
                    // transmitted layout verbatim without re-running SHI logic. Only
                    // stateless validation exposes it, and only against a complete
                    // witness from a builder independent of the sequencer: a witness
                    // that leaves the bucket's remaining slots uncovered makes the
                    // validator skip the same check and accept the over-loaded bucket.
                    //
                    // The backstops are structural rather than checked, and hold
                    // below the capacity ceiling: an insertion into a completely full
                    // bucket forces the exhaustion-case resize below, and any later
                    // insertion applied with the count available triggers the
                    // postponed resize at that point. At `MAX_BUCKET_SIZE` there is no
                    // larger capacity to resize to, and `shi_rehash` asserts instead.
                }
                return Ok(());
            }
        }

        // Recovery mechanism: forced bucket expansion if no empty slot found.
        let new_capacity = compute_resize_capacity(metadata.capacity, metadata.capacity);
        self.shi_rehash(bucket_id, metadata.nonce, new_capacity, out_updates)?;
        self.shi_upsert(
            bucket_id,
            new_salt_val.key(),
            new_salt_val.value(),
            out_updates,
        )
    }

    /// Deletes a plain key using the SHI hash table deletion algorithm.
    ///
    /// Implements deletion with slot compaction to maintain the SHI property.
    /// After removing the target key, suitable entries are shifted to fill gaps
    /// and preserve the deterministic layout.
    ///
    /// # Required Information
    ///
    /// For this method to succeed, the underlying store must provide:
    /// - **Bucket metadata**: `nonce` and `capacity` for the target bucket
    /// - **Slot access**: Ability to read/write individual slots within the bucket
    ///   for key lookup and slot compaction
    /// - **Usage count**: Not required (deletion only updates internal delta tracking)
    fn shi_delete(
        &mut self,
        bucket_id: BucketId,
        key: &[u8],
        out_updates: &mut StateUpdates,
    ) -> Result<(), Store::Error> {
        let metadata = self.metadata(bucket_id, false)?;
        if let Some((slot, salt_val)) =
            self.shi_find(bucket_id, metadata.nonce, metadata.capacity, key)?
        {
            // Slot compaction: retrace the displacement chain created by shi_upsert.
            // When shi_upsert displaced keys to make room, deletion must undo this
            // by moving entries back toward their ideal positions to fill the gap.
            let mut del_slot = slot;
            let mut del_value = salt_val;
            loop {
                // Find the next entry that should move into the gap
                let suitable_slot =
                    self.shi_next(bucket_id, del_slot, metadata.nonce, metadata.capacity)?;
                let salt_key = (bucket_id, del_slot).into();
                match suitable_slot {
                    Some((slot, salt_value)) => {
                        // Move this entry into the current gap and continue filling
                        // the new gap it left behind. This retraces the displacement
                        // chain that shi_upsert created.
                        self.update_value(
                            out_updates,
                            salt_key,
                            Some(del_value),
                            Some(salt_value.clone()),
                        );
                        (del_slot, del_value) = (slot, salt_value);
                    }
                    None => {
                        // No suitable entry found - this gap becomes empty, completing
                        // the deletion. The table is now in the same state as if the
                        // deleted key had never been inserted (history independence).
                        self.update_value(out_updates, salt_key, Some(del_value), None);
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Rehashes all entries in a bucket with new metadata.
    ///
    /// This operation clears the existing bucket layout and reinserts all entries
    /// using the new bucket metadata (typically with increased capacity or changed
    /// nonce).
    ///
    /// ## Data Loss Prevention
    ///
    /// If the new capacity is smaller than the number of existing entries in the bucket,
    /// the function returns early without making any changes to prevent data loss.
    ///
    /// ## Panics
    ///
    /// Panics if `new_capacity` is 0 or exceeds [`MAX_BUCKET_SIZE`], the largest
    /// capacity a bucket subtree can address (2^40 slots). Either would be written
    /// into the bucket's metadata, which no reader can decode afterwards (see
    /// [`BucketMeta::is_valid_capacity`]).
    pub fn shi_rehash(
        &mut self,
        bucket_id: BucketId,
        new_nonce: u32,
        new_capacity: u64,
        out_updates: &mut StateUpdates,
    ) -> Result<(), Store::Error> {
        assert!(
            BucketMeta::is_valid_capacity(new_capacity),
            "Invalid bucket capacity {new_capacity}: must be in 1..={MAX_BUCKET_SIZE}"
        );

        // Step 1: Extract all existing entries (but do not clear the cache yet)
        let old_metadata = self.metadata(bucket_id, true)?;
        let mut old_bucket = BTreeMap::new();
        for slot in 0..old_metadata.capacity {
            let salt_key = SaltKey::from((bucket_id, slot));
            if let Some(salt_val) = self.value(salt_key)? {
                old_bucket.insert(salt_key, salt_val);
            }
        }

        // Step 2: Validate that new capacity can accommodate all existing entries
        if new_capacity < old_bucket.len() as u64 {
            // Cannot fit all existing entries in the new capacity.
            // Return early without making changes to prevent data loss.
            return Ok(());
        }

        // Step 3: Convert to plain key-value pairs for reinsertion
        let plain_kv_pairs = old_bucket
            .values()
            .map(|salt_val| (salt_val.key().to_vec(), salt_val.value().to_vec()))
            .collect::<BTreeMap<_, _>>();

        // Step 4: Reinsert plain key-value pairs in reverse lexicographic order.
        // So we use the simplified SHI insertion algorithm without key comparisons.
        let mut new_bucket = BTreeMap::new();
        for (plain_key, plain_val) in plain_kv_pairs.iter().rev() {
            let hashed_key = hasher::hash_with_nonce(plain_key, new_nonce);
            let salt_val = SaltValue::new(plain_key, plain_val);

            // Find first empty slot - no need for key comparison
            for step in 0..new_capacity {
                let salt_key = SaltKey::from((bucket_id, probe(hashed_key, step, new_capacity)));
                // Note the code below operates directly on `new_bucket` as the
                // cache has not been cleared yet
                use std::collections::btree_map::Entry;
                match new_bucket.entry(salt_key) {
                    Entry::Vacant(entry) => {
                        entry.insert(salt_val);
                        break;
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }

        // Step 5: Record state changes by comparing slot-by-slot differences
        let old_capacity = old_metadata.capacity;
        for slot in 0..old_capacity.max(new_capacity) {
            let salt_key = SaltKey::from((bucket_id, slot));
            let old_value = (slot < old_capacity)
                .then(|| old_bucket.get(&salt_key))
                .flatten();
            let new_value = (slot < new_capacity)
                .then(|| new_bucket.get(&salt_key))
                .flatten();

            // Cache updates: overlapping range only when changed, expansion range always
            if old_value != new_value || slot >= old_capacity {
                self.cache.insert(salt_key, new_value.cloned());
            }

            // StateUpdates: only when there's actual data to record
            if old_value != new_value && (old_value.is_some() || new_value.is_some()) {
                out_updates.add(salt_key, old_value.cloned(), new_value.cloned());
            }
        }

        // Update bucket metadata
        let new_metadata = BucketMeta {
            nonce: new_nonce,
            capacity: new_capacity,
            ..old_metadata
        };
        self.update_value(
            out_updates,
            bucket_metadata_key(bucket_id),
            Some(old_metadata.into()),
            Some(new_metadata.into()),
        );

        // Track this bucket as rehashed for canonicalization
        self.rehashed_buckets.insert(bucket_id);

        Ok(())
    }

    /// Searches for a plain key in a bucket using linear probing.
    ///
    /// Returns the slot ID and value if found, or `None` if the key doesn't exist.
    /// The search terminates early when encountering an empty slot or a key with
    /// lower lexicographic order (indicating the target key cannot exist).
    pub(crate) fn shi_find(
        &mut self,
        bucket_id: BucketId,
        nonce: u32,
        capacity: u64,
        plain_key: &[u8],
    ) -> Result<Option<(SlotId, SaltValue)>, Store::Error> {
        shi_search(bucket_id, nonce, capacity, plain_key, |key| self.value(key))
    }

    /// Attempts to find a plain key via direct lookup.
    ///
    /// This method serves two purposes:
    /// 1. **Essential for partial state storage**: Backends like block witnesses
    ///    or proofs don't have complete slot data needed for SHI linear probing.
    ///    They maintain direct mappings to provide access to known keys.
    /// 2. **Optimization for full state storage**: Can bypass the SHI search
    ///    algorithm when the exact location is already known.
    ///
    /// # Returns
    /// - `Ok(Some((salt_key, salt_val)))` - Successfully found the key with matching plain key
    /// - `Ok(None)` - Direct lookup failed (not found, key mismatch, or empty slot)
    /// - `Err(_)` - Storage error or method not supported
    ///
    /// # Note
    /// Callers should always fall back to standard search algorithm when this
    /// method returns anything other than `Ok(Some(_))`.
    pub(crate) fn direct_find(
        &mut self,
        plain_key: &[u8],
    ) -> Result<Option<(SaltKey, SaltValue)>, Store::Error> {
        match self.store.plain_value_fast(plain_key) {
            Ok(salt_key) => {
                // Verify the plain key actually exists at this location
                match self.value(salt_key)? {
                    Some(salt_val) if salt_val.key() == plain_key => Ok(Some((salt_key, salt_val))),
                    _ => Ok(None), // Key mismatch or empty slot - treated as not found
                }
            }
            Err(_) => Ok(None), // Key not found in direct lookup table
        }
    }

    /// Finds the next entry suitable for moving into the given slot during deletion.
    ///
    /// This method implements the slot compaction algorithm used during SHI deletion.
    /// It searches for an entry that can be moved to fill the gap left by a deleted entry,
    /// ensuring the hash table maintains its strongly history-independent property.
    fn shi_next(
        &mut self,
        bucket_id: BucketId,
        del_slot: SlotId,
        nonce: u32,
        capacity: u64,
    ) -> Result<Option<(u64, SaltValue)>, Store::Error> {
        for i in 1..capacity {
            let next_slot = probe(del_slot, i, capacity);
            let salt_key = (bucket_id, next_slot).into();
            match self.value(salt_key)? {
                Some(salt_val) => {
                    let ideal_slot = hasher::hash_with_nonce(salt_val.key(), nonce);
                    if rank(ideal_slot, next_slot, capacity) > rank(ideal_slot, del_slot, capacity)
                    {
                        return Ok(Some((next_slot, salt_val)));
                    }
                }
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Updates a bucket entry and records the change for state tracking.
    ///
    /// This method handles both the in-memory cache update and the delta tracking
    /// needed for generating [`StateUpdates`]. Changes are only recorded when the
    /// old and new values differ to avoid empty deltas.
    pub fn update_value(
        &mut self,
        out_updates: &mut StateUpdates,
        key: SaltKey,
        old_value: Option<SaltValue>,
        new_value: Option<SaltValue>,
    ) {
        if old_value != new_value {
            // Update usage_count_delta: +1 for insert, -1 for delete, 0 for update
            let delta = new_value.is_some() as i64 - old_value.is_some() as i64;
            if delta != 0 {
                *self.usage_count_delta.entry(key.bucket_id()).or_insert(0) += delta;
            }

            out_updates.add(key, old_value, new_value.clone());
            self.cache.insert(key, new_value);
        }
    }
}

/// A read-only, lightweight wrapper for retrieving plain values by plain keys.
///
/// `PlainStateProvider` is a simplified version of [`EphemeralSaltState`] designed for
/// direct value lookups. It is read-only with zero allocation overhead, no caching, and
/// requires complete state storage (not compatible with partial backends like witnesses).
#[derive(Debug)]
pub struct PlainStateProvider<'a, S> {
    /// The state storage to read data from.
    pub store: &'a S,
}

impl<'a, S: StateReader> PlainStateProvider<'a, S> {
    /// Creates a new [`PlainStateProvider`] wrapping the given state reader.
    ///
    /// This is a zero-cost operation with no allocations.
    pub const fn new(store: &'a S) -> Self {
        Self { store }
    }

    /// Retrieves a plain value by plain key.
    ///
    /// # Arguments
    /// * `plain_key` - The plain key to look up
    /// * `hint` - Optional bucket_id hint for performance optimization. If provided, only
    ///   that bucket will be searched. Otherwise, the bucket_id will be computed from the key.
    ///
    /// # Returns
    /// * `Ok(Some(value))` - The plain value if the key exists
    /// * `Ok(None)` - If the key does not exist
    /// * `Err(error)` - If there was an error accessing the underlying storage
    pub fn plain_value(
        &self,
        plain_key: &[u8],
        hint: Option<BucketId>,
    ) -> Result<Option<Vec<u8>>, S::Error> {
        Ok(self
            .plain_value_and_slot(plain_key, hint)?
            .map(|(_, salt_val)| salt_val.value().to_vec()))
    }

    /// Retrieves a plain value together with the slot it occupies.
    ///
    /// Same lookup as [`Self::plain_value`], but exposes the underlying
    /// [`SlotId`] and full [`SaltValue`] for callers that need them
    /// (e.g. to read the original encoded record or perform follow-up
    /// slot-addressed operations) without paying for the `Vec<u8>` copy.
    ///
    /// # Arguments
    /// * `plain_key` - The plain key to look up
    /// * `hint` - Optional bucket_id hint; if provided only that bucket is searched
    ///
    /// # Returns
    /// * `Ok(Some((slot_id, salt_value)))` - Slot and encoded value when the key exists
    /// * `Ok(None)` - If the key does not exist
    /// * `Err(error)` - On underlying storage errors
    pub fn plain_value_and_slot(
        &self,
        plain_key: &[u8],
        hint: Option<BucketId>,
    ) -> Result<Option<(SlotId, SaltValue)>, S::Error> {
        // Use the hint if provided, otherwise compute the bucket_id
        let bucket_id = hint.unwrap_or_else(|| hasher::bucket_id(plain_key));
        let meta = self.store.metadata(bucket_id)?;

        shi_search(bucket_id, meta.nonce, meta.capacity, plain_key, |key| {
            self.store.value(key)
        })
    }
}

/// Core SHI linear probing search algorithm.
///
/// This function implements the canonical SHI hash table lookup that searches for a key
/// within a single bucket using linear probing. It terminates early when encountering:
/// - An empty slot (key doesn't exist)
/// - A key with lower lexicographic order (key cannot exist due to SHI ordering)
/// - An exact match (key found)
///
/// # Arguments
/// * `bucket_id` - The bucket to search in
/// * `nonce` - The nonce used for hashing
/// * `capacity` - The capacity of the bucket
/// * `plain_key` - The plain key to search for
/// * `get_value` - Closure that retrieves a value given a SaltKey
///
/// # Returns
/// Returns `Ok(Some((slot_id, salt_value)))` if the key is found, `Ok(None)` if not found,
/// or an error if the underlying storage operation fails.
fn shi_search<E>(
    bucket_id: BucketId,
    nonce: u32,
    capacity: u64,
    plain_key: &[u8],
    mut get_value: impl FnMut(SaltKey) -> Result<Option<SaltValue>, E>,
) -> Result<Option<(SlotId, SaltValue)>, E> {
    let hashed_key = hasher::hash_with_nonce(plain_key, nonce);
    for step in 0..capacity {
        let slot = probe(hashed_key, step, capacity);
        if let Some(salt_val) = get_value((bucket_id, slot).into())? {
            match salt_val.key().cmp(plain_key) {
                Ordering::Less => return Ok(None),
                Ordering::Equal => return Ok(Some((slot, salt_val))),
                Ordering::Greater => (),
            }
        } else {
            return Ok(None);
        }
    }
    Ok(None)
}

/// Computes the i-th slot in the linear probe sequence for a hashed key.
///
/// This implements linear probing for collision resolution in the SHI hash table,
/// where `i` is used as an offset from the initial hash position.
///
/// # Overflow Safety
/// The function is overflow-safe under practical capacity values.
#[inline(always)]
pub(crate) fn probe(hashed_key: u64, i: u64, capacity: u64) -> SlotId {
    // Use `(hashed_key % capacity) + i` instead of `hashed_key + i` to prevent
    // arithmetic overflow. Since `i < capacity` in all call sites and
    // `hashed_key % capacity < capacity`, their sum is always less than `2 * capacity`,
    // which is well within u64 bounds given the maximum capacity constraints.
    ((hashed_key % capacity) + i) % capacity
}

/// Computes the probe distance for a given slot position.
///
/// This function is the inverse of [`probe`]: given a hashed key and slot ID,
/// it returns the probe distance `i` such that `probe(hashed_key, i, capacity) = slot_id`.
#[inline(always)]
fn rank(hashed_key: u64, slot_id: SlotId, capacity: u64) -> SlotId {
    let first = probe(hashed_key, 0, capacity);
    if slot_id >= first {
        slot_id - first
    } else {
        slot_id + capacity - first
    }
}

/// Returns the bucket resize load factor threshold (as percentage).
#[cfg(not(feature = "test-bucket-resize"))]
#[inline(always)]
fn get_bucket_resize_threshold() -> u64 {
    use crate::constant::BUCKET_RESIZE_LOAD_FACTOR_PCT;
    BUCKET_RESIZE_LOAD_FACTOR_PCT
}

/// Returns the bucket resize load factor threshold (as percentage).
/// When the test feature is enabled, reads from environment variable with default of 1%.
#[cfg(feature = "test-bucket-resize")]
#[inline(always)]
fn get_bucket_resize_threshold() -> u64 {
    const DEFAULT_THRESHOLD: u64 = 1;

    #[cfg(feature = "std")]
    {
        std::env::var("BUCKET_RESIZE_LOAD_FACTOR_PCT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_THRESHOLD)
    }

    #[cfg(not(feature = "std"))]
    {
        DEFAULT_THRESHOLD
    }
}

/// Computes the minimum bucket capacity needed to satisfy the load factor constraint.
///
/// # Arguments
/// * `capacity` - The current bucket capacity
/// * `used` - The number of occupied slots in the bucket
///
/// # Returns
/// The minimum capacity where `used/capacity` is at or below the threshold.
fn compute_resize_capacity(capacity: u64, used: u64) -> u64 {
    let mut new_capacity = capacity;
    while used * 100 > new_capacity * get_bucket_resize_threshold() {
        new_capacity *= BUCKET_RESIZE_MULTIPLIER;
    }
    new_capacity
}

#[cfg(test)]
#[path = "state_tests/mod.rs"]
mod tests;
