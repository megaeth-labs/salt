//! Plain-key SALT state view and Strongly History-Independent (SHI) hash table operations.

use super::{hasher, updates::StateUpdates};
use crate::{
    constant::{BUCKET_RESIZE_MULTIPLIER, MAX_BUCKET_SIZE},
    traits::StateReader,
    types::*,
};
use core::cmp::Ordering;
use hashbrown::{hash_map::Entry, HashMap, HashSet};
use std::{collections::BTreeMap, vec::Vec};

/// Non-persistent SALT state view buffering modifications as [`StateUpdates`] over a [`StateReader`].
#[derive(Clone)]
pub struct EphemeralSaltState<'a, Store> {
    pub store: &'a Store,
    /// Cached writes and (when [`cache_read`](Self::cache_read) is enabled) reads.
    pub cache: HashMap<SaltKey, Option<SaltValue>>,
    /// Net slot occupancy delta per bucket relative to `store`.
    pub usage_count_delta: HashMap<BucketId, i64>,
    /// Buckets rehashed during this session, pending [`canonicalize`](Self::canonicalize).
    pub rehashed_buckets: HashSet<BucketId>,
    pub cache_read: bool,
}

impl<'a, Store> EphemeralSaltState<'a, Store> {
    pub(crate) fn into_accessed_keys(self) -> impl Iterator<Item = SaltKey> {
        self.cache.into_keys()
    }
}

impl<'a, Store> std::fmt::Debug for EphemeralSaltState<'a, Store> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "EphemeralSaltState(cache={}, cache_read={}):",
            self.cache.len(),
            self.cache_read
        )?;
        let mut entries: Vec<_> = self.cache.iter().collect();
        entries.sort_by_key(|(k, _)| k.0);
        for (k, v) in entries {
            let desc = v
                .as_ref()
                .map_or_else(|| "DELETED".into(), |val| describe_value(k, val));
            writeln!(f, "  {} -> {desc}", k.0)?;
        }
        Ok(())
    }
}

impl<'a, Store: StateReader> EphemeralSaltState<'a, Store> {
    pub fn new(store: &'a Store) -> Self {
        Self {
            store,
            cache: HashMap::new(),
            usage_count_delta: HashMap::new(),
            rehashed_buckets: HashSet::new(),
            cache_read: false,
        }
    }

    pub fn cache_read(self) -> Self {
        Self {
            cache_read: true,
            ..self
        }
    }

    pub fn find(&mut self, plain_key: &[u8]) -> Result<Option<(SaltKey, SaltValue)>, Store::Error> {
        if let Ok(Some(kv)) = self.direct_find(plain_key) {
            return Ok(Some(kv));
        }
        let bid = hasher::bucket_id(plain_key);
        let meta = self.metadata(bid, false)?;
        Ok(self
            .shi_find(bid, meta.nonce, meta.capacity, plain_key)?
            .map(|(s, v)| ((bid, s).into(), v)))
    }

    pub fn plain_value(&mut self, plain_key: &[u8]) -> Result<Option<Vec<u8>>, Store::Error> {
        Ok(self.find(plain_key)?.map(|(_, v)| v.value().to_vec()))
    }

    pub fn value(&mut self, key: SaltKey) -> Result<Option<SaltValue>, Store::Error> {
        match self.cache.entry(key) {
            Entry::Occupied(e) => Ok(e.into_mut().clone()),
            Entry::Vacant(e) => {
                let v = self.store.value(key)?;
                if self.cache_read {
                    e.insert(v.clone());
                }
                Ok(v)
            }
        }
    }

    /// Applies plain key-value updates (`None` = delete). Call [`canonicalize`](Self::canonicalize)
    /// afterwards or use [`update_fin`](Self::update_fin) for single batches.
    pub fn update<'b>(
        &mut self,
        kvs: impl IntoIterator<Item = (&'b Vec<u8>, &'b Option<Vec<u8>>)>,
    ) -> Result<StateUpdates, Store::Error> {
        let mut updates = StateUpdates::default();
        for (k, v) in kvs {
            let bid = hasher::bucket_id(k);
            match v {
                Some(val) => self.shi_upsert(bid, k.as_slice(), val.as_slice(), &mut updates)?,
                None => self.shi_delete(bid, k.as_slice(), &mut updates)?,
            }
        }
        Ok(updates)
    }

    /// Combines [`update`](Self::update) and [`canonicalize`](Self::canonicalize).
    pub fn update_fin<'b>(
        &mut self,
        kvs: impl IntoIterator<Item = (&'b Vec<u8>, &'b Option<Vec<u8>>)>,
    ) -> Result<StateUpdates, Store::Error> {
        let mut updates = self.update(kvs)?;
        updates.merge(self.canonicalize()?);
        Ok(updates)
    }

    /// Replays rehashed buckets from their base metadata to eliminate premature expansions.
    pub fn canonicalize(&mut self) -> Result<StateUpdates, Store::Error> {
        let mut updates = StateUpdates::default();
        for bid in core::mem::take(&mut self.rehashed_buckets) {
            let old_meta = self.metadata(bid, false)?;
            let mut kvs = Vec::new();
            for slot in 0..old_meta.capacity {
                let sk = SaltKey::from((bid, slot));
                if let Some(v) = self.value(sk)? {
                    kvs.push(v.clone());
                    self.cache.insert(sk, None);
                    updates.add(sk, Some(v), None);
                }
            }
            let mk = bucket_metadata_key(bid);
            self.cache.remove(&mk);
            let new_meta = self.metadata(bid, false)?;
            updates.add(mk, Some(old_meta.into()), Some(new_meta.into()));
            *self.usage_count_delta.entry(bid).or_insert(0) -= kvs.len() as i64;
            for v in &kvs {
                self.shi_upsert(bid, v.key(), v.value(), &mut updates)?;
            }
        }
        self.rehashed_buckets.clear();
        Ok(updates)
    }

    /// Manually rehashes `bucket_id` with `new_nonce`, preserving capacity and entries.
    pub fn set_nonce(
        &mut self,
        bucket_id: BucketId,
        new_nonce: u32,
    ) -> Result<StateUpdates, Store::Error> {
        let meta = self.metadata(bucket_id, false)?;
        let mut updates = StateUpdates::default();
        self.shi_rehash(bucket_id, new_nonce, meta.capacity, &mut updates)?;
        Ok(updates)
    }

    fn usage_count(&self, bucket_id: BucketId) -> Result<u64, Store::Error> {
        let count = self.store.bucket_used_slots(bucket_id)? as i64
            + self.usage_count_delta.get(&bucket_id).unwrap_or(&0);
        Ok(count
            .try_into()
            .expect("Bucket usage count became negative"))
    }

    fn metadata(
        &mut self,
        bucket_id: BucketId,
        need_used: bool,
    ) -> Result<BucketMeta, Store::Error> {
        let mk = bucket_metadata_key(bucket_id);
        let mut meta = match self.cache.get(&mk) {
            Some(Some(v)) => v.try_into().expect("Failed to decode bucket metadata"),
            Some(None) => BucketMeta::default(),
            None => {
                let m = self.store.metadata(bucket_id)?;
                if self.cache_read {
                    self.cache.insert(mk, (!m.is_default()).then(|| m.into()));
                }
                m
            }
        };
        meta.used = need_used.then(|| self.usage_count(bucket_id)).transpose()?;
        Ok(meta)
    }

    pub(crate) fn shi_upsert(
        &mut self,
        bucket_id: BucketId,
        plain_key: &[u8],
        plain_val: &[u8],
        out: &mut StateUpdates,
    ) -> Result<(), Store::Error> {
        let mut new_val = SaltValue::new(plain_key, plain_val);
        if let Ok(Some((sk, old_val))) = self.direct_find(plain_key) {
            self.update_value(out, sk, Some(old_val), Some(new_val));
            return Ok(());
        }
        let meta = self.metadata(bucket_id, false)?;
        let hashed = hasher::hash_with_nonce(plain_key, meta.nonce);
        for step in 0..meta.capacity {
            let sk = (bucket_id, probe(hashed, step, meta.capacity)).into();
            if let Some(old_val) = self.value(sk)? {
                match old_val.key().cmp(new_val.key()) {
                    Ordering::Equal => {
                        self.update_value(out, sk, Some(old_val), Some(new_val));
                        return Ok(());
                    }
                    Ordering::Less => {
                        self.update_value(out, sk, Some(old_val.clone()), Some(new_val));
                        new_val = old_val;
                    }
                    Ordering::Greater => (),
                }
            } else {
                self.update_value(out, sk, None, Some(new_val));
                if let Ok(used) = self.usage_count(bucket_id) {
                    if used > meta.capacity * get_bucket_resize_threshold() / 100 {
                        let cap = compute_resize_capacity(meta.capacity, used);
                        self.shi_rehash(bucket_id, meta.nonce, cap, out)?;
                    }
                }
                return Ok(());
            }
        }
        let cap = compute_resize_capacity(meta.capacity, meta.capacity);
        self.shi_rehash(bucket_id, meta.nonce, cap, out)?;
        self.shi_upsert(bucket_id, new_val.key(), new_val.value(), out)
    }

    fn shi_delete(
        &mut self,
        bucket_id: BucketId,
        key: &[u8],
        out: &mut StateUpdates,
    ) -> Result<(), Store::Error> {
        let meta = self.metadata(bucket_id, false)?;
        if let Some((mut del_slot, mut del_val)) =
            self.shi_find(bucket_id, meta.nonce, meta.capacity, key)?
        {
            loop {
                let sk = (bucket_id, del_slot).into();
                match self.shi_next(bucket_id, del_slot, meta.nonce, meta.capacity)? {
                    Some((slot, next_val)) => {
                        self.update_value(out, sk, Some(del_val), Some(next_val.clone()));
                        (del_slot, del_val) = (slot, next_val);
                    }
                    None => {
                        self.update_value(out, sk, Some(del_val), None);
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Rehashes all entries in `bucket_id` with `new_nonce` and `new_capacity`.
    pub fn shi_rehash(
        &mut self,
        bucket_id: BucketId,
        new_nonce: u32,
        new_capacity: u64,
        out: &mut StateUpdates,
    ) -> Result<(), Store::Error> {
        assert!(
            BucketMeta::is_valid_capacity(new_capacity),
            "Invalid bucket capacity {new_capacity}: must be in 1..={MAX_BUCKET_SIZE}"
        );
        let old_meta = self.metadata(bucket_id, true)?;
        let mut old_bucket = BTreeMap::new();
        for slot in 0..old_meta.capacity {
            let sk = SaltKey::from((bucket_id, slot));
            if let Some(v) = self.value(sk)? {
                old_bucket.insert(sk, v);
            }
        }
        if new_capacity < old_bucket.len() as u64 {
            return Ok(());
        }
        let mut items: Vec<_> = old_bucket.values().collect();
        items.sort_unstable_by(|a, b| b.key().cmp(a.key()));
        let mut new_bucket = BTreeMap::new();
        for v in items {
            let hashed = hasher::hash_with_nonce(v.key(), new_nonce);
            let sk = (0..new_capacity)
                .map(|s| SaltKey::from((bucket_id, probe(hashed, s, new_capacity))))
                .find(|k| !new_bucket.contains_key(k))
                .unwrap();
            new_bucket.insert(sk, v.clone());
        }
        let old_cap = old_meta.capacity;
        for slot in 0..old_cap.max(new_capacity) {
            let sk = SaltKey::from((bucket_id, slot));
            let old_v = (slot < old_cap).then(|| old_bucket.get(&sk)).flatten();
            let new_v = (slot < new_capacity).then(|| new_bucket.get(&sk)).flatten();
            if old_v != new_v || slot >= old_cap {
                self.cache.insert(sk, new_v.cloned());
            }
            if old_v != new_v && (old_v.is_some() || new_v.is_some()) {
                out.add(sk, old_v.cloned(), new_v.cloned());
            }
        }
        let new_meta = BucketMeta {
            nonce: new_nonce,
            capacity: new_capacity,
            ..old_meta
        };
        self.update_value(
            out,
            bucket_metadata_key(bucket_id),
            Some(old_meta.into()),
            Some(new_meta.into()),
        );
        self.rehashed_buckets.insert(bucket_id);
        Ok(())
    }

    pub(crate) fn shi_find(
        &mut self,
        bucket_id: BucketId,
        nonce: u32,
        capacity: u64,
        plain_key: &[u8],
    ) -> Result<Option<(SlotId, SaltValue)>, Store::Error> {
        shi_search(bucket_id, nonce, capacity, plain_key, |k| self.value(k))
    }

    pub(crate) fn direct_find(
        &mut self,
        plain_key: &[u8],
    ) -> Result<Option<(SaltKey, SaltValue)>, Store::Error> {
        let Ok(sk) = self.store.plain_value_fast(plain_key) else {
            return Ok(None);
        };
        Ok(self
            .value(sk)?
            .filter(|v| v.key() == plain_key)
            .map(|v| (sk, v)))
    }

    fn shi_next(
        &mut self,
        bucket_id: BucketId,
        del_slot: SlotId,
        nonce: u32,
        capacity: u64,
    ) -> Result<Option<(u64, SaltValue)>, Store::Error> {
        for i in 1..capacity {
            let next_slot = probe(del_slot, i, capacity);
            let Some(v) = self.value((bucket_id, next_slot).into())? else {
                return Ok(None);
            };
            let ideal = hasher::hash_with_nonce(v.key(), nonce);
            if rank(ideal, next_slot, capacity) > rank(ideal, del_slot, capacity) {
                return Ok(Some((next_slot, v)));
            }
        }
        Ok(None)
    }

    pub fn update_value(
        &mut self,
        out: &mut StateUpdates,
        key: SaltKey,
        old_value: Option<SaltValue>,
        new_value: Option<SaltValue>,
    ) {
        if old_value != new_value {
            let delta = new_value.is_some() as i64 - old_value.is_some() as i64;
            if delta != 0 {
                *self.usage_count_delta.entry(key.bucket_id()).or_insert(0) += delta;
            }
            out.add(key, old_value, new_value.clone());
            self.cache.insert(key, new_value);
        }
    }
}

/// Zero-allocation, read-only plain-key reader over a complete [`StateReader`].
#[derive(Debug)]
pub struct PlainStateProvider<'a, S> {
    pub store: &'a S,
}

impl<'a, S: StateReader> PlainStateProvider<'a, S> {
    pub const fn new(store: &'a S) -> Self {
        Self { store }
    }

    pub fn plain_value(
        &self,
        plain_key: &[u8],
        hint: Option<BucketId>,
    ) -> Result<Option<Vec<u8>>, S::Error> {
        Ok(self
            .plain_value_and_slot(plain_key, hint)?
            .map(|(_, v)| v.value().to_vec()))
    }

    pub fn plain_value_and_slot(
        &self,
        plain_key: &[u8],
        hint: Option<BucketId>,
    ) -> Result<Option<(SlotId, SaltValue)>, S::Error> {
        let bid = hint.unwrap_or_else(|| hasher::bucket_id(plain_key));
        let meta = self.store.metadata(bid)?;
        shi_search(bid, meta.nonce, meta.capacity, plain_key, |k| {
            self.store.value(k)
        })
    }
}

fn shi_search<E>(
    bucket_id: BucketId,
    nonce: u32,
    capacity: u64,
    plain_key: &[u8],
    mut get: impl FnMut(SaltKey) -> Result<Option<SaltValue>, E>,
) -> Result<Option<(SlotId, SaltValue)>, E> {
    let hashed = hasher::hash_with_nonce(plain_key, nonce);
    for step in 0..capacity {
        let slot = probe(hashed, step, capacity);
        let Some(v) = get((bucket_id, slot).into())? else {
            return Ok(None);
        };
        match v.key().cmp(plain_key) {
            Ordering::Less => return Ok(None),
            Ordering::Equal => return Ok(Some((slot, v))),
            Ordering::Greater => (),
        }
    }
    Ok(None)
}

#[inline(always)]
pub(crate) fn probe(hashed_key: u64, i: u64, capacity: u64) -> SlotId {
    ((hashed_key % capacity) + i) % capacity
}

#[inline(always)]
fn rank(hashed_key: u64, slot_id: SlotId, capacity: u64) -> SlotId {
    let first = probe(hashed_key, 0, capacity);
    if slot_id >= first {
        slot_id - first
    } else {
        slot_id + capacity - first
    }
}

#[inline(always)]
fn get_bucket_resize_threshold() -> u64 {
    #[cfg(not(feature = "test-bucket-resize"))]
    {
        crate::constant::BUCKET_RESIZE_LOAD_FACTOR_PCT
    }
    #[cfg(all(feature = "test-bucket-resize", feature = "std"))]
    {
        std::env::var("BUCKET_RESIZE_LOAD_FACTOR_PCT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1)
    }
    #[cfg(all(feature = "test-bucket-resize", not(feature = "std")))]
    {
        1
    }
}

fn compute_resize_capacity(mut cap: u64, used: u64) -> u64 {
    while used * 100 > cap * get_bucket_resize_threshold() {
        cap *= BUCKET_RESIZE_MULTIPLIER;
    }
    cap
}

#[cfg(test)]
#[path = "state_tests/mod.rs"]
mod tests;
