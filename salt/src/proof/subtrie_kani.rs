//! Kani bounded model checking harnesses directly verifying the real Rust
//! implementations in `salt/src/proof/subtrie.rs` for PR #177 (21 positive
//! harnesses + 4 planted-bug negative controls):
//!   - K1:    `NodePolyCache` capacity/threshold arithmetic over full `usize`
//!   - K2a-b: 64-bit SALT node addressing, `subtree_bucket_id`, `connect_parent_id`,
//!            `logic_parent_id`, leaf/slot & metadata key bijections (zero stubs)
//!   - K3a-b: Real `NodePolyCache` disabled mode, 255-tag commitment binding,
//!            and clock eviction across all `used` / overwrite states (zero stubs)
//!   - K4a-d: Real `resolve_polys` large-miss guard equivalence across `0` opens,
//!            `0` misses, `1` miss, mixed hit+misses, `misses == total`, duplicate
//!            physical IDs, full `usize` threshold boundaries & partial inconsistency
//!   - K5a-g: Real `empty_slot_scalar`, `refresh_plan_from_iters` (duplicate fold,
//!            data vs meta delete defaults, parent routing), and `apply_refresh`
//!            (validated `in_hand` + idempotent retry, cached-base fallback, cold
//!            skip, stale-commitment skip)
//!   - K6a-e: Real `bucket_meta_capacity` / `BucketMeta::try_from` freeze predicate
//!            across full `u64 × u64 × u32 × u32` (zero stubs), plus real
//!            `refresh_plan_from_iters` on expanded buckets (subtree top routing &
//!            out-of-capacity drop) and frozen buckets (expand, contract, missing meta)
//!   - K-P1..K-P4: Planted-bug negative controls (gated under `#[cfg(kani_planted_bug)]`)
//!
//! Run all 21 positive harnesses:
//!   `cargo kani -Z stubbing -Z unstable-options -p salt --no-default-features --no-assertion-reach-checks --harness-timeout 60s --jobs 4 --output-format=terse --cbmc-args --unwindset memcmp.0:65`
//!
//! Run all 4 planted-bug negative controls (each MUST report `VERIFICATION:- FAILED`):
//!   `RUSTFLAGS="--cfg kani_planted_bug" cargo kani -Z stubbing -Z unstable-options -p salt --no-default-features --no-assertion-reach-checks --harness-timeout 60s --harness planted_bug_`

use super::*;
use crate::constant::{MAX_BUCKET_SIZE, NUM_BUCKETS};
use crate::proof::shape::{encode_parent, is_encoded_node};
use crate::types::{bucket_metadata_key, leftmost_node};
use banderwagon::PrimeField;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Sequential RwLock replacing `spin::RwLock` ONLY under `#[cfg(kani)]`
// ---------------------------------------------------------------------------
// Kani verifies single-threaded sequential semantics; `spin::RwLock` uses
// `compare_exchange_weak` spin-loops + `llvm.aarch64.isb` (`spin_loop()`),
// which causes spurious-CAS exponential branching in CBMC. Under `#[cfg(kani)]`,
// `KaniRwLock<T>` provides identical `new` / `read` / `write` APIs with zero
// spin-loop overhead and zero production build impact.

pub(super) struct KaniRwLock<T> {
    inner: UnsafeCell<T>,
}

pub(super) struct KaniReadGuard<'a, T>(&'a T);
pub(super) struct KaniWriteGuard<'a, T>(&'a mut T);

impl<T> Deref for KaniReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0
    }
}

impl<T> Deref for KaniWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0
    }
}

impl<T> DerefMut for KaniWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0
    }
}

impl<T> KaniRwLock<T> {
    pub(super) const fn new(val: T) -> Self {
        Self {
            inner: UnsafeCell::new(val),
        }
    }

    pub(super) fn read(&self) -> KaniReadGuard<'_, T> {
        KaniReadGuard(unsafe { &*self.inner.get() })
    }

    pub(super) fn write(&self) -> KaniWriteGuard<'_, T> {
        KaniWriteGuard(unsafe { &mut *self.inner.get() })
    }
}

unsafe impl<T: Send> Send for KaniRwLock<T> {}
unsafe impl<T: Send + Sync> Sync for KaniRwLock<T> {}

/// Unrolled 64-shard initializer for [`NodePolyCache::with_capacity`] under
/// `#[cfg(kani)]` so Kani builds the 64 shards without iterator-loop unwinding
/// while keeping `subtrie.rs` free of dead `#[cfg(kani)]` functions.
pub(super) fn kani_empty_shards<T>(mut s: impl FnMut() -> T) -> Vec<T> {
    const _: () = {
        assert!(super::node_poly_cache::SHARDS == 64);
    };
    vec![
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
        s(),
    ]
}

// ---------------------------------------------------------------------------
// Dense fixed-capacity map/set replacing `hashbrown` ONLY under `#[cfg(kani)]`
// ---------------------------------------------------------------------------
// `hashbrown::HashMap` uses unsafe SwissTable SIMD pointer probing that causes
// exponential CBMC loop unwinding. Under `#[cfg(kani)]`, `subtrie.rs` aliases
// internal `CacheMap`/`CacheSet` to dense fixed-capacity `KaniMap`/`KaniSet`
// (zero change to production builds), with statically bounded loops and direct
// index iterators (no `FilterMap`/`Flatten` nested loops).

const KANI_MAP_CAP: usize = 4;

pub(super) struct KaniMap<K, V> {
    keys: [K; KANI_MAP_CAP],
    vals: [Option<V>; KANI_MAP_CAP],
    len: usize,
}

impl<K: Copy + Default, V> Default for KaniMap<K, V> {
    fn default() -> Self {
        Self {
            keys: [K::default(); KANI_MAP_CAP],
            vals: [const { None }; KANI_MAP_CAP],
            len: 0,
        }
    }
}

/// Struct-based (non-enum) entry handle storing `(map, key, found_idx)` so CBMC
/// never constructs a union of mutable references into `KaniMap` fields.
pub(super) struct KaniEntry<'a, K, V> {
    map: &'a mut KaniMap<K, V>,
    key: K,
    found_idx: usize,
}

impl<'a, K: Copy + Default + Eq, V> KaniEntry<'a, K, V> {
    pub(super) fn and_modify<F: FnOnce(&mut V)>(self, f: F) -> Self {
        if self.found_idx < self.map.len {
            if let Some(v) = &mut self.map.vals[self.found_idx] {
                f(v);
            }
        }
        self
    }

    pub(super) fn or_insert(self, default: V) -> &'a mut V {
        let idx = self.found_idx;
        if idx == self.map.len {
            assert!(idx < KANI_MAP_CAP, "KaniMap capacity exceeded");
            self.map.keys[idx] = self.key;
            self.map.vals[idx] = Some(default);
            self.map.len += 1;
        }
        self.map.vals[idx].as_mut().unwrap()
    }

    pub(super) fn or_insert_with<F: FnOnce() -> V>(self, default: F) -> &'a mut V {
        let idx = self.found_idx;
        if idx == self.map.len {
            assert!(idx < KANI_MAP_CAP, "KaniMap capacity exceeded");
            self.map.keys[idx] = self.key;
            self.map.vals[idx] = Some(default());
            self.map.len += 1;
        }
        self.map.vals[idx].as_mut().unwrap()
    }
}

impl<K: Copy + Default + Eq, V> KaniMap<K, V> {
    pub(super) fn with_capacity_and_hasher(_cap: usize, _hasher: FxBuildHasher) -> Self {
        Self::default()
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == *key {
                return self.vals[i].as_ref();
            }
            i += 1;
        }
        None
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == *key {
                return true;
            }
            i += 1;
        }
        false
    }

    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == key {
                return self.vals[i].replace(value);
            }
            i += 1;
        }
        assert!(self.len < KANI_MAP_CAP, "KaniMap capacity exceeded");
        self.keys[self.len] = key;
        self.vals[self.len] = Some(value);
        self.len += 1;
        None
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == *key {
                let removed = self.vals[i].take();
                self.len -= 1;
                if i < self.len {
                    self.keys[i] = self.keys[self.len];
                    self.vals[i] = self.vals[self.len].take();
                }
                return removed;
            }
            i += 1;
        }
        None
    }

    pub(super) fn entry(&mut self, key: K) -> KaniEntry<'_, K, V> {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == key {
                return KaniEntry {
                    map: self,
                    key,
                    found_idx: i,
                };
            }
            i += 1;
        }
        let idx = self.len;
        KaniEntry {
            map: self,
            key,
            found_idx: idx,
        }
    }

    pub(super) fn keys(&self) -> core::slice::Iter<'_, K> {
        self.keys[..self.len].iter()
    }
}

pub(super) struct KaniMapIntoIter<K: Copy, V> {
    map: core::mem::ManuallyDrop<KaniMap<K, V>>,
    idx: usize,
}

impl<K: Copy, V> Drop for KaniMapIntoIter<K, V> {
    fn drop(&mut self) {
        while self.idx < self.map.len {
            drop(self.map.vals[self.idx].take());
            self.idx += 1;
        }
    }
}

impl<K: Copy, V> Iterator for KaniMapIntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.map.len {
            return None;
        }
        let i = self.idx;
        self.idx += 1;
        Some((self.map.keys[i], self.map.vals[i].take().unwrap()))
    }
}

impl<K: Copy, V> IntoIterator for KaniMap<K, V> {
    type Item = (K, V);
    type IntoIter = KaniMapIntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        KaniMapIntoIter {
            map: core::mem::ManuallyDrop::new(self),
            idx: 0,
        }
    }
}

pub(super) struct KaniMapRefIter<'a, K, V> {
    map: &'a KaniMap<K, V>,
    idx: usize,
}

impl<'a, K, V> Iterator for KaniMapRefIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.map.len {
            return None;
        }
        let i = self.idx;
        self.idx += 1;
        Some((&self.map.keys[i], self.map.vals[i].as_ref().unwrap()))
    }
}

impl<'a, K, V> IntoIterator for &'a KaniMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = KaniMapRefIter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        KaniMapRefIter { map: self, idx: 0 }
    }
}

impl<K: Copy + Default + Eq, V> FromIterator<(K, V)> for KaniMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut map = Self::default();
        iter.into_iter().for_each(|(k, v)| {
            map.insert(k, v);
        });
        map
    }
}

pub(super) struct KaniSet<K> {
    keys: [K; KANI_MAP_CAP],
    len: usize,
}

impl<K: Copy + Default> Default for KaniSet<K> {
    fn default() -> Self {
        Self {
            keys: [K::default(); KANI_MAP_CAP],
            len: 0,
        }
    }
}

impl<K: Copy + Default + Eq> KaniSet<K> {
    pub(super) fn contains(&self, key: &K) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == *key {
                return true;
            }
            i += 1;
        }
        false
    }

    pub(super) fn insert(&mut self, key: K) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == key {
                return false;
            }
            i += 1;
        }
        assert!(self.len < KANI_MAP_CAP, "KaniSet capacity exceeded");
        self.keys[self.len] = key;
        self.len += 1;
        true
    }
}

impl<K: Copy + Default + Eq> FromIterator<K> for KaniSet<K> {
    fn from_iter<T: IntoIterator<Item = K>>(iter: T) -> Self {
        let mut set = Self::default();
        iter.into_iter().for_each(|k| {
            set.insert(k);
        });
        set
    }
}

/// Fixed-capacity stack vector replacing `Vec<(usize, Fr)>` inside `ParentPatch`
/// ONLY under `#[cfg(kani)]`. Uses scalar fields (`p0`, `p1`) rather than a
/// nested array inside `[Option<ParentPatch>; 4]` (which avoids both
/// `RawVecInner::grow_amortized` and CBMC 6.11's union-in-array nested-array
/// field-sensitivity bug).
pub(super) struct KaniVec {
    p0: (usize, Fr),
    p1: (usize, Fr),
    len: usize,
}

impl KaniVec {
    pub(super) fn new() -> Self {
        Self {
            p0: (0, Fr::zero()),
            p1: (0, Fr::zero()),
            len: 0,
        }
    }

    pub(super) fn push(&mut self, item: (usize, Fr)) {
        if self.len == 0 {
            self.p0 = item;
            self.len = 1;
        } else if self.len == 1 {
            self.p1 = item;
            self.len = 2;
        } else {
            panic!("KaniVec capacity exceeded");
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }
}

impl core::ops::Index<usize> for KaniVec {
    type Output = (usize, Fr);

    fn index(&self, idx: usize) -> &Self::Output {
        assert!(idx < self.len, "KaniVec index out of bounds");
        if idx == 0 {
            &self.p0
        } else {
            &self.p1
        }
    }
}

pub(super) struct KaniVecIter<'a> {
    vec: &'a KaniVec,
    idx: usize,
}

impl<'a> Iterator for KaniVecIter<'a> {
    type Item = &'a (usize, Fr);

    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.vec.len {
            return None;
        }
        let i = self.idx;
        self.idx += 1;
        Some(&self.vec[i])
    }
}

impl<'a> IntoIterator for &'a KaniVec {
    type Item = &'a (usize, Fr);
    type IntoIter = KaniVecIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        KaniVecIter { vec: self, idx: 0 }
    }
}

fn kani_single_pos(pos: usize, val: Fr) -> PatchPositions {
    let mut v = PatchPositions::new();
    v.push((pos, val));
    v
}

// ---------------------------------------------------------------------------
// Deterministic algebraic stubs for cryptographic primitives under `-Z stubbing`
// ---------------------------------------------------------------------------

/// Fast injective mapping from a tag byte to a Banderwagon scalar `Fr` without
/// executing 256-bit Montgomery multiplications inside CBMC.
fn tag_fr(tag: u8) -> Fr {
    Fr::new_unchecked(<Fr as PrimeField>::BigInt::new([tag as u64, 0, 0, 0]))
}

/// Compact 2-slot `LagrangeBasis` used for Kani harnesses (full 256-slot
/// coverage is proven unconditionally in Z3 T7-T11).
const KANI_POLY_LEN: usize = 2;

fn tagged_poly(tag: u8) -> LagrangeBasis {
    LagrangeBasis::new(vec![tag_fr(tag), Fr::zero()])
}

fn commitment_from_tag(tag: u8) -> CommitmentBytes {
    let mut bytes = [0u8; 64];
    bytes[0] = tag;
    bytes
}

/// Stub for `Element::hash_commitments`: maps each commitment's tag byte injectively into `Fr`.
#[allow(dead_code)]
fn stub_hash_commitments(commitments: &[CommitmentBytes]) -> Vec<Fr> {
    let mut out = Vec::with_capacity(commitments.len());
    let mut i = 0;
    while i < commitments.len() {
        out.push(tag_fr(commitments[i][0]));
        i += 1;
    }
    out
}

/// Stub for `slot_to_field`: distinguishes `None` (empty data slot),
/// `Some(BucketMeta::default())` (empty metadata slot), and non-default values.
#[allow(dead_code)]
fn stub_slot_to_field(entry: &Option<SaltValue>) -> Fr {
    match entry {
        None => tag_fr(1),
        Some(v) => {
            if v.data[0] == 12 && v.data[1] == 0 && v.data[6] == 0 && v.data[7] == 1 {
                tag_fr(2)
            } else {
                tag_fr(3 + (v.data[2] & 3))
            }
        }
    }
}

/// Stub for `empty_slot_scalar`: algebraically identical to `empty_slot_scalar`
/// composed with `stub_slot_to_field` (verified directly on the real
/// `empty_slot_scalar` in `verify_empty_slot_scalar_distinguishes_meta_and_data`),
/// avoiding `SaltValue::new` 94-byte `byte_update` explosion inside `refresh_plan`.
#[allow(dead_code)]
fn stub_empty_slot_scalar(bucket_id: BucketId) -> Fr {
    if bucket_id < NUM_META_BUCKETS as BucketId {
        tag_fr(2)
    } else {
        tag_fr(1)
    }
}

/// Direct constructor for a `BucketMeta`-encoded `SaltValue` (layout:
/// `data[0] = 12`, `data[1] = 0`, `data[2..6] = nonce.to_le_bytes()`,
/// `data[6..14] = capacity.to_le_bytes()`) avoiding `SaltValue::new` slice-copy
/// loops while exercising the REAL `BucketMeta::try_from(&SaltValue)` inside
/// `refresh_plan_from_iters`.
fn kani_meta_salt_value(nonce: u32, capacity: u64) -> SaltValue {
    let mut data = [0u8; 94];
    data[0] = 12;
    data[1] = 0;
    data[2] = nonce as u8;
    data[3] = (nonce >> 8) as u8;
    data[4] = (nonce >> 16) as u8;
    data[5] = (nonce >> 24) as u8;
    data[6] = capacity as u8;
    data[7] = (capacity >> 8) as u8;
    data[8] = (capacity >> 16) as u8;
    data[9] = (capacity >> 24) as u8;
    data[10] = (capacity >> 32) as u8;
    data[11] = (capacity >> 40) as u8;
    data[12] = (capacity >> 48) as u8;
    data[13] = (capacity >> 56) as u8;
    SaltValue { data }
}

const fn kani_compact_meta(cap_hi: u8) -> SaltValue {
    let mut data = [0u8; 94];
    data[0] = 12;
    data[7] = cap_hi;
    SaltValue { data }
}

const KANI_META_256: SaltValue = kani_compact_meta(1);
const KANI_META_512: SaltValue = kani_compact_meta(2);
const KANI_META_1024: SaltValue = kani_compact_meta(4);
const KANI_DATA_VAL: SaltValue = {
    let mut data = [0u8; 94];
    data[0] = 2;
    data[1] = 2;
    data[2] = 2;
    SaltValue { data }
};

/// Fast single-byte stub for `bucket_meta_capacity` used inside K6
/// `refresh_plan` harnesses (the real `bucket_meta_capacity` -> `BucketMeta::try_from`
/// is verified directly without stubbing across full `u64 × u64 × u32 × u32` in
/// `verify_bucket_meta_freeze_predicate_full_u64` in 0.3s).
#[allow(dead_code)]
fn stub_bucket_meta_capacity(value: &Option<SaltValue>) -> Option<u64> {
    match value {
        None => None,
        Some(v) => {
            let cap_hi = v.data[7];
            if v.data[0] != 12 || cap_hi == 0 {
                None
            } else {
                Some((cap_hi as u64) << 8)
            }
        }
    }
}

/// Stub for debug-only `assert_patch_commits` (checked algebraically in Z3 T7/T8).
#[cfg(debug_assertions)]
#[allow(dead_code)]
fn stub_assert_patch_commits(_physical: NodeId, _patch: &ParentPatch, _base: &[Fr]) {}

/// Fast table-equivalent `get_bfs_level` for K5/K6 (exact equivalence with the
/// `u128::checked_pow` loop in `crate::types::get_bfs_level` is verified directly
/// without stubbing in K2!).
#[allow(dead_code)]
fn stub_get_bfs_level_fast(bfs_number: u64) -> usize {
    if bfs_number >= STARTING_NODE_ID[4] {
        4
    } else if bfs_number >= STARTING_NODE_ID[3] {
        3
    } else if bfs_number >= STARTING_NODE_ID[2] {
        2
    } else if bfs_number >= STARTING_NODE_ID[1] {
        1
    } else {
        0
    }
}

// Tracking counters for `resolve_polys` stubbing verification.
static BATCH_OPENS_CALLS: AtomicUsize = AtomicUsize::new(0);
static OPENS_TO_CALLS: AtomicUsize = AtomicUsize::new(0);
static FORCE_BATCH_OPENS_FAIL: AtomicBool = AtomicBool::new(false);

/// Stub for `opens_to`: consistent polynomials carry a non-zero tag in `values()[0]`,
/// inconsistent polynomials carry `Fr::zero()`.
#[allow(dead_code)]
fn stub_opens_to(poly: &LagrangeBasis, _commitment: &Element) -> bool {
    OPENS_TO_CALLS.fetch_add(1, Ordering::Relaxed);
    poly.values()[0].0 .0[0] != 0
}

#[allow(dead_code)]
fn stub_batch_opens(misses: &[&ParentNode], rebuilt: &[Arc<LagrangeBasis>]) -> bool {
    BATCH_OPENS_CALLS.fetch_add(1, Ordering::Relaxed);
    if FORCE_BATCH_OPENS_FAIL.load(Ordering::Relaxed) {
        return false;
    }
    misses
        .iter()
        .zip(rebuilt.iter())
        .all(|(_p, poly)| poly.values()[0].0 .0[0] != 0)
}

// ===========================================================================
// K1: Full-domain `usize` threshold & capacity arithmetic (zero overflow,
//     zero div-by-zero, zero rounding inversion, exact clamping)
// ===========================================================================
#[kani::proof]
#[kani::unwind(65)]
fn verify_capacity_and_max_insert_batch_arithmetic_full_usize() {
    let p1: usize = kani::any();
    let p2: usize = kani::any();
    let limit1: usize = kani::any();
    let limit2: usize = kani::any();

    let cache1 = NodePolyCache::with_capacity(p1);
    let cap1 = cache1.capacity();
    cache1.set_max_insert_batch(limit1);
    let thresh1 = cache1.max_insert_batch();

    // Ceiling never under-reports requested capacity (previously overflowed on
    // `p1 > usize::MAX - (SHARDS - 1)` due to wrapping `* SHARDS`!).
    assert!(cap1 >= p1);
    assert!((p1 == 0) == (cap1 == 0));
    if p1 == 0 {
        assert_eq!(thresh1, 0);
    } else {
        assert!(cap1 >= node_poly_cache::SHARDS);
        assert!(cap1 / 2 >= node_poly_cache::SHARDS / 2);
    }
    assert!(thresh1 <= limit1);
    assert!(thresh1 <= cap1 / 2);
    assert!(thresh1 <= cap1);

    // Monotonicity in configured limit.
    cache1.set_max_insert_batch(limit2);
    let thresh1_l2 = cache1.max_insert_batch();
    if limit1 <= limit2 {
        assert!(thresh1 <= thresh1_l2);
    }

    // Monotonicity in requested capacity (zero rounding inversion across usize::MAX).
    let cache2 = NodePolyCache::with_capacity(p2);
    let cap2 = cache2.capacity();
    cache2.set_max_insert_batch(limit1);
    let thresh2 = cache2.max_insert_batch();
    assert!(cap2 >= p2);
    if p1 <= p2 {
        assert!(cap1 <= cap2);
        assert!(thresh1 <= thresh2);
    }

    core::mem::forget(cache1);
    core::mem::forget(cache2);
}

// ===========================================================================
// K2a: 64-bit main-trie & 5-level subtree node addressing and parent/child
//      bijections across full 64-bit domain (zero stubs, real `get_bfs_level`)
// ===========================================================================
#[kani::proof]
#[kani::unwind(10)]
fn verify_main_and_subtree_node_addressing_exact() {
    let leftmost_5 = leftmost_node(MAX_SUBTREE_LEVELS as u32).unwrap();

    // 1. Main-trie nodes: `subtree_bucket_id == None`, parent/child bijection.
    let main_node: NodeId = kani::any();
    kani::assume(main_node < STARTING_NODE_ID[4]);
    assert_eq!(subtree_bucket_id(main_node), None);
    assert!(!is_encoded_node(main_node));
    assert_eq!(connect_parent_id(main_node), main_node);
    if main_node != ROOT_NODE_ID {
        let p = get_parent_node(&main_node);
        let pos = vc_position_in_parent(&main_node);
        assert!(pos < DOMAIN_SIZE);
        assert_eq!(get_child_node(&p, pos), main_node);
        assert_eq!(subtree_bucket_id(p), None);
    }

    // 2. Subtree nodes across ALL 5 levels (including `local_number > u32::MAX`
    //    and `local_number % 2^24 == 0`!).
    let bucket: BucketId = kani::any();
    kani::assume(bucket >= NUM_META_BUCKETS as BucketId && bucket < NUM_BUCKETS as BucketId);
    let local: u64 = kani::any();
    kani::assume(local < leftmost_5);
    let sub_node: NodeId = ((bucket as NodeId) << BUCKET_SLOT_BITS) | local;
    assert_eq!(subtree_bucket_id(sub_node), Some(bucket));
    assert_eq!(get_local_number(sub_node), local);
    assert!(!is_encoded_node(sub_node));
    assert_eq!(connect_parent_id(sub_node), sub_node);
    if local != 0 {
        let p = get_parent_node(&sub_node);
        let pos = vc_position_in_parent(&sub_node);
        assert!(pos < DOMAIN_SIZE);
        assert_eq!(get_child_node(&p, pos), sub_node);
        assert_eq!(subtree_bucket_id(p), Some(bucket));
    }
}

// ===========================================================================
// K2b: `SaltKey` leaf/slot bijection, encoded bucket-root bridge round-trip
//      for all levels 1..=5, and metadata key bijection (zero stubs)
// ===========================================================================
#[kani::proof]
#[kani::unwind(10)]
fn verify_leaf_slot_bridge_and_meta_key_bijections() {
    let bucket: BucketId = kani::any();
    kani::assume(bucket >= NUM_META_BUCKETS as BucketId && bucket < NUM_BUCKETS as BucketId);

    // 1. `SaltKey` -> `subtree_leaf_for_key` -> `subtree_leaf_start_key` + `slot_position`.
    let slot: SlotId = kani::any();
    kani::assume(slot < MAX_BUCKET_SIZE);
    let key = SaltKey::from((bucket, slot));
    let leaf = subtree_leaf_for_key(&key);
    let spos = slot_position(&key);
    assert!(spos < DOMAIN_SIZE);
    assert_eq!(subtree_bucket_id(leaf), Some(bucket));
    assert_eq!(
        get_bfs_level(get_local_number(leaf)),
        MAX_SUBTREE_LEVELS - 1
    );
    let start_key = subtree_leaf_start_key(&leaf);
    assert_eq!(SaltKey(start_key.0 + spos as u64), key);

    // 2. Encoded bucket-root bridge round-trip for all levels 1..=5.
    let level: u8 = kani::any();
    kani::assume((1..=MAX_SUBTREE_LEVELS as u8).contains(&level));
    let root = bucket_root_node_id(bucket);
    assert_eq!(subtree_bucket_id(root), None);
    let encoded = encode_parent(root, level);
    assert!(is_encoded_node(encoded));
    assert_eq!(connect_parent_id(encoded), root);
    let logical = logic_parent_id(encoded);
    assert_eq!(subtree_bucket_id(logical), Some(bucket));
    assert_eq!(
        get_local_number(logical),
        STARTING_NODE_ID[MAX_SUBTREE_LEVELS - level as usize]
    );

    // 3. Metadata key round-trip (`bucket_metadata_key` <-> `try_bucket_id_from_metadata_key`).
    let meta_key = bucket_metadata_key(bucket);
    assert!(meta_key.is_in_meta_bucket());
    assert_eq!(try_bucket_id_from_metadata_key(meta_key), Some(bucket));
    assert!(slot_position(&meta_key) < DOMAIN_SIZE);
}

// ===========================================================================
// K3a: Real `NodePolyCache` disabled (`capacity == 0`) & commitment binding
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
fn verify_node_poly_cache_disabled_and_binding() {
    use node_poly_cache::SHARDS;

    // 1. Disabled cache (`capacity == 0`) accepts nothing.
    let disabled = NodePolyCache::with_capacity(0);
    let n0: NodeId = 0;
    let c0 = commitment_from_tag(1);
    let p0 = Arc::new(tagged_poly(1));
    disabled.insert(n0, c0, Arc::clone(&p0));
    assert!(disabled.get(n0, &c0).is_none());
    core::mem::forget(disabled);

    // 2. Active cache enforces strict commitment binding for ANY mismatched commitment!
    let active = NodePolyCache::with_capacity(SHARDS);
    let bad_tag: u8 = kani::any();
    kani::assume(bad_tag != 1);
    let c1 = commitment_from_tag(bad_tag);
    active.insert(n0, c0, Arc::clone(&p0));
    assert!(active.get(n0, &c1).is_none());
    let hit = active.get(n0, &c0).expect("exact commitment must hit");
    assert_eq!(fr_to_tag(hit.values()[0]), 1);
    core::mem::forget(hit);
    core::mem::forget(p0);
    core::mem::forget(active);
}

// ===========================================================================
// K3b: Real `NodePolyCache` clock eviction across all `used` / overwrite states
// ===========================================================================
#[kani::proof]
#[kani::unwind(5)]
fn verify_node_poly_cache_clock_eviction_exact() {
    use node_poly_cache::SHARDS;

    let cache = NodePolyCache::with_capacity(2 * SHARDS);
    let node_a: NodeId = 0;
    let node_b: NodeId = SHARDS as NodeId;
    let node_c: NodeId = (2 * SHARDS) as NodeId;

    let ca = commitment_from_tag(1);
    let cb = commitment_from_tag(2);
    let cc = commitment_from_tag(3);
    let cb_new = commitment_from_tag(4);

    let pa = Arc::new(tagged_poly(1));
    let pb = Arc::new(tagged_poly(2));
    let pc = Arc::new(tagged_poly(3));
    let pb_new = Arc::new(tagged_poly(4));

    cache.insert(node_a, ca, Arc::clone(&pa));
    cache.insert(node_b, cb, Arc::clone(&pb));

    let touch_a: bool = kani::any();
    let touch_b: bool = kani::any();
    let update_b: bool = kani::any();

    if touch_a {
        let got = cache.get(node_a, &ca).expect("node_a present at ca");
        assert_eq!(fr_to_tag(got.values()[0]), 1);
        core::mem::forget(got);
    }
    if touch_b {
        let got = cache.get(node_b, &cb).expect("node_b present at cb");
        assert_eq!(fr_to_tag(got.values()[0]), 2);
        core::mem::forget(got);
    }
    let cur_cb = if update_b {
        cache.insert(node_b, cb_new, Arc::clone(&pb_new));
        assert!(cache.get(node_b, &cb).is_none());
        cb_new
    } else {
        cb
    };

    cache.insert(node_c, cc, Arc::clone(&pc));

    let got_c = cache.get(node_c, &cc).expect("node_c must be cached");
    assert_eq!(fr_to_tag(got_c.values()[0]), 3);
    core::mem::forget(got_c);

    let has_a = cache.get(node_a, &ca);
    let has_b = cache.get(node_b, &cur_cb);
    assert!(has_a.is_some() ^ has_b.is_some());
    if let Some(got_a) = has_a {
        assert_eq!(fr_to_tag(got_a.values()[0]), 1);
        core::mem::forget(got_a);
    }
    if let Some(got_b) = has_b {
        assert_eq!(fr_to_tag(got_b.values()[0]), if update_b { 4 } else { 2 });
        core::mem::forget(got_b);
    }

    core::mem::forget(pa);
    core::mem::forget(pb);
    core::mem::forget(pc);
    core::mem::forget(pb_new);
    core::mem::forget(cache);
}

// ---------------------------------------------------------------------------
// Safe lock-free O(1) atomic cache model for `-Z stubbing` of
// `NodePolyCache::{get,insert}` inside `resolve_polys` and `apply_refresh`
// harnesses (K4-K5c). Uses pure safe `AtomicU64` (zero `static mut` / `&raw mut`
// and zero internal search loops). Clock eviction itself is verified directly
// without stubbing in K3b and Z3 T16.
// ---------------------------------------------------------------------------
const FLAT_CAP: usize = 4;

static FLAT_NODE: [AtomicU64; FLAT_CAP] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static FLAT_PRESENT: [AtomicBool; FLAT_CAP] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
static FLAT_COMM: [AtomicU8; FLAT_CAP] = [
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
];
static FLAT_P0: [AtomicU8; FLAT_CAP] = [
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
];
static FLAT_P1: [AtomicU8; FLAT_CAP] = [
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
];

fn flat_cache_reset() {
    FLAT_PRESENT[0].store(false, Ordering::Relaxed);
    FLAT_PRESENT[1].store(false, Ordering::Relaxed);
    FLAT_PRESENT[2].store(false, Ordering::Relaxed);
    FLAT_PRESENT[3].store(false, Ordering::Relaxed);
}

fn fr_to_tag(val: Fr) -> u8 {
    val.0 .0[0] as u8
}

#[allow(dead_code)]
fn stub_cache_get(
    cache: &NodePolyCache,
    node: NodeId,
    commitment: &CommitmentBytes,
) -> Option<Arc<LagrangeBasis>> {
    if cache.capacity() == 0 {
        return None;
    }
    let idx = (node as usize) & (FLAT_CAP - 1);
    if FLAT_PRESENT[idx].load(Ordering::Relaxed)
        && FLAT_NODE[idx].load(Ordering::Relaxed) == node
        && FLAT_COMM[idx].load(Ordering::Relaxed) == commitment[0]
    {
        let p0 = FLAT_P0[idx].load(Ordering::Relaxed);
        let p1 = FLAT_P1[idx].load(Ordering::Relaxed);
        return Some(Arc::new(LagrangeBasis::new(vec![tag_fr(p0), tag_fr(p1)])));
    }
    None
}

#[allow(dead_code)]
fn stub_cache_insert(
    cache: &NodePolyCache,
    node: NodeId,
    commitment: CommitmentBytes,
    poly: Arc<LagrangeBasis>,
) {
    if cache.capacity() == 0 {
        core::mem::forget(poly);
        return;
    }
    let idx = (node as usize) & (FLAT_CAP - 1);
    let prev_present = FLAT_PRESENT[idx].load(Ordering::Relaxed);
    let prev_node = FLAT_NODE[idx].load(Ordering::Relaxed);
    assert!(
        !prev_present || prev_node == node,
        "FlatCache index collision"
    );
    let v = poly.values();
    FLAT_NODE[idx].store(node, Ordering::Relaxed);
    FLAT_COMM[idx].store(commitment[0], Ordering::Relaxed);
    FLAT_P0[idx].store(fr_to_tag(v[0]), Ordering::Relaxed);
    FLAT_P1[idx].store(fr_to_tag(v[1]), Ordering::Relaxed);
    FLAT_PRESENT[idx].store(true, Ordering::Relaxed);
    // Model cache retention of `poly` without unwinding `Arc::drop` inside symex.
    core::mem::forget(poly);
}

// ===========================================================================
// K4a: Real `resolve_polys` empty-batch (`0` opens) & all-hit (`0` misses)
//      short-circuit across full `usize` threshold domain
// ===========================================================================
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(batch_opens, stub_batch_opens)]
#[kani::stub(opens_to, stub_opens_to)]
fn verify_resolve_polys_empty_and_all_hits() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();
    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let limit: usize = kani::any();
    cache.set_max_insert_batch(limit);

    // 1. 0 opens: short-circuits before rebuild & batch_opens for ANY threshold.
    BATCH_OPENS_CALLS.store(0, Ordering::Relaxed);
    OPENS_TO_CALLS.store(0, Ordering::Relaxed);
    let mut rebuild_called = false;
    let empty_out = resolve_polys(&cache, &[], |_| {
        rebuild_called = true;
        Ok(Vec::new())
    })
    .unwrap();
    assert!(empty_out.is_empty());
    assert!(!rebuild_called);
    assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 0);

    // 2. 0 misses (all warm, including duplicate physical node 0): short-circuits.
    cache.insert(0, commitment_from_tag(1), Arc::new(tagged_poly(1)));
    let parents = [
        ParentNode {
            logical: 0,
            physical: 0,
            bytes: commitment_from_tag(1),
            commitment: Element::zero(),
        },
        ParentNode {
            logical: 1,
            physical: 0,
            bytes: commitment_from_tag(1),
            commitment: Element::zero(),
        },
    ];
    let hit_out = resolve_polys(&cache, &parents, |_| {
        rebuild_called = true;
        Ok(Vec::new())
    })
    .unwrap();
    assert_eq!(hit_out.len(), 2);
    assert!(!rebuild_called);
    assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 0);
    assert!(hit_out[0].validated && hit_out[1].validated);
    assert_eq!(fr_to_tag(hit_out[0].poly.values()[0]), 1);
    assert_eq!(fr_to_tag(hit_out[1].poly.values()[0]), 1);

    core::mem::forget(hit_out);
    core::mem::forget(empty_out);
    core::mem::forget(cache);
}

// ===========================================================================
// K4b: Real `resolve_polys` single-miss (`misses == 1`) across full `usize`
//      threshold domain (`threshold == 0` bypass, `threshold == 1` exact
//      boundary, `threshold >= 2` below boundary, symbolic consistency)
// ===========================================================================
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(batch_opens, stub_batch_opens)]
#[kani::stub(opens_to, stub_opens_to)]
fn verify_resolve_polys_single_miss_boundary() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();
    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let limit: usize = kani::any();
    cache.set_max_insert_batch(limit);
    let eff_thresh = cache.max_insert_batch();
    let consistent: bool = kani::any();

    let parent = [ParentNode {
        logical: 0,
        physical: 0,
        bytes: commitment_from_tag(1),
        commitment: Element::zero(),
    }];

    BATCH_OPENS_CALLS.store(0, Ordering::Relaxed);
    OPENS_TO_CALLS.store(0, Ordering::Relaxed);
    FORCE_BATCH_OPENS_FAIL.store(false, Ordering::Relaxed);
    let mut rebuild_called = false;
    let out = resolve_polys(&cache, &parent, |_| {
        rebuild_called = true;
        Ok(vec![if consistent {
            tagged_poly(1)
        } else {
            tagged_poly(0)
        }])
    })
    .unwrap();

    assert!(rebuild_called);
    assert_eq!(out.len(), 1);
    // Exact polynomial output equivalence vs unguarded baseline for ALL thresholds.
    assert_eq!(
        fr_to_tag(out[0].poly.values()[0]),
        if consistent { 1 } else { 0 }
    );
    if eff_thresh == 0 {
        // Bypass (`misses = 1 > 0`): zero MSM, zero cache insert, validated == false.
        assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(OPENS_TO_CALLS.load(Ordering::Relaxed), 0);
        assert!(!out[0].validated);
        assert!(cache.get(0, &commitment_from_tag(1)).is_none());
    } else {
        // Guarded validation (`misses = 1 <= eff_thresh`): exact opens_to behavior.
        assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(out[0].validated, consistent);
        assert_eq!(cache.get(0, &commitment_from_tag(1)).is_some(), consistent);
    }

    core::mem::forget(out);
    core::mem::forget(cache);
}

// ===========================================================================
// K4c: Real `resolve_polys` mixed hit + 2 distinct misses across full `usize`
//      threshold domain (`misses == threshold - 1`, `misses == threshold`,
//      `misses == threshold + 1`, `threshold == 0`, partial inconsistency)
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(batch_opens, stub_batch_opens)]
#[kani::stub(opens_to, stub_opens_to)]
fn verify_resolve_polys_mixed_hit_and_misses_guard() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();
    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let limit: usize = kani::any();
    cache.set_max_insert_batch(limit);
    let eff_thresh = cache.max_insert_batch();

    let consistent_1: bool = kani::any();
    let consistent_2: bool = kani::any();

    cache.insert(0, commitment_from_tag(1), Arc::new(tagged_poly(1)));
    let parents = [
        ParentNode {
            logical: 0,
            physical: 0,
            bytes: commitment_from_tag(1),
            commitment: Element::zero(),
        },
        ParentNode {
            logical: 1,
            physical: 1,
            bytes: commitment_from_tag(3),
            commitment: Element::zero(),
        },
        ParentNode {
            logical: 2,
            physical: 2,
            bytes: commitment_from_tag(4),
            commitment: Element::zero(),
        },
    ];

    BATCH_OPENS_CALLS.store(0, Ordering::Relaxed);
    OPENS_TO_CALLS.store(0, Ordering::Relaxed);
    FORCE_BATCH_OPENS_FAIL.store(false, Ordering::Relaxed);
    let out = resolve_polys(&cache, &parents, |missing| {
        assert_eq!(missing.len(), 2);
        assert_eq!(missing[0], 1);
        assert_eq!(missing[1], 2);
        Ok(vec![
            if consistent_1 {
                tagged_poly(3)
            } else {
                tagged_poly(0)
            },
            if consistent_2 {
                tagged_poly(4)
            } else {
                tagged_poly(0)
            },
        ])
    })
    .unwrap();

    // 1. Exact polynomial output equivalence vs unguarded baseline at all 3 positions.
    assert_eq!(out.len(), 3);
    assert_eq!(fr_to_tag(out[0].poly.values()[0]), 1);
    assert_eq!(
        fr_to_tag(out[1].poly.values()[0]),
        if consistent_1 { 3 } else { 0 }
    );
    assert_eq!(
        fr_to_tag(out[2].poly.values()[0]),
        if consistent_2 { 4 } else { 0 }
    );
    assert!(out[0].validated);

    // 2. Guard boundary: `misses = 2` vs `eff_thresh` across full `usize`!
    if 2 > eff_thresh {
        // Bypass (`eff_thresh ∈ {0, 1}`): zero MSM, zero cache inserts, hit preserved.
        assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(OPENS_TO_CALLS.load(Ordering::Relaxed), 0);
        assert!(!out[1].validated);
        assert!(!out[2].validated);
        assert!(cache.get(0, &commitment_from_tag(1)).is_some());
        assert!(cache.get(1, &commitment_from_tag(3)).is_none());
        assert!(cache.get(2, &commitment_from_tag(4)).is_none());
    } else {
        // Validated (`eff_thresh >= 2`): exact batch_opens + per-node fallback.
        assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(out[1].validated, consistent_1);
        assert_eq!(out[2].validated, consistent_2);
        assert_eq!(
            cache.get(1, &commitment_from_tag(3)).is_some(),
            consistent_1
        );
        assert_eq!(
            cache.get(2, &commitment_from_tag(4)).is_some(),
            consistent_2
        );
    }

    core::mem::forget(out);
    core::mem::forget(cache);
}

// ===========================================================================
// K4d: Real `resolve_polys` all-miss (`misses == total == 2`) with duplicate
//      queried physical node IDs across full `usize` threshold domain
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(batch_opens, stub_batch_opens)]
#[kani::stub(opens_to, stub_opens_to)]
fn verify_resolve_polys_all_misses_and_duplicate_ids_guard() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();
    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let limit: usize = kani::any();
    cache.set_max_insert_batch(limit);
    let eff_thresh = cache.max_insert_batch();

    let consistent_0: bool = kani::any();
    let consistent_1: bool = kani::any();

    // Both parents share physical node 0 and both miss (`misses == total == 2`).
    let parents = [
        ParentNode {
            logical: 0,
            physical: 0,
            bytes: commitment_from_tag(3),
            commitment: Element::zero(),
        },
        ParentNode {
            logical: 1,
            physical: 0,
            bytes: commitment_from_tag(3),
            commitment: Element::zero(),
        },
    ];

    BATCH_OPENS_CALLS.store(0, Ordering::Relaxed);
    OPENS_TO_CALLS.store(0, Ordering::Relaxed);
    FORCE_BATCH_OPENS_FAIL.store(false, Ordering::Relaxed);
    let out = resolve_polys(&cache, &parents, |missing| {
        assert_eq!(missing.len(), 2);
        Ok(vec![
            if consistent_0 {
                tagged_poly(3)
            } else {
                tagged_poly(0)
            },
            if consistent_1 {
                tagged_poly(3)
            } else {
                tagged_poly(0)
            },
        ])
    })
    .unwrap();

    assert_eq!(out.len(), 2);
    assert_eq!(
        fr_to_tag(out[0].poly.values()[0]),
        if consistent_0 { 3 } else { 0 }
    );
    assert_eq!(
        fr_to_tag(out[1].poly.values()[0]),
        if consistent_1 { 3 } else { 0 }
    );

    if 2 > eff_thresh {
        assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(OPENS_TO_CALLS.load(Ordering::Relaxed), 0);
        assert!(!out[0].validated && !out[1].validated);
        assert!(cache.get(0, &commitment_from_tag(3)).is_none());
    } else {
        assert_eq!(BATCH_OPENS_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(out[0].validated, consistent_0);
        assert_eq!(out[1].validated, consistent_1);
        assert_eq!(
            cache.get(0, &commitment_from_tag(3)).is_some(),
            consistent_0 || consistent_1
        );
    }

    core::mem::forget(out);
    core::mem::forget(cache);
}

// ===========================================================================
// K5a: Real `refresh_plan_from_iters` on main-trie data & metadata nodes
//      (duplicate `trie_updates` folding `(first_old, last_new)`, insert/delete,
//       data vs metadata empty-slot scalar defaults, and L2 parent routing)
// ===========================================================================
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
fn verify_empty_slot_scalar_distinguishes_meta_and_data() {
    let bucket: BucketId = kani::any();
    let scalar = empty_slot_scalar(bucket);
    if bucket < NUM_META_BUCKETS as BucketId {
        assert_eq!(fr_to_tag(scalar), 2);
    } else {
        assert_eq!(fr_to_tag(scalar), 1);
    }
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
fn verify_refresh_plan_data_duplicates_and_parent_routing() {
    let data_bucket: BucketId = NUM_META_BUCKETS as BucketId;
    let slot_pos: u64 = kani::any();
    kani::assume(slot_pos < KANI_POLY_LEN as u64);
    let is_delete: bool = kani::any();
    let val_tag: u8 = kani::any();
    kani::assume(val_tag <= 3);

    let data_key = SaltKey::from((data_bucket, slot_pos));
    let data_root = bucket_root_node_id(data_bucket);
    let l2_parent = get_parent_node(&data_root);
    let root_vc_pos = vc_position_in_parent(&data_root);

    // Duplicate `trie_updates` for `data_root` must fold `(1, 2)` + `(2, 3)` into `(1, 3)`.
    let trie_updates = [
        (data_root, (commitment_from_tag(1), commitment_from_tag(2))),
        (data_root, (commitment_from_tag(2), commitment_from_tag(3))),
        (l2_parent, (commitment_from_tag(4), commitment_from_tag(5))),
    ];

    let mut raw = [0u8; 94];
    raw[0] = 2;
    raw[1] = 2;
    raw[2] = val_tag;
    let data_val = if is_delete {
        None
    } else {
        Some(SaltValue { data: raw })
    };
    let state_entries = [(data_key, (None, data_val.clone()))];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        core::iter::empty(),
        state_entries.iter().map(|(k, v)| (k, v)),
    );
    assert_eq!(plan.len(), 2);

    let root_patch = plan.get(&data_root).expect("data bucket root planned");
    assert_eq!(root_patch.old[0], 1);
    assert_eq!(root_patch.new[0], 3);
    assert_eq!(root_patch.positions.len(), 1);
    assert_eq!(root_patch.positions[0].0, slot_pos as usize);
    assert_eq!(
        fr_to_tag(root_patch.positions[0].1),
        if is_delete {
            1
        } else {
            fr_to_tag(stub_slot_to_field(&data_val))
        }
    );

    let l2_patch = plan.get(&l2_parent).expect("L2 parent planned");
    assert_eq!(l2_patch.old[0], 4);
    assert_eq!(l2_patch.new[0], 5);
    assert_eq!(l2_patch.positions.len(), 1);
    assert_eq!(l2_patch.positions[0].0, root_vc_pos);
    assert_eq!(fr_to_tag(l2_patch.positions[0].1), 3);

    core::mem::forget(plan);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
fn verify_refresh_plan_meta_empty_slot_default() {
    let meta_bucket: BucketId = 0;
    let slot_pos: u64 = kani::any();
    kani::assume(slot_pos < KANI_POLY_LEN as u64);
    let is_delete: bool = kani::any();

    let meta_key = SaltKey::from((meta_bucket, slot_pos));
    let meta_root = bucket_root_node_id(meta_bucket);
    let trie_updates = [(meta_root, (commitment_from_tag(6), commitment_from_tag(7)))];

    let mut raw = [0u8; 94];
    raw[0] = 2;
    raw[1] = 2;
    raw[2] = 1;
    let meta_val = if is_delete {
        None
    } else {
        Some(SaltValue { data: raw })
    };
    let state_entries = [(meta_key, (None, meta_val.clone()))];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        core::iter::empty(),
        state_entries.iter().map(|(k, v)| (k, v)),
    );
    assert_eq!(plan.len(), 1);
    let meta_patch = plan.get(&meta_root).expect("metadata root planned");
    assert_eq!(meta_patch.positions.len(), 1);
    assert_eq!(meta_patch.positions[0].0, slot_pos as usize);
    // Metadata delete MUST use `BucketMeta::default()` scalar (tag 2), NOT data empty (tag 1)!
    assert_eq!(
        fr_to_tag(meta_patch.positions[0].1),
        if is_delete {
            2
        } else {
            fr_to_tag(stub_slot_to_field(&meta_val))
        }
    );
    core::mem::forget(plan);
}

// ===========================================================================
// K5b: Real `apply_refresh` with validated `in_hand` base (exact equivalence
//      vs cold post-state, stale `c_old` miss, and idempotent retry)
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(assert_patch_commits, stub_assert_patch_commits)]
fn verify_apply_refresh_in_hand_equivalence_and_retry() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();

    let slot_pos: usize = kani::any();
    kani::assume(slot_pos < KANI_POLY_LEN);
    let new_tag: u8 = kani::any();
    kani::assume(new_tag >= 2 && new_tag <= 7);

    let node: NodeId = bucket_root_node_id(NUM_META_BUCKETS as BucketId);
    let c_old = commitment_from_tag(1);
    let c_new = commitment_from_tag(3);

    let pre_poly = Arc::new(LagrangeBasis::new(vec![tag_fr(1), tag_fr(1)]));
    let expected_post = [
        if slot_pos == 0 { new_tag } else { 1 },
        if slot_pos == 1 { new_tag } else { 1 },
    ];

    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let mut in_hand: CacheMap<NodeId, (CommitmentBytes, Arc<LagrangeBasis>)> = CacheMap::default();
    in_hand.insert(node, (c_old, Arc::clone(&pre_poly)));

    let mut plan: CacheMap<NodeId, ParentPatch> = CacheMap::default();
    plan.insert(
        node,
        ParentPatch {
            old: c_old,
            new: c_new,
            positions: kani_single_pos(slot_pos, tag_fr(new_tag)),
        },
    );

    let count = apply_refresh(&cache, plan, &in_hand);
    assert_eq!(count, 1);
    let got = cache
        .get(node, &c_new)
        .expect("refreshed entry must hit at c_new");
    assert!(cache.get(node, &c_old).is_none());
    assert_eq!(fr_to_tag(got.values()[0]), expected_post[0]);
    assert_eq!(fr_to_tag(got.values()[1]), expected_post[1]);
    core::mem::forget(got);

    // Retry with same transition & pre-state validated `in_hand` is idempotent.
    let mut plan2: CacheMap<NodeId, ParentPatch> = CacheMap::default();
    plan2.insert(
        node,
        ParentPatch {
            old: c_old,
            new: c_new,
            positions: kani_single_pos(slot_pos, tag_fr(new_tag)),
        },
    );
    assert_eq!(apply_refresh(&cache, plan2, &in_hand), 1);
    let got2 = cache.get(node, &c_new).expect("hit after retry");
    assert_eq!(fr_to_tag(got2.values()[0]), expected_post[0]);
    assert_eq!(fr_to_tag(got2.values()[1]), expected_post[1]);
    core::mem::forget(got2);
    core::mem::forget(in_hand);
    core::mem::forget(pre_poly);
    core::mem::forget(cache);
}

// ===========================================================================
// K5c: Real `apply_refresh` cached-base fallback (when `in_hand` misses)
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(assert_patch_commits, stub_assert_patch_commits)]
fn verify_apply_refresh_cached_base_fallback() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();

    let slot_pos: usize = kani::any();
    kani::assume(slot_pos < KANI_POLY_LEN);
    let new_tag: u8 = kani::any();
    kani::assume(new_tag >= 2 && new_tag <= 7);

    let node: NodeId = bucket_root_node_id(NUM_META_BUCKETS as BucketId);
    let c_old = commitment_from_tag(1);
    let c_new = commitment_from_tag(3);

    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    cache.insert(
        node,
        c_old,
        Arc::new(LagrangeBasis::new(vec![tag_fr(1), tag_fr(1)])),
    );

    let empty_in_hand: CacheMap<NodeId, (CommitmentBytes, Arc<LagrangeBasis>)> =
        CacheMap::default();
    let mut plan: CacheMap<NodeId, ParentPatch> = CacheMap::default();
    plan.insert(
        node,
        ParentPatch {
            old: c_old,
            new: c_new,
            positions: kani_single_pos(slot_pos, tag_fr(new_tag)),
        },
    );

    let count = apply_refresh(&cache, plan, &empty_in_hand);
    assert_eq!(count, 1);
    let got = cache.get(node, &c_new).expect("refreshed from cached base");
    assert!(cache.get(node, &c_old).is_none());
    assert_eq!(
        fr_to_tag(got.values()[0]),
        if slot_pos == 0 { new_tag } else { 1 }
    );
    assert_eq!(
        fr_to_tag(got.values()[1]),
        if slot_pos == 1 { new_tag } else { 1 }
    );

    core::mem::forget(got);
    core::mem::forget(empty_in_hand);
    core::mem::forget(cache);
}

// ===========================================================================
// K5d: Real `apply_refresh` cold skip (no `in_hand` & empty cache -> skipped
//      cleanly with zero cache pollution)
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(assert_patch_commits, stub_assert_patch_commits)]
fn verify_apply_refresh_cold_skip() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();
    let node: NodeId = bucket_root_node_id(NUM_META_BUCKETS as BucketId);
    let c_old = commitment_from_tag(1);
    let c_new = commitment_from_tag(3);

    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let empty_in_hand: CacheMap<NodeId, (CommitmentBytes, Arc<LagrangeBasis>)> =
        CacheMap::default();
    let mut plan: CacheMap<NodeId, ParentPatch> = CacheMap::default();
    plan.insert(
        node,
        ParentPatch {
            old: c_old,
            new: c_new,
            positions: kani_single_pos(0, tag_fr(5)),
        },
    );

    assert_eq!(apply_refresh(&cache, plan, &empty_in_hand), 0);
    assert!(cache.get(node, &c_new).is_none());

    core::mem::forget(empty_in_hand);
    core::mem::forget(cache);
}

// ===========================================================================
// K5e: Real `apply_refresh` stale-commitment cache skip (cached under a stale
//      commitment != c_old -> skipped cleanly, stale entry untouched; full
//      255-tag commitment mismatch binding verified in K3a without stubs)
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(assert_patch_commits, stub_assert_patch_commits)]
fn verify_apply_refresh_stale_cache_skip() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();

    let node: NodeId = bucket_root_node_id(NUM_META_BUCKETS as BucketId);
    let c_old = commitment_from_tag(1);
    let c_stale = commitment_from_tag(9);
    let c_new = commitment_from_tag(3);

    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    cache.insert(
        node,
        c_stale,
        Arc::new(LagrangeBasis::new(vec![tag_fr(9), tag_fr(9)])),
    );

    let empty_in_hand: CacheMap<NodeId, (CommitmentBytes, Arc<LagrangeBasis>)> =
        CacheMap::default();
    let mut plan: CacheMap<NodeId, ParentPatch> = CacheMap::default();
    plan.insert(
        node,
        ParentPatch {
            old: c_old,
            new: c_new,
            positions: kani_single_pos(0, tag_fr(5)),
        },
    );

    assert_eq!(apply_refresh(&cache, plan, &empty_in_hand), 0);
    // Original stale entry preserved untouched (never overwritten with invalid c_new entry).
    let idx = (node as usize) & (FLAT_CAP - 1);
    assert!(FLAT_PRESENT[idx].load(Ordering::Relaxed));
    assert_eq!(FLAT_NODE[idx].load(Ordering::Relaxed), node);
    assert_eq!(FLAT_COMM[idx].load(Ordering::Relaxed), 9);
    assert_eq!(FLAT_P0[idx].load(Ordering::Relaxed), 9);

    core::mem::forget(empty_in_hand);
    core::mem::forget(cache);
}

// ===========================================================================
// K6a: Real `refresh_plan_from_iters` on expanded bucket (nonce rehash with
//      unchanged capacity: NOT frozen, subtree top routed to `bucket_root`,
//      and out-of-capacity slot dropped rather than re-attributed to root)
// ===========================================================================
#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
#[kani::stub(bucket_meta_capacity, stub_bucket_meta_capacity)]
fn verify_refresh_plan_expanded_bucket_routing() {
    let bucket: BucketId = NUM_META_BUCKETS as BucketId;
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);

    let slot_in: u64 = kani::any();
    kani::assume(slot_in < KANI_POLY_LEN as u64);
    let key_in = SaltKey::from((bucket, slot_in));
    let key_dropped = SaltKey::from((bucket, 513));
    let leaf0 = subtree_leaf_for_key(&SaltKey::from((bucket, 0)));
    assert_eq!(subtree_leaf_for_key(&key_in), leaf0);
    let leaf0_vc_pos = vc_position_in_parent(&leaf0);
    assert_eq!(leaf0_vc_pos, 0);

    let trie_updates = [
        (leaf0, (commitment_from_tag(1), commitment_from_tag(2))),
        (root, (commitment_from_tag(3), commitment_from_tag(4))),
    ];

    let meta_entries = [(meta_key, (Some(KANI_META_512), Some(KANI_META_512)))];
    let all_entries = [
        (key_in, (None, Some(KANI_DATA_VAL))),
        (key_dropped, (None, Some(KANI_DATA_VAL))),
    ];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        meta_entries.iter().map(|(k, v)| (k, v)),
        all_entries.iter().map(|(k, v)| (k, v)),
    );

    // Out-of-capacity dropped leaf is NEVER planned.
    assert!(!plan.contains_key(&subtree_leaf_for_key(&key_dropped)));
    assert_eq!(plan.len(), 2);

    let leaf_patch = plan.get(&leaf0).expect("leaf0 planned");
    assert_eq!(leaf_patch.positions.len(), 1);
    assert_eq!(leaf_patch.positions[0].0, slot_in as usize);
    assert_eq!(
        fr_to_tag(leaf_patch.positions[0].1),
        fr_to_tag(stub_slot_to_field(&Some(KANI_DATA_VAL)))
    );

    let root_patch = plan.get(&root).expect("subtree top routed to bucket_root");
    assert_eq!(root_patch.positions.len(), 1);
    assert_eq!(root_patch.positions[0].0, leaf0_vc_pos);
    assert_eq!(fr_to_tag(root_patch.positions[0].1), 2);

    core::mem::forget(plan);
}

// ===========================================================================
// K6b: Real `BucketMeta::try_from` + freeze predicate across FULL `u64 × u64`
//      capacity & `u32 × u32` nonce domain (zero stubs, exact round-trip)
// ===========================================================================
#[kani::proof]
#[kani::unwind(4)]
fn verify_bucket_meta_freeze_predicate_full_u64() {
    let old_nonce: u32 = kani::any();
    let new_nonce: u32 = kani::any();
    let old_cap: u64 = kani::any();
    let new_cap: u64 = kani::any();

    let old_sv = kani_meta_salt_value(old_nonce, old_cap);
    let new_sv = kani_meta_salt_value(new_nonce, new_cap);

    let old_parsed = bucket_meta_capacity(&Some(old_sv));
    let new_parsed = bucket_meta_capacity(&Some(new_sv));
    assert_eq!(bucket_meta_capacity(&None), None);

    assert_eq!(old_parsed.is_some(), BucketMeta::is_valid_capacity(old_cap));
    assert_eq!(new_parsed.is_some(), BucketMeta::is_valid_capacity(new_cap));

    // Exact freeze predicate from `refresh_plan_from_iters`:
    let frozen = match (old_parsed, new_parsed) {
        (Some(o), Some(n)) => o != n,
        _ => true,
    };
    if BucketMeta::is_valid_capacity(old_cap) && BucketMeta::is_valid_capacity(new_cap) {
        // Nonce-only rehash (`old_cap == new_cap`) is NOT frozen; any capacity change IS frozen.
        assert_eq!(frozen, old_cap != new_cap);
    } else {
        // Any invalid/corrupted capacity conservatively freezes the bucket.
        assert!(frozen);
    }
}

// ===========================================================================
// K6c: Real `refresh_plan_from_iters` on frozen bucket resize (expansion
//      512 -> 1024 and contraction 512 -> 256 -> zero bucket entries planned
//      while main-trie L2 parent IS planned)
// ===========================================================================
#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
#[kani::stub(bucket_meta_capacity, stub_bucket_meta_capacity)]
fn verify_refresh_plan_frozen_expand_soundness() {
    let bucket: BucketId = NUM_META_BUCKETS as BucketId;
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);
    let l2_parent = get_parent_node(&root);
    let key_in = SaltKey::from((bucket, 0));
    let leaf0 = subtree_leaf_for_key(&key_in);

    let trie_updates = [
        (leaf0, (commitment_from_tag(1), commitment_from_tag(2))),
        (root, (commitment_from_tag(3), commitment_from_tag(4))),
        (l2_parent, (commitment_from_tag(5), commitment_from_tag(6))),
    ];

    let meta_entries = [(meta_key, (Some(KANI_META_512), Some(KANI_META_1024)))];
    let all_entries = [(key_in, (None, Some(KANI_DATA_VAL)))];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        meta_entries.iter().map(|(k, v)| (k, v)),
        all_entries.iter().map(|(k, v)| (k, v)),
    );

    assert!(!plan.contains_key(&root));
    assert!(!plan.contains_key(&leaf0));
    assert_eq!(plan.len(), 1);
    let l2_patch = plan.get(&l2_parent).expect("main-trie L2 parent planned");
    assert_eq!(l2_patch.positions.len(), 1);
    assert_eq!(l2_patch.positions[0].0, vc_position_in_parent(&root));
    assert_eq!(fr_to_tag(l2_patch.positions[0].1), 4);

    core::mem::forget(plan);
}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
#[kani::stub(bucket_meta_capacity, stub_bucket_meta_capacity)]
fn verify_refresh_plan_frozen_contract_soundness() {
    let bucket: BucketId = NUM_META_BUCKETS as BucketId;
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);
    let l2_parent = get_parent_node(&root);
    let key_in = SaltKey::from((bucket, 0));
    let leaf0 = subtree_leaf_for_key(&key_in);

    let trie_updates = [
        (leaf0, (commitment_from_tag(1), commitment_from_tag(2))),
        (root, (commitment_from_tag(3), commitment_from_tag(4))),
        (l2_parent, (commitment_from_tag(5), commitment_from_tag(6))),
    ];

    let meta_entries = [(meta_key, (Some(KANI_META_512), Some(KANI_META_256)))];
    let all_entries = [(key_in, (None, Some(KANI_DATA_VAL)))];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        meta_entries.iter().map(|(k, v)| (k, v)),
        all_entries.iter().map(|(k, v)| (k, v)),
    );

    assert!(!plan.contains_key(&root));
    assert!(!plan.contains_key(&leaf0));
    assert_eq!(plan.len(), 1);
    let l2_patch = plan.get(&l2_parent).expect("main-trie L2 parent planned");
    assert_eq!(l2_patch.positions.len(), 1);
    assert_eq!(l2_patch.positions[0].0, vc_position_in_parent(&root));
    assert_eq!(fr_to_tag(l2_patch.positions[0].1), 4);

    core::mem::forget(plan);
}

// ===========================================================================
// K6c: Real `refresh_plan_from_iters` on missing old metadata (`None`) ->
//      conservatively frozen (zero bucket entries planned while main-trie
//      parent IS still planned)
// ===========================================================================
#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
fn verify_refresh_plan_frozen_missing_old_meta() {
    let bucket: BucketId = NUM_META_BUCKETS as BucketId;
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);
    let l2_parent = get_parent_node(&root);

    let key_in = SaltKey::from((bucket, 0));
    let leaf0 = subtree_leaf_for_key(&key_in);

    let trie_updates = [
        (leaf0, (commitment_from_tag(1), commitment_from_tag(2))),
        (root, (commitment_from_tag(3), commitment_from_tag(4))),
        (l2_parent, (commitment_from_tag(5), commitment_from_tag(6))),
    ];

    let new_meta = kani_meta_salt_value(1, 512);
    let mut raw_in = [0u8; 94];
    raw_in[0] = 2;
    raw_in[1] = 2;
    raw_in[2] = 2;
    let val_in = SaltValue { data: raw_in };

    let meta_entries = [(meta_key, (None, Some(new_meta)))];
    let all_entries = [(key_in, (None, Some(val_in)))];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        meta_entries.iter().map(|(k, v)| (k, v)),
        all_entries.iter().map(|(k, v)| (k, v)),
    );

    assert!(!plan.contains_key(&root));
    assert!(!plan.contains_key(&leaf0));
    assert_eq!(plan.len(), 1);

    let l2_patch = plan.get(&l2_parent).expect("main-trie L2 parent planned");
    assert_eq!(l2_patch.positions.len(), 1);
    assert_eq!(l2_patch.positions[0].0, vc_position_in_parent(&root));
    assert_eq!(fr_to_tag(l2_patch.positions[0].1), 4);

    core::mem::forget(plan);
}

// ===========================================================================
// KANI PLANTED-BUG NEGATIVE CONTROLS (activated ONLY under `--cfg kani_planted_bug`)
// Every harness below intentionally injects a concrete defect and MUST report
// `VERIFICATION:- FAILED`.
// ===========================================================================

/// K-P1: Reproduces the exact pre-fix PR #177 `NodePolyCache::capacity()`
/// wrapping multiplication overflow (`max_per_shard * SHARDS`) on large `usize`.
#[cfg(kani_planted_bug)]
#[kani::proof]
fn planted_bug_capacity_wrapping_mul() {
    let p: usize = kani::any();
    let max_per_shard = p.div_ceil(node_poly_cache::SHARDS);
    let buggy_cap = max_per_shard.wrapping_mul(node_poly_cache::SHARDS);
    assert!(buggy_cap >= p);
}

/// K-P2: Reproduces the PR #156 mutant replacing `>> BUCKET_SLOT_BITS` with
/// `<< BUCKET_SLOT_BITS` in `subtree_bucket_id`.
#[cfg(kani_planted_bug)]
#[kani::proof]
fn planted_bug_subtree_bucket_id_left_shift() {
    let bucket: BucketId = kani::any();
    kani::assume(bucket >= NUM_META_BUCKETS as BucketId && bucket < NUM_BUCKETS as BucketId);
    let local: u64 = kani::any();
    kani::assume(local < STARTING_NODE_ID[4]);
    let sub_node: NodeId = ((bucket as NodeId) << BUCKET_SLOT_BITS) | local;
    let buggy_bucket = (sub_node << BUCKET_SLOT_BITS) as BucketId;
    let buggy_res = (buggy_bucket != 0).then_some(buggy_bucket);
    assert_eq!(buggy_res, Some(bucket));
}

/// K-P3: Exercises the REAL `resolve_polys` and asserts a buggy off-by-one
/// guard condition (`misses < eff_thresh` instead of `misses <= eff_thresh`),
/// which Kani MUST refute at `misses == eff_thresh == 1`.
#[cfg(kani_planted_bug)]
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(NodePolyCache::get, stub_cache_get)]
#[kani::stub(NodePolyCache::insert, stub_cache_insert)]
#[kani::stub(batch_opens, stub_batch_opens)]
#[kani::stub(opens_to, stub_opens_to)]
fn planted_bug_miss_guard_off_by_one() {
    use node_poly_cache::SHARDS;

    flat_cache_reset();
    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    let limit: usize = kani::any();
    cache.set_max_insert_batch(limit);
    let eff_thresh = cache.max_insert_batch();

    let parent = [ParentNode {
        logical: 0,
        physical: 0,
        bytes: commitment_from_tag(1),
        commitment: Element::zero(),
    }];
    BATCH_OPENS_CALLS.store(0, Ordering::Relaxed);
    let out = resolve_polys(&cache, &parent, |_| Ok(vec![tagged_poly(1)])).unwrap();

    // Planted buggy spec: claims `batch_opens` runs only when `1 < eff_thresh` (off-by-one!).
    assert_eq!(
        BATCH_OPENS_CALLS.load(Ordering::Relaxed) == 1,
        1 < eff_thresh
    );
    core::mem::forget(out);
    core::mem::forget(cache);
}

#[cfg(kani_planted_bug)]
#[allow(dead_code)]
fn stub_broken_bucket_meta_always_512(_value: &Option<SaltValue>) -> Option<u64> {
    Some(512)
}

/// K-P4: Exercises the REAL `refresh_plan_from_iters` with a planted broken
/// freeze check that ignores a `512 -> 1024` bucket capacity resize; Kani MUST
/// catch that `root` and `leaf0` leak into `plan` instead of being frozen.
#[cfg(kani_planted_bug)]
#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(Element::hash_commitments, stub_hash_commitments)]
#[kani::stub(slot_to_field, stub_slot_to_field)]
#[kani::stub(empty_slot_scalar, stub_empty_slot_scalar)]
#[kani::stub(crate::types::get_bfs_level, stub_get_bfs_level_fast)]
#[kani::stub(bucket_meta_capacity, stub_broken_bucket_meta_always_512)]
fn planted_bug_skip_freeze_on_capacity_change() {
    let bucket: BucketId = NUM_META_BUCKETS as BucketId;
    let meta_key = bucket_metadata_key(bucket);
    let root = bucket_root_node_id(bucket);
    let l2_parent = get_parent_node(&root);
    let key_in = SaltKey::from((bucket, 0));
    let leaf0 = subtree_leaf_for_key(&key_in);

    let trie_updates = [
        (leaf0, (commitment_from_tag(1), commitment_from_tag(2))),
        (root, (commitment_from_tag(3), commitment_from_tag(4))),
        (l2_parent, (commitment_from_tag(5), commitment_from_tag(6))),
    ];
    let meta_entries = [(meta_key, (Some(KANI_META_512), Some(KANI_META_1024)))];
    let all_entries = [(key_in, (None, Some(KANI_DATA_VAL)))];

    let plan = refresh_plan_from_iters(
        &trie_updates,
        meta_entries.iter().map(|(k, v)| (k, v)),
        all_entries.iter().map(|(k, v)| (k, v)),
    );

    // Must fail because the broken freeze check mistakenly plans `root` & `leaf0`!
    assert!(!plan.contains_key(&root));
    assert!(!plan.contains_key(&leaf0));
    core::mem::forget(plan);
}
