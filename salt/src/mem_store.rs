//! Thread-safe in-memory storage backend implementing [`StateReader`] and [`TrieReader`].
use crate::{constant::*, traits::*, types::*, StateUpdates, TrieUpdates};
use core::ops::{Range, RangeInclusive};
use spin::RwLock;
use std::{collections::BTreeMap, vec::Vec};

#[derive(Debug, Default, Clone)]
struct StateStore {
    kvs: BTreeMap<SaltKey, SaltValue>,
    used_slots: BTreeMap<BucketId, u64>,
}

/// Thread-safe in-memory storage backend for SALT state and trie commitments.
#[derive(Default)]
pub struct MemStore {
    state: RwLock<StateStore>,
    trie: RwLock<BTreeMap<NodeId, CommitmentBytes>>,
}

impl Clone for MemStore {
    fn clone(&self) -> Self {
        Self {
            state: RwLock::new(self.state.read().clone()),
            trie: RwLock::new(self.trie.read().clone()),
        }
    }
}

impl core::fmt::Debug for MemStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (s, t) = (self.state.read(), self.trie.read());
        f.debug_struct("MemStore")
            .field("kvs", &s.kvs.len())
            .field("used_slots", &s.used_slots.len())
            .field("trie", &t.len())
            .finish()
    }
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_state(&self, updates: StateUpdates) {
        let mut s = self.state.write();
        for (key, (old_v, new_v)) in updates.data {
            if !key.is_in_meta_bucket() {
                let bid = key.bucket_id();
                match (old_v.is_some(), new_v.is_some()) {
                    (false, true) => *s.used_slots.entry(bid).or_insert(0) += 1,
                    (true, false) => {
                        if let Some(c) = s.used_slots.get_mut(&bid) {
                            *c = c.saturating_sub(1);
                        }
                    }
                    _ => {}
                }
            }
            match new_v {
                Some(v) => {
                    s.kvs.insert(key, v);
                }
                None => {
                    s.kvs.remove(&key);
                }
            }
        }
    }

    pub fn update_trie(&self, updates: TrieUpdates) {
        let mut trie = self.trie.write();
        for (id, (_, new_v)) in updates {
            trie.insert(id, new_v);
        }
    }
}

impl StateReader for MemStore {
    type Error = SaltError;
    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        Ok(self.state.read().kvs.get(&key).cloned())
    }
    fn entries(
        &self,
        range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        Ok(self
            .state
            .read()
            .kvs
            .range(range)
            .map(|(k, v)| (*k, v.clone()))
            .collect())
    }
    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        let s = self.state.read();
        let mut meta = match s.kvs.get(&bucket_metadata_key(bucket_id)) {
            Some(v) => v.try_into()?,
            None => BucketMeta::default(),
        };
        meta.used = Some(*s.used_slots.get(&bucket_id).unwrap_or(&0));
        Ok(meta)
    }
    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        Ok(if is_valid_data_bucket(bucket_id) {
            *self.state.read().used_slots.get(&bucket_id).unwrap_or(&0)
        } else {
            0
        })
    }
    fn plain_value_fast(&self, _: &[u8]) -> Result<SaltKey, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "MemStore::plain_value_fast",
        })
    }
}

impl TrieReader for MemStore {
    type Error = SaltError;
    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        Ok(self
            .trie
            .read()
            .get(&node_id)
            .copied()
            .unwrap_or_else(|| default_commitment(node_id)))
    }
    fn node_entries(
        &self,
        range: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        Ok(self
            .trie
            .read()
            .range(range)
            .map(|(k, v)| (*k, *v))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn mem_store_state_trie_and_clone_snapshot() {
        let (store, b) = (MemStore::new(), NUM_META_BUCKETS as BucketId + 256);
        assert!(store.entries(METADATA_KEYS_RANGE).unwrap().is_empty());
        assert_eq!(
            store.metadata(b).unwrap(),
            BucketMeta {
                used: Some(0),
                ..Default::default()
            }
        );
        let (val, mk) = (SaltValue::new(&[1; 32], &[2; 32]), bucket_metadata_key(b));
        let [k1, k2, k3] = [(b, 1).into(), (b, 2).into(), (b, 3).into()];
        let m42 = BucketMeta {
            nonce: 42,
            capacity: 1024,
            used: None,
        };
        let apply = |data: &[_]| {
            store.update_state(StateUpdates {
                data: data.iter().cloned().collect(),
            });
        };
        apply(&[
            (mk, (None, Some(m42.into()))),
            (k1, (None, Some(val.clone()))),
            (k2, (None, Some(val.clone()))),
            (k3, (None, None)),
            ((1000, 0).into(), (None, Some(val.clone()))),
        ]);
        assert_eq!(
            (
                store.bucket_used_slots(b).unwrap(),
                store.bucket_used_slots(1000).unwrap(),
                store.bucket_used_slots(NUM_BUCKETS as u32).unwrap()
            ),
            (2, 0, 0)
        );
        assert_eq!(
            store.metadata(b).unwrap(),
            BucketMeta {
                used: Some(2),
                ..m42
            }
        );
        apply(&[
            (k1, (Some(val.clone()), Some(val.clone()))),
            (k2, (Some(val.clone()), None)),
            (k3, (None, Some(val.clone()))),
            ((NUM_META_BUCKETS as u32, 7).into(), (Some(val), None)),
        ]);
        assert!(
            store.value(k1).unwrap().is_some()
                && store.value(k2).unwrap().is_none()
                && store.value(k3).unwrap().is_some()
                && store.bucket_used_slots(b).unwrap() == 2
        );

        assert_eq!(store.commitment(42).unwrap(), default_commitment(42));
        store.update_trie(vec![(42, ([0; 64], [1; 64])), (42, ([1; 64], [3; 64]))]);
        assert_eq!(
            (
                store.commitment(42).unwrap(),
                store.node_entries(40..45).unwrap()
            ),
            ([3; 64], vec![(42, [3; 64])])
        );
        let (k, v1, v2) = (
            (NUM_META_BUCKETS as u32, 9).into(),
            SaltValue::new(&[1; 20], &[1; 32]),
            SaltValue::new(&[2; 20], &[2; 32]),
        );
        apply(&[(k, (None, Some(v1.clone())))]);
        let snap = store.clone();
        apply(&[(k, (Some(v1.clone()), Some(v2.clone())))]);
        store.update_trie(vec![(42, ([3; 64], [4; 64]))]);
        assert_eq!(
            (snap.value(k).unwrap(), snap.commitment(42).unwrap()),
            (Some(v1), [3; 64])
        );
        assert_eq!(
            (store.value(k).unwrap(), store.commitment(42).unwrap()),
            (Some(v2), [4; 64])
        );
    }
}
