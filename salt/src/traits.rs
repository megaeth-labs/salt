//! Core traits for SALT state and trie storage.
use crate::{
    constant::{BUCKET_SLOT_ID_MASK, MAX_SUBTREE_LEVELS, METADATA_BUCKET_LEVEL, NUM_META_BUCKETS},
    types::{
        is_valid_data_bucket, subtree_root_level, BucketMeta, CommitmentBytes, NodeId, SaltKey,
        SaltValue,
    },
    BucketId,
};
use core::{
    error::Error,
    fmt::Debug,
    ops::{Range, RangeInclusive},
};
use std::vec::Vec;

/// Read-only access to SALT state storage (see [`MemStore`](crate::MemStore)).
#[auto_impl::auto_impl(&, Arc)]
pub trait StateReader: Debug + Send + Sync {
    type Error: Debug + Send + Sync + Error + 'static;

    /// Returns the stored value at `key`, or `None` if absent.
    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error>;

    /// Returns all non-empty entries in `range`, ordered by key.
    fn entries(
        &self,
        range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error>;

    /// Returns metadata for data bucket `bucket_id` (defaulting if unset).
    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error>;

    /// Returns occupied slot count for data bucket `bucket_id` (0 for meta/invalid buckets).
    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        if !is_valid_data_bucket(bucket_id) {
            return Ok(0);
        }
        let entries = self.entries(
            SaltKey::from((bucket_id, 0u64))..=SaltKey::from((bucket_id, BUCKET_SLOT_ID_MASK)),
        )?;
        Ok(entries.len() as u64)
    }

    /// Fast lookup from plain key to [`SaltKey`] for partial-state backends (e.g. witnesses).
    fn plain_value_fast(&self, plain_key: &[u8]) -> Result<SaltKey, Self::Error>;

    /// Returns the number of levels (1..=5) in `bucket_id`'s subtree.
    fn get_subtree_levels(&self, bucket_id: BucketId) -> Result<usize, Self::Error> {
        if bucket_id < NUM_META_BUCKETS as u32 {
            return Ok(usize::from(METADATA_BUCKET_LEVEL));
        }
        Ok(MAX_SUBTREE_LEVELS - subtree_root_level(self.metadata(bucket_id)?.capacity))
    }
}

/// Read-only access to SALT trie commitments (see [`MemStore`](crate::MemStore)).
#[auto_impl::auto_impl(&, Arc)]
pub trait TrieReader: Sync {
    type Error: Debug + Send + Sync + Error + 'static;

    /// Returns the 64-byte commitment for `node_id` (or its default commitment if unset).
    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error>;

    /// Returns all explicitly stored `(node_id, commitment)` pairs in `range`, ordered by id.
    fn node_entries(
        &self,
        range: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bucket_metadata_key, constant::NUM_BUCKETS, mem_store::MemStore,
        state::updates::StateUpdates, types::SaltError,
    };
    use spin::RwLock;

    #[derive(Debug)]
    struct Mock {
        entries: Vec<(SaltKey, SaltValue)>,
        ranges: RwLock<Vec<RangeInclusive<SaltKey>>>,
        meta: Result<BucketMeta, SaltError>,
    }

    impl StateReader for Mock {
        type Error = SaltError;
        fn value(&self, _: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
            Ok(None)
        }
        fn entries(
            &self,
            range: RangeInclusive<SaltKey>,
        ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
            self.ranges.write().push(range);
            Ok(self.entries.clone())
        }
        fn metadata(&self, _: BucketId) -> Result<BucketMeta, Self::Error> {
            self.meta.clone()
        }
        fn plain_value_fast(&self, _: &[u8]) -> Result<SaltKey, Self::Error> {
            Err(SaltError::UnsupportedOperation {
                operation: "Mock::plain_value_fast",
            })
        }
    }

    #[test]
    fn subtree_levels_and_used_slots_defaults() {
        let (store, bid) = (MemStore::new(), NUM_META_BUCKETS as u32);
        assert!([0u32, 1000, bid - 1, bid + 1000]
            .into_iter()
            .all(|b| store.get_subtree_levels(b).unwrap() == 1));
        for (cap, exp) in [
            (1, 1),
            (256, 1),
            (257, 2),
            (65536, 2),
            (65537, 3),
            (16777216, 3),
            (16777217, 4),
            (4294967296, 4),
            (4294967297, 5),
        ] {
            let mut u = StateUpdates::default();
            u.add(
                bucket_metadata_key(bid),
                None,
                Some(
                    BucketMeta {
                        nonce: 0,
                        capacity: cap,
                        used: Some(0),
                    }
                    .into(),
                ),
            );
            store.update_state(u);
            assert_eq!(store.get_subtree_levels(bid).unwrap(), exp);
        }
        let empty = Mock {
            entries: Vec::new(),
            ranges: RwLock::new(Vec::new()),
            meta: Ok(BucketMeta::default()),
        };
        assert!([0, bid - 1, NUM_BUCKETS as BucketId]
            .into_iter()
            .all(|id| empty.bucket_used_slots(id).unwrap() == 0));
        assert!(empty.ranges.read().is_empty());

        let mock = Mock {
            entries: (1..=3)
                .map(|i| {
                    (
                        (bid, i).into(),
                        SaltValue::new(&[i as u8; 20], &[i as u8; 32]),
                    )
                })
                .collect(),
            ranges: RwLock::new(Vec::new()),
            meta: Err(SaltError::InvalidFormat {
                message: "metadata failed",
            }),
        };
        assert_eq!(mock.bucket_used_slots(bid).unwrap(), 3);
        let rs = mock.ranges.read();
        assert_eq!(
            (rs.len(), *rs[0].start(), *rs[0].end()),
            (1, (bid, 0).into(), (bid, BUCKET_SLOT_ID_MASK).into())
        );
        assert!(matches!(
            mock.get_subtree_levels(bid),
            Err(SaltError::InvalidFormat {
                message: "metadata failed"
            })
        ));
    }
}
