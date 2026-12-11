//! Immutable empty storage backend returning default state and trie commitments.

use crate::{
    constant::*,
    traits::{StateReader, TrieReader},
    types::*,
};
use core::ops::{Range, RangeInclusive};
use std::vec::Vec;

/// Empty SALT storage backend containing no accounts or storage entries.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct EmptySalt;

impl StateReader for EmptySalt {
    type Error = SaltError;

    fn value(&self, _key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        Ok(None)
    }

    fn entries(
        &self,
        _range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        Ok(Vec::new())
    }

    fn metadata(&self, _bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        Ok(BucketMeta {
            used: Some(0),
            ..BucketMeta::default()
        })
    }

    fn plain_value_fast(&self, _plain_key: &[u8]) -> Result<SaltKey, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "EmptySalt::plain_value_fast",
        })
    }
}

impl TrieReader for EmptySalt {
    type Error = SaltError;

    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        Ok(default_commitment(node_id))
    }

    fn node_entries(
        &self,
        _range: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_salt_readers() {
        let s = EmptySalt;
        let bid = NUM_META_BUCKETS as BucketId;
        assert_eq!(s.value(SaltKey::from((1000, 0))).unwrap(), None);
        assert!(s
            .entries(SaltKey(0)..=SaltKey(u64::MAX))
            .unwrap()
            .is_empty());
        assert_eq!(s.bucket_used_slots(bid).unwrap(), 0);
        assert_eq!(
            s.metadata(bid).unwrap(),
            BucketMeta {
                used: Some(0),
                ..BucketMeta::default()
            }
        );
        assert_eq!(
            s.plain_value_fast(b"missing"),
            Err(SaltError::UnsupportedOperation {
                operation: "EmptySalt::plain_value_fast"
            })
        );
        assert_eq!(s.commitment(0).unwrap(), default_commitment(0));
        assert!(s.node_entries(0..10).unwrap().is_empty());
    }
}
