//! Salt witness for stateless validation against a state root.
use crate::{
    constant::ROOT_NODE_ID,
    proof::{ProofError, SaltProof},
    traits::{StateReader, TrieReader},
    types::*,
};
use core::ops::{Range, RangeInclusive};
use salt_macros::{iter, join, prelude::*};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, format, vec::Vec};
/// Curated subset of state paired with its authenticating [`SaltProof`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SaltWitness {
    pub kvs: BTreeMap<SaltKey, Option<SaltValue>>,
    pub proof: SaltProof,
}
impl SaltWitness {
    pub fn create<Store: StateReader + TrieReader>(
        keys: &[SaltKey],
        store: &Store,
    ) -> Result<SaltWitness, ProofError> {
        let (kvs, proof) = join!(
            || iter!(keys)
                .map(|&sk| {
                    let v = (if sk.is_in_meta_bucket() {
                        store
                            .metadata(bucket_id_from_metadata_key(sk))
                            .map(|m| Some(m.into()))
                    } else {
                        store.value(sk)
                    })
                    .map_err(|e| ProofError::StateReadError {
                        reason: format!("Failed to read key: {e:?}"),
                    })?;
                    Ok((sk, v))
                })
                .collect::<Result<BTreeMap<_, _>, _>>(),
            || SaltProof::create(keys.iter().copied(), store)
        );
        Ok(SaltWitness {
            kvs: kvs?,
            proof: proof?,
        })
    }
    pub fn state_root(&self) -> Result<ScalarBytes, ProofError> {
        Ok(hash_commitment(
            self.commitment(ROOT_NODE_ID)
                .map_err(|_| ProofError::MissingRootCommitment)?,
        ))
    }
    pub fn verify_proof(&self) -> Result<(), ProofError> {
        self.proof.check(&self.kvs, self.state_root()?)
    }
}
impl StateReader for SaltWitness {
    type Error = SaltError;
    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        self.kvs
            .get(&key)
            .cloned()
            .ok_or(SaltError::NotInWitness { what: "Key" })
    }
    fn entries(
        &self,
        _: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "SaltWitness::Range queries",
        })
    }
    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        match self.kvs.get(&bucket_metadata_key(bucket_id)) {
            Some(Some(sv)) => BucketMeta::try_from(sv).map_err(|_| SaltError::InvalidFormat {
                message: "Failed to decode metadata from SaltValue",
            }),
            Some(None) => unreachable!("Metadata should never be stored as None in witness"),
            None => Err(SaltError::NotInWitness { what: "Metadata" }),
        }
    }
    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        if !is_valid_data_bucket(bucket_id) {
            return Ok(0);
        }
        let mut used = 0u64;
        for slot in 0..self.metadata(bucket_id)?.capacity {
            used += u64::from(self.value(SaltKey::from((bucket_id, slot)))?.is_some());
        }
        Ok(used)
    }
    fn plain_value_fast(&self, _: &[u8]) -> Result<SaltKey, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "SaltWitness::plain_value_fast",
        })
    }
    fn get_subtree_levels(&self, bucket_id: BucketId) -> Result<usize, Self::Error> {
        self.proof
            .subtree_levels(bucket_id)
            .ok_or(SaltError::NotInWitness {
                what: "Bucket root",
            })
    }
}
impl TrieReader for SaltWitness {
    type Error = SaltError;
    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.proof
            .node_commitment(node_id)
            .ok_or(SaltError::NotInWitness { what: "Trie node" })
    }
    fn node_entries(
        &self,
        _: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "SaltWitness::Range queries",
        })
    }
}

#[cfg(test)]
pub(crate) use tests::{create_mock_proof, create_witness};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        constant::{MIN_BUCKET_SIZE, NUM_META_BUCKETS},
        mem_store::MemStore,
        proof::{test_utils::*, SerdeCommitment},
        state::{state::EphemeralSaltState, updates::StateUpdates},
        trie::trie::StateRoot,
    };
    use banderwagon::{Element, Fr};
    use rand::{rngs::StdRng, SeedableRng};
    use std::vec;
    pub fn create_mock_proof() -> SaltProof {
        SaltProof::create([SaltKey(0)], &crate::empty_salt::EmptySalt).unwrap()
    }
    pub fn create_witness(
        bid: BucketId,
        meta: Option<BucketMeta>,
        slots: Vec<(u64, Option<SaltValue>)>,
    ) -> SaltWitness {
        let mut kvs: BTreeMap<_, _> = slots
            .into_iter()
            .map(|(s, v)| ((bid, s).into(), v))
            .collect();
        if let Some(m) = meta {
            kvs.insert(bucket_metadata_key(bid), Some(m.into()));
        }
        SaltWitness {
            kvs,
            proof: create_mock_proof(),
        }
    }
    fn random_kvs(l: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        let mut rng = StdRng::seed_from_u64(42);
        (0..l)
            .map(|i| {
                (
                    mock_data(&mut rng, if i < l / 2 { 20 } else { 52 }),
                    Some(mock_data(&mut rng, if i < l / 2 { 40 } else { 32 })),
                )
            })
            .collect()
    }
    #[test]
    fn stateless_execution_tamper_and_reader_security() {
        let (store, init_kvs) = (MemStore::new(), random_kvs(1000));
        let (_, old_root) = commit_kvs(&store, init_kvs.iter().map(|(k, v)| (k, v)));
        let new_kvs = random_kvs(100);
        let mut state = EphemeralSaltState::new(&store).cache_read();
        let su = state
            .update_fin(new_kvs.iter().map(|(k, v)| (k, v)))
            .unwrap();
        let (new_root, mut tu) = StateRoot::new(&store).update_fin(&su).unwrap();
        let keys: Vec<_> = state.cache.keys().copied().collect();
        let mut w = SaltWitness::create(&keys, &store).unwrap();
        assert_eq!(old_root, w.state_root().unwrap());
        w.verify_proof().unwrap();
        for &k in &keys {
            let exp = store
                .value(k)
                .unwrap()
                .or_else(|| k.is_in_meta_bucket().then(|| BucketMeta::default().into()));
            assert_eq!(w.value(k).unwrap(), exp);
        }
        let pu = EphemeralSaltState::new(&w)
            .update_fin(new_kvs.iter().map(|(k, v)| (k, v)))
            .unwrap();
        let (pr, mut ptu) = StateRoot::new(&w).update_fin(&pu).unwrap();
        tu.sort_unstable_by_key(|(a, _)| *a);
        ptu.sort_unstable_by_key(|(a, _)| *a);
        assert_eq!((&su, &tu, new_root), (&pu, &ptu, pr));
        w.kvs.insert(
            *su.data.keys().next().unwrap(),
            Some(SaltValue::new(&[0xaa; 20], &[0xbb; 40])),
        );
        assert!(w.verify_proof().is_err());
        let empty = MemStore::new();
        let (er, _) = StateRoot::new(&empty)
            .update_fin(&StateUpdates::default())
            .unwrap();
        let mw = SaltWitness::create(&[bucket_metadata_key(100000)], &empty).unwrap();
        assert!(mw.state_root().unwrap() == er && mw.verify_proof().is_ok());
        let (val, b1) = (mock_salt_value(), NUM_META_BUCKETS as u32);
        let m42 = BucketMeta {
            nonce: 42,
            capacity: 512,
            used: Some(10),
        };
        let got_m = create_witness(b1, Some(m42), vec![]).metadata(b1).unwrap();
        assert_eq!((got_m.nonce, got_m.capacity), (42, 512));
        let w_empty = SaltWitness {
            kvs: BTreeMap::new(),
            proof: create_mock_proof(),
        };
        assert_eq!(
            w_empty.metadata(b1).unwrap_err(),
            SaltError::NotInWitness { what: "Metadata" }
        );
        assert_eq!(
            w_empty.get_subtree_levels(b1).unwrap_err(),
            SaltError::NotInWitness {
                what: "Bucket root"
            }
        );
        assert!(
            w_empty.plain_value_fast(b"k").is_err()
                && w_empty.bucket_used_slots(b1 - 1).unwrap() == 0
        );
        let wsec = create_witness(100000, None, vec![(1, Some(val.clone())), (2, None)]);
        assert!(matches!(wsec.value((100000, 1).into()), Ok(Some(_))));
        assert!(matches!(wsec.value((100000, 2).into()), Ok(None)));
        assert!(
            wsec.value((100000, 3).into()).is_err()
                && wsec
                    .entries((100000, 1).into()..=(100000, 3).into())
                    .is_err()
        );
        let mut wmiss = create_witness(100000, Some(BucketMeta::default()), vec![(0, None)]);
        wmiss.proof.parents_commitments.remove(ROOT_NODE_ID);
        assert!(matches!(
            wmiss.state_root(),
            Err(ProofError::MissingRootCommitment)
        ));
        let m4 = Some(BucketMeta {
            nonce: 0,
            capacity: 4,
            used: None,
        });
        let full = create_witness(
            100000,
            m4,
            vec![
                (0, Some(val.clone())),
                (1, None),
                (2, Some(val.clone())),
                (3, None),
            ],
        );
        let part = create_witness(100000, m4, vec![(0, Some(val.clone())), (1, None)]);
        let def_f = create_witness(
            100000,
            Some(BucketMeta::default()),
            (0..MIN_BUCKET_SIZE as u64)
                .map(|s| (s, (s % 3 == 0).then(|| val.clone())))
                .collect(),
        );
        assert_eq!(full.bucket_used_slots(100000).unwrap(), 2);
        assert_eq!(
            part.bucket_used_slots(100000).unwrap_err(),
            SaltError::NotInWitness { what: "Key" }
        );
        assert_eq!(
            def_f.bucket_used_slots(100000).unwrap(),
            (MIN_BUCKET_SIZE as u64).div_ceil(3)
        );
        let mut proof = create_mock_proof();
        let c1 = SerdeCommitment::from(Element::prime_subgroup_generator() * Fr::from(1u64));
        proof.parents_commitments = [(12345, c1)].into();
        let wt = SaltWitness {
            kvs: BTreeMap::new(),
            proof,
        };
        assert!(
            wt.commitment(12345).unwrap() == c1.as_bytes()
                && wt.commitment(99999).is_err()
                && wt.node_entries(0..1000).is_err()
        );
    }
    #[test]
    #[should_panic(expected = "Metadata should never be stored as None")]
    fn test_metadata_none_entry_panics() {
        let bid = NUM_META_BUCKETS as BucketId;
        let _ = SaltWitness {
            kvs: [(bucket_metadata_key(bid), None)].into(),
            proof: create_mock_proof(),
        }
        .metadata(bid);
    }
}
