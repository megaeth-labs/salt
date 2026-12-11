//! High-level plain-key witness generation and verification over [`SaltWitness`].

use crate::{
    constant::MIN_BUCKET_SIZE,
    proof::{salt_witness::SaltWitness, ProofError},
    state::{hasher, state::EphemeralSaltState},
    traits::{StateReader, TrieReader},
    types::*,
};
use core::ops::{Range, RangeInclusive};
use hashbrown::HashMap;
use std::{collections::BTreeMap, format, string::String, vec::Vec};

/// Cryptographic witness for stateless execution and post-state root computation.
#[derive(Clone, Debug)]
pub struct Witness {
    pub(crate) direct_lookup_tbl: HashMap<Vec<u8>, SaltKey>,
    pub salt_witness: SaltWitness,
    used_slots: HashMap<BucketId, u64>,
}

impl PartialEq for Witness {
    fn eq(&self, other: &Self) -> bool {
        self.direct_lookup_tbl == other.direct_lookup_tbl && self.salt_witness == other.salt_witness
    }
}

impl From<SaltWitness> for Witness {
    fn from(salt_witness: SaltWitness) -> Self {
        let (mut tbl, mut used_slots) = (HashMap::new(), HashMap::new());
        let (mut cur_b, mut slots, mut used, mut last) = (0u32, 0u64, 0u64, 0u64);
        let mut flush = |b: BucketId, sl: u64, u: u64, l: SlotId| {
            if sl >= MIN_BUCKET_SIZE as u64 {
                if let Some(Some(m)) = salt_witness.kvs.get(&bucket_metadata_key(b)) {
                    if BucketMeta::try_from(m)
                        .is_ok_and(|bm| sl == bm.capacity && l + 1 == bm.capacity)
                    {
                        used_slots.insert(b, u);
                    }
                }
            }
        };
        for (&sk, val) in &salt_witness.kvs {
            if sk.is_in_meta_bucket() {
                continue;
            }
            if sk.bucket_id() != cur_b {
                flush(cur_b, slots, used, last);
                (cur_b, slots, used) = (sk.bucket_id(), 0, 0);
            }
            slots += 1;
            used += u64::from(val.is_some());
            last = sk.slot_id();
            if let Some(sv) = val {
                tbl.insert(sv.key().to_vec(), sk);
            }
        }
        flush(cur_b, slots, used, last);
        Witness {
            direct_lookup_tbl: tbl,
            salt_witness,
            used_slots,
        }
    }
}

impl Witness {
    pub fn create<'b, Store: StateReader + TrieReader>(
        bucket_ids: impl IntoIterator<Item = BucketId>,
        lookups: impl IntoIterator<Item = &'b Vec<u8>>,
        updates: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        store: &Store,
    ) -> Result<Witness, ProofError> {
        let mut keys: Vec<_> = bucket_ids.into_iter().map(bucket_metadata_key).collect();
        let mut tbl = HashMap::new();
        (|| -> Result<(), <Store as StateReader>::Error> {
            let (mut state, mut rec) = (
                EphemeralSaltState::new(store),
                EphemeralSaltState::new(store).cache_read(),
            );
            for pk in lookups {
                let bid = hasher::bucket_id(pk);
                let meta = store.metadata(bid)?;
                if let Some((slot, _)) = state.shi_find(bid, meta.nonce, meta.capacity, pk)? {
                    let sk = SaltKey::from((bid, slot));
                    tbl.insert(pk.clone(), sk);
                    keys.push(sk);
                } else {
                    rec.plain_value(pk)?;
                }
            }
            let ins_del: Vec<_> = updates
                .iter()
                .filter_map(|(pk, nv)| {
                    let bid = hasher::bucket_id(pk);
                    let meta = store.metadata(bid).ok()?;
                    match state.shi_find(bid, meta.nonce, meta.capacity, pk).ok()? {
                        Some((slot, _)) if nv.is_some() => {
                            let sk = SaltKey::from((bid, slot));
                            tbl.insert(pk.clone(), sk);
                            keys.push(sk);
                            None
                        }
                        _ => Some((pk, nv)),
                    }
                })
                .collect();
            let su = rec.update(ins_del)?;
            let old_caps: HashMap<_, _> = su
                .data
                .range(METADATA_KEYS_RANGE)
                .filter_map(|(&k, (old, _))| {
                    Some((
                        bucket_id_from_metadata_key(k),
                        BucketMeta::try_from(old.as_ref()?).ok()?.capacity,
                    ))
                })
                .collect();
            keys.extend(rec.into_accessed_keys().filter(|k| {
                old_caps
                    .get(&k.bucket_id())
                    .is_none_or(|&c| k.slot_id() < c)
            }));
            Ok(())
        })()
        .map_err(|e| ProofError::StateReadError {
            reason: format!("{e:?}"),
        })?;

        Ok(Witness {
            direct_lookup_tbl: tbl,
            salt_witness: SaltWitness::create(&keys, store)?,
            used_slots: HashMap::new(),
        })
    }

    pub fn state_root(&self) -> Result<ScalarBytes, ProofError> {
        self.salt_witness.state_root()
    }

    /// Verifies the cryptographic proof and checks every `direct_lookup_tbl` entry matches its slot.
    pub fn verify(&self) -> Result<(), ProofError> {
        self.salt_witness.verify_proof()?;
        for (pk, &sk) in &self.direct_lookup_tbl {
            match self.salt_witness.value(sk) {
                Ok(Some(sv)) if sv.key() == pk.as_slice() => {}
                _ => {
                    return Err(ProofError::InvalidLookupTable {
                        reason: format!(
                            "Key claimed to exist but not found: {:?}",
                            String::from_utf8_lossy(pk)
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

impl StateReader for Witness {
    type Error = SaltError;
    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        self.salt_witness.value(key)
    }
    fn entries(
        &self,
        range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        self.salt_witness.entries(range)
    }
    fn metadata(&self, bucket_id: BucketId) -> Result<BucketMeta, Self::Error> {
        self.salt_witness.metadata(bucket_id)
    }
    fn get_subtree_levels(&self, bucket_id: BucketId) -> Result<usize, Self::Error> {
        self.salt_witness.get_subtree_levels(bucket_id)
    }
    fn bucket_used_slots(&self, bucket_id: BucketId) -> Result<u64, Self::Error> {
        self.used_slots
            .get(&bucket_id)
            .copied()
            .map(Ok)
            .unwrap_or_else(|| self.salt_witness.bucket_used_slots(bucket_id))
    }
    fn plain_value_fast(&self, plain_key: &[u8]) -> Result<SaltKey, Self::Error> {
        self.direct_lookup_tbl
            .get(plain_key)
            .copied()
            .ok_or(SaltError::NotInWitness { what: "Plain key" })
    }
}

impl TrieReader for Witness {
    type Error = SaltError;
    fn commitment(&self, node_id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.salt_witness.commitment(node_id)
    }
    fn node_entries(
        &self,
        range: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        self.salt_witness.node_entries(range)
    }
}

#[cfg(test)]
#[allow(clippy::cloned_ref_to_slice_refs)]
mod tests {
    use super::*;
    use crate::{
        empty_salt::EmptySalt,
        mem_store::MemStore,
        proof::{salt_witness::create_mock_proof, test_utils::*},
        state::updates::StateUpdates,
        trie::trie::StateRoot,
    };
    use hashbrown::HashSet;
    use rand::{rngs::StdRng, SeedableRng};

    const MIN: u64 = MIN_BUCKET_SIZE as u64;
    const KNOWN_KEYS: [&str; 10] = [
        "30013e20749dbf308bb0adfbc9c05292d4d4483e2a46e66299fe05e1366077850dd79609ef4edb39522f723eecd4395181205e1c",
        "9add9f125ce5120c4e2cad2e9d19564ad87c7bb349a446889c5cfb90747f1876ee169e7ddc5841d0b2cae52c38570c88ef86af78",
        "34dc3a5a6e4dad4a7a669bab190268414cbb7a3e",
        "a46114225e2e3b48fed4b1e3265714c950773f946d07930fa8f2d464a072ab50825262d7b7744ee1304ad291bf05cafece8dfb8c",
        "25e5a775f715283fd43ae1823e87a390d2ead5f3e7dda49847b3fce551aa06cebf9943b6435952d216e938c6d0f9a4b21bf0a2d7",
        "b3ecbc175a982e6a708ef45ed6dafd136893f0e2e5afcdf97ad0b8f847fc89ad82252f3cc5e5e140d15b506bbc68f931dbfcd4b1",
        "020db57b7ff28a4fe241ba6c0aaea1de1fea31b17d944562be1a4e7cd377388508c51fb535747b265fd85aaf0514dda062c5c006",
        "952d9251d419562132b1fb3e6e50b1f57e987034308010e3e18117dc7a24001aa23372a3649e92d7d3491eb5a0aeb02634a9ff0a",
        "42e96fbca09650550a299596596b29d80508ff04cee8315827da232b49835f5cec90209fb5d815abb181f9cadf5aed0b37e5e50c",
        "9fa13b11760df3472082152d18c6d66289cdbfacc61484c2fa85d945282dfaeb9f400a4f8e11fccd53c533286cd5534fc1ec398c",
    ];
    fn known(i: usize) -> Vec<u8> {
        hex::decode(KNOWN_KEYS[i]).unwrap()
    }

    fn setup_keys(ids: &[usize], store: &MemStore) -> [u8; 32] {
        let kvs: Vec<_> = ids
            .iter()
            .map(|&i| {
                let k = known(i);
                (k.clone(), Some(k[..20].to_vec()))
            })
            .collect();
        commit_kvs(store, kvs.iter().map(|(k, v)| (k, v))).1
    }

    fn wit_bucket(
        kvs: &mut BTreeMap<SaltKey, Option<SaltValue>>,
        bid: BucketId,
        cap: u64,
        slots: impl IntoIterator<Item = u64>,
        used: u64,
    ) {
        kvs.insert(
            bucket_metadata_key(bid),
            Some(
                BucketMeta {
                    capacity: cap,
                    ..Default::default()
                }
                .into(),
            ),
        );
        for s in slots {
            kvs.insert(
                (bid, s).into(),
                (s < used).then(|| SaltValue::new(&s.to_le_bytes(), &[2u8; 32])),
            );
        }
    }

    #[test]
    fn witness_serde_tamper_used_slots_and_updates() {
        let mut rng = StdRng::seed_from_u64(42);
        let kvs: HashMap<_, _> = (0..64)
            .map(|i| {
                (
                    mock_data(&mut rng, if i < 32 { 20 } else { 52 }),
                    Some(mock_data(&mut rng, if i < 32 { 40 } else { 32 })),
                )
            })
            .collect();
        let store = MemStore::new();
        let (_, root) = commit_kvs(&store, &kvs);
        let w = Witness::create([], kvs.keys(), &BTreeMap::new(), &store).unwrap();
        let enc = enc_legacy(&w.salt_witness);
        assert_eq!(
            enc,
            enc_legacy(
                &Witness::create([], kvs.keys(), &BTreeMap::new(), &store)
                    .unwrap()
                    .salt_witness
            )
        );
        let rec = Witness::from(dec_legacy::<SaltWitness>(&enc).unwrap());
        assert_eq!((&w, root), (&rec, rec.state_root().unwrap()));
        rec.verify().unwrap();

        let (s2, keys) = (MemStore::new(), [7, 8, 9].map(known));
        let r2 = setup_keys(&[7, 8, 9], &s2);
        let mut w2 = Witness::create([], &keys, &BTreeMap::new(), &s2).unwrap();
        assert_eq!(w2.state_root().unwrap(), r2);
        assert_eq!(w2.direct_lookup_tbl.len(), 3);
        assert_eq!(
            w2.salt_witness.kvs.keys().collect::<HashSet<_>>(),
            w2.direct_lookup_tbl.values().collect::<HashSet<_>>()
        );
        w2.verify().unwrap();
        let sk = w2.direct_lookup_tbl[&keys[0]];
        w2.direct_lookup_tbl
            .insert(keys[0].clone(), (sk.bucket_id(), sk.slot_id() + 1).into());
        assert!(matches!(
            w2.verify(),
            Err(ProofError::InvalidLookupTable { .. })
        ));
        let empty_w = Witness::from(SaltWitness {
            kvs: BTreeMap::new(),
            proof: create_mock_proof(),
        });
        assert_eq!(
            empty_w.plain_value_fast(b"x"),
            Err(SaltError::NotInWitness { what: "Plain key" })
        );

        let mut bkvs = BTreeMap::new();
        wit_bucket(&mut bkvs, 100_000, MIN, 0..MIN, 3);
        wit_bucket(&mut bkvs, 100_001, 2 * MIN, 0..2 * MIN, 300);
        wit_bucket(&mut bkvs, 100_002, MIN, 0..MIN - 1, 3);
        wit_bucket(&mut bkvs, 200_000, MIN, (0..MIN - 1).chain([300]), 3);
        wit_bucket(&mut bkvs, 300_000, MIN, 0..MIN, 0);
        let mut w = Witness::from(SaltWitness {
            kvs: bkvs,
            proof: create_mock_proof(),
        });
        assert_eq!(
            w.used_slots,
            HashMap::from([(100_000, 3), (100_001, 300), (300_000, 0)])
        );
        let unk = Err(SaltError::NotInWitness { what: "Key" });
        for (b, e) in [
            (100_000, Ok(3)),
            (100_001, Ok(300)),
            (100_002, unk.clone()),
            (200_000, unk),
            (300_000, Ok(0)),
        ] {
            assert_eq!(w.bucket_used_slots(b), e);
            assert_eq!(w.salt_witness.bucket_used_slots(b), e);
        }
        let mut no_cnt = w.clone();
        no_cnt.used_slots.clear();
        assert_eq!(no_cnt, w);
        w.used_slots.insert(100_000, 7);
        assert_eq!(w.bucket_used_slots(100_000), Ok(7));

        let mut bad = BTreeMap::new();
        for b in [100_000, 200_000, 300_000] {
            wit_bucket(&mut bad, b, MIN, 0..MIN, 3);
        }
        bad.remove(&bucket_metadata_key(100_000));
        bad.insert(bucket_metadata_key(200_000), None);
        bad.insert(
            bucket_metadata_key(300_000),
            Some(SaltValue::new(&[9; 3], &[])),
        );
        let wb = Witness::from(SaltWitness {
            kvs: bad,
            proof: create_mock_proof(),
        });
        assert!(wb.used_slots.is_empty() && wb.bucket_used_slots(300_000).is_err());
        assert_eq!(
            wb.bucket_used_slots(100_000),
            Err(SaltError::NotInWitness { what: "Metadata" })
        );

        let updates: BTreeMap<_, _> = (0..230)
            .map(|_| (mock_data(&mut rng, 32), Some(mock_data(&mut rng, 32))))
            .collect();
        let s3 = MemStore::new();
        let w3 = Witness::create([], core::iter::empty(), &updates, &s3).unwrap();
        let su = EphemeralSaltState::new(&s3).update_fin(&updates).unwrap();
        s3.update_state(su.clone());
        let wu = EphemeralSaltState::new(&w3).update_fin(&updates).unwrap();
        assert_eq!(
            StateRoot::new(&s3).update_fin(&su).unwrap().0,
            StateRoot::new(&w3).update_fin(&wu).unwrap().0
        );
        let dels: BTreeMap<_, _> = updates.keys().map(|k| (k.clone(), None)).collect();
        let wd = Witness::create([], core::iter::empty(), &dels, &EmptySalt).unwrap();
        let mut ws = EphemeralSaltState::new(&wd);
        assert!(updates.keys().all(|k| ws.plain_value(k).unwrap().is_none()));

        let (bids, nm, s4) = (
            [65536, 100_000, 16_777_215],
            BucketMeta {
                capacity: 8 * MIN,
                ..Default::default()
            },
            MemStore::new(),
        );
        let mu = StateUpdates {
            data: bids
                .iter()
                .map(|&id| {
                    (
                        bucket_metadata_key(id),
                        (Some(BucketMeta::default().into()), Some(nm.into())),
                    )
                })
                .collect(),
        };
        let r4 = apply_block(&s4, mu);
        let w4 = Witness::create(bids, [], &BTreeMap::new(), &s4).unwrap();
        w4.verify().unwrap();
        assert_eq!(w4.state_root().unwrap(), r4);
        assert!(bids.iter().all(|&id| w4.metadata(id).unwrap() == nm));
    }

    #[test]
    #[cfg(not(feature = "test-bucket-resize"))]
    fn witness_probing_and_expansion_replay() {
        type Case<'a> = (&'a [usize], usize, BucketId, Option<&'a [u64]>);
        let cases: &[Case<'_>] = &[
            (&[0, 1, 2, 3, 4, 5, 6], 6, 2448221, None),
            (&[6, 0], 1, 2448221, Some(&[2])),
            (
                &[0, 1, 2, 3, 4, 5],
                6,
                2448221,
                Some(&[1, 2, 3, 4, 5, 6, 7]),
            ),
            (&[9], 7, 4030087, Some(&[0, 255])),
            (&[7, 8, 9], 8, 4030087, None),
        ];
        for &(ins, qi, bid, exp) in cases {
            let (store, qk) = (MemStore::new(), known(qi));
            let root = setup_keys(ins, &store);
            let w = Witness::create([], &[qk.clone()], &BTreeMap::new(), &store).unwrap();
            assert_eq!(w.state_root().unwrap(), root);
            w.verify().unwrap();
            let got = EphemeralSaltState::new(&w).plain_value(&qk).unwrap();
            assert_eq!(
                got,
                EphemeralSaltState::new(&store).plain_value(&qk).unwrap()
            );
            if let Some(es) = exp {
                let m = w.metadata(bid).unwrap();
                let mut ws = EphemeralSaltState::new(&w).cache_read();
                assert!(ws
                    .shi_find(bid, m.nonce, m.capacity, &qk)
                    .unwrap()
                    .is_none());
                let mut t: Vec<_> = ws
                    .cache
                    .keys()
                    .filter(|k| !k.is_in_meta_bucket())
                    .copied()
                    .collect();
                t.sort_unstable();
                assert!(t
                    .into_iter()
                    .eq(es.iter().map(|&s| SaltKey::from((bid, s)))));
            }
        }
        let (keys, store) = (
            crate::state::hasher::tests::get_same_bucket_test_keys(),
            MemStore::new(),
        );
        let to_map = |ks: &[Vec<u8>]| {
            ks.iter()
                .map(|k| (k.clone(), Some(k.clone())))
                .collect::<BTreeMap<_, _>>()
        };
        commit_kvs(&store, &to_map(&keys[..200]));
        let blk = to_map(&keys[200..]);
        let w = Witness::create([], &[keys[0].clone(), b"missing".to_vec()], &blk, &store).unwrap();
        w.verify().unwrap();
        let fu = EphemeralSaltState::new(&store)
            .cache_read()
            .update_fin(blk.iter())
            .unwrap();
        let wu = EphemeralSaltState::new(&w)
            .cache_read()
            .update_fin(blk.iter())
            .unwrap();
        assert_eq!(wu, fu);
        assert_eq!(
            StateRoot::new(&w).update_fin(&wu).unwrap().0,
            StateRoot::new(&store).update_fin(&fu).unwrap().0
        );
    }

    #[cfg(feature = "test-bucket-resize")]
    #[test]
    fn resize_block_replayed_on_the_witness_matches_the_store() {
        let store = MemStore::new();
        let key = |i: u32| format!("key-{i:08}").into_bytes();
        let existing: BTreeMap<_, _> = (0..300)
            .map(|i| (key(i), Some(std::vec![1u8; 8])))
            .collect();
        commit_kvs(&store, &existing);
        let block: BTreeMap<_, _> = (300..1000)
            .map(|i| (key(i), Some(std::vec![2u8; 8])))
            .collect();
        let expected = EphemeralSaltState::new(&store).update_fin(&block).unwrap();
        assert!(expected.data.keys().any(|k| k.is_in_meta_bucket()));
        let (exp_root, _) = StateRoot::new(&store).update_fin(&expected).unwrap();
        let created = Witness::create([], block.keys(), &block, &store).unwrap();
        assert!(created.used_slots.is_empty());
        let witness = Witness::from(created.salt_witness);
        for mk in expected.data.keys().filter(|k| k.is_in_meta_bucket()) {
            let bid = bucket_id_from_metadata_key(*mk);
            assert_eq!(
                witness.used_slots.get(&bid).copied(),
                Some(store.bucket_used_slots(bid).unwrap())
            );
        }
        let replayed = EphemeralSaltState::new(&witness)
            .update_fin(&block)
            .unwrap();
        assert_eq!(replayed, expected);
        assert_eq!(
            StateRoot::new(&witness).update_fin(&replayed).unwrap().0,
            exp_root
        );
    }
}
