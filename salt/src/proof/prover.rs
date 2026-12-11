//! SALT proof creation and verification.
use crate::{
    constant::{
        BUCKET_SLOT_ID_MASK, DOMAIN_SIZE, MAX_SUBTREE_LEVELS, METADATA_BUCKET_LEVEL,
        NUM_META_BUCKETS, STARTING_NODE_ID,
    },
    proof::{
        shape::{connect_parent_id, logic_parent_id, sorted_parents_and_points},
        subtrie::create_sub_trie,
        ProofError, ProofResult,
    },
    traits::{StateReader, TrieReader},
    trie::{
        kv_hash::kv_hash_opts_batch,
        node_utils::{get_child_node, subtree_leaf_start_key},
        trie::{shared_committer, DEFAULT_CRS},
    },
    types::{hash_commitment, CommitmentBytes, NodeId, SaltKey, SaltValue},
    BucketId, Lazy, ScalarBytes,
};
use banderwagon::{Fr, Zero};
use core::fmt;
use hashbrown::HashMap;
use ipa_multipoint::{
    lagrange_basis::PrecomputedWeights,
    multiproof::{IndexedQuery, MultiPoint, MultiPointProof},
    transcript::Transcript,
};
use rustc_hash::FxBuildHasher;
use salt_macros::{join, sort_unstable};
use serde::{
    de::{Error as _, MapAccess, Visitor},
    ser::SerializeMap,
    Deserialize, Deserializer, Serialize, Serializer,
};
use std::{collections::BTreeMap, format, string::ToString, vec::Vec};
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
pub use crate::proof::commitments::{parents_commitments_serde, PathCommitments, SerdeCommitment};
pub static PRECOMPUTED_WEIGHTS: Lazy<PrecomputedWeights> =
    Lazy::new(|| PrecomputedWeights::new(DOMAIN_SIZE));
#[derive(Debug, Clone, PartialEq)]
pub struct SerdeMultiPointProof(pub MultiPointProof);
impl Serialize for SerdeMultiPointProof {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0
            .to_bytes()
            .map_err(|e| serde::ser::Error::custom(e.to_string()))?
            .serialize(s)
    }
}
impl<'de> Deserialize<'de> for SerdeMultiPointProof {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        MultiPointProof::from_bytes(&Vec::<u8>::deserialize(d)?, DOMAIN_SIZE)
            .map(SerdeMultiPointProof)
            .map_err(|e| serde::de::Error::custom(e.to_string()))
    }
}
/// Cryptographic proof authenticating a set of SALT slots against a state root.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SaltProof {
    pub parents_commitments: PathCommitments,
    pub proof: SerdeMultiPointProof,
    #[serde(with = "fx_hashmap_serde")]
    pub levels: FxHashMap<BucketId, u8>,
}
/// Deterministic, validated serde for `levels` (avoids `hashbrown/serde`).
pub mod fx_hashmap_serde {
    use super::*;
    pub fn serialize<S: Serializer>(
        map: &FxHashMap<BucketId, u8>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut entries: Vec<(BucketId, u8)> = map.iter().map(|(&k, &v)| (k, v)).collect();
        if entries.len() >= 256 {
            let max_k = entries.iter().map(|&(k, _)| k).max().unwrap_or(0);
            let mut tmp = std::vec![(0u32, 0u8); entries.len()];
            for pass in 0..if max_k >= (1 << 24) { 4 } else { 3 } {
                let (shift, mut cnt, mut sum) = (pass * 8, [0usize; 256], 0usize);
                entries
                    .iter()
                    .for_each(|&(k, _)| cnt[((k >> shift) & 0xff) as usize] += 1);
                cnt.iter_mut().for_each(|c| (*c, sum) = (sum, sum + *c));
                for &e in &entries {
                    let b = ((e.0 >> shift) & 0xff) as usize;
                    (tmp[cnt[b]], cnt[b]) = (e, cnt[b] + 1);
                }
                core::mem::swap(&mut entries, &mut tmp);
            }
        } else {
            entries.sort_unstable_by_key(|&(k, _)| k);
        }
        let mut m = s.serialize_map(Some(entries.len()))?;
        for (k, v) in entries {
            m.serialize_entry(&k, &v)?;
        }
        m.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<FxHashMap<BucketId, u8>, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FxHashMap<BucketId, u8>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "BucketId -> subtree level in 1..={MAX_SUBTREE_LEVELS}")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let cap = a.size_hint().unwrap_or(0).min(65_536);
                let mut map = FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher);
                while let Some((k, v)) = a.next_entry::<BucketId, u8>()? {
                    let bad = !(1..=MAX_SUBTREE_LEVELS as u8).contains(&v)
                        || (k < NUM_META_BUCKETS as BucketId && v != METADATA_BUCKET_LEVEL)
                        || map.insert(k, v).is_some();
                    if bad {
                        return Err(A::Error::custom(format!(
                            "invalid or duplicate level ({k}, {v})"
                        )));
                    }
                }
                Ok(map)
            }
        }
        d.deserialize_map(V)
    }
}
impl SaltProof {
    pub(crate) fn subtree_levels(&self, bucket_id: BucketId) -> Option<usize> {
        self.levels.get(&bucket_id).copied().map(usize::from)
    }
    pub(crate) fn node_commitment(&self, node_id: NodeId) -> Option<CommitmentBytes> {
        self.parents_commitments
            .get(node_id)
            .map(SerdeCommitment::as_bytes)
    }
    pub fn create<Store: StateReader + TrieReader, I: IntoIterator<Item = SaltKey>>(
        keys: I,
        store: &Store,
    ) -> Result<SaltProof, ProofError> {
        let mut keys: Vec<_> = keys.into_iter().collect();
        if keys.windows(2).any(|w| w[0] > w[1]) {
            sort_unstable!(keys);
        }
        keys.dedup();
        let (queries, parents_commitments, levels) = create_sub_trie(store, &keys)?;
        let proof = MultiPoint::open_with_committer(
            &DEFAULT_CRS,
            shared_committer(),
            &PRECOMPUTED_WEIGHTS,
            &mut Transcript::new(b"st"),
            queries,
        );
        Ok(SaltProof {
            parents_commitments,
            proof: SerdeMultiPointProof(proof),
            levels,
        })
    }
    pub fn check(
        &self,
        data: &BTreeMap<SaltKey, Option<SaltValue>>,
        state_root: ScalarBytes,
    ) -> Result<(), ProofError> {
        let (q_res, comm_bytes) = if self.parents_commitments.len() >= 64 {
            join!(|| self.create_indexed_queries(data), || self
                .parents_commitments
                .to_bytes_batch())
        } else {
            (self.create_indexed_queries(data), Vec::new())
        };
        let queries = q_res?;
        let root = self
            .parents_commitments
            .get(0)
            .ok_or(ProofError::MissingRootCommitment)?;
        let trie_root = hash_commitment(root.as_bytes());
        if state_root != trie_root {
            return Err(ProofError::RootMismatch {
                expected: trie_root,
                actual: state_root,
            });
        }
        let ok = self.parents_commitments.check_indexed(
            &self.proof.0,
            &DEFAULT_CRS,
            shared_committer(),
            &PRECOMPUTED_WEIGHTS,
            &comm_bytes,
            &queries,
            &mut Transcript::new(b"st"),
        );
        ok.then_some(()).ok_or(ProofError::MultiPointProofFailed)
    }
    pub(crate) fn create_indexed_queries(
        &self,
        kvs: &BTreeMap<SaltKey, Option<SaltValue>>,
    ) -> ProofResult<Vec<IndexedQuery>> {
        let err = |reason: &str| ProofError::StateReadError {
            reason: reason.to_string(),
        };
        if kvs.is_empty() {
            return Err(err("kvs is empty"));
        }
        let (mut key_buckets, mut unknown, mut prev) = (0usize, false, None);
        for key in kvs.keys() {
            let bid = key.bucket_id();
            if prev != Some(bid) {
                (prev, key_buckets) = (Some(bid), key_buckets + 1);
                unknown |= !self.levels.contains_key(&bid);
            }
        }
        if unknown || key_buckets != self.levels.len() {
            return Err(err("buckets_top_level mismatch"));
        }
        let (keys_to_verify, values): (Vec<SaltKey>, Vec<&Option<SaltValue>>) = kvs.iter().unzip();
        let (internal_nodes, leaf_nodes) = sorted_parents_and_points(&keys_to_verify, &self.levels);
        let (int_runs, leaf_runs) = (
            || internal_nodes.chunk_by(|a, b| a.0 == b.0),
            || leaf_nodes.chunk_by(|a, b| a.0 == b.0),
        );
        let mut required: Vec<NodeId> = int_runs()
            .map(|r| r[0].0)
            .chain(leaf_runs().map(|r| r[0].0))
            .map(connect_parent_id)
            .collect();
        required.sort_unstable();
        required.dedup();
        if !self.parents_commitments.ids_eq(&required) {
            return Err(err("path_commitments mismatch"));
        }
        let pc = &self.parents_commitments;
        let build_int = || -> ProofResult<Vec<IndexedQuery>> {
            let cids = internal_nodes
                .iter()
                .map(|&(enc, pt)| get_child_node(&logic_parent_id(enc), pt as usize));
            let mut child_frs = pc.hash_children(cids)?.into_iter();
            let mut iq = Vec::with_capacity(internal_nodes.len());
            for run in int_runs() {
                let commitment = pc.index_of(connect_parent_id(run[0].0))?;
                iq.extend(
                    run.iter()
                        .zip(child_frs.by_ref())
                        .map(|(&(_, pt), result)| IndexedQuery {
                            commitment,
                            point: pt as u32,
                            result,
                        }),
                );
            }
            Ok(iq)
        };
        let build_leaf = || -> ProofResult<Vec<IndexedQuery>> {
            let mut meta = Vec::with_capacity(leaf_nodes.len());
            let mut sv_refs = Vec::with_capacity(leaf_nodes.len());
            for run in leaf_runs() {
                let parent = run[0].0;
                let commitment = pc.index_of(connect_parent_id(parent))?;
                let start = if parent < BUCKET_SLOT_ID_MASK as NodeId {
                    SaltKey::from(((parent - STARTING_NODE_ID[3]) as BucketId, 0))
                } else {
                    subtree_leaf_start_key(&parent)
                };
                for &(_, pt, idx) in run {
                    let sk = SaltKey(start.0 + pt as u64);
                    let sv = if keys_to_verify[idx as usize] == sk {
                        values[idx as usize]
                    } else {
                        kvs.get(&sk).ok_or_else(|| ProofError::StateReadError {
                            reason: format!("Missing key-value entry for salt_key: {sk:?}"),
                        })?
                    };
                    meta.push((commitment, pt as u32));
                    sv_refs.push(sv);
                }
            }
            let mut frs = std::vec![Fr::zero(); sv_refs.len()];
            kv_hash_opts_batch(&sv_refs, &mut frs);
            Ok(meta
                .into_iter()
                .zip(frs)
                .map(|((commitment, point), result)| IndexedQuery {
                    commitment,
                    point,
                    result,
                })
                .collect())
        };
        let (int_q_res, leaf_q_res) = if leaf_nodes.len() >= 64 {
            join!(build_int, build_leaf)
        } else {
            (build_int(), build_leaf())
        };
        let mut queries = int_q_res?;
        queries.extend(leaf_q_res?);
        Ok(queries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bucket_id_from_metadata_key, bucket_metadata_key,
        constant::default_commitment,
        empty_salt::EmptySalt,
        hasher::tests::get_same_bucket_test_keys,
        mem_store::MemStore,
        proof::{subtrie::slot_to_field, test_utils::*},
        state::{state::EphemeralSaltState, updates::StateUpdates},
        trie::trie::StateRoot,
        BucketMeta,
    };
    use rand::{rngs::StdRng, SeedableRng};
    fn single_key_store(seed: u64) -> (MemStore, SaltKey, Option<SaltValue>, ScalarBytes) {
        let mut rng = StdRng::seed_from_u64(seed);
        let kvs = [(mock_data(&mut rng, 52), Some(mock_data(&mut rng, 32)))];
        let store = MemStore::new();
        let (u, root) = commit_kvs(&store, kvs.iter().map(|(k, v)| (k, v)));
        let sk = *u.data.keys().next().unwrap();
        (store.clone(), sk, store.value(sk).unwrap(), root)
    }
    #[test]
    fn basic_and_expansion_proofs() {
        let empty_root = hash_commitment(default_commitment(0));
        let mk: SaltKey = (0, 0).into();
        let mv = EmptySalt.metadata(bucket_id_from_metadata_key(mk)).unwrap();
        let p0 = SaltProof::create([mk], &EmptySalt).unwrap();
        p0.check(&[(mk, Some(mv.into()))].into(), empty_root)
            .unwrap();
        let (store, sk, val, root) = single_key_store(42);
        assert_eq!(root, hash_commitment(store.commitment(0).unwrap()));
        SaltProof::create([sk], &store)
            .unwrap()
            .check(&[(sk, val)].into(), root)
            .unwrap();
        assert!(SaltProof::create([], &MemStore::new()).is_err());
        let p_e = SaltProof::create([(100, 42).into()], &MemStore::new()).unwrap();
        assert!(p_e.check(&BTreeMap::new(), empty_root).is_err());
        let (store, bid) = (MemStore::new(), NUM_META_BUCKETS as BucketId + 4);
        let mk = bucket_metadata_key(bid);
        let sv = |b| SaltValue::new(&[b; 32], &[b; 32]);
        let bm = |capacity| {
            BucketMeta {
                capacity,
                ..Default::default()
            }
            .into()
        };
        let (cap1, cap2) = (8 * 65536, 32 * 256 * 65536);
        let run = |es: &[_]| {
            let r = apply_block(
                &store,
                StateUpdates {
                    data: es.iter().cloned().collect(),
                },
            );
            assert_eq!(StateRoot::rebuild(&store).unwrap().0, r);
            r
        };
        let check = |ks: &[(SaltKey, Option<SaltValue>)], r| {
            let d: BTreeMap<_, _> = ks.iter().cloned().collect();
            SaltProof::create(d.keys().copied(), &store)
                .unwrap()
                .check(&d, r)
                .unwrap();
        };
        run(&[
            ((bid, 3).into(), (None, Some(sv(1)))),
            ((bid, 5).into(), (None, Some(sv(2)))),
        ]);
        let k1: SaltKey = (bid, 2049).into();
        let r1 = run(&[(mk, (Some(bm(256)), Some(bm(65536))))]);
        check(&[(k1, None)], r1);
        let r2 = run(&[
            (mk, (Some(bm(65536)), Some(bm(cap1)))),
            (k1, (None, Some(sv(3)))),
        ]);
        check(
            &[
                ((bid, 3).into(), Some(sv(1))),
                (k1, Some(sv(3))),
                ((bid, cap1 - 1).into(), None),
            ],
            r2,
        );
        let r3 = run(&[
            (mk, (Some(bm(cap1)), Some(bm(cap2)))),
            ((bid, cap2 - 255).into(), (None, Some(sv(255)))),
        ]);
        check(
            &[
                ((bid, 3).into(), Some(sv(1))),
                ((bid, 256 * 65536).into(), None),
                ((bid, cap2 - 255).into(), Some(sv(255))),
                ((bid, cap2 - 1).into(), None),
            ],
            r3,
        );
        let s2 = MemStore::new();
        let kvs: Vec<_> = get_same_bucket_test_keys()
            .into_iter()
            .enumerate()
            .take(260)
            .map(|(i, k)| (k, Some(i.to_be_bytes().to_vec())))
            .collect();
        let (su, rh) = commit_kvs(&s2, kvs.iter().map(|(k, v)| (k, v)));
        let data: BTreeMap<_, _> = su.data.iter().map(|(&k, (_, n))| (k, n.clone())).collect();
        SaltProof::create(data.keys().copied(), &s2)
            .unwrap()
            .check(&data, rh)
            .unwrap();
        let (s3, fb, mut ru) = (
            MemStore::new(),
            NUM_META_BUCKETS as BucketId,
            StateUpdates::default(),
        );
        EphemeralSaltState::new(&s3)
            .shi_rehash(fb, 0, 512, &mut ru)
            .unwrap();
        let rf = apply_block(&s3, ru);
        let pf = SaltProof::create([(fb, 0).into()], &s3).unwrap();
        assert_eq!(pf.levels[&fb], 2);
        pf.check(&[((fb, 0).into(), None)].into(), rf).unwrap();
    }
    #[test]
    fn indexed_queries_tamper_and_levels_serde() {
        let mut rng = StdRng::seed_from_u64(9);
        for n in [1usize, 64, 512] {
            let kvs: Vec<_> = (0..n)
                .map(|_| (mock_data(&mut rng, 52), Some(mock_data(&mut rng, 32))))
                .collect();
            let store = MemStore::new();
            let (su, root) = commit_kvs(&store, kvs.iter().map(|(k, v)| (k, v)));
            let mut data: BTreeMap<_, _> =
                su.data.iter().map(|(&k, (_, n))| (k, n.clone())).collect();
            data.insert((16777215, 1).into(), None);
            data.insert((16777215, 255).into(), None);
            SaltProof::create(data.keys().copied(), &store)
                .unwrap()
                .check(&data, root)
                .unwrap();
        }
        let (bid, far, near) = (
            70_000u32,
            SaltKey::from((70_000, 300)),
            SaltKey::from((70_000, 44)),
        );
        let levels: FxHashMap<_, _> = [(bid, 1)].into_iter().collect();
        let (iv, lv) = sorted_parents_and_points(&[far], &levels);
        let mut proof = crate::proof::salt_witness::create_mock_proof();
        proof.parents_commitments = iv
            .iter()
            .map(|&(n, _)| n)
            .chain(lv.iter().map(|&(n, _, _)| n))
            .map(|n| (connect_parent_id(n), mock_commitment()))
            .collect();
        proof.levels = levels;
        let mut kvs = BTreeMap::from([(far, Some(mock_salt_value()))]);
        assert!(matches!(
            proof.create_indexed_queries(&kvs),
            Err(ProofError::StateReadError { reason }) if reason.contains("Missing key-value entry")
        ));
        let nv = Some(SaltValue::new(&[3u8; 32], &[4u8; 32]));
        kvs.insert(near, nv.clone());
        let qs = proof.create_indexed_queries(&kvs).unwrap();
        assert_eq!(qs.last().unwrap().result, slot_to_field(&nv));
        let (store, sk, val, root) = single_key_store(7);
        let data: BTreeMap<_, _> = [(sk, val.clone())].into();
        let base = SaltProof::create([sk], &store).unwrap();
        let mut p = base.clone();
        p.parents_commitments.insert(0, mock_commitment());
        assert!(matches!(
            p.check(&data, root),
            Err(ProofError::RootMismatch { .. })
        ));
        let mut p = base.clone();
        p.parents_commitments.insert(NodeId::MAX, mock_commitment());
        assert!(matches!(
            p.check(&data, root),
            Err(ProofError::StateReadError { .. })
        ));
        let mut p = base.clone();
        p.levels.remove(&sk.bucket_id());
        assert!(matches!(
            p.check(&data, root),
            Err(ProofError::StateReadError { .. })
        ));
        let nb = SaltKey::from((sk.bucket_id(), sk.slot_id() ^ 1));
        let (lo, hi) = if sk < nb { (sk, nb) } else { (nb, sk) };
        let pa = SaltProof::create([lo, hi], &store).unwrap();
        let pu = SaltProof::create([hi, lo, hi], &store).unwrap();
        assert_eq!(
            (pu.parents_commitments.clone(), pu.levels.clone()),
            (pa.parents_commitments, pa.levels)
        );
        pu.check(&[(nb, store.value(nb).unwrap()), (sk, val)].into(), root)
            .unwrap();
        let raw = base.proof.0.to_bytes().unwrap();
        let dec_mp = |b: &[u8]| dec_legacy::<SerdeMultiPointProof>(&enc_legacy(&b));
        assert_eq!(dec_mp(&raw).unwrap(), base.proof);
        let mut long = raw.clone();
        long.push(0);
        for b in [&raw[..0], &raw[..raw.len() - 1], &long] {
            assert!(dec_mp(b).is_err());
        }
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct W(#[serde(with = "fx_hashmap_serde")] FxHashMap<BucketId, u8>);
        let raw_m = |e: &[(BucketId, u8)]| {
            let mut b = (e.len() as u64).to_le_bytes().to_vec();
            for &(k, v) in e {
                b.extend_from_slice(&k.to_le_bytes());
                b.push(v);
            }
            b
        };
        let mb = NUM_META_BUCKETS as u32;
        let mut es = [
            (0, 1u8),
            (mb - 1, 1),
            (mb, 2),
            (BucketId::MAX, MAX_SUBTREE_LEVELS as u8),
        ];
        let b1 = enc_legacy(&W(es.into_iter().collect()));
        assert_eq!(dec_legacy::<W>(&b1).unwrap().0, es.into_iter().collect());
        es.reverse();
        assert_eq!(b1, enc_legacy(&W(es.into_iter().collect())));
        for bad in [&[(7, 1), (7, 2)][..], &[(7, 0)], &[(7, 6)], &[(7, 2)]] {
            assert!(dec_legacy::<W>(&raw_m(bad)).is_err());
        }
        assert!(dec_legacy::<W>(&raw_m(&[(mb, 2)])).is_ok());
    }
}
