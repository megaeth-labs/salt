//! Minimal subtrie construction and IPA prover query generation for SALT proofs.
use crate::{
    constant::{
        BUCKET_SLOT_BITS, BUCKET_SLOT_ID_MASK, DOMAIN_SIZE, MAX_SUBTREE_LEVELS,
        METADATA_BUCKET_LEVEL, META_BUCKET_SIZE, NUM_META_BUCKETS, STARTING_NODE_ID,
    },
    node_addressing::default_commitment_scalar,
    proof::{
        commitments::{PathCommitments, SerdeCommitment},
        shape::{connect_parent_id, logic_parent_id, slot_position, sorted_parents_and_points},
        ProofError, ProofResult,
    },
    traits::{StateReader, TrieReader},
    trie::{
        kv_hash::kv_hash_values_batch,
        node_utils::{get_child_node, subtree_leaf_start_key},
        trie::{kv_hash, shared_committer},
    },
    types::{
        subtree_root_level, BucketId, BucketMeta, CommitmentBytes, NodeId, SaltKey, SaltValue,
    },
    Lazy, RwLock, SlotId,
};
use banderwagon::{fr_lincomb_into, multi_scalar_mul_affine, AffineElement, Element, Fr, Zero};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use hashbrown::HashMap;
use ipa_multipoint::{lagrange_basis::LagrangeBasis, multiproof::ProverQuery};
use rustc_hash::FxBuildHasher;
use salt_macros::{chunks, iter, join, prelude::*, reduce, thread_chunk_size};
use std::{format, string::ToString, sync::Arc, vec, vec::Vec};
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
const SHARDS: usize = 64;
struct CacheSlot {
    node: NodeId,
    commitment: CommitmentBytes,
    poly: Arc<LagrangeBasis>,
    used: AtomicBool,
}
#[derive(Default)]
struct CacheShard {
    slots: Vec<CacheSlot>,
    index: FxHashMap<NodeId, usize>,
    hand: usize,
}
/// Sharded clock-eviction cache of node polynomials keyed by `(NodeId, CommitmentBytes)`.
pub struct NodePolyCache {
    shards: Vec<RwLock<CacheShard>>,
    max_per_shard: AtomicUsize,
}
static CACHE: Lazy<NodePolyCache> =
    Lazy::new(|| NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY));
impl NodePolyCache {
    pub const DEFAULT_CAPACITY: usize = SHARDS * 512;
    pub fn global() -> &'static Self {
        &CACHE
    }
    pub fn capacity(&self) -> usize {
        self.max_per_shard.load(Ordering::Relaxed) * SHARDS
    }
    pub fn set_capacity(&self, polynomials: usize) {
        let max = polynomials.div_ceil(SHARDS);
        self.max_per_shard.store(max, Ordering::Relaxed);
        self.drop_shards(|s| s.slots.len() > max);
    }
    pub fn clear(&self) {
        self.drop_shards(|_| true);
    }
    fn drop_shards(&self, pred: impl Fn(&CacheShard) -> bool) {
        for shard in &self.shards {
            let mut g = shard.write();
            let dropped = pred(&g).then(|| core::mem::take(&mut *g));
            drop(g);
            drop(dropped);
        }
    }
    fn with_capacity(polynomials: usize) -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| RwLock::new(CacheShard::default()))
                .collect(),
            max_per_shard: AtomicUsize::new(polynomials.div_ceil(SHARDS)),
        }
    }
    fn shard(&self, node: NodeId) -> &RwLock<CacheShard> {
        &self.shards[(node % SHARDS as NodeId) as usize]
    }
    fn get(&self, node: NodeId, commitment: &CommitmentBytes) -> Option<Arc<LagrangeBasis>> {
        let shard = self.shard(node).read();
        let slot = shard.slots.get(*shard.index.get(&node)?)?;
        if slot.commitment != *commitment {
            return None;
        }
        if !slot.used.load(Ordering::Relaxed) {
            slot.used.store(true, Ordering::Relaxed);
        }
        Some(Arc::clone(&slot.poly))
    }
    fn insert(&self, node: NodeId, commitment: CommitmentBytes, poly: Arc<LagrangeBasis>) {
        let mut g = self.shard(node).write();
        let max = self.max_per_shard.load(Ordering::Relaxed);
        if max == 0 {
            return;
        }
        let s = &mut *g;
        let mk = |used| CacheSlot {
            node,
            commitment,
            poly,
            used: AtomicBool::new(used),
        };
        let dropped = if let Some(&at) = s.index.get(&node) {
            Some(core::mem::replace(&mut s.slots[at], mk(true)))
        } else if s.slots.len() < max {
            s.index.insert(node, s.slots.len());
            s.slots.push(mk(false));
            None
        } else {
            let len = s.slots.len();
            let at = (0..=len)
                .map(|k| (s.hand + k) % len)
                .find(|&at| !core::mem::take(s.slots[at].used.get_mut()))
                .unwrap();
            s.hand = at + 1;
            let ev = core::mem::replace(&mut s.slots[at], mk(false));
            s.index.remove(&ev.node);
            s.index.insert(node, at);
            Some(ev)
        };
        drop(g);
        drop(dropped);
    }
}
type SubTrieInfo = (Vec<ProverQuery>, PathCommitments, FxHashMap<BucketId, u8>);
struct ParentNode {
    logical: NodeId,
    physical: NodeId,
    bytes: CommitmentBytes,
    affine: AffineElement,
    commitment: Element,
}
#[inline(always)]
pub(crate) fn slot_to_field(entry: &Option<SaltValue>) -> Fr {
    kv_hash(entry)
}
fn read_err(reason: std::string::String) -> ProofError {
    ProofError::StateReadError { reason }
}
fn internal_polynomials<Store: TrieReader>(
    store: &Store,
    nodes: &[NodeId],
) -> ProofResult<Vec<LagrangeBasis>> {
    let (mut polys, mut pos, mut children) =
        (Vec::with_capacity(nodes.len()), Vec::new(), Vec::new());
    for (i, &nid) in nodes.iter().enumerate() {
        let c0 = get_child_node(&logic_parent_id(nid), 0);
        let es = store
            .node_entries(c0..c0 + DOMAIN_SIZE as NodeId)
            .map_err(|e| read_err(format!("children {nid}: {e:?}")))?;
        let mut sc = vec![default_commitment_scalar(if c0 == 1 { 2 } else { c0 }); DOMAIN_SIZE];
        if c0 == 1 {
            sc[0] = default_commitment_scalar(1);
        }
        for (abs_id, bytes) in es {
            pos.push((i, (abs_id - c0) as usize));
            children.push(bytes);
        }
        polys.push(sc);
    }
    if !children.is_empty() {
        for ((n, p), s) in pos.into_iter().zip(Element::hash_commitments(&children)) {
            polys[n][p] = s;
        }
    }
    Ok(polys.into_iter().map(LagrangeBasis::new).collect())
}
pub(crate) fn create_sub_trie<Store: StateReader + TrieReader>(
    store: &Store,
    salt_keys: &[SaltKey],
) -> ProofResult<SubTrieInfo> {
    if salt_keys.is_empty() {
        return Err(read_err("empty key set".to_string()));
    }
    let mut levels = FxHashMap::default();
    for bks in salt_keys.chunk_by(|a, b| a.bucket_id() == b.bucket_id()) {
        let bid = bks[0].bucket_id();
        let (cap, lvl) = if bid < NUM_META_BUCKETS as BucketId {
            (META_BUCKET_SIZE as u64, METADATA_BUCKET_LEVEL)
        } else {
            let m = store
                .metadata(bid)
                .map_err(|e| read_err(format!("metadata {bid}: {e:?}")))?;
            (
                m.capacity,
                (MAX_SUBTREE_LEVELS - subtree_root_level(m.capacity)) as u8,
            )
        };
        levels.insert(bid, lvl);
        if let Some(&key) = bks.iter().find(|k| k.slot_id() >= cap) {
            return Err(ProofError::InvalidSaltKey { key, capacity: cap });
        }
    }
    let (int_pairs, leaf_triples) = sorted_parents_and_points(salt_keys, &levels);
    let int_runs: Vec<_> = int_pairs.chunk_by(|a, b| a.0 == b.0).collect();
    let leaf_runs: Vec<_> = leaf_triples.chunk_by(|a, b| a.0 == b.0).collect();
    let read = |logical: NodeId| -> ProofResult<ParentNode> {
        let physical = connect_parent_id(logical);
        let bytes = store
            .commitment(physical)
            .map_err(|e| read_err(format!("node {physical}: {e:?}")))?;
        let commitment = Element::from_bytes_unchecked_uncompressed(bytes);
        Ok(ParentNode {
            logical,
            physical,
            bytes,
            affine: AffineElement::from(commitment),
            commitment,
        })
    };
    let lids: Vec<_> = int_runs
        .iter()
        .map(|r| r[0].0)
        .chain(leaf_runs.iter().map(|r| r[0].0))
        .collect();
    let parents: Vec<_> = if lids.len() < 64 {
        lids.into_iter().map(read).collect::<ProofResult<_>>()?
    } else {
        iter!(lids, thread_chunk_size!(lids.len()))
            .map(|&l| read(l))
            .collect::<ProofResult<_>>()?
    };
    let path_comms: PathCommitments = parents
        .iter()
        .map(|p| (p.physical, SerdeCommitment(p.affine)))
        .collect();
    let (int_p, leaf_p) = parents.split_at(int_runs.len());
    let cache = NodePolyCache::global();
    let run_int = || {
        resolve_polys(cache, int_p, |m| {
            if m.len() < 16 {
                return internal_polynomials(store, m);
            }
            let ps = chunks!(m, thread_chunk_size!(m.len()))
                .map(|ns| internal_polynomials(store, ns))
                .collect::<ProofResult<Vec<_>>>()?;
            Ok(ps.into_iter().flatten().collect())
        })
    };
    let run_leaf = || {
        resolve_polys(cache, leaf_p, |m| {
            if m.len() < 16 {
                m.iter().map(|&n| leaf_polynomial(store, n)).collect()
            } else {
                iter!(m).map(|&n| leaf_polynomial(store, n)).collect()
            }
        })
    };
    let (ip, lp) = if parents.len() >= 64 {
        join!(run_int, run_leaf)
    } else {
        (run_int(), run_leaf())
    };
    let (int_polys, leaf_polys) = (ip?, lp?);
    let mut queries = Vec::with_capacity(int_pairs.len() + leaf_triples.len());
    let mut push = |p: &ParentNode, poly: Arc<LagrangeBasis>, pts: &mut dyn Iterator<Item = u8>| {
        queries.extend(pts.map(|pt| ProverQuery {
            commitment: p.commitment,
            result: poly.evaluate_in_domain(pt as usize),
            poly: Arc::clone(&poly),
            point: pt as usize,
        }));
    };
    int_p
        .iter()
        .zip(&int_runs)
        .zip(int_polys)
        .for_each(|((p, r), poly)| {
            push(p, poly, &mut r.iter().map(|&(_, pt)| pt));
        });
    leaf_p
        .iter()
        .zip(&leaf_runs)
        .zip(leaf_polys)
        .for_each(|((p, r), poly)| {
            push(p, poly, &mut r.iter().map(|&(_, pt, _)| pt));
        });
    Ok((queries, path_comms, levels))
}
fn resolve_polys(
    cache: &NodePolyCache,
    parents: &[ParentNode],
    rebuild: impl FnOnce(&[NodeId]) -> ProofResult<Vec<LagrangeBasis>>,
) -> ProofResult<Vec<Arc<LagrangeBasis>>> {
    let hits: Vec<_> = parents
        .iter()
        .map(|p| cache.get(p.physical, &p.bytes))
        .collect();
    let misses: Vec<&ParentNode> = parents
        .iter()
        .zip(&hits)
        .filter_map(|(p, h)| h.is_none().then_some(p))
        .collect();
    if misses.is_empty() {
        return Ok(hits.into_iter().map(Option::unwrap).collect());
    }
    let rebuilt: Vec<_> = rebuild(&misses.iter().map(|p| p.logical).collect::<Vec<_>>())?
        .into_iter()
        .map(Arc::new)
        .collect();
    if cache.capacity() != 0 {
        let all_ok = batch_opens(&misses, &rebuilt);
        for (p, poly) in misses.iter().zip(&rebuilt) {
            if all_ok || poly.commit_with(shared_committer()) == p.commitment {
                cache.insert(p.physical, p.bytes, Arc::clone(poly));
            }
        }
    }
    let mut it = rebuilt.into_iter();
    Ok(hits
        .into_iter()
        .map(|h| h.unwrap_or_else(|| it.next().unwrap()))
        .collect())
}
fn batch_opens(misses: &[&ParentNode], rebuilt: &[Arc<LagrangeBasis>]) -> bool {
    let ch = batch_challenges(misses, rebuilt);
    let accum = |ps: &[Arc<LagrangeBasis>], cs: &[Fr]| {
        let mut s = [Fr::zero(); DOMAIN_SIZE];
        let terms: Vec<(Fr, &[Fr])> = cs
            .iter()
            .copied()
            .zip(ps.iter().map(|p| p.values()))
            .collect();
        fr_lincomb_into(&mut s, &terms);
        s
    };
    let combined = if rebuilt.len() < 32 {
        accum(rebuilt, &ch)
    } else {
        let cs = thread_chunk_size!(rebuilt.len());
        reduce!(
            chunks!(rebuilt, cs)
                .zip(chunks!(ch, cs))
                .map(|(ps, cs)| accum(ps, cs)),
            || [Fr::zero(); DOMAIN_SIZE],
            |mut s, p| {
                for (a, b) in s.iter_mut().zip(p) {
                    *a += b;
                }
                s
            }
        )
    };
    let comms: Vec<_> = misses.iter().map(|p| p.affine).collect();
    let (lhs, rhs) = join!(|| shared_committer().msm_dense(&combined), || {
        multi_scalar_mul_affine(&comms, &ch)
    });
    lhs == rhs
}
fn batch_challenges(misses: &[&ParentNode], rebuilt: &[Arc<LagrangeBasis>]) -> Vec<Fr> {
    let hash_one = |(p, poly): (&&ParentNode, &Arc<LagrangeBasis>)| {
        let mut ev = [0u8; DOMAIN_SIZE * 32];
        poly.write_le_bytes(&mut ev);
        *blake3::Hasher::new()
            .update(&p.bytes)
            .update(&ev)
            .finalize()
            .as_bytes()
    };
    let digests: Vec<_> = if misses.len() < 32 {
        misses.iter().zip(rebuilt).map(hash_one).collect()
    } else {
        iter!(misses).zip(iter!(rebuilt)).map(hash_one).collect()
    };
    let mut h = blake3::Hasher::new();
    digests.iter().for_each(|d| {
        h.update(d);
    });
    let mut xof = h.finalize_xof();
    digests
        .iter()
        .map(|_| {
            let mut b = [0u8; 16];
            xof.fill(&mut b);
            Fr::from(u128::from_le_bytes(b))
        })
        .collect()
}
fn leaf_polynomial<Store: StateReader>(
    store: &Store,
    parent: NodeId,
) -> ProofResult<LagrangeBasis> {
    static DEF_META: Lazy<Fr> = Lazy::new(|| slot_to_field(&Some(BucketMeta::default().into())));
    let (start, bid) = if parent < BUCKET_SLOT_ID_MASK as NodeId {
        (0, (parent - STARTING_NODE_ID[3]) as BucketId)
    } else {
        (
            subtree_leaf_start_key(&parent).slot_id(),
            (parent >> BUCKET_SLOT_BITS) as BucketId,
        )
    };
    let rng = SaltKey::from((bid, start))..=SaltKey::from((bid, start + DOMAIN_SIZE as SlotId - 1));
    let entries = store
        .entries(rng)
        .map_err(|e| read_err(format!("entries {bid}:{start}: {e:?}")))?;
    let def = if bid < NUM_META_BUCKETS as BucketId {
        *DEF_META
    } else {
        slot_to_field(&None)
    };
    let mut coeffs = vec![def; DOMAIN_SIZE];
    if !entries.is_empty() {
        let refs: Vec<&SaltValue> = entries.iter().map(|(_, v)| v).collect();
        let mut frs = vec![Fr::zero(); refs.len()];
        kv_hash_values_batch(&refs, &mut frs);
        for ((k, _), h) in entries.iter().zip(frs) {
            coeffs[slot_position(k)] = h;
        }
    }
    Ok(LagrangeBasis::new(coeffs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        constant::{default_commitment, ROOT_NODE_ID},
        mem_store::MemStore,
        proof::{prover::PRECOMPUTED_WEIGHTS, salt_witness::SaltWitness, test_utils::*},
        state::state::EphemeralSaltState,
        trie::trie::DEFAULT_CRS,
    };
    use banderwagon::PrimeField;
    use ipa_multipoint::{crs::CRS, multiproof::MultiPoint, transcript::Transcript};
    use rand::{rngs::StdRng, SeedableRng};
    fn verify_queries(qs: Vec<ProverQuery>) -> bool {
        let crs = CRS::default();
        let p = MultiPoint::open(
            crs.clone(),
            &PRECOMPUTED_WEIGHTS,
            &mut Transcript::new(b"st"),
            qs.clone(),
        );
        let vqs: Vec<_> = qs.into_iter().map(Into::into).collect();
        p.check(
            &crs,
            &PRECOMPUTED_WEIGHTS,
            &vqs,
            &mut Transcript::new(b"st"),
        )
    }
    #[test]
    fn subtrie_polynomials_and_errors() {
        let mut rng = StdRng::seed_from_u64(42);
        let kvs = [(mock_data(&mut rng, 52), Some(mock_data(&mut rng, 32)))];
        let store = MemStore::new();
        let sk = *commit_kvs(&store, kvs.iter().map(|(k, v)| (k, v)))
            .0
            .data
            .keys()
            .next()
            .unwrap();
        let (q1, _, _) = create_sub_trie(&store, &[sk]).unwrap();
        assert!(verify_queries(q1.clone()));
        assert_eq!(
            q1.len(),
            create_sub_trie(&store, &[sk, sk]).unwrap().0.len()
        );
        let q2 = create_sub_trie(&store, &[sk, (sk.bucket_id(), sk.slot_id() + 1).into()])
            .unwrap()
            .0;
        assert!(verify_queries(q2));
        let (q4, _, b4) = create_sub_trie(&store, &[(0u32, 0u64).into()]).unwrap();
        assert!(verify_queries(q4) && b4[&0] == 1 && create_sub_trie(&store, &[]).is_err());
        for bad in [
            (0u32, META_BUCKET_SIZE as u64),
            (NUM_META_BUCKETS as u32, 1000),
        ] {
            assert!(matches!(
                create_sub_trie(&store, &[bad.into()]),
                Err(ProofError::InvalidSaltKey { .. })
            ));
        }
        let empty = MemStore::new();
        let mp = leaf_polynomial(&empty, STARTING_NODE_ID[3]).unwrap();
        let def_m = slot_to_field(&Some(BucketMeta::default().into()));
        assert_eq!(
            (mp.evaluate_in_domain(0), mp.evaluate_in_domain(255)),
            (def_m, def_m)
        );
        let d0 = leaf_polynomial(&empty, STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId).unwrap();
        assert_eq!(d0.evaluate_in_domain(0), slot_to_field(&None));
        assert!(internal_polynomials(&empty, &[]).unwrap().is_empty());
        assert_eq!(
            internal_polynomials(&empty, &[STARTING_NODE_ID[2]])
                .unwrap()
                .len(),
            1
        );
        let rp = &internal_polynomials(&empty, &[ROOT_NODE_ID]).unwrap()[0];
        let exp = Element::hash_commitments(&[
            default_commitment(STARTING_NODE_ID[1]),
            default_commitment(STARTING_NODE_ID[1] + 1),
        ]);
        assert!(
            rp.evaluate_in_domain(0) == exp[0]
                && (1..DOMAIN_SIZE).all(|i| rp.evaluate_in_domain(i) == exp[1])
                && exp[0] != exp[1]
        );
    }
    fn cache_nodes(cache: &NodePolyCache) -> Vec<NodeId> {
        let mut v: Vec<_> = cache
            .shards
            .iter()
            .flat_map(|s| s.read().index.keys().copied().collect::<Vec<_>>())
            .collect();
        v.sort_unstable();
        v
    }
    #[test]
    fn node_poly_cache_and_batch_verification() {
        let (cache, node, poly) = (
            NodePolyCache::with_capacity(4 * SHARDS),
            |i: usize| (7 + i * SHARDS) as NodeId,
            Arc::new(LagrangeBasis::new(vec![Fr::zero(); DOMAIN_SIZE])),
        );
        cache.insert(8, [1; 64], poly.clone());
        (0..4).for_each(|i| cache.insert(node(i), [1; 64], poly.clone()));
        assert!(
            cache.get(node(0), &[1; 64]).is_some()
                && cache.get(node(2), &[1; 64]).is_some()
                && cache.get(node(1), &[2; 64]).is_none()
        );
        for (i, b, h) in [
            (4, 1, &[0, 2, 3, 4][..]),
            (5, 1, &[0, 2, 4, 5]),
            (6, 1, &[2, 4, 5, 6]),
            (4, 2, &[2, 4, 5, 6]),
            (7, 1, &[4, 5, 6, 7]),
            (9, 1, &[4, 6, 7, 9]),
        ] {
            cache.insert(node(i), [b; 64], poly.clone());
            let mut exp: Vec<_> = h.iter().map(|&j| node(j)).chain([8]).collect();
            exp.sort_unstable();
            assert_eq!(cache_nodes(&cache), exp);
        }
        let c2 = NodePolyCache::with_capacity(4 * SHARDS);
        assert_eq!(
            (c2.capacity(), NodePolyCache::global().capacity()),
            (4 * SHARDS, 32768)
        );
        (0..3).for_each(|i| c2.insert(node(i), [1; 64], poly.clone()));
        c2.insert(8, [1; 64], poly.clone());
        c2.set_capacity(2 * SHARDS + 1);
        assert_eq!((c2.capacity(), cache_nodes(&c2).len()), (3 * SHARDS, 4));
        c2.set_capacity(2 * SHARDS);
        assert_eq!(cache_nodes(&c2), [8]);
        c2.set_capacity(0);
        c2.insert(node(0), [1; 64], poly.clone());
        assert_eq!((c2.capacity(), cache_nodes(&c2).len()), (0, 0));
        c2.set_capacity(1);
        [node(0), 8, node(1)]
            .into_iter()
            .for_each(|n| c2.insert(n, [1; 64], poly.clone()));
        assert_eq!(cache_nodes(&c2), [8, node(1)]);
        c2.clear();
        assert!(cache_nodes(&c2).is_empty());
        let mut rng = StdRng::seed_from_u64(0xBA7C);
        let (nodes, polys): (Vec<_>, Vec<_>) = (0..5 as NodeId)
            .map(|l| {
                let p = LagrangeBasis::new(
                    (0..DOMAIN_SIZE)
                        .map(|_| Fr::from_le_bytes_mod_order(&mock_data(&mut rng, 32)))
                        .collect(),
                );
                let bytes = DEFAULT_CRS.commit_lagrange_poly(&p).to_bytes_uncompressed();
                let commitment = Element::from_bytes_unchecked_uncompressed(bytes);
                (
                    ParentNode {
                        logical: l,
                        physical: l + 1000,
                        bytes,
                        affine: AffineElement::from(commitment),
                        commitment,
                    },
                    Arc::new(p),
                )
            })
            .unzip();
        let zeroed = |p: &LagrangeBasis, idx: usize| {
            let mut v = p.values().to_vec();
            v[idx] = Fr::zero();
            LagrangeBasis::new(v)
        };
        let misses: Vec<_> = nodes.iter().collect();
        let (mut off, mut swapped) = (polys.clone(), polys.clone());
        off[3] = Arc::new(zeroed(&polys[3], DOMAIN_SIZE - 1));
        swapped.swap(1, 2);
        assert!(
            batch_opens(&misses, &polys)
                && batch_opens(&misses[..1], &polys[..1])
                && batch_opens(&[], &[])
        );
        assert!(!batch_opens(&misses, &off) && !batch_opens(&misses, &swapped));
        let ch = batch_challenges(&misses[..3], &polys[..3]);
        assert!(
            ch == batch_challenges(&misses[..3], &polys[..3])
                && ch
                    .iter()
                    .all(|c| !c.is_zero() && c.into_bigint().0[2..] == [0, 0])
        );
        let mut p2 = polys[..3].to_vec();
        p2[0] = Arc::new(zeroed(&polys[0], 0));
        assert!(batch_challenges(&misses[..3], &p2)
            .iter()
            .zip(&ch)
            .all(|(a, b)| a != b));
        let (c3, stale) = (
            NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY),
            zeroed(&polys[2], 0),
        );
        let mut batch: Vec<_> = polys[..4].iter().map(|p| (**p).clone()).collect();
        batch[2] = stale.clone();
        assert_eq!(
            *resolve_polys(&c3, &nodes[..4], |_| Ok(batch)).unwrap()[2],
            stale
        );
        assert!(nodes[..4]
            .iter()
            .enumerate()
            .all(|(i, nd)| c3.get(nd.physical, &nd.bytes).is_some() == (i != 2)));
        assert_eq!(
            resolve_polys(&c3, &nodes[..4], |m| {
                assert_eq!(m, [nodes[2].logical]);
                Ok(vec![(*polys[2]).clone()])
            })
            .unwrap(),
            polys[..4]
        );
        assert_eq!(
            resolve_polys(&c3, &nodes[..4], |_| panic!("hit")).unwrap(),
            polys[..4]
        );
        let (k, v1, v2, ok) = (
            mock_data(&mut rng, 52),
            mock_data(&mut rng, 32),
            mock_data(&mut rng, 32),
            MemStore::new(),
        );
        let sk = *commit_kvs(&ok, [(&k, &Some(v1))])
            .0
            .data
            .keys()
            .next()
            .unwrap();
        let bad = ok.clone();
        bad.update_state(
            EphemeralSaltState::new(&bad)
                .update_fin([(&k, &Some(v2))])
                .unwrap(),
        );
        assert!(SaltWitness::create(&[sk], &bad)
            .unwrap()
            .verify_proof()
            .is_err());
        SaltWitness::create(&[sk], &ok)
            .unwrap()
            .verify_proof()
            .unwrap();
    }
}
