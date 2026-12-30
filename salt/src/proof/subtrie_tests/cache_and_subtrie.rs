use super::*;
use crate::constant::{META_BUCKET_SIZE, ROOT_NODE_ID};
use crate::proof::prover::{SaltProof, SerdeMultiPointProof};
use ark_ff::BigInt;

#[test]
fn create_sub_trie_generates_valid_proofs() {
    let (store, salt_key) = setup_test_store();
    let (prover_queries, _, _) = create_sub_trie(&store, &[salt_key], None).unwrap();
    assert!(verify_ipa_proof(prover_queries));
}

#[test]
fn lagrange_polynomial_proof_verification() {
    let crs = CRS::default();
    let mut coeffs = vec![Fr::zero(); 256];
    coeffs[0] = Fr::from(BigInt([
        14950088112150747174,
        13253162737298189682,
        10931921008236264693,
        1309984686389044416,
    ]));
    coeffs[208] = Fr::from(BigInt([
        9954869294274886320,
        8441215309276124103,
        16970925962995195932,
        2055721457450359655,
    ]));

    let poly = LagrangeBasis::new(coeffs);
    let query = ProverQuery {
        commitment: crs.commit_lagrange_poly(&poly),
        poly: poly.clone().into(),
        point: 208,
        result: poly.evaluate_in_domain(208),
    };

    let proof = MultiPoint::open(
        crs.clone(),
        &PRECOMPUTED_WEIGHTS,
        &mut Transcript::new(b"st"),
        vec![query.clone()],
    );
    assert!(proof.check(
        &crs,
        &PRECOMPUTED_WEIGHTS,
        &[query.into()],
        &mut Transcript::new(b"st")
    ));
}

#[test]
fn create_sub_trie_scenarios() {
    let (store, salt_key) = setup_test_store();

    // Single key
    let (q1, _, _) = create_sub_trie(&store, &[salt_key], None).unwrap();
    assert!(verify_ipa_proof(q1.clone()));

    // Multiple keys
    let (q2, _, _) = create_sub_trie(
        &store,
        &[
            salt_key,
            SaltKey::from((salt_key.bucket_id(), salt_key.slot_id() + 1)),
        ],
        None,
    )
    .unwrap();
    assert!(verify_ipa_proof(q2));

    // Duplicate keys
    let (q3, _, _) = create_sub_trie(&store, &[salt_key, salt_key], None).unwrap();
    assert_eq!(q1.len(), q3.len());

    // Metadata bucket
    let (q4, _, b4) = create_sub_trie(&store, &[SaltKey::from((0u32, 0u64))], None).unwrap();
    assert!(verify_ipa_proof(q4));
    assert_eq!(b4[&0], 1);

    // Empty input
    let res = create_sub_trie(&store, &[], None);
    assert!(res.is_err());
}

#[test]
fn leaf_polynomial_with_real_commitment() {
    let (store, salt_key) = setup_test_store();
    let parent_node = STARTING_NODE_ID[3] + salt_key.bucket_id() as u64;
    let commitment =
        Element::from_bytes_unchecked_uncompressed(store.commitment(parent_node).unwrap());
    let points = [0, slot_position(&salt_key)].into();

    let poly = Arc::new(leaf_polynomial(&store, parent_node).unwrap());
    let queries = create_prover_queries(commitment, &poly, &points);
    assert_eq!(queries.len(), 2);
    assert!(verify_ipa_proof(queries));
}

#[test]
fn leaf_polynomial_uses_metadata_default_for_meta_bucket() {
    let store = MemStore::new();
    let parent_node = STARTING_NODE_ID[3];
    let commitment = Element::from_bytes_unchecked_uncompressed(default_commitment(parent_node));
    let poly = Arc::new(leaf_polynomial(&store, parent_node).unwrap());
    let queries = create_prover_queries(commitment, &poly, &[0, 255].into());
    let metadata_default = slot_to_field(&Some(BucketMeta::default().into()));

    assert_eq!(
        queries.iter().map(|q| q.point).collect::<Vec<_>>(),
        vec![0, 255]
    );
    assert!(queries.iter().all(|q| q.result == metadata_default));
}

#[test]
fn leaf_polynomial_uses_empty_default_for_data_bucket() {
    let store = MemStore::new();
    let parent_node = STARTING_NODE_ID[3] + NUM_META_BUCKETS as NodeId;
    let commitment = Element::from_bytes_unchecked_uncompressed(default_commitment(parent_node));
    let poly = Arc::new(leaf_polynomial(&store, parent_node).unwrap());
    let queries = create_prover_queries(commitment, &poly, &[0, 255].into());
    let empty_default = slot_to_field(&None);

    assert_eq!(
        queries.iter().map(|q| q.point).collect::<Vec<_>>(),
        vec![0, 255]
    );
    assert!(queries.iter().all(|q| q.result == empty_default));
}

/// A full shard evicts one polynomial per new node: the first the hand finds unused since
/// its last visit. A polynomial served, or a node cached again, counts as used; a lookup
/// at another commitment does not, and neither is a use that the hand has already passed.
#[test]
fn node_poly_cache_evicts_what_was_not_used_since_the_hand_passed() {
    let (cache, node, commitment, poly) = small_cache();
    let nodes = |held: &[usize]| held.iter().map(|&i| node(i)).collect::<Vec<_>>();
    let insert = |i: usize, byte: u8| cache.insert(node(i), commitment(byte), poly.clone());
    let hit = |i: usize, byte: u8| cache.get(node(i), &commitment(byte)).is_some();

    // A node of another shard, which nothing below disturbs.
    cache.insert(8, commitment(1), poly.clone());
    let with_other_shard = |held: &[usize]| {
        let mut all = nodes(held);
        all.push(8);
        all.sort_unstable();
        all
    };

    (0..4).for_each(|i| insert(i, 1));
    assert_eq!(cache.nodes(), with_other_shard(&[0, 1, 2, 3]));
    assert!(hit(0, 1) && hit(2, 1));
    assert!(!hit(1, 2), "another commitment is a miss");
    assert!(!hit(9, 1), "a node the cache does not hold is a miss");

    // The hand passes node 0 (used) and evicts node 1, then passes node 2 and evicts 3.
    insert(4, 1);
    assert_eq!(cache.nodes(), with_other_shard(&[0, 2, 3, 4]));
    insert(5, 1);
    assert_eq!(cache.nodes(), with_other_shard(&[0, 2, 4, 5]));
    // Back at node 0, whose use it has already passed over once.
    insert(6, 1);
    assert_eq!(cache.nodes(), with_other_shard(&[2, 4, 5, 6]));

    // Caching node 4 again replaces its polynomial in place and counts as a use, so the
    // hand passes it and evicts node 2.
    insert(4, 2);
    assert_eq!(cache.nodes(), with_other_shard(&[2, 4, 5, 6]));
    insert(7, 1);
    assert_eq!(cache.nodes(), with_other_shard(&[4, 5, 6, 7]));
    assert!(hit(4, 2) && !hit(4, 1));

    // With every polynomial used, the hand makes a full turn and evicts where it began.
    assert!(hit(5, 1) && hit(6, 1) && hit(7, 1));
    insert(9, 1);
    assert_eq!(cache.nodes(), with_other_shard(&[4, 6, 7, 9]));
}

/// The capacity is a bound per shard, rounded up. Lowering it empties the shards that hold
/// more than their new share and leaves the rest; zero turns the cache off, and raising
/// it again turns it back on. Clearing drops everything and changes no bound.
#[test]
fn node_poly_cache_capacity_bounds_trims_and_turns_the_cache_off() {
    use node_poly_cache::SHARDS;

    let (cache, node, commitment, poly) = small_cache();
    assert_eq!(cache.capacity(), 4 * SHARDS);
    assert_eq!(NodePolyCache::DEFAULT_CAPACITY, 32768);
    assert_eq!(
        NodePolyCache::global().capacity(),
        NodePolyCache::DEFAULT_CAPACITY
    );

    // Three nodes in one shard, one in another.
    (0..3).for_each(|i| cache.insert(node(i), commitment(1), poly.clone()));
    cache.insert(8, commitment(1), poly.clone());
    let everything = vec![node(0), 8, node(1), node(2)];
    assert_eq!(cache.nodes(), everything);

    cache.set_capacity(2 * SHARDS + 1);
    assert_eq!(cache.capacity(), 3 * SHARDS);
    assert_eq!(cache.nodes(), everything, "no shard is over three");
    cache.set_capacity(2 * SHARDS);
    assert_eq!(cache.nodes(), [8], "the shard holding three is emptied");

    cache.set_capacity(0);
    assert_eq!(cache.capacity(), 0);
    assert!(cache.nodes().is_empty());
    cache.insert(node(0), commitment(1), poly.clone());
    assert!(
        cache.nodes().is_empty(),
        "a cache that is off takes nothing"
    );

    cache.set_capacity(1);
    assert_eq!(cache.capacity(), SHARDS);
    cache.insert(node(0), commitment(1), poly.clone());
    cache.insert(8, commitment(1), poly.clone());
    assert_eq!(cache.nodes(), [node(0), 8]);
    // One polynomial per shard: a second node of a shard takes the first one's place.
    cache.insert(node(1), commitment(1), poly.clone());
    assert_eq!(cache.nodes(), [8, node(1)]);

    cache.clear();
    assert!(cache.nodes().is_empty());
    assert_eq!(cache.capacity(), SHARDS);
    cache.insert(node(0), commitment(1), poly);
    assert_eq!(cache.nodes(), [node(0)]);
}

/// `max_insert_batch` defaults to `min(capacity / 2, DEFAULT_MAX_INSERT_BATCH)` and always
/// clamps explicit limits to `capacity / 2`, returning `0` when the cache is disabled.
#[test]
fn node_poly_cache_max_insert_batch_defaults_and_clamps_to_half_capacity() {
    use node_poly_cache::SHARDS;

    assert_eq!(NodePolyCache::DEFAULT_MAX_INSERT_BATCH, 8_192);
    assert_eq!(
        NodePolyCache::global().max_insert_batch(),
        NodePolyCache::DEFAULT_MAX_INSERT_BATCH
    );

    assert_eq!(NodePolyCache::with_capacity(0).max_insert_batch(), 0);
    assert_eq!(
        NodePolyCache::with_capacity(SHARDS).max_insert_batch(),
        SHARDS / 2
    );
    assert_eq!(
        NodePolyCache::with_capacity(4 * SHARDS).max_insert_batch(),
        2 * SHARDS
    );
    assert_eq!(
        NodePolyCache::with_capacity(2 * NodePolyCache::DEFAULT_MAX_INSERT_BATCH)
            .max_insert_batch(),
        NodePolyCache::DEFAULT_MAX_INSERT_BATCH
    );
    assert_eq!(
        NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY).max_insert_batch(),
        NodePolyCache::DEFAULT_MAX_INSERT_BATCH
    );
    assert_eq!(
        NodePolyCache::with_capacity(262_144).max_insert_batch(),
        NodePolyCache::DEFAULT_MAX_INSERT_BATCH
    );

    let cache = NodePolyCache::with_capacity(4 * SHARDS);
    assert_eq!(cache.max_insert_batch(), 2 * SHARDS);

    cache.set_max_insert_batch(3);
    assert_eq!(cache.max_insert_batch(), 3);

    cache.set_max_insert_batch(0);
    assert_eq!(cache.max_insert_batch(), 0);

    // Explicit limits above capacity / 2 are clamped, and take effect when capacity grows.
    cache.set_max_insert_batch(1_000);
    assert_eq!(cache.max_insert_batch(), 2 * SHARDS);
    cache.set_capacity(4_096);
    assert_eq!(cache.max_insert_batch(), 1_000);
    cache.set_capacity(0);
    assert_eq!(cache.max_insert_batch(), 0);

    // Near-`usize::MAX` capacities saturate instead of overflowing `max_per_shard * SHARDS`
    // (which would panic in debug builds or wrap to 0 and disable `max_insert_batch` in release).
    let max_aligned = usize::MAX - (SHARDS - 1);
    let max_aligned_cache = NodePolyCache::with_capacity(max_aligned);
    assert_eq!(max_aligned_cache.capacity(), max_aligned);
    assert_eq!(
        max_aligned_cache.max_insert_batch(),
        NodePolyCache::DEFAULT_MAX_INSERT_BATCH
    );

    let overflow_boundary = max_aligned + 1;
    let saturated_cache = NodePolyCache::with_capacity(overflow_boundary);
    assert_eq!(saturated_cache.capacity(), usize::MAX);
    assert_eq!(
        saturated_cache.max_insert_batch(),
        NodePolyCache::DEFAULT_MAX_INSERT_BATCH
    );
    saturated_cache.set_max_insert_batch(usize::MAX);
    assert_eq!(saturated_cache.max_insert_batch(), usize::MAX / 2);

    cache.set_capacity(usize::MAX);
    assert_eq!(cache.capacity(), usize::MAX);
    cache.set_max_insert_batch(usize::MAX);
    assert_eq!(cache.max_insert_batch(), usize::MAX / 2);
}

/// Regression test for PR #152 review comment r4080228453: a store whose trie and state
/// disagree must not poison the process-wide node-polynomial cache for consistent stores.
#[test]
fn inconsistent_store_does_not_poison_witnesses_of_a_consistent_store() {
    use crate::proof::salt_witness::SaltWitness;

    let mut rng = StdRng::seed_from_u64(0x5A17_0152);
    let key = mock_data(&mut rng, 52);
    let (block_1_value, block_2_value) = (mock_data(&mut rng, 32), mock_data(&mut rng, 32));
    let write = |value: &Vec<u8>| -> HashMap<Vec<u8>, Option<Vec<u8>>> {
        [(key.clone(), Some(value.clone()))].into_iter().collect()
    };

    // Block 1, fully applied: state and trie agree.
    let consistent = MemStore::new();
    let block_1 = EphemeralSaltState::new(&consistent)
        .update_fin(&write(&block_1_value))
        .unwrap();
    consistent.update_state(block_1.clone());
    let (_, block_1_trie) = StateRoot::new(&consistent).update_fin(&block_1).unwrap();
    consistent.update_trie(block_1_trie);
    let salt_key = *block_1.data.keys().next().unwrap();

    // Block 2 on top of it, with only its state applied: the commitments are block 1's.
    let inconsistent = consistent.clone();
    let block_2 = EphemeralSaltState::new(&inconsistent)
        .update_fin(&write(&block_2_value))
        .unwrap();
    assert_eq!(*block_2.data.keys().next().unwrap(), salt_key);
    inconsistent.update_state(block_2);

    // A witness from the inconsistent store cannot verify: its value is block 2's, its
    // commitments are block 1's. That is the expected cost of the bad store itself.
    let bad = SaltWitness::create(&[salt_key], &inconsistent).unwrap();
    assert!(bad.verify_proof().is_err());

    // The consistent store must be unaffected by what the other store did.
    let good = SaltWitness::create(&[salt_key], &consistent).unwrap();
    good.verify_proof().expect(
        "a witness from a consistent store must verify, \
         whatever other stores the process has proven before",
    );
}

/// The batch check passes when every polynomial opens to its node's commitment, and fails
/// when any does not, however small the difference and wherever it sits in the batch.
#[test]
fn batch_check_passes_only_when_every_polynomial_opens_to_its_commitment() {
    let (nodes, polys) = committed_nodes(0xBA7C, 5);
    let misses: Vec<&ParentNode> = nodes.iter().collect();

    assert!(batch_opens(&misses, &polys));
    assert!(batch_opens(&misses[..1], &polys[..1]));
    assert!(batch_opens(&[], &[]));

    // One evaluation of one polynomial differs.
    for (node, index) in [(0, 0), (3, DOMAIN_SIZE - 1), (4, 17)] {
        let mut off = polys.clone();
        off[node] = Arc::new(zeroed_at(&polys[node], index));
        assert!(!batch_opens(&misses, &off), "node {node}, index {index}");
        assert!(!batch_opens(&misses[node..=node], &off[node..=node]));
    }

    // Two polynomials trade places. Each still opens to a commitment of the batch, so
    // the plain sums of the two sides agree; it is the per-node challenges that tell.
    let mut swapped = polys.clone();
    swapped.swap(1, 2);
    assert!(!batch_opens(&misses, &swapped));
}

/// The challenges are drawn from the batch itself: one per node, 128 bits each, and any
/// change to a commitment, a polynomial or the node order moves every one of them.
#[test]
fn batch_challenges_depend_on_every_commitment_and_polynomial() {
    let (nodes, polys) = committed_nodes(0xC4A1, 3);
    let misses: Vec<&ParentNode> = nodes.iter().collect();
    let challenges = batch_challenges(&misses, &polys);

    assert_eq!(challenges.len(), 3);
    assert_eq!(challenges, batch_challenges(&misses, &polys));
    for (i, challenge) in challenges.iter().enumerate() {
        assert!(!challenge.is_zero());
        assert_eq!(challenge.into_bigint().0[2..], [0, 0], "128 bits");
        assert!(!challenges[..i].contains(challenge));
    }
    let all_moved =
        |other: Vec<Fr>| other.len() == 3 && other.iter().zip(&challenges).all(|(a, b)| a != b);

    // The first and the last evaluation of a polynomial.
    for (node, index) in [(0, 0), (2, DOMAIN_SIZE - 1)] {
        let mut changed = polys.clone();
        changed[node] = Arc::new(zeroed_at(&polys[node], index));
        assert!(all_moved(batch_challenges(&misses, &changed)));
    }

    // One bit of a commitment's bytes.
    let mut bytes = nodes[1].bytes;
    bytes[63] ^= 1;
    let rewritten = ParentNode {
        logical: nodes[1].logical,
        physical: nodes[1].physical,
        bytes,
        commitment: nodes[1].commitment,
    };
    assert!(all_moved(batch_challenges(
        &[&nodes[0], &rewritten, &nodes[2]],
        &polys
    )));

    // The order of the nodes.
    let reversed: Vec<Arc<LagrangeBasis>> = polys.iter().rev().cloned().collect();
    assert!(all_moved(batch_challenges(
        &[&nodes[2], &nodes[1], &nodes[0]],
        &reversed
    )));
}

/// `resolve_polys` hands the proof every polynomial it rebuilt, but caches only those that
/// open to the commitment their node was read at: one that does not is rebuilt again by
/// the next call, and the ones that do are served from the cache from then on.
#[test]
fn resolve_polys_caches_only_the_rebuilds_that_open_to_their_commitment() {
    let cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let (nodes, polys) = committed_nodes(0x0152, 4);
    let rebuild = |poly: &Arc<LagrangeBasis>| LagrangeBasis::clone(poly);
    // What an inconsistent store rebuilds for node 2.
    let stale = zeroed_at(&polys[2], 0);

    let logical_ids: Vec<NodeId> = nodes.iter().map(|node| node.logical).collect();
    let first = resolve_polys(&cache, &nodes, |missing| {
        assert_eq!(missing, logical_ids);
        Ok(vec![
            rebuild(&polys[0]),
            rebuild(&polys[1]),
            stale.clone(),
            rebuild(&polys[3]),
        ])
    })
    .unwrap();
    assert_eq!(*first[2].poly, stale);
    assert!(!first[2].validated);
    for (i, node) in nodes.iter().enumerate() {
        let cached = cache.get(node.physical, &node.bytes);
        if i == 2 {
            assert!(cached.is_none());
        } else {
            assert_eq!(first[i].poly, polys[i]);
            assert!(first[i].validated);
            assert_eq!(cached.as_ref(), Some(&polys[i]));
        }
        assert!(cache.get(node.logical, &node.bytes).is_none());
    }

    // Node 2 alone is rebuilt again, this time from a consistent store.
    let second = resolve_polys(&cache, &nodes, |missing| {
        assert_eq!(missing, [nodes[2].logical]);
        Ok(vec![rebuild(&polys[2])])
    })
    .unwrap();
    assert!(second.iter().all(|r| r.validated));
    assert_eq!(
        second.iter().map(|r| r.poly.clone()).collect::<Vec<_>>(),
        polys
    );

    // Every parent hits: `rebuild` is not invoked at all.
    let third = resolve_polys(&cache, &nodes, |_| {
        panic!("100% cache hit must skip rebuild");
    })
    .unwrap();
    assert!(third.iter().all(|r| r.validated));
    assert_eq!(
        third.iter().map(|r| r.poly.clone()).collect::<Vec<_>>(),
        polys
    );
}

/// A cache that is turned off serves and takes nothing: every call rebuilds every node.
#[test]
fn resolve_polys_rebuilds_everything_when_the_cache_is_off() {
    let cache = NodePolyCache::with_capacity(0);
    let (nodes, polys) = committed_nodes(0x0FF, 3);
    let logical_ids: Vec<NodeId> = nodes.iter().map(|node| node.logical).collect();

    for _ in 0..2 {
        let resolved = resolve_polys(&cache, &nodes, |missing| {
            assert_eq!(missing, logical_ids);
            Ok(polys
                .iter()
                .map(|poly| LagrangeBasis::clone(poly))
                .collect())
        })
        .unwrap();
        assert!(resolved.iter().all(|r| !r.validated));
        assert_eq!(
            resolved.iter().map(|r| r.poly.clone()).collect::<Vec<_>>(),
            polys
        );
        assert!(cache.nodes().is_empty());
    }
}

/// Exact miss-guard boundary:
/// - `misses.len() == max_insert_batch` validates and caches every miss;
/// - `misses.len() == max_insert_batch + 1` skips validation and insertion with zero cache
///   pollution while returning all rebuilt polynomials directly;
/// - partial cache hits paired with an oversized miss burst preserve existing hits and
///   neither evict nor pollute the cache;
/// - `set_max_insert_batch(0)` puts misses into read-only mode.
#[test]
fn resolve_polys_miss_guard_boundary_and_zero_cache_pollution() {
    let (nodes, polys) = committed_nodes(0xBADC, 6);
    let clone_polys = |indices: &[usize]| -> Vec<LagrangeBasis> {
        indices
            .iter()
            .map(|&i| LagrangeBasis::clone(&polys[i]))
            .collect()
    };

    // Case 1: `misses.len() == threshold` (3 == 3) -> validated and cached.
    let exact_cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    exact_cache.set_max_insert_batch(3);
    let exact = resolve_polys(&exact_cache, &nodes[..3], |missing| {
        assert_eq!(missing, [0, 1, 2]);
        Ok(clone_polys(&[0, 1, 2]))
    })
    .unwrap();
    assert!(exact.iter().all(|r| r.validated));
    assert_eq!(
        exact_cache.nodes(),
        nodes[..3].iter().map(|n| n.physical).collect::<Vec<_>>()
    );

    // Case 2: `misses.len() == threshold + 1` (4 > 3) -> bypasses `batch_opens` and insert.
    let bypass_cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    bypass_cache.set_max_insert_batch(3);
    let bypassed = resolve_polys(&bypass_cache, &nodes[..4], |missing| {
        assert_eq!(missing, [0, 1, 2, 3]);
        Ok(clone_polys(&[0, 1, 2, 3]))
    })
    .unwrap();
    assert!(bypassed.iter().all(|r| !r.validated));
    assert_eq!(
        bypassed.iter().map(|r| r.poly.clone()).collect::<Vec<_>>(),
        polys[..4].to_vec()
    );
    assert!(
        bypass_cache.nodes().is_empty(),
        "oversized miss burst must not insert into the cache"
    );

    // Case 3: partial cache hits (2 hits) + oversized misses (4 misses > threshold 3).
    // Pre-cache nodes 0 and 1 (2 <= 3).
    let partial_cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    partial_cache.set_max_insert_batch(3);
    resolve_polys(&partial_cache, &nodes[..2], |_| Ok(clone_polys(&[0, 1]))).unwrap();
    let pre_cached = partial_cache.nodes();
    assert_eq!(pre_cached, vec![nodes[0].physical, nodes[1].physical]);

    let mixed = resolve_polys(&partial_cache, &nodes, |missing| {
        assert_eq!(missing, [2, 3, 4, 5]);
        Ok(clone_polys(&[2, 3, 4, 5]))
    })
    .unwrap();
    assert_eq!(
        mixed.iter().map(|r| r.poly.clone()).collect::<Vec<_>>(),
        polys
    );
    assert!(mixed[0].validated && mixed[1].validated);
    assert!(mixed[2..].iter().all(|r| !r.validated));
    assert_eq!(
        partial_cache.nodes(),
        pre_cached,
        "oversized misses must leave pre-cached entries untouched with zero cache pollution"
    );

    // Case 4: `set_max_insert_batch(0)` serves hits and skips caching even a single miss.
    partial_cache.set_max_insert_batch(0);
    let readonly = resolve_polys(&partial_cache, &nodes[..3], |missing| {
        assert_eq!(missing, [2]);
        Ok(clone_polys(&[2]))
    })
    .unwrap();
    assert!(readonly[0].validated && readonly[1].validated && !readonly[2].validated);
    assert_eq!(partial_cache.nodes(), pre_cached);
}

/// An oversized miss burst produces byte-for-byte identical proofs to both an uncached run
/// and a normal cached run, while leaving pre-warmed cache entries untouched.
#[test]
fn create_sub_trie_oversized_miss_burst_produces_identical_proof_without_polluting_cache() {
    let store = MemStore::new();
    let base_bucket = NUM_META_BUCKETS as BucketId + 17 * 256;
    let updates = StateUpdates {
        data: (0..16u32)
            .map(|i| {
                let bucket = base_bucket + i * 257;
                let key = SaltKey::from((bucket, (i as u64) + 1));
                let val = SaltValue::new(&[(i + 1) as u8; 20], &[(i + 1) as u8; 40]);
                (key, (None, Some(val)))
            })
            .collect(),
    };
    apply_block(&store, updates.clone());

    let mut keys: Vec<SaltKey> = updates.data.keys().copied().collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), 16);

    let build_proof = |cache: &NodePolyCache, query_keys: &[SaltKey]| -> Vec<u8> {
        let (queries, parents_commitments, levels) =
            create_sub_trie_with_cache(&store, query_keys, None, cache).unwrap();
        let mut transcript = Transcript::new(b"st");
        let proof = MultiPoint::open_with_committer(
            &DEFAULT_CRS,
            shared_committer(),
            &PRECOMPUTED_WEIGHTS,
            &mut transcript,
            queries,
        );
        let salt_proof = SaltProof {
            parents_commitments,
            proof: SerdeMultiPointProof(proof),
            levels,
        };
        bincode::serde::encode_to_vec(&salt_proof, bincode::config::legacy()).unwrap()
    };

    // Baseline: capacity 0 and normal full-cache proof bytes.
    let uncached_bytes = build_proof(&NodePolyCache::with_capacity(0), &keys);
    let normal_cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    let cached_bytes = build_proof(&normal_cache, &keys);
    assert_eq!(uncached_bytes, cached_bytes);

    // Pre-warm a single key's path, then lower `max_insert_batch` so proving all keys
    // triggers the large-miss bypass on the remaining buckets.
    let guarded_cache = NodePolyCache::with_capacity(NodePolyCache::DEFAULT_CAPACITY);
    create_sub_trie_with_cache(&store, &keys[..1], None, &guarded_cache).unwrap();
    let warm_nodes = guarded_cache.nodes();
    assert!(!warm_nodes.is_empty());

    guarded_cache.set_max_insert_batch(2);
    let guarded_bytes = build_proof(&guarded_cache, &keys);
    assert_eq!(
        guarded_bytes, uncached_bytes,
        "large-miss bypass must emit byte-identical proofs"
    );
    assert_eq!(
        guarded_cache.nodes(),
        warm_nodes,
        "large-miss bypass must not pollute or evict pre-warmed cache entries"
    );
}

#[test]
fn internal_polynomials_empty_and_single_node() {
    let store = MemStore::new();

    // Empty input
    assert!(internal_polynomials(&store, &[]).unwrap().is_empty());

    // Single internal node
    let polys = internal_polynomials(&store, &[STARTING_NODE_ID[2]]).unwrap();
    assert_eq!(polys.len(), 1);
}

#[test]
fn internal_polynomials_root_defaults_are_pinned() {
    let store = MemStore::new();
    let polys = internal_polynomials(&store, &[ROOT_NODE_ID]).unwrap();
    let scalars: Vec<Fr> = (0..DOMAIN_SIZE)
        .map(|i| polys[0].evaluate_in_domain(i))
        .collect();
    let expected = Element::batch_map_to_scalar_field(&[
        Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[1])),
        Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[1] + 1)),
    ]);

    assert_eq!(scalars.len(), DOMAIN_SIZE);
    assert_eq!(scalars[0], expected[0]);
    assert!(scalars[1..].iter().all(|scalar| *scalar == expected[1]));
    assert_ne!(scalars[0], scalars[1]);
}

#[test]
fn validate_salt_keys() {
    let (store, _) = setup_test_store();

    // Invalid meta bucket key (slot_id >= META_BUCKET_SIZE)
    let invalid_meta_key = SaltKey::from((0u32, META_BUCKET_SIZE as u64));
    let result = create_sub_trie(&store, &[invalid_meta_key], None);
    assert!(matches!(result, Err(ProofError::InvalidSaltKey { .. })));

    // Invalid data bucket key (slot_id >= capacity)
    let data_bucket_id = NUM_META_BUCKETS as u32;
    let invalid_data_key = SaltKey::from((data_bucket_id, 1000u64));
    let result = create_sub_trie(&store, &[invalid_data_key], None);
    assert!(matches!(result, Err(ProofError::InvalidSaltKey { .. })));

    // Valid keys should work
    let valid_meta_key = SaltKey::from((0u32, 0u64));
    let result = create_sub_trie(&store, &[valid_meta_key], None);
    assert!(result.is_ok());
}
