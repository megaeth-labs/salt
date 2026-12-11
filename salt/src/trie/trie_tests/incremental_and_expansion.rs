use super::*;

fn create_random_kvs(l: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut rng = StdRng::seed_from_u64(42);
    let mut kvs: Vec<_> = (0..l)
        .map(|i| {
            (
                format!("key_{i}").into_bytes(),
                Some(format!("value_{i}").into_bytes()),
            )
        })
        .collect();
    kvs.shuffle(&mut rng);
    kvs
}

fn commit_kvs(store: &MemStore, kvs: &[(Vec<u8>, Option<Vec<u8>>)]) -> (StateUpdates, [u8; 32]) {
    let u = EphemeralSaltState::new(store)
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    let r = commit_and_check(&mut StateRoot::new(store), store, u.clone());
    (u, r)
}

#[test]
#[should_panic(expected = "deferred_levels must be in")]
fn test_with_deferred_levels_rejects_zero() {
    let _ = StateRoot::new(&EmptySalt).with_deferred_levels(0);
}

#[test]
#[should_panic(expected = "deferred_levels must be in")]
fn test_with_deferred_levels_rejects_main_trie_levels() {
    let _ = StateRoot::new(&EmptySalt).with_deferred_levels(MAIN_TRIE_LEVELS);
}

#[test]
fn trie_helpers_chunks_batch_size_and_contraction_ops() {
    let t = STARTING_NODE_ID[2];
    let drop_in = [
        (t - 1, ([0; 64], [1; 64])),
        (t, ([0; 64], [2; 64])),
        (t + 1, ([0; 64], [3; 64])),
    ];
    assert_eq!(
        StateRoot::<EmptySalt>::drop_updates_below_level(&drop_in, 2),
        vec![(t - 1, ([0; 64], [1; 64]))]
    );

    let mut trie = StateRoot::new(&EmptySalt);
    trie.apply_updates_to_caches(vec![(42, ([1; 64], [2; 64])), (42, ([2; 64], [3; 64]))]);
    assert_eq!(trie.cache[&42], [3; 64]);
    assert_eq!(trie.updates[&42], ([1; 64], [3; 64]));

    let z = Element::zero();
    assert_eq!(
        StateRoot::<EmptySalt>::aligned_chunks(
            &[(1, z), (1, z), (2, z), (2, z), (2, z), (3, z)],
            2
        ),
        vec![0..2, 2..5, 5..6]
    );
    assert_eq!(
        StateRoot::<EmptySalt>::aligned_chunks::<Element>(&[], 2),
        vec![0..0]
    );
    assert_eq!(
        StateRoot::<EmptySalt>::aligned_chunks(&[(1, z), (2, z), (2, z)], 2),
        vec![0..3]
    );
    let eight: Vec<_> = (1..=8).map(|i| (i as NodeId, z)).collect();
    assert_eq!(
        StateRoot::<EmptySalt>::aligned_chunks(&eight, 3),
        vec![0..3, 3..6, 6..8]
    );

    let mut t0 = StateRoot::new(&EmptySalt).with_min_par_batch_size(0);
    assert_eq!(t0.par_batch_size(0), 1);
    assert_eq!(
        t0.update_fin(&StateUpdates::default()).unwrap().0,
        StateRoot::new(&EmptySalt)
            .update_fin(&StateUpdates::default())
            .unwrap()
            .0
    );
    let t7 = StateRoot::new(&EmptySalt).with_min_par_batch_size(7);
    assert_eq!((t7.par_batch_size(0), t7.par_batch_size(7)), (7, 7));
    assert!(t7.par_batch_size(100_000) >= 7);

    let bid = NUM_META_BUCKETS as BucketId + 7;
    let pfx = (bid as NodeId) << BUCKET_SLOT_BITS;
    for (oc, nc, ol, nl) in [
        (256, 512, 4, 3),
        (512, 256, 3, 4),
        (65_536, 65_792, 3, 2),
        (65_537, 65_536, 2, 3),
        (1 << 32, (1 << 32) + 1, 1, 0),
        (1 << 39, MAX_BUCKET_SIZE, 0, 0),
        (MAX_BUCKET_SIZE, 1 << 39, 0, 0),
    ] {
        let c = SubtrieChangeInfo::new(bid, oc, nc);
        assert_eq!(
            (c.old_cap, c.new_cap, c.old_lvl, c.new_lvl),
            (oc, nc, ol, nl)
        );
        assert_eq!(c.old_id, pfx + STARTING_NODE_ID[ol]);
        assert_eq!(c.new_id, pfx + STARTING_NODE_ID[nl]);
        assert_eq!(c.root_id, bucket_root_node_id(bid));
    }

    let op = |level, update_range, immediate_boundary| LevelContractionOp {
        level,
        update_range,
        immediate_boundary,
    };
    assert_eq!(
        compute_contraction_ops(65536, 256),
        vec![op(4, (0, 256), 0)]
    );
    assert_eq!(
        compute_contraction_ops(65535, 512),
        vec![op(4, (2, 256), 256)]
    );
    assert_eq!(
        compute_contraction_ops(65537, 513),
        vec![op(4, (3, 257), 256), op(3, (0, 2), 0)]
    );
    assert_eq!(
        compute_contraction_ops(16777216, 257),
        vec![op(4, (2, 65536), 256), op(3, (0, 256), 0)]
    );
    assert_eq!(
        compute_contraction_ops(16777217, 512),
        vec![op(4, (2, 65537), 256), op(3, (0, 257), 0), op(2, (0, 2), 0)]
    );
}

#[test]
#[cfg(feature = "parallel")]
fn test_par_batch_size_scales_with_thread_count() {
    let trie = StateRoot::new(&EmptySalt);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(16)
        .build()
        .unwrap();
    assert_eq!(
        pool.install(|| trie.par_batch_size(100_000)),
        100_000usize.div_ceil(10 * 16)
    );
}

#[derive(Debug)]
struct StrictStore<'a> {
    inner: &'a MemStore,
    nodes: HashMap<NodeId, CommitmentBytes>,
}
impl StateReader for StrictStore<'_> {
    type Error = SaltError;
    fn value(&self, k: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        self.inner.value(k)
    }
    fn entries(
        &self,
        r: core::ops::RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        self.inner.entries(r)
    }
    fn metadata(&self, b: BucketId) -> Result<BucketMeta, Self::Error> {
        self.inner.metadata(b)
    }
    fn bucket_used_slots(&self, b: BucketId) -> Result<u64, Self::Error> {
        self.inner.bucket_used_slots(b)
    }
    fn plain_value_fast(&self, k: &[u8]) -> Result<SaltKey, Self::Error> {
        self.inner.plain_value_fast(k)
    }
}
impl TrieReader for StrictStore<'_> {
    type Error = SaltError;
    fn commitment(&self, id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.nodes.get(&id).copied().ok_or(SaltError::NotInWitness {
            what: "strict trie node",
        })
    }
    fn node_entries(
        &self,
        r: core::ops::Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        self.inner.node_entries(r)
    }
}

#[test]
#[cfg(not(feature = "test-bucket-resize"))]
fn test_manual_capacity_cycle_preserves_node_exactness() {
    let (kvs, store) = (create_random_kvs(6), MemStore::new());
    let (_, root0) = commit_kvs(&store, &kvs);
    let mut state = EphemeralSaltState::new(&store);
    let bid = crate::hasher::bucket_id(&kvs[0].0);
    let nonce = store.metadata(bid).unwrap().nonce;
    let mut root3 = root0;
    for (step, (n, cap)) in [
        (nonce + 1, 256),
        (nonce + 1, 256 * 257),
        (nonce + 2, 256 * 257),
        (nonce, 256),
    ]
    .into_iter()
    .enumerate()
    {
        let mut ru = StateUpdates::default();
        state.shi_rehash(bid, n, cap, &mut ru).unwrap();
        if step == 1 {
            let strict = StrictStore {
                inner: &store,
                nodes: store
                    .node_entries(0..NodeId::MAX)
                    .unwrap()
                    .into_iter()
                    .collect(),
            };
            assert_eq!(
                StateRoot::new(&strict).update_fin(&ru).unwrap().0,
                StateRoot::new(&store).update_fin(&ru).unwrap().0
            );
        }
        root3 = commit_and_check(&mut StateRoot::new(&store), &store, ru);
    }

    let fresh = MemStore::new();
    let (_, root0_fresh) = commit_kvs(&fresh, &kvs);
    assert_eq!((root0, root3), (root0_fresh, root0));
    let mk = bucket_metadata_key(bid);
    let cycled: Vec<_> = store
        .entries(SaltKey(0)..=SaltKey(u64::MAX))
        .unwrap()
        .into_iter()
        .filter(|(k, _)| *k != mk)
        .collect();
    assert_eq!(
        cycled,
        fresh.entries(SaltKey(0)..=SaltKey(u64::MAX)).unwrap()
    );
    assert_eq!(
        store.value(mk).unwrap(),
        Some(bucket_meta(nonce, 256).into())
    );
    assert!(store
        .node_entries(0..NodeId::MAX)
        .unwrap()
        .into_iter()
        .all(|(nid, _)| store.commitment(nid).unwrap() == fresh.commitment(nid).unwrap()));
}

#[test]
fn expansion_rehash_strict_store_and_reversibility() {
    let (s1, b1) = (MemStore::new(), (NUM_META_BUCKETS + 1) as BucketId);
    let (mut st1, mut u1) = (EphemeralSaltState::new(&s1), StateUpdates::default());
    for (k, v) in &create_random_kvs(800) {
        st1.shi_upsert(b1, k, v.as_ref().unwrap(), &mut u1).unwrap();
    }
    commit_and_check(&mut StateRoot::new(&s1), &s1, u1);
    let ru1 = EphemeralSaltState::new(&s1).set_nonce(b1, 42).unwrap();
    commit_and_check(&mut StateRoot::new(&s1), &s1, ru1);

    let (n, kvs, s2) = (1000, create_random_kvs(2000), MemStore::new());
    let (_, root1) = commit_kvs(&s2, &kvs[..n]);
    let mut st2 = EphemeralSaltState::new(&s2);
    let p2 = st2
        .update_fin(kvs[n..].iter().map(|(k, v)| (k, v)))
        .unwrap();
    let resizes: Vec<_> = p2
        .data
        .range(METADATA_KEYS_RANGE)
        .filter_map(|(k, (o, n))| {
            let (om, nm) = (
                BucketMeta::try_from(o.as_ref()?).ok()?,
                BucketMeta::try_from(n.as_ref()?).ok()?,
            );
            (om.capacity != nm.capacity)
                .then(|| (bucket_id_from_metadata_key(*k), om.nonce, om.capacity))
        })
        .collect();
    commit_and_check(&mut StateRoot::new(&s2), &s2, p2);
    let none: Option<Vec<u8>> = None;
    let mut p3 = st2
        .update_fin(kvs[n..].iter().map(|(k, _)| (k, &none)))
        .unwrap();
    for (b, nc, cap) in resizes {
        let mut ru = StateUpdates::default();
        st2.shi_rehash(b, nc, cap, &mut ru).unwrap();
        p3.merge(ru);
    }
    assert_eq!(commit_and_check(&mut StateRoot::new(&s2), &s2, p3), root1);

    for (exp_m, con_m) in [(512, 257), (257, 129), (513, 257), (321, 123), (999, 3)] {
        let (kvs, store) = (create_random_kvs(5), MemStore::new());
        let mut state = EphemeralSaltState::new(&store);
        let init = state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap();
        let bids: HashSet<_> = kvs
            .iter()
            .map(|(k, _)| crate::hasher::bucket_id(k))
            .collect();
        for (mut u, mult) in [(init, exp_m), (StateUpdates::default(), con_m)] {
            for &b in &bids {
                let mut ru = StateUpdates::default();
                state
                    .shi_rehash(b, store.metadata(b).unwrap().nonce, 256 * mult, &mut ru)
                    .unwrap();
                u.merge(ru);
            }
            let r = commit_and_check(&mut StateRoot::new(&store), &store, u);
            let look = [kvs[0].0.clone(), b"non_existent_key".to_vec()];
            let w = crate::Witness::create([], &look, &BTreeMap::new(), &store).unwrap();
            assert_eq!(r, w.state_root().unwrap());
            w.verify().unwrap();
        }
    }
}

#[test]
fn expansion_contraction_modes_and_incremental_updates() {
    let (bid, nc, sv56) = (
        KV_BUCKET_OFFSET as BucketId + 4,
        131072,
        SaltValue::new(&[5; 32], &[6; 32]),
    );
    let ins = |s: SlotId, v: u8| -> SuEntry { ((bid, s).into(), (None, Some(sv(v)))) };
    let del = |s: SlotId, v: u8| -> SuEntry { ((bid, s).into(), (Some(sv(v)), None)) };

    // Capacity-only, same-level (512->4096->1024), and cross-level expansion & contraction
    let s = MemStore::new();
    let mut t = StateRoot::new(&s);
    let r0 = commit_and_check(&mut t, &s, su_of([ins(3, 1), ins(5, 2)]));
    commit_and_check(&mut t, &s, su_of([cap_upd(bid, 256, nc)]));
    assert_eq!(
        commit_and_check(&mut t, &s, su_of([cap_upd(bid, nc, 256)])),
        r0
    );
    for ops in [
        vec![cap_upd(bid, 256, 512), ins(1, 1)],
        vec![cap_upd(bid, 512, 4096), ins(4090, 2)],
        vec![cap_upd(bid, 4096, 1024), del(4090, 2), del(1, 1)],
        vec![
            cap_upd(bid, 1024, nc),
            del(3, 1),
            ins(2049, 3),
            ins(nc - 259, 4),
            ins(nc - 1, 5),
        ],
        vec![((bid, nc - 1).into(), (Some(sv(5)), Some(sv56.clone())))],
        vec![
            cap_upd(bid, nc, 1024),
            ins(3, 1),
            del(2049, 3),
            del(nc - 259, 4),
            ((bid, nc - 1).into(), (Some(sv56), None)),
        ],
    ] {
        commit_and_check(&mut t, &s, su_of(ops));
    }
    assert_eq!(
        commit_and_check(&mut t, &s, su_of([cap_upd(bid, 1024, 256)])),
        r0
    );

    // Multi-bucket parallel expansion & contraction
    let s3 = MemStore::new();
    let mut t3 = StateRoot::new(&s3);
    let init = su_of((KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 400).flat_map(|b| {
        (0..32).map(move |s| ((b as BucketId, s).into(), (None, Some(sv(s as u8)))))
    }));
    commit_and_check(&mut t3, &s3, init);
    let (mut ext, mut con) = (StateUpdates::default(), StateUpdates::default());
    for b in KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 20 {
        let bid = b as BucketId;
        ext.data.extend([cap_upd(bid, 256, nc)]);
        ext.data.extend(
            (200..220)
                .chain(nc - 20..nc)
                .map(|s| ((bid, s).into(), (None, Some(sv(1))))),
        );
        if b < KV_BUCKET_OFFSET + 10 {
            con.data.extend([cap_upd(bid, nc, 256)]);
            con.data.extend(
                (200..220)
                    .chain(nc - 20..nc)
                    .map(|s| ((bid, s).into(), (Some(sv(1)), None))),
            );
        }
    }
    commit_and_check(&mut t3, &s3, ext);
    commit_and_check(&mut t3, &s3, con);

    // Incremental vs batch + deferred_levels 1..=3 + multi-chunk incremental
    let b0 = KV_BUCKET_OFFSET as u32;
    let su1 = su_of([
        ((b0 + 1, 1).into(), (None, Some(sv(1)))),
        ((b0 + 65538, 2).into(), (None, Some(sv(2)))),
    ]);
    let su2 = su_of([
        ((b0 + 65538, 2).into(), (Some(sv(2)), Some(sv(3)))),
        ((b0 + 65538, 3).into(), (None, Some(sv(3)))),
        cap_upd(b0 + 3, 256, 512),
        ((b0 + 3, 333).into(), (None, Some(sv(44)))),
        cap_upd(b0 + 2, 256, nc),
        ((b0 + 2, 258).into(), (None, Some(sv(66)))),
        ((b0 + 2, 1023).into(), (None, Some(sv(77)))),
    ]);
    for dl in [1, 2, 3] {
        let mut merged = StateUpdates::default();
        let mut t = StateRoot::new(&EmptySalt).with_deferred_levels(dl);
        for su in [&su1, &su2] {
            t.update(su).unwrap();
            merged.merge(su.clone());
        }
        let (r, mut tu) = t.finalize().unwrap();
        let (cr, mut ctu) = StateRoot::new(&EmptySalt)
            .with_deferred_levels(dl)
            .update_fin(&merged)
            .unwrap();
        sort_unstable_by!(tu, |(a, _), (b, _)| a.cmp(b));
        sort_unstable_by!(ctu, |(a, _), (b, _)| a.cmp(b));
        assert_eq!((r, tu), (cr, ctu));
    }

    let (kvs, db) = (create_random_kvs(4000), MemStore::new());
    let total_su = EphemeralSaltState::new(&db)
        .update_fin(kvs.iter().map(|(k, v)| (k, v)))
        .unwrap();
    let (root, total_tu) = StateRoot::new(&db).update_fin(&total_su).unwrap();
    let (mut st, mut tr, mut acc_su) = (
        EphemeralSaltState::new(&db),
        StateRoot::new(&db),
        StateUpdates::default(),
    );
    for chunk in kvs.chunks(500) {
        let su = st.update(chunk.iter().map(|(k, v)| (k, v))).unwrap();
        tr.update(&su).unwrap();
        acc_su.merge(su);
    }
    let (fin_root, fin_tu) = tr.finalize().unwrap();
    let min = |u: TrieUpdates| {
        u.into_iter()
            .filter(|(_, (o, n))| o != n)
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!((root, total_su), (fin_root, acc_su));
    assert_eq!(min(total_tu), min(fin_tu));
}
