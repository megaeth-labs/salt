use super::*;

fn add_deltas(c: &Committer, old_c: [u8; 64], deltas: &[(usize, Fr, Fr)]) -> CommitmentBytes {
    deltas
        .iter()
        .fold(
            Element::from_bytes_unchecked_uncompressed(old_c),
            |a, &(i, o, n)| a + c.mul_index(&(n - o), i),
        )
        .to_bytes_uncompressed()
}

fn hash_deltas(cs: &[CommitmentBytes]) -> Vec<(usize, Fr, Fr)> {
    Element::hash_commitments(cs)
        .into_iter()
        .enumerate()
        .map(|(k, e)| (k, Fr::zero(), e))
        .collect()
}

fn rebuild_subtrie_without_expanded_buckets<S: StateReader>(
    node_id: NodeId,
    store: &S,
) -> CommitmentBytes {
    let (lvl, cm) = (get_bfs_level(node_id), SHARED_COMMITTER.as_ref());
    if lvl == MAIN_TRIE_LEVELS - 1 {
        let bid = (node_id - STARTING_NODE_ID[lvl]) as BucketId;
        let base = if bid < NUM_META_BUCKETS as BucketId {
            kv_hash(&Some(BucketMeta::default().into()))
        } else {
            kv_hash(&None)
        };
        let ds: Vec<_> = store
            .entries(SaltKey::bucket_range(bid, bid))
            .unwrap()
            .into_iter()
            .map(|(k, v)| {
                (
                    k.slot_id() as usize % MIN_BUCKET_SIZE,
                    base,
                    kv_hash(&Some(v)),
                )
            })
            .collect();
        return add_deltas(cm, default_commitment(node_id), &ds);
    }
    let c0 = get_child_node(&node_id, 0);
    let cs: Vec<_> = into_iter!(0..MIN_BUCKET_SIZE as NodeId)
        .map(|i| rebuild_subtrie_without_expanded_buckets(c0 + i, store))
        .collect();
    add_deltas(cm, Element::zero_commitment(), &hash_deltas(&cs))
}

#[test]
fn rebuild_small_and_large() {
    let bid = KV_BUCKET_OFFSET as BucketId;
    let meta_upd = |n, c| {
        (
            Some(BucketMeta::default().into()),
            Some(bucket_meta(n, c).into()),
        )
    };
    for dl in [1, 2, 3] {
        let (db, mut su) = (MemStore::new(), StateUpdates::default());
        su.data.insert(bucket_metadata_key(bid), meta_upd(15, 512));
        for (b, s, v) in [
            (bid, 1, 1u8),
            (bid, 2, 2),
            (bid + 1, 111, 2),
            (bid + 65536, 55, 3),
        ] {
            su.data.insert((b, s).into(), (None, Some(sv(v))));
        }
        let (r0, _) = StateRoot::new(&db)
            .with_deferred_levels(dl)
            .update_fin(&su)
            .unwrap();
        db.update_state(su);
        let (r1, tu) = StateRoot::rebuild(&db).unwrap();
        let nid = bid as NodeId / (MIN_BUCKET_SIZE * MIN_BUCKET_SIZE) as NodeId;
        let c = rebuild_subtrie_without_expanded_buckets(nid, &db);
        db.update_trie(tu);
        assert_eq!((r0, c), (r1, db.commitment(nid).unwrap()));
    }
    let (db, mut su) = (MemStore::new(), StateUpdates::default());
    su.data.extend([
        ((256, 0).into(), meta_upd(10, 256)),
        ((65535, 255).into(), meta_upd(11, 256)),
    ]);
    for i in KV_BUCKET_OFFSET..KV_BUCKET_OFFSET + 200 {
        for j in 0..128 {
            su.data
                .insert((i as BucketId, j).into(), (None, Some(sv(j as u8))));
        }
    }
    let (r0, _) = StateRoot::new(&db).update_fin(&su).unwrap();
    db.update_state(su);
    assert_eq!(r0, StateRoot::rebuild(&db).unwrap().0);
}

#[test]
fn commitment_deltas_leaf_internal_and_inner_calculation() {
    let (trie, mem, bl, kv_none) = (
        StateRoot::new(&EmptySalt),
        MemStore::new(),
        STARTING_NODE_ID[3],
        kv_hash(&None),
    );
    let cm = &trie.committer;
    let (mut trie_m, mut su, v1, v2) =
        (StateRoot::new(&mem), StateUpdates::default(), sv(1), sv(2));
    let bm5: SaltValue = bucket_meta(5, 256).into();
    let b1 = KV_BUCKET_OFFSET as BucketId + 1;
    su.add((b1, 1).into(), None, Some(v1.clone()));
    su.add((b1, 2).into(), None, Some(v2.clone()));
    su.add(
        (4, 1).into(),
        Some(BucketMeta::default().into()),
        Some(bm5.clone()),
    );
    let (mc, dc) = (
        default_commitment(bl),
        default_commitment(bl + KV_BUCKET_OFFSET),
    );
    let c1 = add_deltas(cm, mc, &[(1, *DEFAULT_META_FR, kv_hash_some(&bm5))]);
    let c2 = add_deltas(
        cm,
        dc,
        &[
            (1, kv_none, kv_hash_some(&v1)),
            (2, kv_none, kv_hash_some(&v2)),
        ],
    );
    assert_eq!(
        trie_m.update_bucket_subtrees(&su).unwrap(),
        vec![(4 + bl, (mc, c1)), (bl + KV_BUCKET_OFFSET + 1, (dc, c2))]
    );

    let cs: Vec<_> = (1..=3u8)
        .map(|i| cm.mul_index(&Fr::from(i), 0).to_bytes_uncompressed())
        .collect();
    let mut u = vec![
        (bl + 1, (mc, cs[0])),
        (bl + KV_BUCKET_OFFSET + 1, (dc, cs[1])),
        (bl + KV_BUCKET_OFFSET + 2, (dc, cs[2])),
    ];
    for exp_ids in [&[257u64, 513][..], &[1, 2], &[0]] {
        let mut by_p: BTreeMap<NodeId, Vec<(usize, CommitmentBytes, CommitmentBytes)>> =
            BTreeMap::new();
        for &(id, (o, n)) in &u {
            by_p.entry(get_parent_node(&id))
                .or_default()
                .push((vc_position_in_parent(&id), o, n));
        }
        u = trie.update_internal_nodes(u).unwrap();
        let exp: Vec<_> = by_p
            .into_iter()
            .map(|(pid, xs)| {
                let flat: Vec<_> = xs.iter().flat_map(|&(_, o, n)| [o, n]).collect();
                let ds: Vec<_> = Element::hash_commitments(&flat)
                    .chunks_exact(2)
                    .zip(&xs)
                    .map(|(h, &(p, _, _))| (p, h[0], h[1]))
                    .collect();
                let old = default_commitment(pid);
                (pid, (old, add_deltas(cm, old, &ds)))
            })
            .collect();
        assert_eq!(u, exp);
        assert!(u.iter().map(|&(id, _)| id).eq(exp_ids.iter().copied()));
    }

    let (mut trie_e, mut su) = (StateRoot::new(&EmptySalt), StateUpdates::default());
    let (b0, b1) = (
        KV_BUCKET_OFFSET as BucketId + 257,
        KV_BUCKET_OFFSET as BucketId + 65536,
    );
    su.add((b0, 1).into(), None, Some(v1.clone()));
    su.add((b0, 9).into(), None, Some(v2.clone()));
    su.add((b1, 9).into(), Some(v1), Some(v2));
    let (_, mut tu) = trie_e.update_fin(&su).unwrap();
    sort_unstable_by!(tu, |(a, _), (b, _)| b.cmp(a));
    assert_eq!(
        (tu.len(), tu[6].0, kv_none),
        (7, 0, Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH))
    );
    assert!(kv_none != Fr::zero() && kv_none != kv_hash(&Some(SaltValue::new(&[1; 20], &[2; 32]))));
}

#[test]
fn trie_level_default_committment() {
    let (zero, store) = (Element::zero_commitment(), MemStore::new());
    assert_eq!(
        rebuild_subtrie_without_expanded_buckets(260, &store),
        default_commitment(STARTING_NODE_ID[2])
    );
    assert_eq!(
        rebuild_subtrie_without_expanded_buckets(260 + STARTING_NODE_ID[2], &store),
        default_commitment(STARTING_NODE_ID[3] - 1)
    );
    let commit = |ds: &[(usize, Fr, Fr)]| add_deltas(SHARED_COMMITTER.as_ref(), zero, ds);
    let mut def = vec![(zero, zero); MAIN_TRIE_LEVELS];
    let uniform = |h: Fr| {
        (0..MIN_BUCKET_SIZE)
            .map(|k| (k, Fr::zero(), h))
            .collect::<Vec<_>>()
    };
    for i in (0..MAIN_TRIE_LEVELS).rev() {
        let (md, dd) = match i {
            x if x == MAIN_TRIE_LEVELS - 1 => (
                uniform(kv_hash(&Some(BucketMeta::default().into()))),
                uniform(kv_hash(&None)),
            ),
            0 => {
                let mut cs = [def[1].1; MIN_BUCKET_SIZE];
                cs[0] = def[1].0;
                let d = hash_deltas(&cs);
                (d.clone(), d)
            }
            _ => (
                hash_deltas(&[def[i + 1].0; MIN_BUCKET_SIZE]),
                hash_deltas(&[def[i + 1].1; MIN_BUCKET_SIZE]),
            ),
        };
        def[i] = (commit(&md), commit(&dd));
        assert_eq!(
            (def[i].0, def[i].1),
            (
                default_commitment(STARTING_NODE_ID[i]),
                default_commitment(STARTING_NODE_ID[i + 1] - 1)
            )
        );
    }
    let (mut sub, bid) = (
        vec![zero; MAX_SUBTREE_LEVELS],
        (65536 as NodeId) << BUCKET_SLOT_BITS,
    );
    for i in (0..MAX_SUBTREE_LEVELS).rev() {
        let ds = if i == MAX_SUBTREE_LEVELS - 1 {
            uniform(kv_hash(&None))
        } else {
            hash_deltas(&[sub[i + 1]; MIN_BUCKET_SIZE])
        };
        sub[i] = commit(&ds);
        assert_eq!(sub[i], default_commitment(bid + STARTING_NODE_ID[i]));
    }
}
