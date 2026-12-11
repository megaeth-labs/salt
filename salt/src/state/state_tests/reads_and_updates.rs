use super::*;

#[derive(Debug)]
struct FastLookupStore {
    inner: MemStore,
    fast_key: SaltKey,
}
impl StateReader for FastLookupStore {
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
    fn plain_value_fast(&self, _: &[u8]) -> Result<SaltKey, Self::Error> {
        Ok(self.fast_key)
    }
}

#[test]
fn plain_value_direct_find_cache_and_provider() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    assert_eq!(state.plain_value(b"missing").unwrap(), None);

    let kvs = create_same_bucket_test_data(3);
    store.update_state(state.update_fin(kvs.iter().map(|(k, v)| (k, v))).unwrap());
    assert!(kvs
        .iter()
        .all(|(k, e)| EphemeralSaltState::new(&store).plain_value(k).unwrap() == *e));
    let mut no_cache = EphemeralSaltState::new(&store);
    no_cache.plain_value(&kvs[0].0).unwrap();
    assert!(no_cache.cache.is_empty());

    let mut cached = EphemeralSaltState::new(&store).cache_read();
    cached.plain_value(&kvs[0].0).unwrap();
    cached.plain_value(&kvs[1].0).unwrap();
    assert_eq!((cached.cache.len(), cached.usage_count_delta.len()), (3, 0));

    let (provider, (k0, v0)) = (PlainStateProvider::new(&store), &kvs[0]);
    let bid = hasher::bucket_id(k0);
    assert_eq!(
        (
            provider.plain_value(k0, None).unwrap(),
            provider.plain_value(k0, Some(bid)).unwrap()
        ),
        (v0.clone(), v0.clone())
    );
    assert_eq!(
        (
            provider.plain_value(k0, Some(bid + 1)).unwrap(),
            provider.plain_value(b"missing", None).unwrap()
        ),
        (None, None)
    );
    let (slot, sv) = provider.plain_value_and_slot(k0, None).unwrap().unwrap();
    assert_eq!(
        (
            sv.value(),
            store.value((bid, slot).into()).unwrap().unwrap()
        ),
        (v0.as_deref().unwrap(), sv.clone())
    );
    assert_eq!(
        (
            provider.plain_value_and_slot(k0, Some(bid + 1)).unwrap(),
            provider.plain_value_and_slot(b"missing", None).unwrap()
        ),
        (None, None)
    );

    let (s2, tk, tv, wk) = (
        MemStore::new(),
        b"target-key".to_vec(),
        b"target-value".to_vec(),
        b"wrong-key".to_vec(),
    );
    let u2 = EphemeralSaltState::new(&s2)
        .update_fin(&BTreeMap::from([
            (tk.clone(), Some(tv.clone())),
            (wk.clone(), Some(b"wrong-value".to_vec())),
        ]))
        .unwrap();
    let wrong_sk = u2
        .data
        .iter()
        .find_map(|(&sk, (_, nv))| nv.as_ref().filter(|v| v.key() == wk).map(|_| sk))
        .unwrap();
    s2.update_state(u2);
    let fs = FastLookupStore {
        inner: s2.clone(),
        fast_key: wrong_sk,
    };
    assert_eq!(
        EphemeralSaltState::new(&fs).plain_value(&tk).unwrap(),
        Some(tv)
    );
    let mut del_st = EphemeralSaltState::new(&s2);
    del_st
        .update(BTreeMap::from([(tk.clone(), None)]).iter())
        .unwrap();
    assert_eq!(del_st.plain_value(&tk).unwrap(), None);

    let (s3, tv3) = (MemStore::new(), SaltValue::new(&[1u8; 32], &[2u8; 32]));
    s3.update_state(StateUpdates {
        data: [(SaltKey(42), (None, Some(tv3.clone())))].into(),
    });
    let mut st_nc = EphemeralSaltState::new(&s3);
    assert_eq!(st_nc.value(SaltKey(42)).unwrap(), Some(tv3.clone()));
    assert!(st_nc.cache.is_empty());
    let mut st_c = EphemeralSaltState::new(&s3).cache_read();
    assert_eq!(st_c.value(SaltKey(42)).unwrap(), Some(tv3.clone()));
    assert!(st_c.cache.contains_key(&SaltKey(42)));
    st_nc.cache.insert(SaltKey(43), Some(tv3.clone()));
    assert_eq!(st_nc.value(SaltKey(43)).unwrap(), Some(tv3));
}

#[cfg(not(feature = "test-bucket-resize"))]
#[test]
fn default_bucket_metadata_caches_as_absent() {
    let (kvs, store) = (create_same_bucket_test_data(2), MemStore::new());
    store.update_state(
        EphemeralSaltState::new(&store)
            .update_fin(kvs.iter().map(|(k, v)| (k, v)))
            .unwrap(),
    );
    let bid = hasher::bucket_id(&kvs[0].0);
    assert!(store.metadata(bid).unwrap().is_default());
    let (mut state, more) = (
        EphemeralSaltState::new(&store).cache_read(),
        create_same_bucket_test_data(3),
    );
    state.update(more.iter().map(|(k, v)| (k, v))).unwrap();
    assert_eq!(state.value(bucket_metadata_key(bid)).unwrap(), None);
}

#[test]
fn update_operations_update_value_and_set_nonce() {
    let store = MemStore::new();
    let (mut state, mut expected, td) = (
        EphemeralSaltState::new(&store),
        BTreeMap::<Vec<u8>, Vec<u8>>::new(),
        create_same_bucket_test_data(15),
    );
    assert!(state.update_fin(&BTreeMap::new()).unwrap().data.is_empty());
    let mut apply = |st: &mut EphemeralSaltState<_>, batch: BTreeMap<Vec<u8>, Option<Vec<u8>>>| {
        for (k, v) in &batch {
            match v {
                Some(val) => {
                    expected.insert(k.clone(), val.clone());
                }
                None => {
                    expected.remove(k);
                }
            }
        }
        store.update_state(st.update_fin(&batch).unwrap());
        let mut v = EphemeralSaltState::new(&store);
        assert!(expected
            .iter()
            .all(|(k, val)| v.plain_value(k).unwrap().as_ref() == Some(val)));
        if let Some(fk) = expected.keys().next() {
            let b = hasher::bucket_id(fk);
            let cap = v.metadata(b, false).unwrap().capacity;
            assert_eq!(
                (0..cap)
                    .filter(|&s| v.value((b, s).into()).unwrap().is_some())
                    .count(),
                expected.len()
            );
        }
    };
    apply(&mut state, td[..10].iter().cloned().collect());
    apply(
        &mut state,
        [
            (td[0].0.clone(), Some(b"updated_value".to_vec())),
            (td[1].0.clone(), None),
            td[10].clone(),
        ]
        .into(),
    );
    apply(
        &mut state,
        td[2..6].iter().map(|(k, _)| (k.clone(), None)).collect(),
    );
    apply(
        &mut state,
        [(td[11].0.clone(), Some(b"second_value".to_vec()))].into(),
    );

    let (mut st, mut u, k) = (
        EphemeralSaltState::new(&EmptySalt),
        StateUpdates::default(),
        SaltKey::from((TEST_BUCKET, 1)),
    );
    let (v1, v2) = (
        Some(SaltValue::new(&[1; 32], &[2; 32])),
        Some(SaltValue::new(&[3; 32], &[4; 32])),
    );
    st.update_value(&mut u, k, None, v1.clone());
    assert_eq!(u.data.get(&k), Some(&(None, v1.clone())));
    assert_eq!(st.usage_count_delta[&TEST_BUCKET], 1);
    st.update_value(&mut u, k, v1.clone(), v2.clone());
    assert_eq!(u.data.get(&k), Some(&(None, v2.clone())));
    st.update_value(&mut u, k, v2, None);
    assert_eq!(
        (u.data.get(&k), st.usage_count_delta[&TEST_BUCKET]),
        (None, 0)
    );
    st.update_value(&mut u, k, None, None);
    st.update_value(&mut u, k, v1.clone(), v1);
    assert!(u.data.is_empty());

    let (s2, kvs5) = (MemStore::new(), create_same_bucket_test_data(5));
    let (mut st2, bid) = (EphemeralSaltState::new(&s2), hasher::bucket_id(&kvs5[0].0));
    s2.update_state(st2.update_fin(kvs5.iter().map(|(k, v)| (k, v))).unwrap());
    let orig_m = st2.metadata(bid, true).unwrap();
    let snap = |st: &mut EphemeralSaltState<_>, cap| {
        (0..cap)
            .map(|s| (s, st.value((bid, s).into()).unwrap()))
            .collect::<BTreeMap<_, _>>()
    };
    let orig_layout = snap(&mut st2, orig_m.capacity);
    for (n, cap) in [(5, orig_m.capacity), (10, 512), (0, orig_m.capacity)] {
        let mut nu = StateUpdates::default();
        st2.shi_rehash(bid, n, cap, &mut nu).unwrap();
        assert!(nu.data.contains_key(&bucket_metadata_key(bid)));
        s2.update_state(nu);
        let um = st2.metadata(bid, true).unwrap();
        assert_eq!((um.nonce, um.capacity, um.used), (n, cap, orig_m.used));
        let mut cr = EphemeralSaltState::new(&s2).cache_read();
        for (k, ev) in &kvs5 {
            assert_eq!(cr.plain_value(k).unwrap(), *ev);
            assert_eq!(cr.plain_value(k).unwrap(), *ev);
        }
        if n == orig_m.nonce && cap == orig_m.capacity {
            assert_eq!(orig_layout, snap(&mut st2, cap));
        }
    }
    assert!(st2
        .set_nonce(bid, 7)
        .unwrap()
        .data
        .contains_key(&bucket_metadata_key(bid)));
}

#[test]
fn canonicalize_usage_count_metadata_and_debug() {
    for shrink in [false, true] {
        let store = MemStore::new();
        let (mut st, mut u) = (EphemeralSaltState::new(&store), StateUpdates::default());
        let keys: Vec<_> = (1..=210).map(|i| vec![i as u8; 32]).collect();
        let vals: Vec<_> = (100..310).map(|i| vec![i as u8; 32]).collect();
        for (k, v) in keys.iter().zip(&vals) {
            st.shi_upsert(TEST_BUCKET, k, v, &mut u).unwrap();
        }
        let exp_cap = st.metadata(TEST_BUCKET, false).unwrap().capacity;
        assert!(exp_cap > MIN_BUCKET_SIZE as u64);
        if shrink {
            for k in &keys {
                st.shi_delete(TEST_BUCKET, k, &mut u).unwrap();
            }
            assert_eq!(u.len(), 1);
            u.merge(st.canonicalize().unwrap());
            assert!(u.is_empty() && st.rehashed_buckets.is_empty());
            assert_eq!(
                st.metadata(TEST_BUCKET, false).unwrap().capacity,
                MIN_BUCKET_SIZE as u64
            );
            assert_eq!(st.usage_count(TEST_BUCKET).unwrap(), 0);
        } else {
            u.merge(st.canonicalize().unwrap());
            let m = st.metadata(TEST_BUCKET, false).unwrap();
            assert_eq!(m.capacity, exp_cap);
            assert!(st.rehashed_buckets.is_empty());
            assert_eq!(st.usage_count(TEST_BUCKET).unwrap(), keys.len() as u64);
            verify_all_keys_present(&mut st, TEST_BUCKET, m.nonce, m.capacity, &keys, &vals);
        }
    }

    let sm = MemStore::new();
    let mut stm = EphemeralSaltState::new(&sm);
    assert_eq!(stm.usage_count(TEST_BUCKET).unwrap(), 0);
    assert_eq!(
        stm.metadata(TEST_BUCKET, false).unwrap(),
        BucketMeta::default()
    );
    assert_eq!(stm.metadata(TEST_BUCKET, true).unwrap().used, Some(0));
    let m123 = BucketMeta {
        nonce: 123,
        capacity: 512,
        used: None,
    };
    sm.update_state(StateUpdates {
        data: [
            (bucket_metadata_key(TEST_BUCKET), (None, Some(m123.into()))),
            (
                (TEST_BUCKET, 1).into(),
                (None, Some(SaltValue::new(&[1; 32], &[2; 32]))),
            ),
        ]
        .into(),
    });
    let m = stm.metadata(TEST_BUCKET, true).unwrap();
    assert_eq!((m.nonce, m.capacity, m.used), (123, 512, Some(1)));
    stm.usage_count_delta.insert(TEST_BUCKET, 99);
    assert_eq!(stm.usage_count(TEST_BUCKET).unwrap(), 100);
    assert_eq!(stm.metadata(TEST_BUCKET, true).unwrap().used, Some(100));
    stm.usage_count_delta.insert(TEST_BUCKET, -1);
    assert_eq!(stm.usage_count(TEST_BUCKET).unwrap(), 0);
    assert!(stm.metadata(TEST_BUCKET, false).unwrap().used.is_none());

    let mut sd = EphemeralSaltState::new(&EmptySalt);
    let mut bad = SaltValue::new(b"x", b"y");
    (bad.data[0], bad.data[1]) = (200, 200);
    sd.cache.extend([
        (
            bucket_metadata_key(TEST_BUCKET),
            Some(BucketMeta::default().into()),
        ),
        ((TEST_BUCKET, 1).into(), Some(SaltValue::new(b"k", b"v"))),
        ((TEST_BUCKET, 2).into(), None),
        ((TEST_BUCKET, 3).into(), Some(bad)),
    ]);
    let out = format!("{sd:?}");
    assert!(out.contains("[METADATA]") && out.contains("Plain Key: \"k\""));
    assert!(out.contains("-> DELETED") && out.contains("[MALFORMED] key_len: 200, value_len: 200"));
}

#[test]
#[should_panic(expected = "Bucket usage count became negative")]
fn test_usage_count_negative_panic() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    state.usage_count_delta.insert(TEST_BUCKET, -1);
    let _ = state.usage_count(TEST_BUCKET);
}
