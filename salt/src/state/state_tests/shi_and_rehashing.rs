use super::*;
use crate::proof::salt_witness::create_witness;
use rand::seq::SliceRandom;

fn test_insertion_order_independence(initial_cap: u64, num_keys: usize, iters: usize) {
    let (mut ref_st, mut u) = (EphemeralSaltState::new(&EmptySalt), StateUpdates::default());
    ref_st
        .shi_rehash(TEST_BUCKET, 0, initial_cap, &mut u)
        .unwrap();
    let keys: Vec<_> = (1..=num_keys).map(|i| vec![i as u8; 32]).collect();
    let vals: Vec<_> = (11..=10 + num_keys).map(|i| vec![i as u8; 32]).collect();
    for (k, v) in keys.iter().zip(&vals) {
        ref_st.shi_upsert(TEST_BUCKET, k, v, &mut u).unwrap();
    }
    let fm = ref_st.metadata(TEST_BUCKET, false).unwrap();
    assert_eq!(
        fm.capacity,
        compute_resize_capacity(initial_cap, num_keys as u64)
    );
    verify_all_keys_present(&mut ref_st, TEST_BUCKET, 0, fm.capacity, &keys, &vals);

    for _ in 0..iters {
        let (mut st, mut tu) = (EphemeralSaltState::new(&EmptySalt), StateUpdates::default());
        st.shi_rehash(TEST_BUCKET, 0, initial_cap, &mut tu).unwrap();
        let mut idx: Vec<usize> = (0..num_keys).collect();
        idx.shuffle(&mut rand::rng());
        for &i in &idx {
            st.shi_upsert(TEST_BUCKET, &keys[i], &vals[i], &mut tu)
                .unwrap();
        }
        assert_eq!(st.metadata(TEST_BUCKET, false).unwrap(), fm);
        for k in &keys {
            assert_eq!(
                ref_st.shi_find(TEST_BUCKET, 0, fm.capacity, k).unwrap(),
                st.shi_find(TEST_BUCKET, 0, fm.capacity, k).unwrap()
            );
        }
    }
}

fn key_for_slot(ideal_slot: SlotId, nonce: u32, cap: u64) -> Vec<u8> {
    (0..1000u32)
        .map(|i| i.to_le_bytes().to_vec())
        .find(|k| probe(hasher::hash_with_nonce(k, nonce), 0, cap) == ideal_slot)
        .expect("key for slot")
}

#[test]
fn probe_rank_and_wraparound() {
    for (hk, cap) in [
        (123456u64, 256),
        (0, 256),
        (42, 512),
        (u64::MAX, 256),
        (42, 12),
        (12345, 13),
    ] {
        for i in 0..cap {
            let slot = probe(hk, i, cap);
            assert!(slot < cap && rank(hk, slot, cap) == i);
        }
    }
    for (i, exp) in [(0, 251), (4, 255), (5, 0), (7, 2)] {
        assert_eq!(probe(251, i, 256), exp);
    }
}

#[test]
#[cfg(not(feature = "test-bucket-resize"))]
fn resize_capacity_and_rehash_matrix() {
    for (cap, used, exp) in [
        (100, 81, 200),
        (100, 80, 100),
        (100, 320, 400),
        (256, 204, 256),
        (256, 205, 512),
        (256, 410, 1024),
    ] {
        assert_eq!(compute_resize_capacity(cap, used), exp);
    }
    for (old_n, old_c, new_n, new_c, num) in [
        (0, 8, 0, 8, 0),
        (0, 8, 1, 8, 5),
        (0, 8, 0, 16, 6),
        (0, 16, 0, 8, 5),
        (0, 16, 0, 8, 9),
        (0, 8, 1, 16, 6),
    ] {
        let (mut st, mut u, mut ru) = (
            EphemeralSaltState::new(&EmptySalt),
            StateUpdates::default(),
            StateUpdates::default(),
        );
        st.shi_rehash(TEST_BUCKET, old_n, old_c, &mut u).unwrap();
        let keys: Vec<_> = (1..=num).map(|i| vec![i as u8; 32]).collect();
        let vals: Vec<_> = (100..100 + num).map(|i| vec![i as u8; 32]).collect();
        for (k, v) in keys.iter().zip(&vals) {
            st.shi_upsert(TEST_BUCKET, k, v, &mut u).unwrap();
        }
        let om = st.metadata(TEST_BUCKET, false).unwrap();
        st.shi_rehash(TEST_BUCKET, new_n, new_c, &mut ru).unwrap();
        let nm = st.metadata(TEST_BUCKET, false).unwrap();
        if new_c < num as u64 {
            assert!(ru.data.is_empty() && om == nm);
        } else {
            assert_eq!((nm.nonce, nm.capacity), (new_n, new_c));
        }
        verify_all_keys_present(&mut st, TEST_BUCKET, nm.nonce, nm.capacity, &keys, &vals);
        if old_n != nm.nonce || old_c != nm.capacity {
            assert!(ru.data.contains_key(&bucket_metadata_key(TEST_BUCKET)));
        }
    }
    let thresh = MIN_BUCKET_SIZE as u64 * crate::constant::BUCKET_RESIZE_LOAD_FACTOR_PCT / 100;
    let (kvs, store) = (
        create_same_bucket_test_data(thresh as usize),
        MemStore::new(),
    );
    let mut st = EphemeralSaltState::new(&store);
    st.update(kvs.iter().map(|(k, v)| (k, v))).unwrap();
    assert!(st.rehashed_buckets.is_empty());
}

#[test]
fn history_independence_insert_resize_and_mixed_ops() {
    for num_keys in [5, 10] {
        test_insertion_order_independence(8, num_keys, 10);
    }
    let init: Vec<(u8, u8)> = (1..=6).zip(11..=16).collect();
    let ops = [
        (3u8, None),
        (6, None),
        (1, Some(100u8)),
        (4, Some(200)),
        (7, Some(17)),
        (8, Some(18)),
        (9, Some(19)),
    ];
    let (store, mut su) = (MemStore::new(), StateUpdates::default());
    EphemeralSaltState::new(&store)
        .shi_rehash(TEST_BUCKET, 0, 10, &mut su)
        .unwrap();
    store.update_state(su);
    let run = |seq: &[(u8, Option<u8>)]| {
        let (mut st, mut u) = (EphemeralSaltState::new(&store), StateUpdates::default());
        for &(k, v) in &init {
            st.shi_upsert(TEST_BUCKET, &[k; 32], &[v; 32], &mut u)
                .unwrap();
        }
        for &(k, v) in seq {
            match v {
                Some(v) => st
                    .shi_upsert(TEST_BUCKET, &[k; 32], &[v; 32], &mut u)
                    .unwrap(),
                None => st.shi_delete(TEST_BUCKET, &[k; 32], &mut u).unwrap(),
            }
        }
        let _ = st.canonicalize().unwrap();
        st
    };
    let mut ref_st = run(&ops);
    let cap = ref_st.metadata(TEST_BUCKET, false).unwrap().capacity;
    let exp_k: Vec<_> = [1, 2, 4, 5, 7, 8, 9]
        .into_iter()
        .map(|k| vec![k; 32])
        .collect();
    let exp_v: Vec<_> = [100, 12, 200, 15, 17, 18, 19]
        .into_iter()
        .map(|v| vec![v; 32])
        .collect();
    verify_all_keys_present(&mut ref_st, TEST_BUCKET, 0, cap, &exp_k, &exp_v);
    for _ in 0..20 {
        let mut shuf = ops;
        shuf.shuffle(&mut rand::rng());
        let mut st = run(&shuf);
        for k in &exp_k {
            assert_eq!(
                ref_st.shi_find(TEST_BUCKET, 0, cap, k).unwrap(),
                st.shi_find(TEST_BUCKET, 0, cap, k).unwrap()
            );
        }
        for del in [3u8, 6] {
            assert!(st
                .shi_find(TEST_BUCKET, 0, cap, &[del; 32])
                .unwrap()
                .is_none());
        }
    }
}

#[test]
fn shi_edge_cases_witness_full_recovery_rehash_and_find() {
    let (k1, meta4) = (
        [1u8; 32],
        Some(BucketMeta {
            nonce: 0,
            capacity: 4,
            used: None,
        }),
    );
    let s1 = probe(hasher::hash_with_nonce(&k1, 0), 0, 4);
    let w_ins = create_witness(TEST_BUCKET, meta4, vec![(s1, None)]);
    let mut st = EphemeralSaltState::new(&w_ins);
    st.shi_upsert(TEST_BUCKET, &k1, &[2u8; 32], &mut StateUpdates::default())
        .unwrap();
    assert_eq!(
        st.value((TEST_BUCKET, s1).into()).unwrap().unwrap().value(),
        &[2u8; 32]
    );
    assert_eq!(st.usage_count_delta.get(&TEST_BUCKET), Some(&1));

    let w_del = create_witness(
        TEST_BUCKET,
        meta4,
        vec![
            (s1, Some(SaltValue::new(&k1, &[2u8; 32]))),
            ((s1 + 1) % 4, None),
        ],
    );
    let mut st_d = EphemeralSaltState::new(&w_del);
    st_d.shi_delete(TEST_BUCKET, &k1, &mut StateUpdates::default())
        .unwrap();
    assert_eq!(st_d.usage_count_delta.get(&TEST_BUCKET), Some(&-1));

    let (mut full, mut fu) = (EphemeralSaltState::new(&EmptySalt), StateUpdates::default());
    (100u8..104).for_each(|k| {
        full.shi_upsert(TEST_BUCKET, &[k; 32], &[], &mut fu)
            .unwrap()
    });
    full.shi_rehash(TEST_BUCKET, 0, 4, &mut fu).unwrap();
    full.shi_upsert(TEST_BUCKET, &[104u8; 32], &[], &mut fu)
        .unwrap();
    let fm = full.metadata(TEST_BUCKET, false).unwrap();
    assert!(
        fm.capacity > 4
            && (100u8..=104).all(|k| full
                .shi_find(TEST_BUCKET, fm.nonce, fm.capacity, &[k; 32])
                .unwrap()
                .unwrap()
                .1
                .value()
                .is_empty())
    );

    let (store, kvs3) = (MemStore::new(), create_same_bucket_test_data(3));
    store.update_state(
        EphemeralSaltState::new(&store)
            .update_fin(kvs3.iter().map(|(k, v)| (k, v)))
            .unwrap(),
    );
    let bid = hasher::bucket_id(&kvs3[0].0);
    let (meta, before, mut ru) = (
        store.metadata(bid).unwrap(),
        format!("{store:?}"),
        StateUpdates::default(),
    );
    EphemeralSaltState::new(&store)
        .shi_rehash(bid, meta.nonce, meta.capacity, &mut ru)
        .unwrap();
    store.update_state(ru);
    assert_eq!(before, format!("{store:?}"));

    let (empty_w, mut u_max) = (
        create_witness(TEST_BUCKET, None, vec![]),
        StateUpdates::default(),
    );
    assert!(matches!(
        EphemeralSaltState::new(&empty_w).shi_rehash(TEST_BUCKET, 0, MAX_BUCKET_SIZE, &mut u_max),
        Err(SaltError::NotInWitness { .. })
    ));
    assert!(u_max.data.is_empty());

    let (mut st_sm, mut su) = (EphemeralSaltState::new(&EmptySalt), StateUpdates::default());
    st_sm.shi_rehash(TEST_BUCKET, 0, 4, &mut su).unwrap();
    (0..3u8).for_each(|i| {
        st_sm
            .shi_upsert(TEST_BUCKET, &[i; 32], &[i + 10; 32], &mut su)
            .unwrap()
    });
    let snap = (
        st_sm.metadata(TEST_BUCKET, false).unwrap(),
        st_sm.cache.clone(),
        st_sm.usage_count_delta.clone(),
    );
    let mut noop = StateUpdates::default();
    st_sm.shi_rehash(TEST_BUCKET, 99, 2, &mut noop).unwrap();
    assert!(noop.data.is_empty());
    assert_eq!(
        (
            st_sm.metadata(TEST_BUCKET, false).unwrap(),
            st_sm.cache,
            st_sm.usage_count_delta
        ),
        snap
    );

    let (mut st_f, mut u_f, cap) = (
        EphemeralSaltState::new(&EmptySalt),
        StateUpdates::default(),
        MIN_BUCKET_SIZE as u64,
    );
    st_f.shi_rehash(TEST_BUCKET, 0, cap, &mut u_f).unwrap();
    let n = (cap * get_bucket_resize_threshold() / 100 - 1) as usize;
    let data: Vec<_> = (1..=n)
        .map(|i| (vec![i as u8; 32], vec![(i + 99) as u8; 32]))
        .collect();
    data.iter()
        .for_each(|(k, v)| st_f.shi_upsert(TEST_BUCKET, k, v, &mut u_f).unwrap());
    for i in (0..n).step_by(10) {
        st_f.shi_delete(TEST_BUCKET, &data[i].0, &mut u_f).unwrap();
        assert_eq!(
            st_f.shi_find(TEST_BUCKET, 0, cap, &data[i].0).unwrap(),
            None
        );
    }
    for (i, (k, v)) in data.iter().enumerate().filter(|(i, _)| i % 10 != 0) {
        assert_eq!(
            st_f.shi_find(TEST_BUCKET, 0, cap, k)
                .unwrap()
                .unwrap()
                .1
                .value(),
            v.as_slice(),
            "{i}"
        );
    }
    assert!([vec![0u8; 32], vec![255; 32], vec![50; 4]]
        .iter()
        .all(|m| st_f.shi_find(TEST_BUCKET, 0, cap, m).unwrap().is_none()));
}

#[test]
#[should_panic(expected = "Invalid bucket capacity")]
fn test_shi_rehash_rejects_capacity_above_max() {
    let r = create_witness(TEST_BUCKET, None, vec![]);
    let _ = EphemeralSaltState::new(&r).shi_rehash(
        TEST_BUCKET,
        0,
        MAX_BUCKET_SIZE * BUCKET_RESIZE_MULTIPLIER,
        &mut StateUpdates::default(),
    );
}

#[test]
#[should_panic(expected = "Invalid bucket capacity")]
fn test_shi_rehash_rejects_zero_capacity() {
    let _ = EphemeralSaltState::new(&EmptySalt).shi_rehash(
        TEST_BUCKET,
        0,
        0,
        &mut StateUpdates::default(),
    );
}

#[test]
fn shi_next_cases() {
    let (cap, nonce) = (4u64, 0u32);
    let (k0, k2, k3) = (
        key_for_slot(0, nonce, cap),
        key_for_slot(2, nonce, cap),
        key_for_slot(3, nonce, cap),
    );
    let sv = |k: &[u8], b: u8| Some(SaltValue::new(k, &[b; 32]));
    let run = |layout: Vec<(SlotId, Option<SaltValue>)>, start| {
        let mut st = EphemeralSaltState::new(&EmptySalt);
        layout.into_iter().for_each(|(s, v)| {
            st.cache.insert((TEST_BUCKET, s).into(), v);
        });
        st.shi_next(TEST_BUCKET, start, nonce, cap)
            .unwrap()
            .map(|(s, v)| (s, v.key().to_vec()))
    };
    assert_eq!(run(vec![(2, sv(&k0, 0xFF))], 1), Some((2, k0.clone())));
    assert_eq!(
        run(vec![(0, sv(&k0, 1)), (1, None), (3, sv(&k2, 2))], 0),
        None
    );
    assert_eq!(run(vec![(0, sv(&k3, 0xFF))], 3), Some((0, k3)));
    assert_eq!(
        run(vec![(2, sv(&k2, 2)), (3, sv(&k0, 3))], 1),
        Some((3, k0))
    );
    let full = (0..cap)
        .map(|i| (i, sv(&key_for_slot(i, nonce, cap), i as u8)))
        .collect();
    assert_eq!(run(full, 1), None);
}
