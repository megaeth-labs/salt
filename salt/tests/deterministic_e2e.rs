use bincode::config::legacy;
use salt::{
    EphemeralSaltState, MemStore, PlainStateProvider, SaltWitness, StateRoot, StateUpdates, Witness,
};
use std::collections::BTreeMap;
type PlainBatch = BTreeMap<Vec<u8>, Option<Vec<u8>>>;
fn batch(entries: &[(&[u8], Option<&[u8]>)]) -> PlainBatch {
    entries
        .iter()
        .map(|(k, v)| (k.to_vec(), v.map(Vec::from)))
        .collect()
}
fn state_upd(store: &MemStore, b: &PlainBatch) -> StateUpdates {
    EphemeralSaltState::new(store)
        .cache_read()
        .update_fin(b.iter())
        .unwrap()
}
fn apply_full(store: &MemStore, u: StateUpdates) -> [u8; 32] {
    store.update_state(u.clone());
    let (root, tu) = StateRoot::new(store).update_fin(&u).unwrap();
    store.update_trie(tu);
    root
}
#[test]
fn witness_replay_matches_full_store_and_survives_codec_round_trip() {
    let store = MemStore::new();
    let init = batch(&[
        (b"account:alice", Some(b"balance:100")),
        (b"account:bob", Some(b"balance:50")),
        (b"storage:alice:slot:0", Some(b"0x01")),
        (b"storage:alice:slot:1", Some(b"0x02")),
        (
            b"long/storage/key/that/looks/like/an/evm-slot",
            Some(b"0xbeef"),
        ),
    ]);
    let init_root = apply_full(&store, state_upd(&store, &init));
    let blk = batch(&[
        (b"account:alice", Some(b"balance:125")),
        (b"storage:alice:slot:1", None),
        (b"storage:alice:slot:2", Some(b"0x03")),
        (b"new:contract:codehash", Some(b"0xc0de")),
    ]);
    let lookups = [&b"account:alice"[..], b"account:bob", b"missing:read:key"].map(|k| k.to_vec());
    let wit = Witness::create([], &lookups, &blk, &store).unwrap();
    assert_eq!(wit.state_root().unwrap(), init_root);
    wit.verify().unwrap();
    let raw = bincode::serde::encode_to_vec(&wit.salt_witness, legacy()).unwrap();
    let (sw, n): (SaltWitness, usize) = bincode::serde::decode_from_slice(&raw, legacy()).unwrap();
    assert_eq!(n, raw.len());
    let wit = Witness::from(sw);
    assert_eq!(wit.state_root().unwrap(), init_root);
    wit.verify().unwrap();
    let fu = state_upd(&store, &blk);
    let wu = EphemeralSaltState::new(&wit)
        .cache_read()
        .update_fin(blk.iter())
        .unwrap();
    assert_eq!(wu, fu);
    let next = store.clone();
    next.update_state(fu.clone());
    let (fr, mut ftu) = StateRoot::new(&next).update_fin(&fu).unwrap();
    let (wr, mut wtu) = StateRoot::new(&wit).update_fin(&wu).unwrap();
    ftu.sort_unstable_by_key(|(id, _)| *id);
    wtu.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!((wr, &wtu), (fr, &ftu));
    next.update_trie(ftu);
    let p = PlainStateProvider::new(&next);
    assert_eq!(
        p.plain_value(b"account:alice", None).unwrap(),
        Some(b"balance:125".to_vec())
    );
    assert_eq!(p.plain_value(b"storage:alice:slot:1", None).unwrap(), None);
    assert_eq!(
        p.plain_value(b"storage:alice:slot:2", None).unwrap(),
        Some(b"0x03".to_vec())
    );
}
#[test]
fn inverse_updates_round_trip_back_to_the_empty_state() {
    let store = MemStore::new();
    let u = state_upd(
        &store,
        &batch(&[
            (b"rollback:key:0", Some(b"value:0")),
            (b"rollback:key:1", Some(b"value:1")),
            (b"rollback:key:2", Some(b"value:2")),
        ]),
    );
    let empty_root = StateRoot::rebuild(&MemStore::new()).unwrap().0;
    assert_ne!(apply_full(&store, u.clone()), empty_root);
    store.update_state(u.inverse());
    assert_eq!(StateRoot::rebuild(&store).unwrap().0, empty_root);
    let p = PlainStateProvider::new(&store);
    for k in [b"rollback:key:0", b"rollback:key:1", b"rollback:key:2"] {
        assert_eq!(p.plain_value(k, None).unwrap(), None);
    }
}
