//! Shared helpers for proof module unit tests.

use crate::{
    mem_store::MemStore,
    proof::SerdeCommitment,
    state::{state::EphemeralSaltState, updates::StateUpdates},
    trie::trie::StateRoot,
    types::{SaltValue, ScalarBytes},
};
use banderwagon::{Element, Fr};
use rand::{rngs::StdRng, Rng};
use serde::{de::DeserializeOwned, Serialize};
use std::vec::Vec;

pub(crate) fn mock_data(rng: &mut StdRng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.random()).collect()
}

pub(crate) fn mock_commitment() -> SerdeCommitment {
    SerdeCommitment::from(Element::prime_subgroup_generator() * Fr::from(42))
}

pub(crate) fn mock_salt_value() -> SaltValue {
    SaltValue::new(&[1u8; 32], &[2u8; 32])
}

pub(crate) fn apply_block(store: &MemStore, updates: StateUpdates) -> ScalarBytes {
    let (root, trie_updates) = StateRoot::new(store).update_fin(&updates).unwrap();
    store.update_state(updates);
    store.update_trie(trie_updates);
    root
}

pub(crate) fn commit_kvs<'a>(
    store: &MemStore,
    kvs: impl IntoIterator<Item = (&'a Vec<u8>, &'a Option<Vec<u8>>)>,
) -> (StateUpdates, ScalarBytes) {
    let su = EphemeralSaltState::new(store).update_fin(kvs).unwrap();
    let root = apply_block(store, su.clone());
    (su, root)
}

pub(crate) fn enc_legacy<T: Serialize>(v: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(v, bincode::config::legacy()).unwrap()
}

pub(crate) fn dec_legacy<T: DeserializeOwned>(b: &[u8]) -> Result<T, bincode::error::DecodeError> {
    bincode::serde::decode_from_slice(b, bincode::config::legacy()).map(|(v, _)| v)
}
