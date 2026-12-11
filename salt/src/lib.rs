#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc as std;

#[cfg(feature = "std")]
pub(crate) type Lazy<T> = std::sync::LazyLock<T>;
#[cfg(not(feature = "std"))]
pub(crate) type Lazy<T> = spin::Lazy<T>;

#[cfg(feature = "std")]
pub(crate) struct RwLock<T>(std::sync::RwLock<T>);

#[cfg(feature = "std")]
impl<T> RwLock<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(std::sync::RwLock::new(value))
    }
    pub(crate) fn read(&self) -> std::sync::RwLockReadGuard<'_, T> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(crate) fn write(&self) -> std::sync::RwLockWriteGuard<'_, T> {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(not(feature = "std"))]
pub(crate) type RwLock<T> = spin::RwLock<T>;

#[cfg(feature = "reth-codecs")]
mod codecs;
pub mod constant;
pub mod empty_salt;
pub mod proof;
pub use proof::{fx_hashmap_serde, NodePolyCache, ProofError, SaltProof, SaltWitness, Witness};
pub mod state;
pub use state::{
    hasher, state::EphemeralSaltState, state::PlainStateProvider, updates::StateUpdates,
};
pub mod trie;
pub use trie::{
    node_utils::get_child_node,
    trie::{StateRoot, TrieUpdates},
};
pub mod traits;
pub mod types;
pub use types::*;
pub mod mem_store;
mod node_addressing;
pub use mem_store::MemStore;
#[cfg(test)]
pub mod fuzz;

#[cfg(test)]
mod tests {
    use super::*;
    use core::error;
    use hashbrown::HashMap;
    use std::{boxed::Box, collections::BTreeMap, vec};

    #[test]
    fn basic_integration_test() -> Result<(), Box<dyn error::Error>> {
        let store = MemStore::new();
        let mut state = EphemeralSaltState::new(&store);
        let kvs: HashMap<_, _> = [
            (b"account1".to_vec(), Some(b"balance100".to_vec())),
            (b"storage_key".to_vec(), Some(b"storage_value".to_vec())),
        ]
        .into_iter()
        .collect();
        let state_updates = state.update_fin(&kvs)?;
        store.update_state(state_updates.clone());
        assert_eq!(
            state.plain_value(b"account1")?,
            Some(b"balance100".to_vec())
        );

        let (root, trie_updates) = StateRoot::new(&store).update_fin(&state_updates)?;
        assert_eq!(root, StateRoot::rebuild(&store)?.0);
        store.update_trie(trie_updates);

        let lookups = vec![b"account1".to_vec(), b"non_existent_key".to_vec()];
        let witness = Witness::create([], &lookups, &BTreeMap::new(), &store)?;
        assert_eq!(root, witness.state_root().unwrap());
        witness.verify()?;

        let mut bob = EphemeralSaltState::new(&witness);
        assert_eq!(bob.plain_value(b"account1")?, Some(b"balance100".to_vec()));
        assert_eq!(bob.plain_value(b"non_existent_key")?, None);
        Ok(())
    }
}
