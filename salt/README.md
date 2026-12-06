# salt

Authenticated key-value store for MegaETH built on a 4-level, 256-ary main trie (`65,536` metadata buckets + `16,711,680` data buckets), resizable Strongly History-Independent (SHI) hash-table buckets (`256` to `2^40` slots), and Pedersen + IPA homomorphic commitments over Banderwagon.

## Modules & Key Types

- [`state`]: SHI hash-table operations ([`EphemeralSaltState`], [`StateUpdates`]) and fixed-seed AHash hashing.
- [`trie`]: Incremental state root updates and bucket subtrees ([`StateRoot`], [`TrieUpdates`]).
- [`proof`]: Inclusion/exclusion proofs and stateless witnesses ([`Witness`], [`SaltWitness`], [`SaltProof`]).
- [`traits`]: Pluggable storage traits ([`StateReader`], [`TrieReader`]) plus the in-memory [`MemStore`].
- [`types`]: Core encodings ([`SaltKey`], [`SaltValue`], [`BucketMeta`], [`NodeId`]).

## Features

- `parallel` *(default)*: Enables `std` and `rayon` parallelism.
- `std`: Standard library support; disable default features for `no_std` + `alloc`.
- `reth-codecs`: `reth-codecs` (`Compact`) encodings for [`SaltKey`] and [`SaltValue`].
- `test-bucket-resize`: Test-only feature overriding bucket count (`NUM_DATA_BUCKETS`, default `2`) and resize threshold (`BUCKET_RESIZE_LOAD_FACTOR_PCT`, default `1`%).

## Example

```rust
use salt::{EphemeralSaltState, MemStore, StateRoot, Witness};
use std::collections::BTreeMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);

    let kvs = BTreeMap::from([
        (b"account1".to_vec(), Some(b"balance100".to_vec())),
        (b"storage_key".to_vec(), Some(b"storage_value".to_vec())),
    ]);
    let state_updates = state.update_fin(&kvs)?;
    store.update_state(state_updates.clone());

    let mut state_root = StateRoot::new(&store);
    let (root_hash, trie_updates) = state_root.update_fin(&state_updates)?;
    store.update_trie(trie_updates);

    let lookups = vec![b"account1".to_vec(), b"missing_key".to_vec()];
    let witness = Witness::create([], &lookups, &BTreeMap::new(), &store)?;
    assert_eq!(witness.state_root()?, root_hash);
    witness.verify()?;

    let mut verified = EphemeralSaltState::new(&witness);
    assert_eq!(verified.plain_value(b"account1")?, Some(b"balance100".to_vec()));
    assert_eq!(verified.plain_value(b"missing_key")?, None);
    Ok(())
}
```

[`state`]: crate::state
[`trie`]: crate::trie
[`proof`]: crate::proof
[`traits`]: crate::traits
[`types`]: crate::types
[`EphemeralSaltState`]: crate::EphemeralSaltState
[`StateUpdates`]: crate::StateUpdates
[`StateRoot`]: crate::StateRoot
[`TrieUpdates`]: crate::TrieUpdates
[`Witness`]: crate::Witness
[`SaltWitness`]: crate::SaltWitness
[`SaltProof`]: crate::SaltProof
[`StateReader`]: crate::traits::StateReader
[`TrieReader`]: crate::traits::TrieReader
[`MemStore`]: crate::MemStore
[`SaltKey`]: crate::SaltKey
[`SaltValue`]: crate::SaltValue
[`BucketMeta`]: crate::BucketMeta
[`NodeId`]: crate::NodeId
