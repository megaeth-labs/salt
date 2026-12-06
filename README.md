# SALT: Small Authentication Large Trie

**SALT** is MegaETH's authenticated key-value store, keeping its authentication layer in memory (~1 GB for 3B items) to eliminate random disk I/Os during state root updates.

## Overview

- **Main trie**: Fixed 4-level, 256-ary complete trie with 16,777,216 leaf buckets — `65,536` metadata (`NUM_META_BUCKETS`) and `16,711,680` data (`NUM_KV_BUCKETS`). Keys map to data buckets via fixed-seed AHash: `hash(key) % NUM_KV_BUCKETS + NUM_META_BUCKETS`.
- **SHI buckets**: Open-addressing Strongly History-Independent hash tables starting at `256` slots and doubling up to 2^40 slots (5-level subtree of 256-slot segments) above `80%` load. Probing starts at `hash_with_nonce(key, nonce) % capacity`; **larger keys displace smaller keys**, so lookups and non-membership proofs stop at the first empty slot or the first key strictly smaller than the target.
- **Commitments & storage**: Pedersen + IPA homomorphic vector commitments over Banderwagon enable incremental delta updates and compact witnesses. Storage plugs in via `StateReader`/`TrieReader` (`MemStore` reference); audits live in [`audits/`](audits/).

## Crates

| Crate | Purpose |
| --- | --- |
| [`salt`](salt/) | State (`EphemeralSaltState`), trie commitments (`StateRoot`), witnesses (`Witness`, `SaltWitness`) |
| [`banderwagon`](banderwagon/) | Banderwagon subgroup over Bandersnatch, MSM/AVX-512 IFMA kernels, `salt_committer` |
| [`ipa-multipoint`](ipa-multipoint/) | IPA vector commitments and multipoint opening proofs |
| [`salt-macros`](salt-macros/) | `no_std` macros toggling `rayon` (`parallel`) vs sequential execution |

## Development

```bash
cargo test && cargo test --doc --workspace
cargo test -p salt --features reth-codecs --lib codecs::
NUM_DATA_BUCKETS=2 BUCKET_RESIZE_LOAD_FACTOR_PCT=1 cargo test --features test-bucket-resize
cargo check -p salt --target riscv64imac-unknown-none-elf --no-default-features && cargo test --no-default-features
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
for f in --all-features --no-default-features; do RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace "$f" --document-private-items; done
# deslop-please: https://github.com/deterministic-machines/deslop-please/releases
deslop-please && deslop-please --all-features && deslop-please --no-default-features
```

Mutation testing: [`mutants/README.md`](mutants/README.md), [`mutants/operators/README.md`](mutants/operators/README.md).

## References

- [Bandersnatch Curve Specification](https://eprint.iacr.org/2021/1152.pdf)
- [Understanding The Wagon - From Bandersnatch to Banderwagon](https://hackmd.io/@kevaundray/BJBNcv9fq)
- [Verkle Trees and Vector Commitments](https://hackmd.io/@6iQDuIePQjyYBqDChYw_jg/BJ2-L6Nzc)
- [Anatomy of a Verkle Proof](https://ihagopian.com/posts/anatomy-of-a-verkle-proof)
- [Inner Product Arguments (BCMS20)](https://eprint.iacr.org/2019/1177.pdf)
- [SALT: Breaking the I/O Bottleneck for Blockchains with a Scalable Authenticated Key-Value Store](https://x.com/yangl1996/status/1957487663818416406) - [Science and Engineering of Consensus 2025](https://tselab.stanford.edu/workshop-sbc25/), August 3rd, 2025

## License

Each crate is licensed as follows:

| Crate | License | License texts |
|---|---|---|
| `salt`, `salt-macros`, `banderwagon` | MIT OR Apache-2.0, at your option | `LICENSE-APACHE` and `LICENSE-MIT` in the crate directory |
| `ipa-multipoint` | MIT | [ipa-multipoint/LICENSE](ipa-multipoint/LICENSE) |

Everything outside the crate directories is licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>) or the MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>), at your option.

`banderwagon` and `ipa-multipoint` are derived from rust-verkle, and `salt` contains code derived from AHash; see [NOTICE.md](NOTICE.md) for their origins and licenses.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be licensed under the license of the crate it is submitted to, as listed above, without any additional terms or conditions.
