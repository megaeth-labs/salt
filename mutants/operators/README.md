# Domain-Specific Mutation Operators

Custom packs run via [universalmutator](https://github.com/agroce/universalmutator) + [comby](https://comby.dev), targeting SALT soundness and determinism invariants that `cargo-mutants` does not generate. Driven by `scripts/umutate.py` and scored by `scripts/mutation_gate.py` in `.github/workflows/mutation.yml`.

**Selection filter:** *"What soundness or determinism invariant would a surviving mutant here violate?"* Exclude generic arithmetic/relational/logical mutations (`cargo-mutants` owns those).

## Pack Layout & Manifest Schema

Each pack lives at `mutants/operators/<name>/` with:
- `manifest.toml` — `name`, `description`, `targets` (source globs), optional `match` (file-content regex), `rules` (rules filename), optional `generator`, `test_cmd` (non-zero = caught), and optional `build_cmd` (`cargo check` classifying non-compiling mutants as *unviable* rather than *caught*).
- `<name>.rules` — `PATTERN ==> REPLACEMENT` lines (`#` comments) using [comby templates](https://comby.dev/docs/syntax-reference).

| Pack | Targets | Invariant |
| --- | --- | --- |
| `trie` | `trie/node_utils.rs`, `trie/trie.rs`, `constant.rs`, `types.rs`, `proof/shape.rs` | Trie level bases, 8/24/40 bit splits, 256-way fanout, ceil rounding |
| `canon` | `proof/prover.rs`, `proof/salt_witness.rs`, `proof/subtrie.rs` | Proof-path canonicalization (`sort`/`dedup` removal or reversal) |
| `endian` | `state/hasher.rs`, `types.rs` | Byte-order determinism of consensus hashing and 12-byte metadata codec |

## Comby Boundary Anchoring

Comby matches structurally (`:[recv].to_le_bytes()` won't match `serialize_to_le_bytes`; `:[[recv]]` matches one identifier), **except** bare constants that prefix longer ones (`TRIE_WIDTH` inside `TRIE_WIDTH_BITS`). Anchor them with a trailing negated-class hole preserved in the replacement:

```text
% TRIE_WIDTH:[b~[^A-Za-z0-9_]] ==> % (TRIE_WIDTH - 1):[b]
```

## Local Commands

```bash
scripts/umutate_setup.sh                                   # install universalmutator + comby
python3 scripts/umutate.py plan                            # preview mutants (no tests run)
python3 scripts/umutate.py run --packs trie --output target/umutate
python3 scripts/umutate.py run --diff origin/main --output target/umutate
python3 scripts/mutation_gate.py report --results target/umutate --suppressions mutants/suppressions.toml
```

`#[cfg(test)]` blocks are pruned automatically; `--diff` scopes to changed files and lines.

## CI Topology & Triage

- **`spec-gate`** — diff-scoped blocking PR gate (upserts PR comment).
- **`spec-gate-sweep`** — nightly informational full sweep sharded per pack (`trie`, `canon`, `endian`).
- **`orphan-suppressions`** — unions `umutate.py plan` and `cargo-mutants --list` universes to catch stale suppressions across both engines.

**Triage:** Prefer a killing test. Otherwise add a reviewed `kind = "line"` entry to `mutants/suppressions.toml` (schema in [`mutants/README.md`](../README.md)) with the `file:line:col:` locator stripped, adding `line = <n>` when identical mutant text appears at multiple sites in the same file and only specific sites are reviewed. Occasional *unviable* mutants are fine; tighten the rule template if most matches fail `build_cmd`.
