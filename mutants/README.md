# Mutation Testing

Measures whether tests catch faults in `salt/src/**`. Domain-specific comby operator packs live in [`mutants/operators/`](operators/README.md) and share the same gate and suppression registry.

## Layout

| Path | Purpose |
| --- | --- |
| `.cargo/mutants.toml` | Canonical `cargo-mutants` config |
| `scripts/mutation_test.sh` | Driver for `diff`, `file`, and `full` runs |
| `scripts/mutation_gate.py` | Scores results, validates suppressions, and checks orphans |
| `mutants/suppressions.toml` | Reviewed `equivalent` / `dead` / `timeout` suppressions |
| `.github/workflows/mutation.yml` | PR gates (`cargo-mutants`, `spec-gate`), nightly sweeps, and `orphan-suppressions` |

## Local Usage

```bash
scripts/mutation_test.sh diff origin/main
python3 scripts/mutation_gate.py report \
  --results target/mutants/mutants.out \
  --suppressions mutants/suppressions.toml

scripts/mutation_test.sh file 'salt/src/state/**'
scripts/mutation_test.sh full
```

Environment overrides: `OUT_DIR` (default `target/mutants`), `SUPPRESS` (default `mutants/suppressions.toml`), `JOBS` (default `nproc` / `sysctl -n hw.ncpu` / `1`), and `PYTHON` (default `python3`; requires **Python ≥ 3.11** for `tomllib`).

## Gate Policy & CI

The PR gate enforces **no new survivors** on changed lines:
- Unsuppressed survivors (`missed.txt`) and timeouts (`timeout.txt`) fail the gate.
- A missing results directory fails closed (`mutation_test.sh` always emits an empty result set when nothing is mutated).
- Nightly/manual `cargo-mutants-full` shards across 8 jobs (`--shard 0/8`..`7/8`).
- `orphan-suppressions` unions the `cargo-mutants` and `umutate.py` universes and fails if any suppression no longer matches a live mutant.

## Suppressions & Triage

Prefer a killing test over a suppression. Suppress only after proving a mutant is equivalent, dead, or non-terminating.

Required `[[suppress]]` fields: `kind` (`"line"` | `"function"`), `category` (`"equivalent"` | `"dead"` | `"timeout"`), `file`, `mutant` (`line`) or `pattern` (`function`), `justification`, and `reviewer`.

- **`kind = "line"`** *(preferred)*: Mutant description from `missed.txt`/`timeout.txt` without the leading `file:line:col:` locator; scoped to `file` and resilient to line shifts. Add `line = <n>` when identical mutant text appears at multiple sites in one file and only some are reviewed (`orphan-suppressions` flags drift).
- **`kind = "function"`**: Regex passed to `cargo-mutants --exclude-re`; avoid unless the whole function is equivalent/dead (disallowed with `category = "timeout"`).
- **Asymmetric categories**: `equivalent`/`dead` cover both survivors and flaky timeouts; `timeout` covers `timeout.txt` only and never excuses a survivor.
