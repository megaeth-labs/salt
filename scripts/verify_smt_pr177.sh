#!/usr/bin/env bash
# Reproducible SMT Equivalence Proof Driver (Z3 5.5.0 + optional Kani 0.68.0)
# for megaeth-labs/salt PR #177 (`NodePolyRefresh` & Large-Miss Guard).
#
# Usage:
#   bash scripts/verify_smt_pr177.sh          # Run Z3 proof suite + planted-bug controls
#   bash scripts/verify_smt_pr177.sh --all    # Run Z3 suite + Kani harnesses + Kani planted-bug controls
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_KANI=0
if [[ "${1:-}" == "--all" ]]; then
    RUN_KANI=1
fi

if ! command -v z3 >/dev/null 2>&1; then
    echo "ERROR: z3 not found in PATH" >&2
    exit 1
fi

echo "=== PR #177 SMT Equivalence Verification Suite ==="
echo "Z3: $(z3 --version)"
echo

SMT_FILES=(
    "smt/pr177_node_addressing_and_plan.smt2"
    "smt/pr177_refresh_equivalence_induction.smt2"
    "smt/pr177_batch_opens_miss_guard.smt2"
    "smt/pr177_clock_cache_invariants.smt2"
)

TOTAL_THEOREMS=0
PASSED_THEOREMS=0
TOTAL_PLANTED=0
KILLED_PLANTED=0

START_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"

for file in "${SMT_FILES[@]}"; do
    FILE_START_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
    OUT="$(z3 "$file")"
    FILE_END_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
    FILE_MS="$(python3 -c "print(f'{(${FILE_END_NS}-${FILE_START_NS})/1e6:.1f}')")"

    echo "--- $file (${FILE_MS} ms) ---"

    # Parse every THEOREM (must be `unsat`) and PLANTED_BUG (must be `sat` + concrete model)
    PARSED="$(python3 - "$file" "$OUT" <<'PY'
import sys

filename, raw = sys.argv[1], sys.argv[2]
lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]

i = 0
theorems = 0
passed_t = 0
planted = 0
killed_p = 0
errors = []

while i < len(lines):
    ln = lines[i]
    if ln.startswith("THEOREM "):
        name = ln[len("THEOREM "):]
        theorems += 1
        i += 1
        if i >= len(lines):
            errors.append(f"{name}: missing solver result")
            break
        res = lines[i]
        if res == "unsat":
            passed_t += 1
            print(f"  [PASS] {name} -> unsat")
        else:
            errors.append(f"{name}: expected unsat, got {res}")
            print(f"  [FAIL] {name} -> {res} (expected unsat)")
        i += 1
    elif ln.startswith("PLANTED_BUG "):
        name = ln[len("PLANTED_BUG "):]
        planted += 1
        i += 1
        if i >= len(lines):
            errors.append(f"{name}: missing solver result")
            break
        res = lines[i]
        i += 1
        model_lines = []
        while i < len(lines) and not lines[i].startswith(("THEOREM ", "PLANTED_BUG ")):
            model_lines.append(lines[i])
            i += 1
        model = " ".join(model_lines)
        if res == "sat" and model:
            killed_p += 1
            preview = model if len(model) <= 120 else model[:117] + "..."
            print(f"  [KILL] {name} -> sat (counterexample: {preview})")
        else:
            errors.append(f"{name}: expected sat with counterexample, got {res!r} / {model!r}")
            print(f"  [FAIL] {name} -> {res} (expected sat + counterexample)")
    else:
        errors.append(f"unexpected output line in {filename}: {ln}")
        i += 1

print(f"SUMMARY {theorems} {passed_t} {planted} {killed_p} {len(errors)}")
for e in errors:
    print(f"ERROR: {e}", file=sys.stderr)
if errors:
    sys.exit(1)
PY
)"
    echo "$PARSED" | grep -v '^SUMMARY '
    read -r _ ft fp fpl fkp _ <<< "$(echo "$PARSED" | grep '^SUMMARY ')"
    TOTAL_THEOREMS=$((TOTAL_THEOREMS + ft))
    PASSED_THEOREMS=$((PASSED_THEOREMS + fp))
    TOTAL_PLANTED=$((TOTAL_PLANTED + fpl))
    KILLED_PLANTED=$((KILLED_PLANTED + fkp))
    echo
done

END_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
TOTAL_S="$(python3 -c "print(f'{(${END_NS}-${START_NS})/1e9:.3f}')")"

echo "=== Z3 Summary ==="
echo "Theorems proved (unsat):         ${PASSED_THEOREMS}/${TOTAL_THEOREMS}"
echo "Planted bugs killed (sat + cex): ${KILLED_PLANTED}/${TOTAL_PLANTED}"
echo "Z3 wall-clock runtime:           ${TOTAL_S}s"

if [[ "$PASSED_THEOREMS" -ne "$TOTAL_THEOREMS" || "$KILLED_PLANTED" -ne "$TOTAL_PLANTED" ]]; then
    echo "ERROR: Z3 verification failed!" >&2
    exit 1
fi

if [[ "$RUN_KANI" -eq 1 ]]; then
    echo
    echo "=== Kani Bounded Model Checking (21 Positive Harnesses) ==="
    KANI_START_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
    cargo kani -Z stubbing -Z unstable-options -p salt --no-default-features \
        --no-assertion-reach-checks --harness-timeout 60s --jobs 4 \
        --output-format=terse --cbmc-args --unwindset memcmp.0:65
    KANI_END_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
    KANI_S="$(python3 -c "print(f'{(${KANI_END_NS}-${KANI_START_NS})/1e9:.2f}')")"
    echo "Kani positive wall-clock runtime: ${KANI_S}s"

    echo
    echo "=== Kani Planted-Bug Negative Controls (4 Expected Kills) ==="
    PB_START_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
    set +e
    PB_OUT="$(RUSTFLAGS="--cfg kani_planted_bug" cargo kani -Z stubbing -Z unstable-options \
        -p salt --no-default-features --no-assertion-reach-checks \
        --harness-timeout 60s --jobs 4 --output-format=terse \
        --harness planted_bug_ --cbmc-args --unwindset memcmp.0:65 2>&1)"
    PB_RC=$?
    set -e
    PB_END_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
    PB_S="$(python3 -c "print(f'{(${PB_END_NS}-${PB_START_NS})/1e9:.2f}')")"
    echo "$PB_OUT" | grep -E "Checking harness|Failed Checks:|VERIFICATION:-|Verification Time:|Complete -" || true
    if [[ "$PB_RC" -eq 0 ]] || ! echo "$PB_OUT" | grep -q "Complete - 0 successfully verified harnesses, 4 failures, 4 total."; then
        echo "ERROR: Expected all 4 Kani planted-bug controls to FAIL!" >&2
        echo "$PB_OUT" >&2
        exit 1
    fi
    echo "Kani planted bugs killed:         4/4 (VERIFICATION:- FAILED) in ${PB_S}s"
fi
