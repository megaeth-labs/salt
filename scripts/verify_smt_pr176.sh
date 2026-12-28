#!/usr/bin/env bash
# =============================================================================
# Reproducible SMT Equivalence Verification Suite (Z3 + Kani) for SALT PR #176
#
# Runs:
#   1. All 8 Z3 SMT-LIB2 positive proof modules (smt/0*.smt2) -> every theorem
#      asserts `not(opt == ref)` / `violation` and MUST return `unsat`.
#   2. All 12 Z3 planted-bug negative controls (smt/negatives/neg_*.smt2) ->
#      every control MUST return `sat` with a concrete counterexample.
#   3. Optional/default Kani bounded model checking across banderwagon,
#      ipa-multipoint, and salt (`--z3-only` skips Kani):
#      - Positive harnesses MUST return `VERIFICATION:- SUCCESSFUL`.
#      - Planted-bug negative controls (`--cfg kani_negative_controls`) MUST
#        return non-zero exit code + `VERIFICATION:- FAILED`.
# =============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_KANI=1
for arg in "$@"; do
    case "$arg" in
        --z3-only) RUN_KANI=0 ;;
        --with-kani) RUN_KANI=1 ;;
        *)
            echo "Usage: $0 [--z3-only|--with-kani]" >&2
            exit 2
            ;;
    esac
done

Z3_BIN="${Z3:-z3}"
if ! command -v "$Z3_BIN" >/dev/null 2>&1; then
    echo "ERROR: z3 not found in PATH" >&2
    exit 1
fi

echo "=================================================================="
echo "PR #176 SMT Equivalence Verification Suite"
echo "Z3: $("$Z3_BIN" --version)"
if [[ "$RUN_KANI" -eq 1 ]] && command -v cargo-kani >/dev/null 2>&1; then
    echo "Kani: $(cargo kani --version)"
fi
echo "=================================================================="
echo

# --- Phase 1: Z3 Positive Equivalence Proofs ---
POS_FILES=(
    "smt/01_ifma_radix52_bv.smt2"
    "smt/02a_ifma_mac_headroom_bv.smt2"
    "smt/02b_ifma_montgomery_nia.smt2"
    "smt/03_bgmw_recoding_bv.smt2"
    "smt/04_bgmw_reduction_and_msm_nia.smt2"
    "smt/05_kv_hash_batch_bv.smt2"
    "smt/06a_ipa_lagrange_multiproof_nia.smt2"
    "smt/06b_ipa_indexing_bv.smt2"
)

TOTAL_Z3_THEOREMS=0
Z3_POS_T0=$(python3 -c 'import time; print(time.time())')

echo "--- [Phase 1] Z3 Positive Equivalence Proofs (every theorem MUST be unsat) ---"
for f in "${POS_FILES[@]}"; do
    t0=$(python3 -c 'import time; print(time.time())')
    out="$("$Z3_BIN" "$f" 2>&1)"
    t1=$(python3 -c 'import time; print(time.time())')
    dt=$(python3 -c "print(f'{$t1 - $t0:.2f}s')")

    theorems=$(printf '%s\n' "$out" | grep -c '^THEOREM ' || true)
    unsats=$(printf '%s\n' "$out" | grep -cx 'unsat' || true)
    bad=$(printf '%s\n' "$out" | grep -E '^(sat|unknown|timeout|\(error)' || true)

    if [[ -n "$bad" ]] || [[ "$theorems" -eq 0 ]] || [[ "$theorems" -ne "$unsats" ]]; then
        echo "FAIL: $f (theorems=$theorems, unsat=$unsats)"
        printf '%s\n' "$out"
        exit 1
    fi
    TOTAL_Z3_THEOREMS=$((TOTAL_Z3_THEOREMS + unsats))
    printf "  [PASS] %-44s %2d/%-2d unsat  (%s)\n" "$f" "$unsats" "$theorems" "$dt"
done
Z3_POS_T1=$(python3 -c 'import time; print(time.time())')
Z3_POS_DT=$(python3 -c "print(f'{$Z3_POS_T1 - $Z3_POS_T0:.2f}s')")
echo "Phase 1 Total: $TOTAL_Z3_THEOREMS/$TOTAL_Z3_THEOREMS Z3 theorems proved unsat in $Z3_POS_DT"
echo

# --- Phase 2: Z3 Planted-Bug Negative Controls ---
NEG_FILES=(smt/negatives/neg_*.smt2)
TOTAL_Z3_NEGS=0
Z3_NEG_T0=$(python3 -c 'import time; print(time.time())')

echo "--- [Phase 2] Z3 Planted-Bug Negative Controls (every control MUST return sat + counterexample) ---"
for f in "${NEG_FILES[@]}"; do
    t0=$(python3 -c 'import time; print(time.time())')
    out="$("$Z3_BIN" "$f" 2>&1)"
    t1=$(python3 -c 'import time; print(time.time())')
    dt=$(python3 -c "print(f'{$t1 - $t0:.2f}s')")

    first_line=$(printf '%s\n' "$out" | head -n 1)
    model_line=$(printf '%s\n' "$out" | tail -n +2 | tr '\n' ' ' | sed 's/  */ /g' | cut -c1-80)
    if [[ "$first_line" != "sat" ]] || [[ -z "$model_line" ]]; then
        echo "FAIL: negative control $f did not produce sat + counterexample!"
        printf '%s\n' "$out"
        exit 1
    fi
    TOTAL_Z3_NEGS=$((TOTAL_Z3_NEGS + 1))
    printf "  [KILL] %-52s sat (%s) cex: %s\n" "$f" "$dt" "$model_line"
done
Z3_NEG_T1=$(python3 -c 'import time; print(time.time())')
Z3_NEG_DT=$(python3 -c "print(f'{$Z3_NEG_T1 - $Z3_NEG_T0:.2f}s')")
echo "Phase 2 Total: $TOTAL_Z3_NEGS/$TOTAL_Z3_NEGS planted bugs killed with counterexamples in $Z3_NEG_DT"
echo

if [[ "$RUN_KANI" -eq 0 ]]; then
    echo "Skipping Kani phase (--z3-only)."
    exit 0
fi

if ! command -v cargo-kani >/dev/null 2>&1; then
    echo "ERROR: cargo-kani not found in PATH (pass --z3-only to run Z3 proofs only)" >&2
    exit 1
fi

# --- Phase 3: Kani Positive Harnesses ---
echo "--- [Phase 3] Kani Positive Rust Harnesses (MUST return VERIFICATION:- SUCCESSFUL) ---"
KANI_POS_T0=$(python3 -c 'import time; print(time.time())')
KANI_POS_COUNT=0

run_kani_pkg() {
    local pkg="$1"
    local expected="$2"
    local t0 t1 dt
    t0=$(python3 -c 'import time; print(time.time())')
    local log
    log=$(mktemp)
    if ! cargo kani -Z unstable-options --harness-timeout 60s -p "$pkg" --output-format terse >"$log" 2>&1; then
        echo "FAIL: cargo kani -p $pkg"
        cat "$log"
        rm -f "$log"
        exit 1
    fi
    local verified
    verified=$(grep -c "VERIFICATION:- SUCCESSFUL" "$log" || true)
    if [[ "$verified" -ne "$expected" ]]; then
        echo "FAIL: expected $expected VERIFICATION:- SUCCESSFUL for $pkg, got $verified"
        cat "$log"
        rm -f "$log"
        exit 1
    fi
    rm -f "$log"
    t1=$(python3 -c 'import time; print(time.time())')
    dt=$(python3 -c "print(f'{$t1 - $t0:.2f}s')")
    KANI_POS_COUNT=$((KANI_POS_COUNT + verified))
    printf "  [PASS] %-18s %2d/%-2d harnesses VERIFIED (%s)\n" "$pkg" "$verified" "$expected" "$dt"
}

run_kani_pkg banderwagon 8
run_kani_pkg ipa-multipoint 3
run_kani_pkg salt 3

KANI_POS_T1=$(python3 -c 'import time; print(time.time())')
KANI_POS_DT=$(python3 -c "print(f'{$KANI_POS_T1 - $KANI_POS_T0:.2f}s')")
echo "Phase 3 Total: $KANI_POS_COUNT/$KANI_POS_COUNT Kani harnesses VERIFIED in $KANI_POS_DT"
echo

# --- Phase 4: Kani Planted-Bug Negative Controls ---
echo "--- [Phase 4] Kani Planted-Bug Negative Controls (MUST return VERIFICATION:- FAILED) ---"
KANI_NEG_T0=$(python3 -c 'import time; print(time.time())')
KANI_NEG_COUNT=0

run_kani_neg() {
    local pkg="$1"
    local h="$2"
    local t0 t1 dt
    t0=$(python3 -c 'import time; print(time.time())')
    local log
    log=$(mktemp)
    if RUSTFLAGS="--cfg kani_negative_controls" cargo kani -Z unstable-options --harness-timeout 60s -p "$pkg" --harness "$h" --output-format terse >"$log" 2>&1; then
        echo "FAIL: Kani negative control $pkg::$h unexpectedly PASSED!"
        cat "$log"
        rm -f "$log"
        exit 1
    fi
    if ! grep -q "VERIFICATION:- FAILED" "$log" || ! grep -q "Failed Checks: assertion failed:" "$log"; then
        echo "FAIL: Kani negative control $pkg::$h did not fail on the planted assertion!"
        cat "$log"
        rm -f "$log"
        exit 1
    fi
    local fail_msg
    fail_msg=$(grep -m 1 "Failed Checks: assertion failed:" "$log" | sed 's/^Failed Checks: //')
    rm -f "$log"
    t1=$(python3 -c 'import time; print(time.time())')
    dt=$(python3 -c "print(f'{$t1 - $t0:.2f}s')")
    KANI_NEG_COUNT=$((KANI_NEG_COUNT + 1))
    printf "  [KILL] %-15s %-42s (%s) %s\n" "$pkg" "$h" "$dt" "$fail_msg"
}

run_kani_neg banderwagon kani_neg_wrong_mask52
run_kani_neg banderwagon kani_neg_bgmw_wrong_carry
run_kani_neg banderwagon kani_neg_batch_inv_skip_zero
run_kani_neg ipa-multipoint kani_neg_ipa_reversed_challenge_order
run_kani_neg salt kani_neg_kv_hash_dropped_tail

KANI_NEG_T1=$(python3 -c 'import time; print(time.time())')
KANI_NEG_DT=$(python3 -c "print(f'{$KANI_NEG_T1 - $KANI_NEG_T0:.2f}s')")
echo "Phase 4 Total: $KANI_NEG_COUNT/$KANI_NEG_COUNT Kani planted bugs killed in $KANI_NEG_DT"
echo
echo "=================================================================="
echo "ALL VERIFICATION PHASES PASSED:"
echo "  Z3 positive theorems : $TOTAL_Z3_THEOREMS/$TOTAL_Z3_THEOREMS unsat ($Z3_POS_DT)"
echo "  Z3 planted-bug kills : $TOTAL_Z3_NEGS/$TOTAL_Z3_NEGS sat ($Z3_NEG_DT)"
echo "  Kani positive proofs : $KANI_POS_COUNT/$KANI_POS_COUNT VERIFIED ($KANI_POS_DT)"
echo "  Kani planted kills   : $KANI_NEG_COUNT/$KANI_NEG_COUNT FAILED ($KANI_NEG_DT)"
echo "=================================================================="
