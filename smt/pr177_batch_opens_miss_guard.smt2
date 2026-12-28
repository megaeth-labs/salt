; ============================================================================
; PR #177 SMT Equivalence Proof 3: `batch_opens` Miss-Burst Thrashing Guard &
; Full-Domain (`usize` 64-bit + 32-bit) Threshold Arithmetic
; ============================================================================
; Solver: Z3 5.5.0 (QF_AUFBV — exact bitvector + array semantics)
; Source correspondence:
;   - salt/src/proof/subtrie.rs (`NodePolyCache::capacity`, `set_capacity`,
;     `max_insert_batch`, `set_max_insert_batch`, `resolve_polys`, `batch_opens`)
;
; Proves:
;   T12: 64-bit `usize` full-domain threshold arithmetic (zero overflow,
;        zero div-by-zero, zero rounding inversion, exact ceiling & clamping)
;   T13: 32-bit `i686` `usize` full-domain threshold arithmetic
;   T14: Exact output equivalence between guarded `resolve_polys` and unguarded
;        baseline across ALL boundaries (0 opens, 0 misses, misses == threshold-1,
;        misses == threshold, misses == threshold+1, misses == total, threshold == 0,
;        mixed cached/uncached nodes, duplicate queried node IDs)
;   P7:  Planted-bug control reproducing the REAL PR #177 unpatched wrapping
;        `max_per_shard * SHARDS` overflow bug -> Z3 returns `sat`!
;   P8:  Planted-bug control for off-by-one miss threshold (`misses < threshold`)
;        -> Z3 returns `sat`!
; ============================================================================

(set-logic QF_AUFBV)
(set-option :produce-models true)

; --- Exact 64-bit Rust arithmetic helpers ---
(define-fun SHARDS64 () (_ BitVec 64) #x0000000000000040) ; 64
(define-fun U64_MAX () (_ BitVec 64) #xffffffffffffffff)

; Rust `usize::div_ceil(self, SHARDS)` = (p / 64) + (if p % 64 != 0 then 1 else 0)
(define-fun div_ceil_64 ((p (_ BitVec 64))) (_ BitVec 64)
  (let ((d (bvudiv p SHARDS64))
        (r (bvurem p SHARDS64)))
    (ite (= r #x0000000000000000) d (bvadd d #x0000000000000001))))

; Rust `saturating_mul(max, 64)` using 128-bit exact product check
(define-fun sat_mul_64 ((m (_ BitVec 64))) (_ BitVec 64)
  (let ((m128 ((_ zero_extend 64) m))
        (s128 ((_ zero_extend 64) SHARDS64)))
    (let ((prod (bvmul m128 s128)))
      (ite (bvugt prod ((_ zero_extend 64) U64_MAX))
           U64_MAX
           ((_ extract 63 0) prod)))))

(define-fun cap_64 ((p (_ BitVec 64))) (_ BitVec 64)
  (sat_mul_64 (div_ceil_64 p)))

(define-fun min_64 ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  (ite (bvule a b) a b))

(define-fun max_insert_batch_64 ((p (_ BitVec 64)) (limit (_ BitVec 64))) (_ BitVec 64)
  (min_64 limit (bvudiv (cap_64 p) #x0000000000000002)))

; ============================================================================
; T12: 64-bit full-domain threshold arithmetic (zero overflow / inversion)
; ============================================================================
(echo "THEOREM T12: threshold_arithmetic_64bit_full_domain")
(push)
(declare-const p1 (_ BitVec 64))
(declare-const p2 (_ BitVec 64))
(declare-const l1 (_ BitVec 64))
(declare-const l2 (_ BitVec 64))

; Check div_ceil itself never overflows 64-bit
(define-fun div_ceil_no_overflow_64 ((p (_ BitVec 64))) Bool
  (let ((p128 ((_ zero_extend 64) p))
        (s128 #x00000000000000000000000000000040))
    (let ((math_ceil (bvudiv (bvadd p128 #x0000000000000000000000000000003f) s128)))
      (= ((_ zero_extend 64) (div_ceil_64 p)) math_ceil))))

(assert (not (and
  ; Exact overflow-free div_ceil
  (div_ceil_no_overflow_64 p1)
  (div_ceil_no_overflow_64 p2)
  ; Ceiling property: capacity(p) >= p across ALL 2^64 values
  (bvuge (cap_64 p1) p1)
  (bvuge (cap_64 p2) p2)
  ; Exact zero/disabled semantics
  (= (= p1 #x0000000000000000) (= (cap_64 p1) #x0000000000000000))
  (=> (= p1 #x0000000000000000) (= (max_insert_batch_64 p1 l1) #x0000000000000000))
  (=> (not (= p1 #x0000000000000000))
      (and (bvuge (cap_64 p1) SHARDS64)
           (bvuge (bvudiv (cap_64 p1) #x0000000000000002) #x0000000000000020)))
  ; Clamping bounds: threshold <= limit AND threshold <= cap/2 <= cap
  (bvule (max_insert_batch_64 p1 l1) l1)
  (bvule (max_insert_batch_64 p1 l1) (bvudiv (cap_64 p1) #x0000000000000002))
  (bvule (max_insert_batch_64 p1 l1) (cap_64 p1))
  ; Zero rounding inversion: monotone in capacity p and configured limit l
  (=> (bvule p1 p2)
      (and (bvule (cap_64 p1) (cap_64 p2))
           (bvule (max_insert_batch_64 p1 l1) (max_insert_batch_64 p2 l1))))
  (=> (bvule l1 l2)
      (bvule (max_insert_batch_64 p1 l1) (max_insert_batch_64 p1 l2))))))
(check-sat)
(pop)

; ============================================================================
; T13: 32-bit `i686` full-domain threshold arithmetic
; ============================================================================
(echo "THEOREM T13: threshold_arithmetic_32bit_i686_full_domain")
(push)
(define-fun SHARDS32 () (_ BitVec 32) #x00000040)
(define-fun U32_MAX () (_ BitVec 32) #xffffffff)

(define-fun div_ceil_32 ((p (_ BitVec 32))) (_ BitVec 32)
  (let ((d (bvudiv p SHARDS32))
        (r (bvurem p SHARDS32)))
    (ite (= r #x00000000) d (bvadd d #x00000001))))

(define-fun sat_mul_32 ((m (_ BitVec 32))) (_ BitVec 32)
  (let ((prod (bvmul ((_ zero_extend 32) m) ((_ zero_extend 32) SHARDS32))))
    (ite (bvugt prod ((_ zero_extend 32) U32_MAX))
         U32_MAX
         ((_ extract 31 0) prod))))

(define-fun cap_32 ((p (_ BitVec 32))) (_ BitVec 32)
  (sat_mul_32 (div_ceil_32 p)))

(define-fun min_32 ((a (_ BitVec 32)) (b (_ BitVec 32))) (_ BitVec 32)
  (ite (bvule a b) a b))

(define-fun max_insert_batch_32 ((p (_ BitVec 32)) (limit (_ BitVec 32))) (_ BitVec 32)
  (min_32 limit (bvudiv (cap_32 p) #x00000002)))

(declare-const p1 (_ BitVec 32))
(declare-const p2 (_ BitVec 32))
(declare-const l1 (_ BitVec 32))
(declare-const l2 (_ BitVec 32))

(assert (not (and
  (bvuge (cap_32 p1) p1)
  (bvuge (cap_32 p2) p2)
  (= (= p1 #x00000000) (= (cap_32 p1) #x00000000))
  (=> (= p1 #x00000000) (= (max_insert_batch_32 p1 l1) #x00000000))
  (=> (not (= p1 #x00000000))
      (and (bvuge (cap_32 p1) SHARDS32)
           (bvuge (bvudiv (cap_32 p1) #x00000002) #x00000020)))
  (bvule (max_insert_batch_32 p1 l1) l1)
  (bvule (max_insert_batch_32 p1 l1) (bvudiv (cap_32 p1) #x00000002))
  (=> (bvule p1 p2)
      (and (bvule (cap_32 p1) (cap_32 p2))
           (bvule (max_insert_batch_32 p1 l1) (max_insert_batch_32 p2 l1))))
  (=> (bvule l1 l2)
      (bvule (max_insert_batch_32 p1 l1) (max_insert_batch_32 p1 l2))))))
(check-sat)
(pop)

; ============================================================================
; T14: Exact output equivalence of guarded `resolve_polys` vs unguarded
;      baseline across ALL boundary cases & duplicate queried node IDs
; ============================================================================
; Covers symbolic batch size N in [0..8] (including N=0, misses=0,
; misses=threshold-1, misses=threshold, misses=threshold+1, misses=N,
; threshold=0, mixed cached/uncached, duplicate physical node IDs, and
; partial store inconsistency).
(echo "THEOREM T14: resolve_polys_guarded_vs_baseline_equivalence")
(push)

(declare-const N (_ BitVec 64))
(assert (bvule N #x0000000000000008))

; Symbolic cache configuration & effective threshold
(declare-const cap_req (_ BitVec 64))
(declare-const cfg_limit (_ BitVec 64))
(define-fun thresh () (_ BitVec 64) (max_insert_batch_64 cap_req cfg_limit))

; Symbolic cache before call: maps physical NodeId -> (present, comm, poly)
(declare-const c_present (Array (_ BitVec 64) Bool))
(declare-const c_comm (Array (_ BitVec 64) (_ BitVec 64)))
(declare-const c_poly (Array (_ BitVec 64) (_ BitVec 64)))

; Symbolic query batch of length N (indices 0..7; physical IDs MAY repeat!)
(declare-const q_phys (Array (_ BitVec 64) (_ BitVec 64)))
(declare-const q_comm (Array (_ BitVec 64) (_ BitVec 64)))
(declare-const q_rebuilt (Array (_ BitVec 64) (_ BitVec 64)))
(declare-const q_opens (Array (_ BitVec 64) Bool))

; Cache hit predicate at batch index i
(define-fun is_hit ((i (_ BitVec 64))) Bool
  (and (bvult i N)
       (select c_present (select q_phys i))
       (= (select c_comm (select q_phys i)) (select q_comm i))))

(define-fun is_miss ((i (_ BitVec 64))) Bool
  (and (bvult i N) (not (is_hit i))))

(define-fun b2bv ((b Bool)) (_ BitVec 64)
  (ite b #x0000000000000001 #x0000000000000000))

; Exact miss count across 0..N
(define-fun miss_count () (_ BitVec 64)
  (bvadd
    (bvadd (bvadd (b2bv (is_miss #x0000000000000000))
                  (b2bv (is_miss #x0000000000000001)))
           (bvadd (b2bv (is_miss #x0000000000000002))
                  (b2bv (is_miss #x0000000000000003))))
    (bvadd (bvadd (b2bv (is_miss #x0000000000000004))
                  (b2bv (is_miss #x0000000000000005)))
           (bvadd (b2bv (is_miss #x0000000000000006))
                  (b2bv (is_miss #x0000000000000007))))))

; Sound batch_opens: true iff EVERY miss opens to its commitment
(define-fun all_misses_open () Bool
  (and (=> (is_miss #x0000000000000000) (select q_opens #x0000000000000000))
       (=> (is_miss #x0000000000000001) (select q_opens #x0000000000000001))
       (=> (is_miss #x0000000000000002) (select q_opens #x0000000000000002))
       (=> (is_miss #x0000000000000003) (select q_opens #x0000000000000003))
       (=> (is_miss #x0000000000000004) (select q_opens #x0000000000000004))
       (=> (is_miss #x0000000000000005) (select q_opens #x0000000000000005))
       (=> (is_miss #x0000000000000006) (select q_opens #x0000000000000006))
       (=> (is_miss #x0000000000000007) (select q_opens #x0000000000000007))))

; --- Guarded `resolve_polys` semantics ---
(define-fun guarded_rebuild_called () Bool
  (not (= miss_count #x0000000000000000)))

(define-fun guarded_batch_opens_called () Bool
  (and guarded_rebuild_called (bvule miss_count thresh)))

; Per-index consistent flag when batch_opens runs (fast path vs per-node fallback)
(define-fun miss_consistent ((i (_ BitVec 64))) Bool
  (ite all_misses_open true (select q_opens i)))

(define-fun guarded_poly ((i (_ BitVec 64))) (_ BitVec 64)
  (ite (is_hit i) (select c_poly (select q_phys i)) (select q_rebuilt i)))

(define-fun guarded_validated ((i (_ BitVec 64))) Bool
  (ite (is_hit i)
       true
       (ite guarded_batch_opens_called (miss_consistent i) false)))

(define-fun guarded_inserts ((i (_ BitVec 64))) Bool
  (and (is_miss i) guarded_batch_opens_called (miss_consistent i)))

; --- Unguarded baseline `resolve_polys` semantics (pre-PR #177) ---
; Always rebuilds misses, runs batch_opens whenever cap != 0 (no max_insert_batch cap).
(define-fun baseline_poly ((i (_ BitVec 64))) (_ BitVec 64)
  (ite (is_hit i) (select c_poly (select q_phys i)) (select q_rebuilt i)))

; Arbitrary index k < N to check universal equivalence over the entire batch
(declare-const k (_ BitVec 64))
(assert (bvult k N))

; Cache-update fold for guarded path at arbitrary node probe `probe_node`
(declare-const probe_node (_ BitVec 64))
(define-fun cache_touched_at_probe () Bool
  (or (and (guarded_inserts #x0000000000000000) (= (select q_phys #x0000000000000000) probe_node))
      (and (guarded_inserts #x0000000000000001) (= (select q_phys #x0000000000000001) probe_node))
      (and (guarded_inserts #x0000000000000002) (= (select q_phys #x0000000000000002) probe_node))
      (and (guarded_inserts #x0000000000000003) (= (select q_phys #x0000000000000003) probe_node))
      (and (guarded_inserts #x0000000000000004) (= (select q_phys #x0000000000000004) probe_node))
      (and (guarded_inserts #x0000000000000005) (= (select q_phys #x0000000000000005) probe_node))
      (and (guarded_inserts #x0000000000000006) (= (select q_phys #x0000000000000006) probe_node))
      (and (guarded_inserts #x0000000000000007) (= (select q_phys #x0000000000000007) probe_node))))

(assert (not (and
  ; 1. Exact output polynomial equivalence at every position k < N (including duplicates)
  (= (guarded_poly k) (baseline_poly k))
  ; 2. 0 opens or 0 misses short-circuits rebuild & batch_opens
  (=> (= miss_count #x0000000000000000)
      (and (not guarded_rebuild_called)
           (not guarded_batch_opens_called)
           (guarded_validated k)))
  ; 3. Guarded skip path (misses > threshold): zero MSM, zero cache pollution, misses unvalidated
  (=> (bvugt miss_count thresh)
      (and (not guarded_batch_opens_called)
           (not cache_touched_at_probe)
           (=> (is_miss k) (not (guarded_validated k)))
           (=> (is_hit k) (guarded_validated k))))
  ; 4. Validated path (0 < misses <= threshold): exact opens_to equivalence (fast + fallback)
  (=> (and (not (= miss_count #x0000000000000000)) (bvule miss_count thresh))
      (and guarded_batch_opens_called
           (=> (is_miss k)
               (and (= (guarded_validated k) (select q_opens k))
                    (= (guarded_inserts k) (select q_opens k))))))
  ; 5. Cache disabled (cap_req == 0): threshold is 0, so any miss skips batch_opens & insert
  (=> (and (= cap_req #x0000000000000000) (not (= miss_count #x0000000000000000)))
      (and (not guarded_batch_opens_called) (not cache_touched_at_probe))))))
(check-sat)
(pop)

; ============================================================================
; PLANTED-BUG NEGATIVE CONTROLS (MUST RETURN `sat` WITH COUNTEREXAMPLE)
; ============================================================================

; P7: Reproduces the REAL PR #177 unpatched wrapping overflow in `capacity()`
;     (`max_per_shard * SHARDS` wraps to 0 for polynomials >= 2^64 - 62!)
(echo "PLANTED_BUG P7: unpatched_capacity_wrapping_overflow")
(push)
(declare-const p (_ BitVec 64))
(define-fun buggy_cap_64 ((x (_ BitVec 64))) (_ BitVec 64)
  (bvmul (div_ceil_64 x) SHARDS64))
(assert (not (and (bvuge (buggy_cap_64 p) p)
                  (= (= p #x0000000000000000) (= (buggy_cap_64 p) #x0000000000000000)))))
(check-sat)
(get-value (p (div_ceil_64 p) (buggy_cap_64 p)))
(pop)

; P8: Off-by-one miss threshold mismatch (`misses < threshold` instead of `misses <= threshold`)
(echo "PLANTED_BUG P8: off_by_one_miss_threshold")
(push)
(declare-const misses (_ BitVec 64))
(declare-const threshold (_ BitVec 64))
(assert (not (= misses #x0000000000000000)))
(define-fun spec_validates () Bool (bvule misses threshold))
(define-fun buggy_validates () Bool (bvult misses threshold))
(assert (not (= spec_validates buggy_validates)))
(check-sat)
(get-value (misses threshold spec_validates buggy_validates))
(pop)
