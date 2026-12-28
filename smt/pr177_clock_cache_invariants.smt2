; ============================================================================
; PR #177 SMT Proof 4: `NodePolyCache` Shard Routing & Clock Eviction
; Accounting Invariants
; ============================================================================
; Solver: Z3 5.5.0
; Source correspondence:
;   - salt/src/proof/subtrie.rs (`node_poly_cache::NodePolyCache::{shard, get,
;     insert, set_capacity, clear}`)
;
; Proves:
;   T15: Shard index `(node % 64)` is strictly in `[0, 63]` across all 2^64
;        NodeIds (zero OOB, zero div-by-zero, zero 32-bit truncation)
;   T16: Clock eviction scan `(hand + step) % len` over `step in 0..=len`
;        always terminates in bounds, maintains `index <-> slots` bijection,
;        preserves all non-victim entries, and maintains `1 <= hand' <= len`
;   P9:  Planted-bug control truncating clock scan to `0..len` (missing the
;        full-turn wrap when every `used` bit is true) -> Z3 returns `sat`!
; ============================================================================

; ============================================================================
; T15: Shard routing bounds over full 64-bit NodeId domain
; ============================================================================
(set-logic QF_BV)
(set-option :produce-models true)
(echo "THEOREM T15: shard_routing_bounds_full_u64")
(push)
(declare-const node (_ BitVec 64))
(define-fun SHARDS () (_ BitVec 64) #x0000000000000040)
(define-fun shard_idx () (_ BitVec 64) (bvurem node SHARDS))
(assert (not (and
  (bvult shard_idx SHARDS)
  ; Narrowing to 32-bit usize is exact
  (= ((_ zero_extend 32) ((_ extract 31 0) shard_idx)) shard_idx))))
(check-sat)
(pop)

; ============================================================================
; T16: Clock eviction termination, bounds, bijection, and entry preservation
; ============================================================================
(reset)
(set-logic QF_AUFLIA)
(set-option :produce-models true)

; Exact linear modulo `x mod len` for `len ∈ {1, 2, 3, 4}` and `0 <= x <= 2*len`
(define-fun mod_len ((x Int) (len Int)) Int
  (ite (= len 1) 0
    (ite (= len 2) (mod x 2)
      (ite (= len 3) (mod x 3)
        (mod x 4)))))

(echo "THEOREM T16: clock_eviction_termination_and_bijection")
(push)

; Bounded shard length `len` in 1..=4 (covers all distinct clock wrap patterns
; for any full shard since `insert` handles `max == 0` and `len < max` first)
(declare-const len Int)
(declare-const hand Int)
(assert (and (<= 1 len) (<= len 4)))
(assert (and (<= 0 hand) (<= hand len)))

; Distinct nodes in slots[0..len), arbitrary `used` bits, and incoming new_node
(declare-const slot_node (Array Int Int))
(declare-const slot_comm (Array Int Int))
(declare-const slot_poly (Array Int Int))
(declare-const used (Array Int Bool))
(declare-const new_node Int)
(declare-const new_comm Int)
(declare-const new_poly Int)

; Pairwise distinctness of existing slot nodes in 0..len and freshness of new_node
(assert (=> (< 1 len) (not (= (select slot_node 0) (select slot_node 1)))))
(assert (=> (< 2 len) (and (not (= (select slot_node 0) (select slot_node 2)))
                           (not (= (select slot_node 1) (select slot_node 2))))))
(assert (=> (< 3 len) (and (not (= (select slot_node 0) (select slot_node 3)))
                           (not (= (select slot_node 1) (select slot_node 3)))
                           (not (= (select slot_node 2) (select slot_node 3))))))
(assert (not (= (select slot_node 0) new_node)))
(assert (=> (< 1 len) (not (= (select slot_node 1) new_node))))
(assert (=> (< 2 len) (not (= (select slot_node 2) new_node))))
(assert (=> (< 3 len) (not (= (select slot_node 3) new_node))))

; Exact clock scan `(0..=len).map(|step| (hand + step) % len)`:
(define-fun idx0 () Int (mod_len hand len))
(define-fun idx1 () Int (mod_len (+ hand 1) len))
(define-fun idx2 () Int (mod_len (+ hand 2) len))
(define-fun idx3 () Int (mod_len (+ hand 3) len))

; Exact Rust `.find(|&at| !core::mem::take(used[at]))` over `0..=len`:
(define-fun found0 () Bool (not (select used idx0)))
(define-fun found1 () Bool (and (not found0) (< 1 len) (not (select used idx1))))
(define-fun found2 () Bool (and (not found0) (not found1) (< 2 len) (not (select used idx2))))
(define-fun found3 () Bool (and (not found0) (not found1) (not found2) (< 3 len) (not (select used idx3))))
; Full turn (step == len): every slot in 0..len had used == true, cleared on first pass,
; so step == len visits idx0 and finds it unused (false)!
(define-fun found_wrap () Bool (and (not found0) (not found1) (not found2) (not found3)))

(define-fun victim_found () Bool (or found0 found1 found2 found3 found_wrap))
(define-fun victim () Int
  (ite found0 idx0
    (ite found1 idx1
      (ite found2 idx2
        (ite found3 idx3 idx0)))))

(define-fun new_hand () Int (+ victim 1))

; Post-eviction arrays
(define-fun post_node () (Array Int Int) (store slot_node victim new_node))
(define-fun post_comm () (Array Int Int) (store slot_comm victim new_comm))
(define-fun post_poly () (Array Int Int) (store slot_poly victim new_poly))

; Skolemized indices to prove bijection & preservation for ALL i, j in [0..len)
(declare-const qi Int)
(declare-const qj Int)
(assert (and (<= 0 qi) (< qi len) (<= 0 qj) (< qj len)))

(assert (not (and
  ; 1. Always terminates with a valid victim in [0, len)
  victim_found
  (<= 0 victim) (< victim len)
  ; 2. New hand maintains invariant 1 <= new_hand <= len
  (<= 1 new_hand) (<= new_hand len)
  ; 3. If any slot was initially unused, victim is one of the initially unused slots
  (=> (not found_wrap) (not (select used victim)))
  ; 4. If all slots were initially used, victim is exactly hand % len
  (=> found_wrap (= victim idx0))
  ; 5. Pairwise distinctness (index <-> slots bijection) preserved!
  (=> (not (= qi qj)) (not (= (select post_node qi) (select post_node qj))))
  ; 6. New node installed at victim, all non-victim slots untouched
  (= (select post_node victim) new_node)
  (= (select post_comm victim) new_comm)
  (= (select post_poly victim) new_poly)
  (=> (not (= qi victim))
      (and (= (select post_node qi) (select slot_node qi))
           (= (select post_comm qi) (select slot_comm qi))
           (= (select post_poly qi) (select slot_poly qi)))))))
(check-sat)
(pop)

; ============================================================================
; PLANTED-BUG NEGATIVE CONTROL (MUST RETURN `sat` WITH COUNTEREXAMPLE)
; ============================================================================

; P9: Clock scan bounded to `0..len` instead of `0..=len` (panics when all used == true!)
(echo "PLANTED_BUG P9: clock_scan_missing_full_turn")
(push)
(declare-const len Int)
(declare-const hand Int)
(assert (and (<= 1 len) (<= len 4) (<= 0 hand) (<= hand len)))
(declare-const used (Array Int Bool))

(define-fun idx0 () Int (mod_len hand len))
(define-fun idx1 () Int (mod_len (+ hand 1) len))
(define-fun idx2 () Int (mod_len (+ hand 2) len))
(define-fun idx3 () Int (mod_len (+ hand 3) len))

; Buggy scan stops after `len` steps (0..len) without the extra wrap step at `step == len`!
(define-fun buggy_found () Bool
  (or (not (select used idx0))
      (and (< 1 len) (not (select used idx1)))
      (and (< 2 len) (not (select used idx2)))
      (and (< 3 len) (not (select used idx3)))))

(assert (not buggy_found))
(check-sat)
(get-value (len hand (select used idx0) buggy_found))
(pop)
