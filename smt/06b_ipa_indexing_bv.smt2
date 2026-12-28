; =============================================================================
; PR #176 SMT Equivalence Proof 06b: IPA / Lagrange / Normalize Index & Bounds
; Logic: QF_BV (100% bit-exact index & slice bounds arithmetic)
;
; Targets:
;   - ipa-multipoint/src/lagrange_basis.rs (PrecomputedWeights::inv_diff_slice)
;   - banderwagon/src/ifma/normalize.rs    (invert_block 4-chain last = (n-1-k)/4*4+k)
;   - banderwagon/src/ifma/mod.rs          (batch_inverse 2-chain last_even/last_odd)
;   - banderwagon/src/ifma/fr.rs           (16-wide full = n & !15 loop & tail)
;
; Expected result for EVERY theorem: unsat.
; =============================================================================
(set-logic QF_BV)

; =============================================================================
; THEOREM 6b.1: PrecomputedWeights::inv_diff_slice Exact Indexing & Zero-OOB
; For ALL domain_size n in [2, 512], ALL index in [0, n), ALL i in [0, n):
;   midpoint = n - 1, start = (n - 1) - index, pos = start + i
; Proves:
;   1. 0 <= start and start + n <= 2*n - 1 (slice always in bounds of inv_diff!)
;   2. i == index => pos == midpoint (yields 0)
;   3. i > index  => pos == midpoint + (i - index) with 1 <= i - index < n
;   4. i < index  => pos == midpoint - (index - i) with 1 <= index - i < n
; =============================================================================
(echo "THEOREM 6b.1: lagrange_inv_diff_slice_exact_indexing_and_bounds")
(push 1)
(declare-const n (_ BitVec 32))
(declare-const index (_ BitVec 32))
(declare-const i (_ BitVec 32))
(assert (and
  (bvule (_ bv2 32) n) (bvule n (_ bv512 32))
  (bvult index n)
  (bvult i n)))

(define-fun midpoint () (_ BitVec 32) (bvsub n (_ bv1 32)))
(define-fun inv_diff_len () (_ BitVec 32) (bvsub (bvshl n (_ bv1 32)) (_ bv1 32)))
(define-fun start () (_ BitVec 32) (bvsub midpoint index))
(define-fun pos () (_ BitVec 32) (bvadd start i))

(assert (not (and
  (bvule start midpoint)
  (bvule (bvadd start n) inv_diff_len)
  (bvult pos inv_diff_len)
  (=> (= i index) (= pos midpoint))
  (=> (bvugt i index)
      (and (= pos (bvadd midpoint (bvsub i index)))
           (bvule (_ bv1 32) (bvsub i index))
           (bvult (bvsub i index) n)))
  (=> (bvult i index)
      (and (= pos (bvsub midpoint (bvsub index i)))
           (bvule (_ bv1 32) (bvsub index i))
           (bvult (bvsub index i) n))))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 6b.2: ifma/normalize.rs::invert_block 4-Chain `last` Index Exactness
; For ALL n in [1, 256] (GROUPS = 256) and ALL k in [0, min(4, n)):
;   last = ((n - 1 - k) / 4) * 4 + k
; Proves:
;   1. last < n (zero OOB in s.prefix[last])
;   2. last % 4 == k (belongs to chain k)
;   3. last + 4 >= n (is the MAXIMAL index < n in chain k!)
; =============================================================================
(echo "THEOREM 6b.2: normalize_invert_block_4chain_last_index_exact")
(push 1)
(declare-const n (_ BitVec 32))
(declare-const k (_ BitVec 32))
(assert (and
  (bvule (_ bv1 32) n) (bvule n (_ bv256 32))
  (bvult k (_ bv4 32))
  (bvult k n)))

(define-fun last () (_ BitVec 32)
  (bvadd (bvshl (bvlshr (bvsub (bvsub n (_ bv1 32)) k) (_ bv2 32)) (_ bv2 32)) k))

(assert (not (and
  (bvult last n)
  (= (bvand last (_ bv3 32)) k)
  (bvuge (bvadd last (_ bv4 32)) n))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 6b.3: ifma/mod.rs::batch_inverse 2-Chain last_even / last_odd Exactness
; For ALL groups in [2, 16]:
;   last_even = (groups - 1) & !1
;   last_odd  = if ((groups - 1) & 1) == 1 then groups - 1 else groups - 2
; Proves both are < groups, have right parity, and are maximal < groups!
; =============================================================================
(echo "THEOREM 6b.3: ifma_batch_inverse_2chain_last_indices_exact")
(push 1)
(declare-const groups (_ BitVec 32))
(assert (and (bvule (_ bv2 32) groups) (bvule groups (_ bv16 32))))

(define-fun gm1 () (_ BitVec 32) (bvsub groups (_ bv1 32)))
(define-fun last_even () (_ BitVec 32) (bvand gm1 (bvnot (_ bv1 32))))
(define-fun last_odd () (_ BitVec 32)
  (ite (= (bvand gm1 (_ bv1 32)) (_ bv1 32)) gm1 (bvsub groups (_ bv2 32))))

(assert (not (and
  (bvult last_even groups)
  (= (bvand last_even (_ bv1 32)) (_ bv0 32))
  (bvuge (bvadd last_even (_ bv2 32)) groups)
  (bvult last_odd groups)
  (= (bvand last_odd (_ bv1 32)) (_ bv1 32))
  (bvuge (bvadd last_odd (_ bv2 32)) groups)
  (not (= last_even last_odd)))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 6b.4: ifma/fr.rs 16-Wide Loop Partition (full = n & !15) Exactness
; For ALL slice lengths n in [0, 2^28):
;   full = n & !15
; Proves:
;   1. full <= n, full % 16 == 0, 0 <= n - full < 16
;   2. Every index k in [0, n) is processed EITHER in SIMD loop [0, full)
;      (at chunk i = k & !15, offset k & 15, with i + 16 <= n) OR in scalar
;      tail [full, n), never both and never neither!
; =============================================================================
(echo "THEOREM 6b.4: ifma_fr_16wide_loop_and_tail_partition_exact")
(push 1)
(declare-const n (_ BitVec 32))
(declare-const k (_ BitVec 32))
(assert (and (bvult n #x10000000) (bvult k n)))

(define-fun full () (_ BitVec 32) (bvand n (bvnot (_ bv15 32))))
(define-fun in_simd () Bool (bvult k full))
(define-fun in_tail () Bool (and (bvuge k full) (bvult k n)))
(define-fun chunk_base () (_ BitVec 32) (bvand k (bvnot (_ bv15 32))))

(assert (not (and
  (bvule full n)
  (= (bvand full (_ bv15 32)) (_ bv0 32))
  (bvult (bvsub n full) (_ bv16 32))
  (or in_simd in_tail)
  (not (and in_simd in_tail))
  (=> in_simd (bvule (bvadd chunk_base (_ bv16 32)) n)))))
(check-sat)
(pop 1)
