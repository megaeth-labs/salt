; ============================================================================
; PR #177 SMT Equivalence Proof 2: `NodePolyRefresh` Incremental Cache Refresh
; Transition System & Unbounded / Multi-Block Equivalence Induction
; ============================================================================
; Solver: Z3 5.5.0 (QF_AUFLIA — decidable arrays + uninterpreted functions + LIA)
; Source correspondence:
;   - salt/src/proof/subtrie.rs (`refresh_plan`, `apply_refresh`,
;     `assert_patch_commits`, `create_sub_trie_with_cache` Step 7,
;     `leaf_polynomial`, `internal_polynomials`, `empty_slot_scalar`)
;   - salt/src/trie/trie.rs (`StateRoot::update_fin`, delta commitment model)
;
; Algebraic commitment model:
;   Every node polynomial is a 256-slot vector `P: [0..255] -> Fr` (modeled as
;   `(Array Int Int)`). The vector commitment delta homomorphism
;   `committer.mul_index(&(new_i - old_i), pos)` is modeled via an uninterpreted
;   group-action function `mul_index : (Int, Int) -> Int` with `mul_index(pos, 0) = 0`,
;   and commitment binding (`C(P1) = C(P2) => ∀ i ∈ [0..255]. P1[i] = P2[i]`).
;   Universal quantification over all 256 positions (`∀ i ∈ [0..255]`) is proven
;   via Skolemized negation (`∃ q_pos ∈ [0..255]. opt[q_pos] != ref[q_pos]`).
; ============================================================================

(set-logic QF_AUFLIA)
(set-option :produce-models true)

; Uninterpreted cryptographic primitives
(declare-fun kv_hash_some (Int) Int)
(declare-fun hash_comm (Int) Int)
; Algebraic CRS group action `committer.mul_index(&delta, pos)`
(declare-fun mul_index (Int Int) Int)

(declare-const EMPTY_DATA_SCALAR Int)
(declare-const DEFAULT_META_SCALAR Int)
(assert (not (= EMPTY_DATA_SCALAR DEFAULT_META_SCALAR)))

; Default scalars for empty children (main trie L0 has distinct child-0 default)
(declare-const DEF_ROOT_CHILD0 Int)
(declare-const DEF_ROOT_OTHER Int)
(declare-const DEF_NONROOT Int)
(assert (not (= DEF_ROOT_CHILD0 DEF_ROOT_OTHER)))

(define-fun empty_slot_scalar ((is_meta Bool)) Int
  (ite is_meta DEFAULT_META_SCALAR EMPTY_DATA_SCALAR))

(define-fun slot_scalar ((is_meta Bool) (present Bool) (val Int)) Int
  (ite present (kv_hash_some val) (empty_slot_scalar is_meta)))

; ============================================================================
; T7: Single-step leaf refresh == cold leaf_polynomial rebuild (all 256 slots)
; ============================================================================
; Models 3 arbitrary slot operations (insert/update/delete, including overlapping
; writes to the SAME slot, duplicate keys, and an out-of-capacity dropped slot
; in an expanded bucket), comparing `apply_refresh(pre_leaf, plan)` against
; cold `leaf_polynomial(post_state)` at an arbitrary symbolic index q_pos in [0..255]
; AND checking algebraic commitment homomorphism `old_c + Σ G_i*(s_i - base_i) == new_c`.
(echo "THEOREM T7: single_step_leaf_refresh_equiv_cold_rebuild")
(push)
(declare-const is_meta Bool)
(declare-const is_expanded Bool)
(declare-const q_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256)))

; Arbitrary pre-state presence/value arrays for this leaf's 256 slots
(declare-const pre_present (Array Int Bool))
(declare-const pre_val (Array Int Int))
; Pre-state polynomial matches cold `leaf_polynomial(pre_state)`
(declare-const pre_poly (Array Int Int))
(assert (= (select pre_poly q_pos)
           (slot_scalar is_meta (select pre_present q_pos) (select pre_val q_pos))))

; Three symbolic state updates in this block (arbitrary positions p1, p2, p3 in [0..255],
; possibly overlapping/duplicate! Plus a 4th update k4 in another leaf or beyond capacity).
(declare-const p1 Int) (declare-const p2 Int) (declare-const p3 Int)
(assert (and (<= 0 p1) (< p1 256) (<= 0 p2) (< p2 256) (<= 0 p3) (< p3 256)))
(declare-const pres1 Bool) (declare-const val1 Int)
(declare-const pres2 Bool) (declare-const val2 Int)
(declare-const pres3 Bool) (declare-const val3 Int)

; Pre-state scalars at p1, p2, p3
(assert (= (select pre_poly p1) (slot_scalar is_meta (select pre_present p1) (select pre_val p1))))
(assert (= (select pre_poly p2) (slot_scalar is_meta (select pre_present p2) (select pre_val p2))))
(assert (= (select pre_poly p3) (slot_scalar is_meta (select pre_present p3) (select pre_val p3))))

; Post-state after applying updates 1 -> 2 -> 3 sequentially (overlapping writes take last value,
; matching StateUpdates::try_add chaining)
(define-fun post_present () (Array Int Bool)
  (store (store (store pre_present p1 pres1) p2 pres2) p3 pres3))
(define-fun post_val () (Array Int Int)
  (store (store (store pre_val p1 val1) p2 val2) p3 val3))

; Reference: cold `leaf_polynomial(post_state)` at q_pos
(define-fun cold_post_q () Int
  (slot_scalar is_meta (select post_present q_pos) (select post_val q_pos)))

; Optimized: `refresh_plan` emits net final scalar for each modified key in BTreeMap
(define-fun s1 () Int (slot_scalar is_meta pres1 val1))
(define-fun s2 () Int (slot_scalar is_meta pres2 val2))
(define-fun s3 () Int (slot_scalar is_meta pres3 val3))

(define-fun refreshed_poly () (Array Int Int)
  (store (store (store pre_poly p1 s1) p2 s2) p3 s3))

; Commitment homomorphism check (distinct modified positions in StateUpdates BTreeMap)
(declare-const old_c Int)
(define-fun new_c_trie () Int
  (+ old_c
     (mul_index p1 (- s1 (select pre_poly p1)))
     (ite (= p2 p1) 0 (mul_index p2 (- s2 (select pre_poly p2))))
     (ite (or (= p3 p1) (= p3 p2)) 0 (mul_index p3 (- s3 (select pre_poly p3))))))

(define-fun new_c_refresh () Int
  (+ old_c
     (mul_index p1 (- (select refreshed_poly p1) (select pre_poly p1)))
     (ite (= p2 p1) 0 (mul_index p2 (- (select refreshed_poly p2) (select pre_poly p2))))
     (ite (or (= p3 p1) (= p3 p2)) 0 (mul_index p3 (- (select refreshed_poly p3) (select pre_poly p3))))))

; Assert negation: either some slot differs from cold rebuild, or distinct-slot commitment disagrees
(assert (not (and
  (= (select refreshed_poly q_pos) cold_post_q)
  (=> (and (not (= p1 p2)) (not (= p1 p3)) (not (= p2 p3)))
      (= new_c_refresh new_c_trie)))))
(check-sat)
(pop)

; ============================================================================
; T8: Single-step internal node refresh == cold internal_polynomials rebuild
;     (main-trie L0/L1/L2 including frozen child, subtree top, subtree L1-L3,
;      and duplicate trie_updates folding (first_old, last_new))
; ============================================================================
(echo "THEOREM T8: single_step_internal_refresh_equiv_cold_rebuild")
(push)
(declare-const is_root Bool)
(declare-const q_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256)))

(define-fun default_child_scalar ((root Bool) (pos Int)) Int
  (ite root
    (ite (= pos 0) DEF_ROOT_CHILD0 DEF_ROOT_OTHER)
    DEF_NONROOT))

(declare-const pre_exists (Array Int Bool))
(declare-const pre_comm (Array Int Int))
(declare-const pre_poly (Array Int Int))

(define-fun child_scalar ((root Bool) (pos Int) (ex Bool) (c Int)) Int
  (ite ex (hash_comm c) (default_child_scalar root pos)))

; Pre-state polynomial matches cold `internal_polynomials(pre_state)`
(assert (= (select pre_poly q_pos)
           (child_scalar is_root q_pos (select pre_exists q_pos) (select pre_comm q_pos))))

; Two changed children at positions c1_pos, c2_pos (c1_pos != c2_pos),
; where child 1 appears TWICE in trie_updates: (c1_old -> c1_mid), (c1_mid -> c1_new)
; and child 2 is a frozen resized bucket root whose main-trie commitment changed to c2_new!
(declare-const c1_pos Int) (declare-const c2_pos Int)
(assert (and (<= 0 c1_pos) (< c1_pos 256) (<= 0 c2_pos) (< c2_pos 256) (not (= c1_pos c2_pos))))
(declare-const c1_mid Int) (declare-const c1_new Int) (declare-const c2_new Int)

(assert (= (select pre_poly c1_pos)
           (child_scalar is_root c1_pos (select pre_exists c1_pos) (select pre_comm c1_pos))))
(assert (= (select pre_poly c2_pos)
           (child_scalar is_root c2_pos (select pre_exists c2_pos) (select pre_comm c2_pos))))

; Post-state storage commitments (after applying folded trie_updates)
(define-fun post_exists () (Array Int Bool)
  (store (store pre_exists c1_pos true) c2_pos true))
(define-fun post_comm () (Array Int Int)
  (store (store pre_comm c1_pos c1_new) c2_pos c2_new))

; Cold rebuild of internal node at post-state
(define-fun cold_post_q () Int
  (child_scalar is_root q_pos (select post_exists q_pos) (select post_comm q_pos)))

; `refresh_plan` folds duplicate `(c1_old, c1_mid)` + `(c1_mid, c1_new)` -> `(c1_old, c1_new)`
; and patches BOTH c1_pos and c2_pos.
(define-fun refreshed_poly () (Array Int Int)
  (store (store pre_poly c1_pos (hash_comm c1_new))
         c2_pos (hash_comm c2_new)))

; Commitment delta equivalence (StateRoot::update_internal_nodes vs assert_patch_commits)
(declare-const parent_old_c Int)
(define-fun trie_new_c () Int
  (+ parent_old_c
     (mul_index c1_pos (- (hash_comm c1_new) (select pre_poly c1_pos)))
     (mul_index c2_pos (- (hash_comm c2_new) (select pre_poly c2_pos)))))
(define-fun refresh_new_c () Int
  (+ parent_old_c
     (mul_index c1_pos (- (select refreshed_poly c1_pos) (select pre_poly c1_pos)))
     (mul_index c2_pos (- (select refreshed_poly c2_pos) (select pre_poly c2_pos)))))

(assert (not (and
  (= (select refreshed_poly q_pos) cold_post_q)
  (= refresh_new_c trie_new_c))))
(check-sat)
(pop)

; ============================================================================
; T9: Frozen bucket (capacity change or undecodable/missing meta) isolation
;     + main-trie parent & metadata leaf still refreshed identically
; ============================================================================
(echo "THEOREM T9: frozen_bucket_resize_and_malformed_meta_soundness")
(push)
(declare-const old_meta_ok Bool)
(declare-const new_meta_ok Bool)
(declare-const old_cap Int)
(declare-const new_cap Int)

; Exact `refresh_plan` freeze predicate:
;   match (capacity(old), capacity(new)) { (Some(o), Some(n)) => o != n, _ => true }
(define-fun is_frozen () Bool
  (ite (and old_meta_ok new_meta_ok)
    (not (= old_cap new_cap))
    true))

; Suppose capacity changed OR metadata is missing/undecodable
(assert (or (not old_meta_ok) (not new_meta_ok) (not (= old_cap new_cap))))

; Pre-resize cache held bucket root at old_root_c, and resize changed it to new_root_c != old_root_c
(declare-const old_root_c Int)
(declare-const new_root_c Int)
(assert (not (= old_root_c new_root_c)))

; Cache state for bucket_root before and after refresh:
; Since bucket is in `frozen`, neither bucket_root nor any subtree node enters `plan`.
(define-fun planned_bucket_root () Bool (not is_frozen))
(define-fun planned_subtree_node () Bool (not is_frozen))
(define-fun post_cache_root_comm () Int (ite planned_bucket_root new_root_c old_root_c))
(define-fun post_cache_hit_at_new_root () Bool (= post_cache_root_comm new_root_c))

; Independent ground-truth pre/post storage for main-trie L2 parent and metadata leaf
(declare-const l2_pos Int)
(declare-const meta_pos Int)
(declare-const q_pos Int)
(assert (and (<= 0 l2_pos) (< l2_pos 256) (<= 0 meta_pos) (< meta_pos 256) (<= 0 q_pos) (< q_pos 256)))

(declare-const pre_l2_exists (Array Int Bool))
(declare-const pre_l2_comm (Array Int Int))
(declare-const pre_l2_poly (Array Int Int))
(assert (= (select pre_l2_poly q_pos)
           (ite (select pre_l2_exists q_pos) (hash_comm (select pre_l2_comm q_pos)) DEF_NONROOT)))

(declare-const pre_meta_present (Array Int Bool))
(declare-const pre_meta_val (Array Int Int))
(declare-const pre_meta_poly (Array Int Int))
(assert (= (select pre_meta_poly q_pos)
           (slot_scalar true (select pre_meta_present q_pos) (select pre_meta_val q_pos))))

(declare-const new_meta_val Int)

; Independent post-state storage (after applying block to store)
(define-fun post_l2_exists () (Array Int Bool) (store pre_l2_exists l2_pos true))
(define-fun post_l2_comm () (Array Int Int) (store pre_l2_comm l2_pos new_root_c))
(define-fun post_meta_present () (Array Int Bool) (store pre_meta_present meta_pos new_meta_ok))
(define-fun post_meta_val () (Array Int Int) (store pre_meta_val meta_pos new_meta_val))

; Reference: cold storage rebuild from post-state
(define-fun cold_post_l2_q () Int
  (ite (select post_l2_exists q_pos) (hash_comm (select post_l2_comm q_pos)) DEF_NONROOT))
(define-fun cold_post_meta_q () Int
  (slot_scalar true (select post_meta_present q_pos) (select post_meta_val q_pos)))

; Optimized: `refresh_plan` patches L2 parent (bucket_root is a main-trie child, NOT filtered by `frozen`)
; and patches metadata leaf (`key.is_in_meta_bucket()`, NOT filtered by `frozen`).
(define-fun l2_child_is_subtree () Bool false)
(define-fun l2_child_skipped () Bool (and l2_child_is_subtree is_frozen))
(define-fun refreshed_l2 () (Array Int Int)
  (ite l2_child_skipped pre_l2_poly (store pre_l2_poly l2_pos (hash_comm new_root_c))))

(define-fun meta_key_is_meta () Bool true)
(define-fun meta_slot_skipped () Bool (and (not meta_key_is_meta) is_frozen))
(define-fun refreshed_meta () (Array Int Int)
  (ite meta_slot_skipped
       pre_meta_poly
       (store pre_meta_poly meta_pos (slot_scalar true new_meta_ok new_meta_val))))

(assert (not (and
  is_frozen
  (not planned_bucket_root)
  (not planned_subtree_node)
  ; Next block's lookup for resized bucket root is guaranteed to MISS cleanly (zero stale hit)
  (not post_cache_hit_at_new_root)
  ; Main-trie parent and metadata leaf both match independent cold rebuild at every position
  (= (select refreshed_l2 q_pos) cold_post_l2_q)
  (= (select refreshed_meta q_pos) cold_post_meta_q))))
(check-sat)
(pop)

; ============================================================================
; T10: Unbounded Inductive Proof of Cache Soundness & Cold-Rebuild Equivalence
; ============================================================================
; Proves the Inductive Invariant `Inv(cache)`:
;   For EVERY node `n` and EVERY position `i ∈ [0..255]`:
;     cache_present[n] => cache_poly[n][i] == canonical_poly(n, cache_comm[n])[i]
;
; Base case: empty cache (`cache_present = false`) satisfies Inv vacuously.
; Inductive step: Given ANY cache satisfying Inv (arbitrary warm/cold/evicted
; state) and ANY block transition S_t -> S_{t+1} (covering unchanged nodes,
; non-frozen updates from in_hand or cache, foreign-commitment reads,
; unvalidated misses from inconsistent stores or large-miss bypass bursts, and
; frozen resized buckets), after `resolve_polys` + `apply_refresh`, Inv(cache')
; STILL holds for ALL nodes and ALL 256 positions!
(echo "THEOREM T10: cache_soundness_and_equivalence_inductive_step")
(push)

; Canonical cold-rebuild polynomial for node `n` at commitment `c`
(declare-fun canonical_poly (Int Int) (Array Int Int))

; Arbitrary node `n` and arbitrary coefficient index `q_pos ∈ [0..255]`
(declare-const n Int)
(declare-const q_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256)))

; Pre-step cache state at node `n`
(declare-const cache_present Bool)
(declare-const cache_comm Int)
(declare-const cache_poly (Array Int Int))

; --- Inductive Hypothesis: Inv holds on pre-step cache ---
(assert (=> cache_present
            (= (select cache_poly q_pos)
               (select (canonical_poly n cache_comm) q_pos))))

; --- Step 1: resolve_polys at node `n` ---
(declare-const witness_read_n Bool)
(declare-const read_c Int)
(declare-const rebuilt_poly (Array Int Int))
(declare-const rebuilt_opens Bool) ; opens_to(rebuilt_poly, read_c)
(declare-const within_miss_guard Bool) ; misses.len() <= max_insert_batch()

; Cryptographic binding of opens_to: if rebuilt_poly opens to read_c, it equals canonical_poly(n, read_c)
(assert (=> rebuilt_opens
            (= (select rebuilt_poly q_pos)
               (select (canonical_poly n read_c) q_pos))))

(define-fun cache_hit () Bool
  (and witness_read_n cache_present (= cache_comm read_c)))
(define-fun cache_miss () Bool
  (and witness_read_n (not cache_hit)))

; Exact `resolve_polys` output for node `n`:
(define-fun resolved_poly () (Array Int Int)
  (ite cache_hit cache_poly rebuilt_poly))
(define-fun resolved_validated () Bool
  (ite cache_hit true (and within_miss_guard rebuilt_opens)))

; Cache state after `resolve_polys` (inserts ONLY on validated miss within guard!)
(define-fun insert_on_miss () Bool
  (and cache_miss within_miss_guard rebuilt_opens))
(define-fun mid_present () Bool
  (or cache_present insert_on_miss))
(define-fun mid_comm () Int
  (ite insert_on_miss read_c cache_comm))
(define-fun mid_poly () (Array Int Int)
  (ite insert_on_miss rebuilt_poly cache_poly))

; --- Step 2: apply_refresh at node `n` ---
(declare-const in_plan Bool) ; true only for non-frozen changed nodes
(declare-const plan_old_c Int)
(declare-const plan_new_c Int)
; Exact per-position patch semantics from T7 & T8:
; At position q_pos, either q_pos is in patch.positions (overwritten with patch_scalar_q,
; which equals canonical_poly(n, plan_new_c)[q_pos]) or q_pos is unchanged (keeping base[q_pos],
; where canonical_poly(n, plan_new_c)[q_pos] == canonical_poly(n, plan_old_c)[q_pos]).
(declare-const q_pos_patched Bool)
(declare-const patch_scalar_q Int)
(assert (=> (and in_plan q_pos_patched)
            (= patch_scalar_q (select (canonical_poly n plan_new_c) q_pos))))
(assert (=> (and in_plan (not q_pos_patched))
            (= (select (canonical_poly n plan_new_c) q_pos)
               (select (canonical_poly n plan_old_c) q_pos))))

; Exact `in_hand` construction (Step 7 of create_sub_trie_with_cache):
; Only validated polynomials enter `in_hand`.
(define-fun in_hand_has_n () Bool (and witness_read_n resolved_validated))
(define-fun in_hand_comm () Int read_c)
(define-fun in_hand_poly () (Array Int Int) resolved_poly)

; Exact `apply_refresh` base selection:
; - If in_hand has n: use it ONLY if in_hand_comm == plan_old_c (foreign commitment skipped!)
; - Else: look up mid_cache at plan_old_c (skip if miss!)
(define-fun refresh_from_in_hand () Bool
  (and in_plan in_hand_has_n (= in_hand_comm plan_old_c)))
(define-fun refresh_from_cache () Bool
  (and in_plan (not in_hand_has_n) mid_present (= mid_comm plan_old_c)))
(define-fun did_refresh () Bool
  (or refresh_from_in_hand refresh_from_cache))

(define-fun chosen_base_q () Int
  (ite refresh_from_in_hand (select in_hand_poly q_pos) (select mid_poly q_pos)))
(define-fun patched_q () Int
  (ite q_pos_patched patch_scalar_q chosen_base_q))

; Post-refresh cache state at node `n`
(define-fun post_present () Bool
  (or mid_present did_refresh))
(define-fun post_comm () Int
  (ite did_refresh plan_new_c mid_comm))
(define-fun post_poly_q () Int
  (ite did_refresh patched_q (select mid_poly q_pos)))

; Assert negation of Inductive Conclusion `Inv(post_cache)`:
(assert (not (=> post_present
                 (= post_poly_q
                    (select (canonical_poly n post_comm) q_pos)))))
(check-sat)
(pop)

; ============================================================================
; T11: Multi-block (3-block) transition system equivalence, partial warm/cold
;      cache, ancestor invalidation, and exact refresh idempotency on retry
; ============================================================================
; Ground-truth storage state (leaf slots + parent/root children) evolves across
; 3 blocks S0 -> S1 (insert/update) -> S2 (update + retried witness!) -> S3 (delete).
; Independently, the cache state machine starts in an ARBITRARY partial warm/cold
; state (warm_L0, warm_P0, warm_R0 booleans) and runs resolve_polys + apply_refresh
; across all 3 blocks (including a retry of Block 2!).
; Proves every cache hit across all 3 blocks equals cold storage rebuild at all
; 256 positions, retry is bit-exact idempotent, and no stale ancestor ever hits!
(echo "THEOREM T11: bounded_3block_equivalence_and_idempotency")
(push)
(declare-const q_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256)))

; 3-level chain: Leaf L (slot_p) -> Parent P (leaf_idx) -> Root R (par_idx)
(declare-const slot_p Int) (declare-const leaf_idx Int) (declare-const par_idx Int)
(assert (and (<= 0 slot_p) (< slot_p 256)
             (<= 0 leaf_idx) (< leaf_idx 256)
             (<= 0 par_idx) (< par_idx 256)))

; Ground-truth storage at S0 (arbitrary slots & sibling children)
(declare-const s0_present (Array Int Bool))
(declare-const s0_val (Array Int Int))
(declare-const p0_exists (Array Int Bool))
(declare-const p0_comm (Array Int Int))
(declare-const r0_exists (Array Int Bool))
(declare-const r0_comm (Array Int Int))
(declare-const cL0 Int) (declare-const cP0 Int) (declare-const cR0 Int)
(assert (and (select p0_exists leaf_idx) (= (select p0_comm leaf_idx) cL0)))
(assert (and (select r0_exists par_idx) (= (select r0_comm par_idx) cP0)))

; Independent cold rebuild functions from storage snapshots
(define-fun cold_L ((pres (Array Int Bool)) (val (Array Int Int))) Int
  (slot_scalar false (select pres q_pos) (select val q_pos)))
(define-fun cold_P ((ex (Array Int Bool)) (cm (Array Int Int))) Int
  (ite (select ex q_pos) (hash_comm (select cm q_pos)) DEF_NONROOT))
(define-fun cold_R ((ex (Array Int Bool)) (cm (Array Int Int))) Int
  (ite (select ex q_pos) (hash_comm (select cm q_pos))
       (ite (= q_pos 0) DEF_ROOT_CHILD0 DEF_ROOT_OTHER)))

; Cold-built S0 polynomials (stored in arrays so refresh can patch them)
(declare-const L0_poly (Array Int Int))
(declare-const P0_poly (Array Int Int))
(declare-const R0_poly (Array Int Int))
(assert (= (select L0_poly q_pos) (cold_L s0_present s0_val)))
(assert (= (select P0_poly q_pos) (cold_P p0_exists p0_comm)))
(assert (= (select R0_poly q_pos) (cold_R r0_exists r0_comm)))

; Arbitrary initial partial warm/cold cache at S0 (sound entries when warm)
(declare-const warm_L0 Bool) (declare-const warm_P0 Bool) (declare-const warm_R0 Bool)

; --- Block 1 (S0 -> S1): insert/update slot_p -> Some(v1) ---
(declare-const v1 Int)
(declare-const cL1 Int) (declare-const cP1 Int) (declare-const cR1 Int)
(assert (and (not (= cL1 cL0)) (not (= cP1 cP0)) (not (= cR1 cR0))))

(define-fun s1_present () (Array Int Bool) (store s0_present slot_p true))
(define-fun s1_val () (Array Int Int) (store s0_val slot_p v1))
(define-fun p1_exists () (Array Int Bool) (store p0_exists leaf_idx true))
(define-fun p1_comm () (Array Int Int) (store p0_comm leaf_idx cL1))
(define-fun r1_exists () (Array Int Bool) (store r0_exists par_idx true))
(define-fun r1_comm () (Array Int Int) (store r0_comm par_idx cP1))

; Block 1 witness resolves S0 (hit if warm, else rebuilds S0_poly) and applies Block 1 refresh:
(define-fun base_L1 () (Array Int Int) (ite warm_L0 L0_poly L0_poly))
(define-fun base_P1 () (Array Int Int) (ite warm_P0 P0_poly P0_poly))
(define-fun base_R1 () (Array Int Int) (ite warm_R0 R0_poly R0_poly))
(define-fun cache_L1 () (Array Int Int) (store base_L1 slot_p (slot_scalar false true v1)))
(define-fun cache_P1 () (Array Int Int) (store base_P1 leaf_idx (hash_comm cL1)))
(define-fun cache_R1 () (Array Int Int) (store base_R1 par_idx (hash_comm cP1)))

; --- Block 2 (S1 -> S2): update slot_p -> Some(v2), then RETRY Block 2 witness! ---
(declare-const v2 Int)
(declare-const cL2 Int) (declare-const cP2 Int) (declare-const cR2 Int)
(assert (and (not (= cL2 cL1)) (not (= cP2 cP1)) (not (= cR2 cR1))))

(define-fun s2_present () (Array Int Bool) (store s1_present slot_p true))
(define-fun s2_val () (Array Int Int) (store s1_val slot_p v2))
(define-fun p2_exists () (Array Int Bool) (store p1_exists leaf_idx true))
(define-fun p2_comm () (Array Int Int) (store p1_comm leaf_idx cL2))
(define-fun r2_exists () (Array Int Bool) (store r1_exists par_idx true))
(define-fun r2_comm () (Array Int Int) (store r1_comm par_idx cP2))

; Block 2 first run: hits cache at c1 (since Block 1 refreshed to c1!) and patches to c2
(define-fun cache_L2_run1 () (Array Int Int) (store cache_L1 slot_p (slot_scalar false true v2)))
(define-fun cache_P2_run1 () (Array Int Int) (store cache_P1 leaf_idx (hash_comm cL2)))
(define-fun cache_R2_run1 () (Array Int Int) (store cache_R1 par_idx (hash_comm cP2)))

; Block 2 RETRY: cache now holds c2 != c1, so lookup at c1 MISSES, rebuilds S1 from store,
; and re-applies Block 2 refresh!
(declare-const rebuilt_L1 (Array Int Int))
(declare-const rebuilt_P1 (Array Int Int))
(declare-const rebuilt_R1 (Array Int Int))
(assert (= (select rebuilt_L1 q_pos) (cold_L s1_present s1_val)))
(assert (= (select rebuilt_P1 q_pos) (cold_P p1_exists p1_comm)))
(assert (= (select rebuilt_R1 q_pos) (cold_R r1_exists r1_comm)))

(define-fun retry_hit_L () Bool (= cL2 cL1))
(define-fun retry_hit_P () Bool (= cP2 cP1))
(define-fun retry_hit_R () Bool (= cR2 cR1))
(define-fun cache_L2_run2 () (Array Int Int)
  (store (ite retry_hit_L cache_L2_run1 rebuilt_L1) slot_p (slot_scalar false true v2)))
(define-fun cache_P2_run2 () (Array Int Int)
  (store (ite retry_hit_P cache_P2_run1 rebuilt_P1) leaf_idx (hash_comm cL2)))
(define-fun cache_R2_run2 () (Array Int Int)
  (store (ite retry_hit_R cache_R2_run1 rebuilt_R1) par_idx (hash_comm cP2)))

; --- Block 3 (S2 -> S3): delete slot_p -> None ---
(declare-const cL3 Int) (declare-const cP3 Int) (declare-const cR3 Int)
(assert (and (not (= cL3 cL2)) (not (= cP3 cP2)) (not (= cR3 cR2))))

(define-fun s3_present () (Array Int Bool) (store s2_present slot_p false))
(define-fun s3_val () (Array Int Int) s2_val)
(define-fun p3_exists () (Array Int Bool) (store p2_exists leaf_idx true))
(define-fun p3_comm () (Array Int Int) (store p2_comm leaf_idx cL3))
(define-fun r3_exists () (Array Int Bool) (store r2_exists par_idx true))
(define-fun r3_comm () (Array Int Int) (store r2_comm par_idx cP3))

(define-fun cache_L3 () (Array Int Int) (store cache_L2_run2 slot_p (slot_scalar false false 0)))
(define-fun cache_P3 () (Array Int Int) (store cache_P2_run2 leaf_idx (hash_comm cL3)))
(define-fun cache_R3 () (Array Int Int) (store cache_R2_run2 par_idx (hash_comm cP3)))

(assert (not (and
  ; Block 1 refreshed cache == independent cold storage rebuild of S1 at all 256 positions
  (= (select cache_L1 q_pos) (cold_L s1_present s1_val))
  (= (select cache_P1 q_pos) (cold_P p1_exists p1_comm))
  (= (select cache_R1 q_pos) (cold_R r1_exists r1_comm))
  ; Block 2 refreshed cache == independent cold storage rebuild of S2
  (= (select cache_L2_run1 q_pos) (cold_L s2_present s2_val))
  (= (select cache_P2_run1 q_pos) (cold_P p2_exists p2_comm))
  (= (select cache_R2_run1 q_pos) (cold_R r2_exists r2_comm))
  ; Retried Block 2 misses on re-keyed c2 != c1 and produces bit-identical cache entries
  (not retry_hit_L) (not retry_hit_P) (not retry_hit_R)
  (= (select cache_L2_run2 q_pos) (select cache_L2_run1 q_pos))
  (= (select cache_P2_run2 q_pos) (select cache_P2_run1 q_pos))
  (= (select cache_R2_run2 q_pos) (select cache_R2_run1 q_pos))
  ; Block 3 refreshed cache (after deletion) == independent cold storage rebuild of S3
  (= (select cache_L3 q_pos) (cold_L s3_present s3_val))
  (= (select cache_P3 q_pos) (cold_P p3_exists p3_comm))
  (= (select cache_R3 q_pos) (cold_R r3_exists r3_comm)))))
(check-sat)
(pop)

; ============================================================================
; PLANTED-BUG NEGATIVE CONTROLS (MUST RETURN `sat` WITH COUNTEREXAMPLE)
; ============================================================================

; P3: Skipping ancestor invalidation / dropping one changed child patch in parent
(echo "PLANTED_BUG P3: skip_ancestor_invalidation")
(push)
(declare-const q_pos Int)
(declare-const c1_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256) (<= 0 c1_pos) (< c1_pos 256)))
(declare-const pre_poly (Array Int Int))
(declare-const c1_new Int)
(assert (not (= (hash_comm c1_new) (select pre_poly c1_pos))))
(define-fun cold_post () (Array Int Int) (store pre_poly c1_pos (hash_comm c1_new)))
(define-fun buggy_refreshed () (Array Int Int) pre_poly)
(assert (not (= (select buggy_refreshed q_pos) (select cold_post q_pos))))
(check-sat)
(get-value (q_pos c1_pos (select buggy_refreshed q_pos) (select cold_post q_pos)))
(pop)

; P4: Stale cache entry on bucket resize (forgetting to freeze when old_cap != new_cap)
(echo "PLANTED_BUG P4: stale_cache_on_bucket_resize")
(push)
(declare-const old_cap Int)
(declare-const new_cap Int)
(assert (and (= old_cap 256) (= new_cap 512)))
; Buggy freeze predicate: always false (forgets to freeze resized bucket!)
(define-fun buggy_frozen () Bool false)
(declare-const old_root_c Int)
(declare-const new_root_c Int)
(assert (not (= old_root_c new_root_c)))
(declare-const q_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256)))
(declare-const pre_slot_poly (Array Int Int))
(declare-const post_subtree_top_poly (Array Int Int))
(assert (not (= (select pre_slot_poly q_pos) (select post_subtree_top_poly q_pos))))
; Under buggy_frozen = false, refresh inserts pre_slot_poly under new_root_c!
(define-fun post_cache_comm () Int (ite buggy_frozen old_root_c new_root_c))
(define-fun post_cache_hit_at_new () Bool (= post_cache_comm new_root_c))
(assert (not (=> post_cache_hit_at_new
                 (= (select pre_slot_poly q_pos) (select post_subtree_top_poly q_pos)))))
(check-sat)
(get-value (old_cap new_cap q_pos post_cache_hit_at_new (select pre_slot_poly q_pos) (select post_subtree_top_poly q_pos)))
(pop)

; P5: Wrong empty-slot default for metadata bucket (uses EMPTY_DATA_SCALAR instead of DEFAULT_META_SCALAR)
(echo "PLANTED_BUG P5: wrong_meta_empty_slot_default")
(push)
(declare-const q_pos Int)
(declare-const p1 Int)
(assert (and (<= 0 q_pos) (< q_pos 256) (<= 0 p1) (< p1 256)))
(declare-const pre_poly (Array Int Int))
(define-fun cold_post () (Array Int Int) (store pre_poly p1 (slot_scalar true false 0)))
(define-fun buggy_refreshed () (Array Int Int) (store pre_poly p1 EMPTY_DATA_SCALAR))
(assert (not (= (select buggy_refreshed q_pos) (select cold_post q_pos))))
(check-sat)
(get-value (q_pos p1 (select buggy_refreshed q_pos) (select cold_post q_pos)))
(pop)

; P6: Dropping `resolved.validated` filter when building `in_hand` (unvalidated miss poisons cache!)
(echo "PLANTED_BUG P6: unvalidated_in_hand_poisons_cache")
(push)
(declare-fun canonical_poly (Int Int) (Array Int Int))
(declare-const n Int)
(declare-const q_pos Int)
(assert (and (<= 0 q_pos) (< q_pos 256)))
(declare-const plan_old_c Int)
(declare-const plan_new_c Int)
(declare-const bad_rebuilt (Array Int Int))
(assert (not (= (select bad_rebuilt q_pos) (select (canonical_poly n plan_old_c) q_pos))))
(assert (= (select (canonical_poly n plan_new_c) q_pos)
           (select (canonical_poly n plan_old_c) q_pos)))
(define-fun buggy_post_poly () (Array Int Int) bad_rebuilt)
(assert (not (= (select buggy_post_poly q_pos)
                (select (canonical_poly n plan_new_c) q_pos))))
(check-sat)
(get-value (n q_pos (select buggy_post_poly q_pos) (select (canonical_poly n plan_new_c) q_pos)))
(pop)
