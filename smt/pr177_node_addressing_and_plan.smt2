; ============================================================================
; PR #177 SMT Equivalence Proof 1: 64-bit Node Addressing, Subtree Bucket
; Extraction, Parent Routing, and Zero-Aliasing in `refresh_plan`
; ============================================================================
; Solver: Z3 5.5.0 (QF_BV — exact 64-bit / 32-bit / 8-bit bitvector semantics)
; Source correspondence:
;   - salt/src/constant.rs, salt/src/node_addressing.rs
;   - salt/src/trie/node_utils.rs
;   - salt/src/proof/shape.rs
;   - salt/src/proof/subtrie.rs (`subtree_bucket_id`, `refresh_plan`, `in_hand`)
;
; Every theorem asserts the NEGATION of the target property and expects `unsat`.
; Every planted-bug control injects a concrete defect and expects `sat` with a
; counterexample model.
; ============================================================================

(set-logic QF_BV)
(set-option :produce-models true)

; --- Exact SALT constants (64-bit) ---
(define-fun START_0 () (_ BitVec 64) #x0000000000000000) ; 0
(define-fun START_1 () (_ BitVec 64) #x0000000000000001) ; 1
(define-fun START_2 () (_ BitVec 64) #x0000000000000101) ; 257
(define-fun START_3 () (_ BitVec 64) #x0000000000010101) ; 65,793
(define-fun START_4 () (_ BitVec 64) #x0000000001010101) ; 16,843,009
(define-fun LEFTMOST_5 () (_ BitVec 64) #x0000000101010101) ; 4,311,810,305

(define-fun SLOT_MASK () (_ BitVec 64) #x000000ffffffffff) ; (1 << 40) - 1
(define-fun NUM_META_BUCKETS () (_ BitVec 64) #x0000000000010000) ; 65,536
(define-fun NUM_BUCKETS () (_ BitVec 64) #x0000000001000000) ; 16,777,216 (2^24)
(define-fun ENCODE_MASK () (_ BitVec 64) #x0000000e00000000) ; 0x07 << 33
(define-fun LOWER_33_MASK () (_ BitVec 64) #x00000001ffffffff) ; (1 << 33) - 1

; --- Exact bit-level translations of SALT Rust functions ---

(define-fun get_local_number ((n (_ BitVec 64))) (_ BitVec 64)
  (bvand n SLOT_MASK))

; `subtree_bucket_id(node)`: returns 0 for main-trie nodes, bucket_id (>0) for subtree nodes
(define-fun subtree_bucket_id ((n (_ BitVec 64))) (_ BitVec 64)
  (bvlshr n #x0000000000000028))

(define-fun bfs_level ((local (_ BitVec 64))) (_ BitVec 64)
  (ite (bvuge local START_4) #x0000000000000004
    (ite (bvuge local START_3) #x0000000000000003
      (ite (bvuge local START_2) #x0000000000000002
        (ite (bvuge local START_1) #x0000000000000001
          #x0000000000000000)))))

(define-fun start_at ((lvl (_ BitVec 64))) (_ BitVec 64)
  (ite (= lvl #x0000000000000000) START_0
    (ite (= lvl #x0000000000000001) START_1
      (ite (= lvl #x0000000000000002) START_2
        (ite (= lvl #x0000000000000003) START_3
          START_4)))))

(define-fun bucket_bits ((n (_ BitVec 64))) (_ BitVec 64)
  (bvsub n (get_local_number n)))

(define-fun vc_position_in_parent ((n (_ BitVec 64))) (_ BitVec 64)
  (let ((local (get_local_number n)))
    (let ((lvl (bfs_level local)))
      (bvand (bvsub local (start_at lvl)) #x00000000000000ff))))

(define-fun get_parent_node ((n (_ BitVec 64))) (_ BitVec 64)
  (let ((local (get_local_number n)))
    (let ((lvl (bfs_level local)))
      (let ((rel (bvsub local (start_at lvl))))
        (let ((parent_rel (bvlshr rel #x0000000000000008)))
          (bvadd (bvadd (bucket_bits n) parent_rel)
                 (start_at (bvsub lvl #x0000000000000001))))))))

(define-fun get_child_node ((p (_ BitVec 64)) (idx (_ BitVec 64))) (_ BitVec 64)
  (let ((local (get_local_number p)))
    (let ((lvl (bfs_level local)))
      (let ((parent_rel (bvsub local (start_at lvl))))
        (bvadd
          (bvadd (bvadd (bucket_bits p) (start_at (bvadd lvl #x0000000000000001)))
                 (bvshl parent_rel #x0000000000000008))
          idx)))))

(define-fun bucket_root_node_id ((b (_ BitVec 64))) (_ BitVec 64)
  (bvadd b START_3))

(define-fun key_bucket ((k (_ BitVec 64))) (_ BitVec 64)
  (bvlshr k #x0000000000000028))

(define-fun key_slot ((k (_ BitVec 64))) (_ BitVec 64)
  (bvand k SLOT_MASK))

(define-fun slot_position ((k (_ BitVec 64))) (_ BitVec 64)
  (bvand (key_slot k) #x00000000000000ff))

(define-fun subtree_leaf_for_key ((k (_ BitVec 64))) (_ BitVec 64)
  (bvadd
    (bvadd (bvshl (key_bucket k) #x0000000000000028)
           (bvlshr (key_slot k) #x0000000000000008))
    START_4))

(define-fun subtree_leaf_start_key ((n (_ BitVec 64))) (_ BitVec 64)
  (let ((local (get_local_number n)))
    (bvadd (bucket_bits n)
           (bvshl (bvsub local START_4) #x0000000000000008))))

(define-fun encode_parent ((p (_ BitVec 64)) (lvl (_ BitVec 64))) (_ BitVec 64)
  (bvor p (bvshl lvl #x0000000000000021)))

(define-fun is_encoded_node ((n (_ BitVec 64))) Bool
  (not (= (bvand n ENCODE_MASK) #x0000000000000000)))

(define-fun connect_parent_id ((n (_ BitVec 64))) (_ BitVec 64)
  (ite (is_encoded_node n) (bvand n LOWER_33_MASK) n))

(define-fun logic_parent_id ((n (_ BitVec 64))) (_ BitVec 64)
  (ite (is_encoded_node n)
    (let ((cp (bvand n LOWER_33_MASK))
          (lvls (bvand (bvlshr n #x0000000000000021) #x00000000000000ff)))
      (let ((b (bvsub cp START_3)))
        (bvor (start_at (bvsub #x0000000000000005 lvls))
              (bvshl b #x0000000000000028))))
    n))

; Validity predicates
(define-fun valid_main_node ((n (_ BitVec 64))) Bool
  (bvult n START_4))

(define-fun valid_data_bucket ((b (_ BitVec 64))) Bool
  (and (bvuge b NUM_META_BUCKETS) (bvult b NUM_BUCKETS)))

(define-fun valid_any_bucket ((b (_ BitVec 64))) Bool
  (bvult b NUM_BUCKETS))

(define-fun valid_subtree_node ((n (_ BitVec 64))) Bool
  (and (valid_data_bucket (subtree_bucket_id n))
       (bvult (get_local_number n) LEFTMOST_5)))

; ============================================================================
; T1: subtree_bucket_id exact partition across all 64-bit valid nodes
; ============================================================================
(echo "THEOREM T1: subtree_bucket_id_exact_partition")
(push)
(declare-const m (_ BitVec 64))
(declare-const s (_ BitVec 64))
(declare-const b (_ BitVec 64))
(declare-const loc (_ BitVec 64))

(assert (valid_main_node m))
(assert (valid_data_bucket b))
(assert (bvult loc LEFTMOST_5))
(assert (= s (bvor (bvshl b #x0000000000000028) loc)))

; Assert negation: either main node has non-zero bucket, or subtree node extracts wrong bucket
(assert (not (and (= (subtree_bucket_id m) #x0000000000000000)
                  (= (subtree_bucket_id s) b)
                  (not (= (subtree_bucket_id s) #x0000000000000000))
                  (bvult (subtree_bucket_id s) #x0000000100000000))))
(check-sat-using qfbv)
(pop)

; ============================================================================
; T2: (get_parent_node, vc_position_in_parent) bijection with get_child_node
;     across all main-trie (L1-L3) and subtree (L1-L4) nodes
; ============================================================================
(echo "THEOREM T2: parent_child_vc_position_bijection")
(push)
(declare-const n1 (_ BitVec 64))
(declare-const n2 (_ BitVec 64))

(define-fun valid_child_node ((n (_ BitVec 64))) Bool
  (or (and (valid_main_node n) (not (= n START_0)))
      (and (valid_subtree_node n) (not (= (get_local_number n) START_0)))))

(assert (valid_child_node n1))
(assert (valid_child_node n2))

(assert (not (and
  ; Round-trip get_child_node(get_parent_node(n1), vc_pos(n1)) == n1
  (= (get_child_node (get_parent_node n1) (vc_position_in_parent n1)) n1)
  ; Position strictly in [0, 255]
  (bvult (vc_position_in_parent n1) #x0000000000000100)
  ; Parent preserves bucket partition
  (= (subtree_bucket_id (get_parent_node n1)) (subtree_bucket_id n1))
  ; Strict injectivity (zero sibling aliasing)
  (=> (not (= n1 n2))
      (or (not (= (get_parent_node n1) (get_parent_node n2)))
          (not (= (vc_position_in_parent n1) (vc_position_in_parent n2))))))))
(check-sat-using qfbv)
(pop)

; ============================================================================
; T3: subtree_leaf_for_key & slot_position bijection across full 2^40 slots
; ============================================================================
(echo "THEOREM T3: subtree_leaf_and_slot_position_bijection")
(push)
(declare-const k1 (_ BitVec 64))
(declare-const k2 (_ BitVec 64))

(assert (valid_data_bucket (key_bucket k1)))
(assert (valid_data_bucket (key_bucket k2)))

(assert (let ((leaf1 (subtree_leaf_for_key k1))
              (leaf2 (subtree_leaf_for_key k2)))
  (not (and
    ; Valid L4 subtree node in the exact same bucket
    (valid_subtree_node leaf1)
    (= (bfs_level (get_local_number leaf1)) #x0000000000000004)
    (= (subtree_bucket_id leaf1) (key_bucket k1))
    ; Slot position strictly in [0, 255]
    (bvult (slot_position k1) #x0000000000000100)
    ; Exact inverse via subtree_leaf_start_key
    (= (bvadd (subtree_leaf_start_key leaf1) (slot_position k1)) k1)
    ; Strict injectivity across all 2^24 * 2^40 data keys
    (=> (not (= k1 k2))
        (or (not (= leaf1 leaf2))
            (not (= (slot_position k1) (slot_position k2)))))))))
(check-sat-using qfbv)
(pop)

; ============================================================================
; T4: refresh_plan zero aliasing across all 6 patch classes
; ============================================================================
; Class 0: main-trie child (L1-L3) -> parent in main-trie L0-L2
; Class 1: subtree non-top child (L2-L4, lvl > top+1) -> parent in subtree L1-L3
; Class 2: subtree top-bridge child (lvl == top+1, expanded bucket) -> bucket_root(b)
; Class 3: meta-bucket slot (b < 65536, slot < 256) -> bucket_root(b)
; Class 4: unexpanded data-bucket slot (!expanded(b), slot < 256) -> bucket_root(b)
; Class 5: expanded data-bucket slot (expanded(b), slot < 2^40) -> subtree L4 leaf
(echo "THEOREM T4: refresh_plan_zero_aliasing_across_levels_and_buckets")
(push)
(declare-const c1 (_ BitVec 3)) ; class of update 1 (0..5)
(declare-const c2 (_ BitVec 3)) ; class of update 2 (0..5)
(declare-const x1 (_ BitVec 64)) ; NodeId or SaltKey 1
(declare-const x2 (_ BitVec 64)) ; NodeId or SaltKey 2
(declare-const is_exp_b1 Bool)
(declare-const is_exp_b2 Bool)
(declare-const top1 (_ BitVec 64)) ; subtree top level (0..3) for class 1/2
(declare-const top2 (_ BitVec 64))

(assert (bvule c1 #b101))
(assert (bvule c2 #b101))
(assert (bvule top1 #x0000000000000003))
(assert (bvule top2 #x0000000000000003))

(define-fun subtree_top_id ((b (_ BitVec 64)) (top (_ BitVec 64))) (_ BitVec 64)
  (bvor (bvshl b #x0000000000000028) (start_at top)))

(define-fun valid_update ((cls (_ BitVec 3)) (x (_ BitVec 64)) (exp Bool) (top (_ BitVec 64))) Bool
  (ite (= cls #b000)
    (and (valid_main_node x) (not (= x START_0)))
    (ite (= cls #b001)
      (and (valid_subtree_node x)
           exp
           (bvugt (bfs_level (get_local_number x)) (bvadd top #x0000000000000001)))
      (ite (= cls #b010)
        ; Children of the subtree top are exactly the 256 children of `subtree_top_id(b, top)`.
        (and (valid_subtree_node x)
             exp
             (= (bfs_level (get_local_number x)) (bvadd top #x0000000000000001))
             (= (get_parent_node x) (subtree_top_id (subtree_bucket_id x) top)))
        (ite (= cls #b011)
          (and (bvult (key_bucket x) NUM_META_BUCKETS)
               (bvult (key_slot x) #x0000000000000100))
          (ite (= cls #b100)
            (and (valid_data_bucket (key_bucket x))
                 (not exp)
                 (bvult (key_slot x) #x0000000000000100))
            (and (valid_data_bucket (key_bucket x))
                 exp)))))))

(define-fun update_bucket ((cls (_ BitVec 3)) (x (_ BitVec 64))) (_ BitVec 64)
  (ite (or (= cls #b001) (= cls #b010))
    (subtree_bucket_id x)
    (ite (or (= cls #b011) (= cls #b100) (= cls #b101))
      (key_bucket x)
      #x0000000000000000)))

(define-fun emit_parent ((cls (_ BitVec 3)) (x (_ BitVec 64))) (_ BitVec 64)
  (ite (= cls #b000) (get_parent_node x)
    (ite (= cls #b001) (get_parent_node x)
      (ite (= cls #b010) (bucket_root_node_id (subtree_bucket_id x))
        (ite (= cls #b011) (bucket_root_node_id (key_bucket x))
          (ite (= cls #b100) (bucket_root_node_id (key_bucket x))
            (subtree_leaf_for_key x)))))))

(define-fun emit_pos ((cls (_ BitVec 3)) (x (_ BitVec 64))) (_ BitVec 64)
  (ite (bvule cls #b010)
    (vc_position_in_parent x)
    (slot_position x)))

(assert (valid_update c1 x1 is_exp_b1 top1))
(assert (valid_update c2 x2 is_exp_b2 top2))
; Same bucket must agree on expansion status and subtree top level
(assert (=> (and (not (= c1 #b000)) (not (= c2 #b000))
                 (= (update_bucket c1 x1) (update_bucket c2 x2)))
            (and (= is_exp_b1 is_exp_b2) (= top1 top2))))
; Two distinct updates
(assert (or (not (= c1 c2)) (not (= x1 x2))))
; Assert negation: they alias to the same (physical_parent, position)
(assert (= (emit_parent c1 x1) (emit_parent c2 x2)))
(assert (= (emit_pos c1 x1) (emit_pos c2 x2)))
(check-sat-using qfbv)
(pop)

; ============================================================================
; T5: connect_parent_id strict injectivity (in_hand zero-collision) &
;     logic_parent_id round-trip across all levels 1..=5
; ============================================================================
(echo "THEOREM T5: connect_parent_id_injectivity_and_logic_roundtrip")
(push)
(declare-const t1 (_ BitVec 3)) ; 0=main L0-L2, 1=unexpanded root, 2=encoded root, 3=subtree L1-L4
(declare-const t2 (_ BitVec 3))
(declare-const l1 (_ BitVec 64))
(declare-const l2 (_ BitVec 64))
(declare-const b1 (_ BitVec 64))
(declare-const b2 (_ BitVec 64))
(declare-const lvl1 (_ BitVec 64)) ; bucket depth 1..5
(declare-const lvl2 (_ BitVec 64))

(assert (bvule t1 #b011))
(assert (bvule t2 #b011))
(assert (valid_any_bucket b1))
(assert (valid_any_bucket b2))
(assert (and (bvuge lvl1 #x0000000000000001) (bvule lvl1 #x0000000000000005)))
(assert (and (bvuge lvl2 #x0000000000000001) (bvule lvl2 #x0000000000000005)))

; Construct valid logical parent IDs as `parents_and_points` emits them
(define-fun valid_logical ((t (_ BitVec 3)) (l (_ BitVec 64)) (b (_ BitVec 64)) (lvl (_ BitVec 64))) Bool
  (ite (= t #b000)
    (bvult l START_3) ; main-trie L0-L2
    (ite (= t #b001)
      (and (= lvl #x0000000000000001) (= l (bucket_root_node_id b)))
      (ite (= t #b010)
        (and (valid_data_bucket b)
             (bvuge lvl #x0000000000000002)
             (= l (encode_parent (bucket_root_node_id b) lvl)))
        (and (valid_subtree_node l)
             (not (= (get_local_number l) START_0)))))))

(assert (valid_logical t1 l1 b1 lvl1))
(assert (valid_logical t2 l2 b2 lvl2))
; Same bucket has a single unique level in `buckets_level`
(assert (=> (and (or (= t1 #b001) (= t1 #b010))
                 (or (= t2 #b001) (= t2 #b010))
                 (= b1 b2))
            (= lvl1 lvl2)))

; Check (a) unencoded nodes never trigger `is_encoded_node`,
; (b) encoded root round-trips cleanly via `connect_parent_id` and `logic_parent_id`,
; (c) distinct logical parents never collide under `connect_parent_id`.
(assert (not (and
  (=> (not (= t1 #b010)) (not (is_encoded_node l1)))
  (=> (= t1 #b010)
      (and (is_encoded_node l1)
           (= (connect_parent_id l1) (bucket_root_node_id b1))
           (= (logic_parent_id l1)
              (bvor (start_at (bvsub #x0000000000000005 lvl1))
                    (bvshl b1 #x0000000000000028)))))
  (=> (not (= l1 l2))
      (not (= (connect_parent_id l1) (connect_parent_id l2)))))))
(check-sat-using qfbv)
(pop)

; ============================================================================
; T6: refresh_plan subtree parent-routing equivalence across all depths 2..=5
; ============================================================================
(echo "THEOREM T6: refresh_plan_subtree_top_routing_exact")
(push)
(declare-const b (_ BitVec 64))
(declare-const top_lvl (_ BitVec 64)) ; 0, 1, 2, or 3 (expanded bucket depth = 5 - top_lvl)
(declare-const child (_ BitVec 64))

(assert (valid_data_bucket b))
(assert (bvule top_lvl #x0000000000000003))
(assert (valid_subtree_node child))
(assert (= (subtree_bucket_id child) b))
(assert (bvugt (bfs_level (get_local_number child)) top_lvl))
(assert (let ((clvl (bfs_level (get_local_number child)))
              (logical_parent (get_parent_node child)))
  (let ((parent_lvl (bfs_level (get_local_number logical_parent))))
    ; In StateRoot::update_fin for a non-frozen expanded bucket, a changed ancestor
    ; is emitted under its subtree NodeId iff its level > top_lvl (the top node at
    ; top_lvl is emitted under bucket_root_node_id(b) instead).
    (let ((parent_in_changed (bvugt parent_lvl top_lvl)))
      (let ((routed_physical (ite parent_in_changed logical_parent (bucket_root_node_id b)))
            (spec_physical (ite (= clvl (bvadd top_lvl #x0000000000000001))
                                (bucket_root_node_id b)
                                logical_parent)))
        (not (and
          (= routed_physical spec_physical)
          (= parent_lvl (bvsub clvl #x0000000000000001))
          (= (get_child_node logical_parent (vc_position_in_parent child)) child))))))))
(check-sat-using qfbv)
(pop)

; ============================================================================
; PLANTED-BUG NEGATIVE CONTROLS (MUST RETURN `sat` WITH COUNTEREXAMPLE)
; ============================================================================

; P1: PR #156 surviving shift mutant — `<< 40` instead of `>> 40` in subtree_bucket_id
(echo "PLANTED_BUG P1: left_shift_subtree_bucket_id")
(push)
(declare-const b (_ BitVec 64))
(declare-const loc (_ BitVec 64))
(declare-const s (_ BitVec 64))
(assert (valid_data_bucket b))
(assert (bvult loc LEFTMOST_5))
(assert (= s (bvor (bvshl b #x0000000000000028) loc)))
(define-fun buggy_subtree_bucket_id ((n (_ BitVec 64))) (_ BitVec 64)
  (bvshl n #x0000000000000028))
(assert (not (= (buggy_subtree_bucket_id s) b)))
(check-sat-using qfbv)
(get-value (b loc s (buggy_subtree_bucket_id s)))
(pop)

; P2: Missing subtree top-bridge redirect (routes top's child to logical parent instead of bucket_root)
(echo "PLANTED_BUG P2: missing_top_bridge_routing")
(push)
(declare-const b (_ BitVec 64))
(declare-const top_lvl (_ BitVec 64))
(declare-const child (_ BitVec 64))
(assert (valid_data_bucket b))
(assert (bvule top_lvl #x0000000000000003))
(assert (valid_subtree_node child))
(assert (= (subtree_bucket_id child) b))
(assert (bvugt (bfs_level (get_local_number child)) top_lvl))
(assert (let ((clvl (bfs_level (get_local_number child)))
              (logical_parent (get_parent_node child)))
  (let ((spec_physical (ite (= clvl (bvadd top_lvl #x0000000000000001))
                            (bucket_root_node_id b)
                            logical_parent)))
    (not (= logical_parent spec_physical)))))
(check-sat-using qfbv)
(get-value (b top_lvl child (get_parent_node child) (bucket_root_node_id b)))
(pop)
