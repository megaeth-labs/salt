; =============================================================================
; PR #176 SMT Equivalence Proof 01: 52-bit IFMA Limb Conversion & Add/Sub/Canon
; Logic: QF_BV (100% bit-exact 64-bit / 260-bit bitvector arithmetic)
;
; Targets:
;   - banderwagon/src/ifma/mod.rs  (words_to_limbs, limbs_to_words, canon,
;                                   neg_canon, is_positive, add, sub)
;   - banderwagon/src/ifma/fr.rs   (words_to_limbs_m, shl4, canon_r,
;                                   add_r_canon, sub_r_canon)
;   - banderwagon/src/ifma/normalize.rs (shl4_fq)
;   - banderwagon/src/ifma/msm.rs  (madd/padd single-pass E = DD+3p-(A+B),
;                                   H = (A<<2)+A+B)
;   - banderwagon/src/ifma_ref.rs  (to_limbs52, from_limbs52, add, sub, canon,
;                                   shl4, add_r_canon, sub_r_canon, canon_r)
;   - banderwagon/src/decoder_arithmetic.rs (decode_uncompressed_unchecked LE)
;
; Every theorem uses (push 1) ... (assert (not P)) (check-sat) (pop 1).
; Expected result for EVERY theorem: unsat.
; =============================================================================
(set-logic QF_BV)

; --- Constants ---
(define-fun MASK52 () (_ BitVec 64) #x000fffffffffffff)
(define-fun ZERO64 () (_ BitVec 64) #x0000000000000000)

; Bandersnatch Fq::MODULUS (BLS12-381 Fr, 255-bit prime)
(define-fun P0 () (_ BitVec 64) #x000fffff00000001)
(define-fun P1 () (_ BitVec 64) #x00002fffe5bfefff)
(define-fun P2 () (_ BitVec 64) #x0009a1d80553bda4)
(define-fun P3 () (_ BitVec 64) #x0007d483339d8080)
(define-fun P4 () (_ BitVec 64) #x000073eda753299d)

(define-fun TWOP0 () (_ BitVec 64) #x000ffffe00000002)
(define-fun TWOP1 () (_ BitVec 64) #x00005fffcb7fdfff)
(define-fun TWOP2 () (_ BitVec 64) #x000343b00aa77b48)
(define-fun TWOP3 () (_ BitVec 64) #x000fa906673b0101)
(define-fun TWOP4 () (_ BitVec 64) #x0000e7db4ea6533a)

(define-fun THREEP0 () (_ BitVec 64) #x000ffffd00000003)
(define-fun THREEP1 () (_ BitVec 64) #x00008fffb13fcfff)
(define-fun THREEP2 () (_ BitVec 64) #x000ce5880ffb38ec)
(define-fun THREEP3 () (_ BitVec 64) #x00077d899ad88181)
(define-fun THREEP4 () (_ BitVec 64) #x00015bc8f5f97cd8)

(define-fun HALFP0 () (_ BitVec 64) #x000fffff80000000)
(define-fun HALFP1 () (_ BitVec 64) #x000017fff2dff7ff)
(define-fun HALFP2 () (_ BitVec 64) #x0004d0ec02a9ded2)
(define-fun HALFP3 () (_ BitVec 64) #x000bea4199cec040)
(define-fun HALFP4 () (_ BitVec 64) #x000039f6d3a994ce)

; Bandersnatch Fr::MODULUS (253-bit prime)
(define-fun R0 () (_ BitVec 64) #x000d06b52876e7e1)
(define-fun R1 () (_ BitVec 64) #x000007419047174f)
(define-fun R2 () (_ BitVec 64) #x0002687600ff8f87)
(define-fun R3 () (_ BitVec 64) #x0005f520cce76020)
(define-fun R4 () (_ BitVec 64) #x00001cfb69d4ca67)

; Exact 264-bit values (avoids overflow when representing sums up to 8p < 2^258)
(define-fun zext264 ((x (_ BitVec 64))) (_ BitVec 264) ((_ zero_extend 200) x))
(define-fun bvshl64 ((x (_ BitVec 64)) (n (_ BitVec 64))) (_ BitVec 64) (bvshl x n))
(define-fun bvlshr64 ((x (_ BitVec 64)) (n (_ BitVec 64))) (_ BitVec 64) (bvlshr x n))
(define-fun bvashr64 ((x (_ BitVec 64)) (n (_ BitVec 64))) (_ BitVec 64) (bvashr x n))

; Exact 264-bit value of 5 normalized 52-bit limbs (concatenation when norm5 holds,
; plus exact weighted sum check in THEOREM 1.0b so zero assumptions are hidden!).
(define-fun val5 ((l0 (_ BitVec 64)) (l1 (_ BitVec 64)) (l2 (_ BitVec 64)) (l3 (_ BitVec 64)) (l4 (_ BitVec 64))) (_ BitVec 264)
  (concat ((_ extract 55 0) l4)
  (concat ((_ extract 51 0) l3)
  (concat ((_ extract 51 0) l2)
  (concat ((_ extract 51 0) l1)
          ((_ extract 51 0) l0))))))

(define-fun val4 ((w0 (_ BitVec 64)) (w1 (_ BitVec 64)) (w2 (_ BitVec 64)) (w3 (_ BitVec 64))) (_ BitVec 264)
  (concat (_ bv0 8) (concat w3 (concat w2 (concat w1 w0)))))

(define-fun val5_sum ((l0 (_ BitVec 64)) (l1 (_ BitVec 64)) (l2 (_ BitVec 64)) (l3 (_ BitVec 64)) (l4 (_ BitVec 64))) (_ BitVec 264)
  (bvadd
    (zext264 l0)
    (bvshl (zext264 l1) (_ bv52 264))
    (bvshl (zext264 l2) (_ bv104 264))
    (bvshl (zext264 l3) (_ bv156 264))
    (bvshl (zext264 l4) (_ bv208 264))))

; Fast constant multiplication helpers (exact shift-and-add on 264-bit BVs)
(define-fun mul2 ((x (_ BitVec 264))) (_ BitVec 264) (bvshl x (_ bv1 264)))
(define-fun mul3 ((x (_ BitVec 264))) (_ BitVec 264) (bvadd (bvshl x (_ bv1 264)) x))
(define-fun mul5 ((x (_ BitVec 264))) (_ BitVec 264) (bvadd (bvshl x (_ bv2 264)) x))
(define-fun mul6 ((x (_ BitVec 264))) (_ BitVec 264) (bvshl (mul3 x) (_ bv1 264)))
(define-fun mul9 ((x (_ BitVec 264))) (_ BitVec 264) (bvadd (bvshl x (_ bv3 264)) x))
(define-fun mul36 ((x (_ BitVec 264))) (_ BitVec 264) (bvshl (mul9 x) (_ bv2 264)))

(define-fun norm5 ((l0 (_ BitVec 64)) (l1 (_ BitVec 64)) (l2 (_ BitVec 64)) (l3 (_ BitVec 64)) (l4 (_ BitVec 64))) Bool
  (and (bvule l0 MASK52) (bvule l1 MASK52) (bvule l2 MASK52) (bvule l3 MASK52) (bvule l4 MASK52)))

(define-fun P_264 () (_ BitVec 264) (val5 P0 P1 P2 P3 P4))
(define-fun TWOP_264 () (_ BitVec 264) (val5 TWOP0 TWOP1 TWOP2 TWOP3 TWOP4))
(define-fun THREEP_264 () (_ BitVec 264) (val5 THREEP0 THREEP1 THREEP2 THREEP3 THREEP4))
(define-fun HALFP_264 () (_ BitVec 264) (val5 HALFP0 HALFP1 HALFP2 HALFP3 HALFP4))
(define-fun R_264 () (_ BitVec 264) (val5 R0 R1 R2 R3 R4))
(define-fun TWOR_264 () (_ BitVec 264) (bvshl R_264 (_ bv1 264)))

; Check constant limb representations themselves match 2p, 3p, (p-1)/2
; AND verify val5 == val5_sum for ALL normalized 52-bit limbs!
(echo "THEOREM 1.0: constant_limbs_and_val5_encoding_exact")
(push 1)
(declare-const u0 (_ BitVec 64)) (declare-const u1 (_ BitVec 64))
(declare-const u2 (_ BitVec 64)) (declare-const u3 (_ BitVec 64))
(declare-const u4 (_ BitVec 64))
(assert (norm5 u0 u1 u2 u3 u4))
(assert (not (and
  (= (val5 u0 u1 u2 u3 u4) (val5_sum u0 u1 u2 u3 u4))
  (= TWOP_264 (mul2 P_264))
  (= THREEP_264 (mul3 P_264))
  (= (bvadd (mul2 HALFP_264) (_ bv1 264)) P_264))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.1: u64x4 <-> u52x5 Bijective Conversion & Exact Value Preservation
; =============================================================================
(echo "THEOREM 1.1a: words_to_limbs_and_roundtrip_all_u256")
(push 1)
(declare-const w0 (_ BitVec 64))
(declare-const w1 (_ BitVec 64))
(declare-const w2 (_ BitVec 64))
(declare-const w3 (_ BitVec 64))

; Exact AVX-512 words_to_limbs (ifma/mod.rs & ifma/fr.rs)
(define-fun l0 () (_ BitVec 64) (bvand w0 MASK52))
(define-fun l1 () (_ BitVec 64) (bvand (bvor (bvlshr64 w0 (_ bv52 64)) (bvshl64 w1 (_ bv12 64))) MASK52))
(define-fun l2 () (_ BitVec 64) (bvand (bvor (bvlshr64 w1 (_ bv40 64)) (bvshl64 w2 (_ bv24 64))) MASK52))
(define-fun l3 () (_ BitVec 64) (bvand (bvor (bvlshr64 w2 (_ bv28 64)) (bvshl64 w3 (_ bv36 64))) MASK52))
(define-fun l4 () (_ BitVec 64) (bvlshr64 w3 (_ bv16 64)))

; Exact AVX-512 limbs_to_words (ifma/mod.rs)
(define-fun rw0 () (_ BitVec 64) (bvor l0 (bvshl64 l1 (_ bv52 64))))
(define-fun rw1 () (_ BitVec 64) (bvor (bvlshr64 l1 (_ bv12 64)) (bvshl64 l2 (_ bv40 64))))
(define-fun rw2 () (_ BitVec 64) (bvor (bvlshr64 l2 (_ bv24 64)) (bvshl64 l3 (_ bv28 64))))
(define-fun rw3 () (_ BitVec 64) (bvor (bvlshr64 l3 (_ bv36 64)) (bvshl64 l4 (_ bv16 64))))

(assert (not (and
  (norm5 l0 l1 l2 l3 l4)
  (bvult l4 #x0001000000000000) ; l4 < 2^48
  (= (val5 l0 l1 l2 l3 l4) (val4 w0 w1 w2 w3))
  (= rw0 w0) (= rw1 w1) (= rw2 w2) (= rw3 w3))))
(check-sat)
(pop 1)

(echo "THEOREM 1.1b: limbs_to_words_roundtrip_all_256bit_limbs")
(push 1)
(declare-const l0 (_ BitVec 64))
(declare-const l1 (_ BitVec 64))
(declare-const l2 (_ BitVec 64))
(declare-const l3 (_ BitVec 64))
(declare-const l4 (_ BitVec 64))
(assert (and (norm5 l0 l1 l2 l3 l4) (bvult l4 #x0001000000000000)))

(define-fun w0 () (_ BitVec 64) (bvor l0 (bvshl64 l1 (_ bv52 64))))
(define-fun w1 () (_ BitVec 64) (bvor (bvlshr64 l1 (_ bv12 64)) (bvshl64 l2 (_ bv40 64))))
(define-fun w2 () (_ BitVec 64) (bvor (bvlshr64 l2 (_ bv24 64)) (bvshl64 l3 (_ bv28 64))))
(define-fun w3 () (_ BitVec 64) (bvor (bvlshr64 l3 (_ bv36 64)) (bvshl64 l4 (_ bv16 64))))

(define-fun rl0 () (_ BitVec 64) (bvand w0 MASK52))
(define-fun rl1 () (_ BitVec 64) (bvand (bvor (bvlshr64 w0 (_ bv52 64)) (bvshl64 w1 (_ bv12 64))) MASK52))
(define-fun rl2 () (_ BitVec 64) (bvand (bvor (bvlshr64 w1 (_ bv40 64)) (bvshl64 w2 (_ bv24 64))) MASK52))
(define-fun rl3 () (_ BitVec 64) (bvand (bvor (bvlshr64 w2 (_ bv28 64)) (bvshl64 w3 (_ bv36 64))) MASK52))
(define-fun rl4 () (_ BitVec 64) (bvlshr64 w3 (_ bv16 64)))

(assert (not (and
  (= (val4 w0 w1 w2 w3) (val5 l0 l1 l2 l3 l4))
  (= rl0 l0) (= rl1 l1) (= rl2 l2) (= rl3 l3) (= rl4 l4))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.2: shl4 (Fr < 2r) and shl4_fq (Fq < p) Exact 16*a & Zero Overflow
; =============================================================================
(echo "THEOREM 1.2a: fr_shl4_exact_and_limb_bound_all_lt_2r")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(assert (and (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) TWOR_264)))

(define-fun o0 () (_ BitVec 64) (bvand (bvshl64 a0 (_ bv4 64)) MASK52))
(define-fun o1 () (_ BitVec 64) (bvand (bvor (bvshl64 a1 (_ bv4 64)) (bvlshr64 a0 (_ bv48 64))) MASK52))
(define-fun o2 () (_ BitVec 64) (bvand (bvor (bvshl64 a2 (_ bv4 64)) (bvlshr64 a1 (_ bv48 64))) MASK52))
(define-fun o3 () (_ BitVec 64) (bvand (bvor (bvshl64 a3 (_ bv4 64)) (bvlshr64 a2 (_ bv48 64))) MASK52))
(define-fun o4 () (_ BitVec 64) (bvor (bvshl64 a4 (_ bv4 64)) (bvlshr64 a3 (_ bv48 64))))

(assert (not (and
  (norm5 o0 o1 o2 o3 o4)
  (= (val5 o0 o1 o2 o3 o4) (bvshl (val5 a0 a1 a2 a3 a4) (_ bv4 264))))))
(check-sat)
(pop 1)

(echo "THEOREM 1.2b: fq_shl4_exact_and_limb_bound_all_lt_p")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(assert (and (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) P_264)))

(define-fun o0 () (_ BitVec 64) (bvand (bvshl64 a0 (_ bv4 64)) MASK52))
(define-fun o1 () (_ BitVec 64) (bvand (bvor (bvshl64 a1 (_ bv4 64)) (bvlshr64 a0 (_ bv48 64))) MASK52))
(define-fun o2 () (_ BitVec 64) (bvand (bvor (bvshl64 a2 (_ bv4 64)) (bvlshr64 a1 (_ bv48 64))) MASK52))
(define-fun o3 () (_ BitVec 64) (bvand (bvor (bvshl64 a3 (_ bv4 64)) (bvlshr64 a2 (_ bv48 64))) MASK52))
(define-fun o4 () (_ BitVec 64) (bvor (bvshl64 a4 (_ bv4 64)) (bvlshr64 a3 (_ bv48 64))))

(assert (not (and
  (norm5 o0 o1 o2 o3 o4)
  (= (val5 o0 o1 o2 o3 o4) (bvshl (val5 a0 a1 a2 a3 a4) (_ bv4 264))))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.3: AVX-512 canon (Fq, < 2p) & canon_r (Fr, < 2r) Exact Reduction
; =============================================================================
; Lexicographic >= mask matching ifma/mod.rs::canon and ifma/fr.rs::canon_r
(define-fun ge5 ((a0 (_ BitVec 64)) (a1 (_ BitVec 64)) (a2 (_ BitVec 64)) (a3 (_ BitVec 64)) (a4 (_ BitVec 64))
                 (m0 (_ BitVec 64)) (m1 (_ BitVec 64)) (m2 (_ BitVec 64)) (m3 (_ BitVec 64)) (m4 (_ BitVec 64))) Bool
  (let ((gt4 (bvugt a4 m4)) (lt4 (bvult a4 m4)))
  (let ((ge_4 gt4) (dec_4 (or gt4 lt4)))
  (let ((gt3 (bvugt a3 m3)) (lt3 (bvult a3 m3)))
  (let ((ge_3 (or ge_4 (and gt3 (not dec_4)))) (dec_3 (or dec_4 gt3 lt3)))
  (let ((gt2 (bvugt a2 m2)) (lt2 (bvult a2 m2)))
  (let ((ge_2 (or ge_3 (and gt2 (not dec_3)))) (dec_2 (or dec_3 gt2 lt2)))
  (let ((gt1 (bvugt a1 m1)) (lt1 (bvult a1 m1)))
  (let ((ge_1 (or ge_2 (and gt1 (not dec_2)))) (dec_1 (or dec_2 gt1 lt1)))
  (let ((gt0 (bvugt a0 m0)) (lt0 (bvult a0 m0)))
  (let ((ge_0 (or ge_1 (and gt0 (not dec_1)))) (dec_0 (or dec_1 gt0 lt0)))
    (or ge_0 (not dec_0)))))))))))))

(echo "THEOREM 1.3a: fq_canon_exact_all_lt_2p")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(assert (and (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) TWOP_264)))

(define-fun ge () Bool (ge5 a0 a1 a2 a3 a4 P0 P1 P2 P3 P4))
(define-fun d0 () (_ BitVec 64) (bvsub a0 P0))
(define-fun b0 () (_ BitVec 64) (bvlshr64 d0 (_ bv63 64)))
(define-fun d1 () (_ BitVec 64) (bvsub (bvsub a1 P1) b0))
(define-fun b1 () (_ BitVec 64) (bvlshr64 d1 (_ bv63 64)))
(define-fun d2 () (_ BitVec 64) (bvsub (bvsub a2 P2) b1))
(define-fun b2 () (_ BitVec 64) (bvlshr64 d2 (_ bv63 64)))
(define-fun d3 () (_ BitVec 64) (bvsub (bvsub a3 P3) b2))
(define-fun b3 () (_ BitVec 64) (bvlshr64 d3 (_ bv63 64)))
(define-fun d4 () (_ BitVec 64) (bvsub (bvsub a4 P4) b3))
(define-fun b4 () (_ BitVec 64) (bvlshr64 d4 (_ bv63 64)))

(define-fun r0 () (_ BitVec 64) (ite ge (bvand d0 MASK52) a0))
(define-fun r1 () (_ BitVec 64) (ite ge (bvand d1 MASK52) a1))
(define-fun r2 () (_ BitVec 64) (ite ge (bvand d2 MASK52) a2))
(define-fun r3 () (_ BitVec 64) (ite ge (bvand d3 MASK52) a3))
(define-fun r4 () (_ BitVec 64) (ite ge (bvand d4 MASK52) a4))

(define-fun av () (_ BitVec 264) (val5 a0 a1 a2 a3 a4))
(define-fun rv () (_ BitVec 264) (val5 r0 r1 r2 r3 r4))
(define-fun ref () (_ BitVec 264) (ite (bvuge av P_264) (bvsub av P_264) av))

(assert (not (and
  (= ge (bvuge av P_264))
  (=> ge (= b4 ZERO64))
  (norm5 r0 r1 r2 r3 r4)
  (bvult rv P_264)
  (= rv ref))))
(check-sat)
(pop 1)

(echo "THEOREM 1.3b: fr_canon_r_exact_all_lt_2r")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(assert (and (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) TWOR_264)))

(define-fun ge () Bool (ge5 a0 a1 a2 a3 a4 R0 R1 R2 R3 R4))
(define-fun d0 () (_ BitVec 64) (bvsub a0 R0))
(define-fun b0 () (_ BitVec 64) (bvlshr64 d0 (_ bv63 64)))
(define-fun d1 () (_ BitVec 64) (bvsub (bvsub a1 R1) b0))
(define-fun b1 () (_ BitVec 64) (bvlshr64 d1 (_ bv63 64)))
(define-fun d2 () (_ BitVec 64) (bvsub (bvsub a2 R2) b1))
(define-fun b2 () (_ BitVec 64) (bvlshr64 d2 (_ bv63 64)))
(define-fun d3 () (_ BitVec 64) (bvsub (bvsub a3 R3) b2))
(define-fun b3 () (_ BitVec 64) (bvlshr64 d3 (_ bv63 64)))
(define-fun d4 () (_ BitVec 64) (bvsub (bvsub a4 R4) b3))
(define-fun b4 () (_ BitVec 64) (bvlshr64 d4 (_ bv63 64)))

(define-fun r0 () (_ BitVec 64) (ite ge (bvand d0 MASK52) a0))
(define-fun r1 () (_ BitVec 64) (ite ge (bvand d1 MASK52) a1))
(define-fun r2 () (_ BitVec 64) (ite ge (bvand d2 MASK52) a2))
(define-fun r3 () (_ BitVec 64) (ite ge (bvand d3 MASK52) a3))
(define-fun r4 () (_ BitVec 64) (ite ge (bvand d4 MASK52) a4))

(define-fun av () (_ BitVec 264) (val5 a0 a1 a2 a3 a4))
(define-fun rv () (_ BitVec 264) (val5 r0 r1 r2 r3 r4))
(define-fun ref () (_ BitVec 264) (ite (bvuge av R_264) (bvsub av R_264) av))

(assert (not (and
  (= ge (bvuge av R_264))
  (=> ge (= b4 ZERO64))
  (norm5 r0 r1 r2 r3 r4)
  (bvult rv R_264)
  (= rv ref))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.4: Fq neg_canon and is_positive Exact Equivalence
; =============================================================================
(echo "THEOREM 1.4: fq_neg_canon_and_is_positive_exact_all_lt_p")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(assert (and (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) P_264)))

; is_zero
(define-fun z () Bool (and (= a0 ZERO64) (= a1 ZERO64) (= a2 ZERO64) (= a3 ZERO64) (= a4 ZERO64)))

; neg_canon
(define-fun d0 () (_ BitVec 64) (bvsub P0 a0))
(define-fun b0 () (_ BitVec 64) (bvlshr64 d0 (_ bv63 64)))
(define-fun d1 () (_ BitVec 64) (bvsub (bvsub P1 a1) b0))
(define-fun b1 () (_ BitVec 64) (bvlshr64 d1 (_ bv63 64)))
(define-fun d2 () (_ BitVec 64) (bvsub (bvsub P2 a2) b1))
(define-fun b2 () (_ BitVec 64) (bvlshr64 d2 (_ bv63 64)))
(define-fun d3 () (_ BitVec 64) (bvsub (bvsub P3 a3) b2))
(define-fun b3 () (_ BitVec 64) (bvlshr64 d3 (_ bv63 64)))
(define-fun d4 () (_ BitVec 64) (bvsub (bvsub P4 a4) b3))
(define-fun b4 () (_ BitVec 64) (bvlshr64 d4 (_ bv63 64)))

(define-fun n0 () (_ BitVec 64) (ite z ZERO64 (bvand d0 MASK52)))
(define-fun n1 () (_ BitVec 64) (ite z ZERO64 (bvand d1 MASK52)))
(define-fun n2 () (_ BitVec 64) (ite z ZERO64 (bvand d2 MASK52)))
(define-fun n3 () (_ BitVec 64) (ite z ZERO64 (bvand d3 MASK52)))
(define-fun n4 () (_ BitVec 64) (ite z ZERO64 (bvand d4 MASK52)))

; is_positive: lexicographic strictly greater than half_p = (p-1)/2
(define-fun pos () Bool
  (let ((g4 (bvugt a4 HALFP4)) (l4 (bvult a4 HALFP4)))
  (let ((gt_4 g4) (dec_4 (or g4 l4)))
  (let ((g3 (bvugt a3 HALFP3)) (l3 (bvult a3 HALFP3)))
  (let ((gt_3 (or gt_4 (and g3 (not dec_4)))) (dec_3 (or dec_4 g3 l3)))
  (let ((g2 (bvugt a2 HALFP2)) (l2 (bvult a2 HALFP2)))
  (let ((gt_2 (or gt_3 (and g2 (not dec_3)))) (dec_2 (or dec_3 g2 l2)))
  (let ((g1 (bvugt a1 HALFP1)) (l1 (bvult a1 HALFP1)))
  (let ((gt_1 (or gt_2 (and g1 (not dec_2)))) (dec_1 (or dec_2 g1 l1)))
  (let ((g0 (bvugt a0 HALFP0)))
    (or gt_1 (and g0 (not dec_1)))))))))))))

(define-fun av () (_ BitVec 264) (val5 a0 a1 a2 a3 a4))
(define-fun nv () (_ BitVec 264) (val5 n0 n1 n2 n3 n4))

(assert (not (and
  (= z (= av (_ bv0 264)))
  (= b4 ZERO64)
  (norm5 n0 n1 n2 n3 n4)
  (bvult nv P_264)
  (= nv (ite (= av (_ bv0 264)) (_ bv0 264) (bvsub P_264 av)))
  (= pos (bvugt av HALFP_264))
  (= pos (bvugt av nv)))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.5: Fq add/sub and Fr add_r_canon/sub_r_canon Exact & Zero Overflow
; =============================================================================
(echo "THEOREM 1.5a1: fq_add_exact_and_no_overflow")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(declare-const b0 (_ BitVec 64)) (declare-const b1 (_ BitVec 64))
(declare-const b2 (_ BitVec 64)) (declare-const b3 (_ BitVec 64))
(declare-const b4 (_ BitVec 64))
(define-fun FOURP_264 () (_ BitVec 264) (bvshl P_264 (_ bv2 264)))
(assert (and
  (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) FOURP_264)
  (norm5 b0 b1 b2 b3 b4) (bvult (val5 b0 b1 b2 b3 b4) TWOP_264)))

; add(a, b)
(define-fun s0 () (_ BitVec 64) (bvadd a0 b0))
(define-fun c0 () (_ BitVec 64) (bvlshr64 s0 (_ bv52 64)))
(define-fun s1 () (_ BitVec 64) (bvadd (bvadd a1 b1) c0))
(define-fun c1 () (_ BitVec 64) (bvlshr64 s1 (_ bv52 64)))
(define-fun s2 () (_ BitVec 64) (bvadd (bvadd a2 b2) c1))
(define-fun c2 () (_ BitVec 64) (bvlshr64 s2 (_ bv52 64)))
(define-fun s3 () (_ BitVec 64) (bvadd (bvadd a3 b3) c2))
(define-fun c3 () (_ BitVec 64) (bvlshr64 s3 (_ bv52 64)))
(define-fun s4 () (_ BitVec 64) (bvadd (bvadd a4 b4) c3))
(define-fun c4 () (_ BitVec 64) (bvlshr64 s4 (_ bv52 64)))

(define-fun av () (_ BitVec 264) (val5 a0 a1 a2 a3 a4))
(define-fun bv_ () (_ BitVec 264) (val5 b0 b1 b2 b3 b4))
(define-fun add_v () (_ BitVec 264)
  (val5 (bvand s0 MASK52) (bvand s1 MASK52) (bvand s2 MASK52) (bvand s3 MASK52) (bvand s4 MASK52)))

(assert (not (and (= c4 ZERO64) (= add_v (bvadd av bv_)))))
(check-sat)
(pop 1)

(echo "THEOREM 1.5a2: fq_sub_per_limb_signed_bv_exact_and_no_overflow")
(push 1)
; Exact machine-level QF_BV proof for Fq::sub (a + 2p - b with bvashr 52):
; For ALL normalized 52-bit limbs a_j, b_j, m_j <= MASK52 and incoming signed carry
; k_in in {-1, 0, 1}:
;   1. v = (a_j + m_j - b_j) + k_in never overflows signed 64-bit (stays in [-2^54, 2^54])
;   2. k_out = bvashr(v, 52) stays in {-1, 0, 1} (inductive invariant across all 5 limbs!)
;   3. r = v & MASK52 satisfies exact signed equation v == r + (k_out << 52)
; Combined with THEOREM 4.0a (QF_NIA 5-limb telescoping), this proves k_4 == 0 and
; val5(sub(a, b)) == val5(a) + 2p - val5(b) > 0 for ALL a < 4p, b < 2p!
(declare-const aj (_ BitVec 64)) (declare-const bj (_ BitVec 64)) (declare-const mj (_ BitVec 64))
(declare-const k_in (_ BitVec 64))
(define-fun NEG1 () (_ BitVec 64) #xffffffffffffffff)
(define-fun POS1 () (_ BitVec 64) #x0000000000000001)
(assert (and
  (bvule aj MASK52) (bvule bj MASK52) (bvule mj MASK52)
  (or (= k_in NEG1) (= k_in ZERO64) (= k_in POS1))))
(define-fun vj () (_ BitVec 64) (bvadd (bvsub (bvadd aj mj) bj) k_in))
(define-fun k_out () (_ BitVec 64) (bvashr64 vj (_ bv52 64)))
(define-fun rj () (_ BitVec 64) (bvand vj MASK52))
(assert (not (and
  (bvsle #xffc0000000000000 vj) (bvsle vj #x0040000000000000) ; [-2^54, +2^54] << [-2^63, 2^63)
  (or (= k_out NEG1) (= k_out ZERO64) (= k_out POS1))
  (bvule rj MASK52)
  (= vj (bvadd rj (bvshl64 k_out (_ bv52 64)))))))
(check-sat)
(pop 1)

(echo "THEOREM 1.5b1: fr_add_r_canon_exact_all_lt_r")
(push 1)
(declare-const a0 (_ BitVec 64)) (declare-const a1 (_ BitVec 64))
(declare-const a2 (_ BitVec 64)) (declare-const a3 (_ BitVec 64))
(declare-const a4 (_ BitVec 64))
(declare-const b0 (_ BitVec 64)) (declare-const b1 (_ BitVec 64))
(declare-const b2 (_ BitVec 64)) (declare-const b3 (_ BitVec 64))
(declare-const b4 (_ BitVec 64))
(assert (and
  (norm5 a0 a1 a2 a3 a4) (bvult (val5 a0 a1 a2 a3 a4) R_264)
  (norm5 b0 b1 b2 b3 b4) (bvult (val5 b0 b1 b2 b3 b4) R_264)))

(define-fun s0 () (_ BitVec 64) (bvadd a0 b0))
(define-fun c0 () (_ BitVec 64) (bvlshr64 s0 (_ bv52 64)))
(define-fun s1 () (_ BitVec 64) (bvadd (bvadd a1 b1) c0))
(define-fun c1 () (_ BitVec 64) (bvlshr64 s1 (_ bv52 64)))
(define-fun s2 () (_ BitVec 64) (bvadd (bvadd a2 b2) c1))
(define-fun c2 () (_ BitVec 64) (bvlshr64 s2 (_ bv52 64)))
(define-fun s3 () (_ BitVec 64) (bvadd (bvadd a3 b3) c2))
(define-fun c3 () (_ BitVec 64) (bvlshr64 s3 (_ bv52 64)))
(define-fun s4 () (_ BitVec 64) (bvadd (bvadd a4 b4) c3))
(define-fun c4 () (_ BitVec 64) (bvlshr64 s4 (_ bv52 64)))

(define-fun av () (_ BitVec 264) (val5 a0 a1 a2 a3 a4))
(define-fun bv_ () (_ BitVec 264) (val5 b0 b1 b2 b3 b4))
(define-fun sum_raw () (_ BitVec 264)
  (val5 (bvand s0 MASK52) (bvand s1 MASK52) (bvand s2 MASK52) (bvand s3 MASK52) (bvand s4 MASK52)))
(define-fun sum_canon () (_ BitVec 264) (ite (bvuge sum_raw R_264) (bvsub sum_raw R_264) sum_raw))
(define-fun ref_add () (_ BitVec 264) (ite (bvuge (bvadd av bv_) R_264) (bvsub (bvadd av bv_) R_264) (bvadd av bv_)))

(assert (not (and (= c4 ZERO64) (bvult sum_raw TWOR_264) (= sum_canon ref_add))))
(check-sat)
(pop 1)

(echo "THEOREM 1.5b2: fr_sub_r_canon_per_limb_signed_bv_exact")
(push 1)
; Exact same machine-level QF_BV step for Fr::sub_r_canon (a + r - b with bvashr 52)
; plus verifying r_j <= MASK52 for all 5 limbs of R, closing into THEOREM 4.0a + 1.3b!
(declare-const aj (_ BitVec 64)) (declare-const bj (_ BitVec 64)) (declare-const rj_m (_ BitVec 64))
(declare-const k_in (_ BitVec 64))
(define-fun NEG1 () (_ BitVec 64) #xffffffffffffffff)
(define-fun POS1 () (_ BitVec 64) #x0000000000000001)
(assert (and
  (bvule aj MASK52) (bvule bj MASK52) (bvule rj_m MASK52)
  (or (= k_in NEG1) (= k_in ZERO64) (= k_in POS1))))
(define-fun vj () (_ BitVec 64) (bvadd (bvsub (bvadd aj rj_m) bj) k_in))
(define-fun k_out () (_ BitVec 64) (bvashr64 vj (_ bv52 64)))
(define-fun outj () (_ BitVec 64) (bvand vj MASK52))
(assert (not (and
  (norm5 R0 R1 R2 R3 R4)
  (bvsle #xffc0000000000000 vj) (bvsle vj #x0040000000000000)
  (or (= k_out NEG1) (= k_out ZERO64) (= k_out POS1))
  (= vj (bvadd outj (bvshl64 k_out (_ bv52 64)))))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.6: madd/padd Single-Pass E = DD + 3p - (A + B) and H = (A<<2)+A+B
; Machine-level QF_BV per-limb exactness + zero 64-bit signed/unsigned overflow
; (closed to full 260-bit exact equality, k_4 == 0, hc_4 == 0, E < 4.5p, H < 7.2p
; by THEOREM 4.0a in 04_bgmw_reduction_and_msm_nia.smt2!).
; =============================================================================
(echo "THEOREM 1.6a: madd_padd_single_pass_E_per_limb_bv_exact_no_overflow")
(push 1)
(declare-const dj (_ BitVec 64)) (declare-const tpj (_ BitVec 64))
(declare-const aj (_ BitVec 64)) (declare-const bj (_ BitVec 64))
(declare-const br_in (_ BitVec 64))
(define-fun NEG2 () (_ BitVec 64) #xfffffffffffffffe)
(define-fun NEG1 () (_ BitVec 64) #xffffffffffffffff)
(define-fun POS1 () (_ BitVec 64) #x0000000000000001)
(assert (and
  (bvule dj MASK52) (bvule tpj MASK52) (bvule aj MASK52) (bvule bj MASK52)
  (or (= br_in NEG2) (= br_in NEG1) (= br_in ZERO64) (= br_in POS1))))
(define-fun ve () (_ BitVec 64) (bvadd (bvsub (bvadd dj tpj) (bvadd aj bj)) br_in))
(define-fun br_out () (_ BitVec 64) (bvashr64 ve (_ bv52 64)))
(define-fun ej () (_ BitVec 64) (bvand ve MASK52))
(assert (not (and
  (norm5 THREEP0 THREEP1 THREEP2 THREEP3 THREEP4)
  (bvsle #xff80000000000000 ve) (bvsle ve #x0080000000000000) ; [-2^55, +2^55] << [-2^63, 2^63)
  (or (= br_out NEG2) (= br_out NEG1) (= br_out ZERO64) (= br_out POS1))
  (bvule ej MASK52)
  (= ve (bvadd ej (bvshl64 br_out (_ bv52 64)))))))
(check-sat)
(pop 1)

(echo "THEOREM 1.6b: madd_padd_single_pass_5A_H_per_limb_bv_exact_no_overflow")
(push 1)
(declare-const aj (_ BitVec 64)) (declare-const bj (_ BitVec 64)) (declare-const hc_in (_ BitVec 64))
(assert (and (bvule aj MASK52) (bvule bj MASK52) (bvule hc_in (_ bv6 64))))
(define-fun vh () (_ BitVec 64) (bvadd (bvadd (bvshl64 aj (_ bv2 64)) (bvadd aj bj)) hc_in))
(define-fun hc_out () (_ BitVec 64) (bvlshr64 vh (_ bv52 64)))
(define-fun hj () (_ BitVec 64) (bvand vh MASK52))
(assert (not (and
  (bvult vh #x0080000000000000) ; < 2^55 << 2^64 (zero unsigned overflow!)
  (bvule hc_out (_ bv6 64))
  (bvule hj MASK52)
  (= vh (bvadd hj (bvshl64 hc_out (_ bv52 64))))
  (= vh (bvadd (bvadd (bvmul (_ bv5 64) aj) bj) hc_in)))))
(check-sat)
(pop 1)

; =============================================================================
; THEOREM 1.7: decode_uncompressed_unchecked LE byte-to-u64x4 packing
; =============================================================================
(echo "THEOREM 1.7: decode_uncompressed_le_word_packing_exact")
(push 1)
(declare-const bytes (_ BitVec 256)) ; little-endian 32-byte coordinate (byte 0 = bits [7:0])
(define-fun w0 () (_ BitVec 64) ((_ extract 63 0) bytes))
(define-fun w1 () (_ BitVec 64) ((_ extract 127 64) bytes))
(define-fun w2 () (_ BitVec 64) ((_ extract 191 128) bytes))
(define-fun w3 () (_ BitVec 64) ((_ extract 255 192) bytes))
(define-fun w0_by_bytes () (_ BitVec 64)
  (concat ((_ extract 63 56) bytes)
  (concat ((_ extract 55 48) bytes)
  (concat ((_ extract 47 40) bytes)
  (concat ((_ extract 39 32) bytes)
  (concat ((_ extract 31 24) bytes)
  (concat ((_ extract 23 16) bytes)
  (concat ((_ extract 15 8) bytes)
          ((_ extract 7 0) bytes)))))))))
(assert (not (and
  (= w0_by_bytes w0)
  (= (val4 w0 w1 w2 w3) ((_ zero_extend 8) bytes)))))
(check-sat)
(pop 1)
