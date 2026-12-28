(set-logic QF_NIA)
(declare-const c0 Int) (declare-const c1 Int)
; logn = 2: reference index=1 (bits 0,1) => (-1) * c1
(define-fun ref_1 () Int (* (- 1) c1))
; PLANTED BUG: round=0 uses c0 instead of challenges_inv[logn-1-round] = c1!
(define-fun bad_opt_1 () Int (* (- 1) c0))
(assert (not (= bad_opt_1 ref_1)))
(check-sat)
(get-value (c0 c1))
