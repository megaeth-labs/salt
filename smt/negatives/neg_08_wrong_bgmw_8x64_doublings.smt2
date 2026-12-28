(set-logic QF_NIA)
(declare-const B0 Int) (declare-const B64 Int)
; Bucket index 0 has weight 1 (lane 0, row 0); bucket index 64 has weight 65 (lane 1, row 0).
(define-fun run0 () Int B0) (define-fun tri0 () Int B0)
(define-fun run1 () Int B64) (define-fun tri1 () Int B64)
; PLANTED BUG: 5 doublings (* 32) instead of 6 doublings (* 64)!
(define-fun bad_total () Int (+ (* 32 run1) tri0 tri1))
(define-fun ref_total () Int (+ (* 1 B0) (* 65 B64)))
(assert (not (= bad_total ref_total)))
(check-sat)
(get-value (B64))
