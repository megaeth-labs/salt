(set-logic QF_NIA)
(declare-const d_0 Int) (declare-const d_4 Int) (declare-const inv_end Int)
(assert (and (= d_0 0) (not (= d_4 0))))
; PLANTED BUG: skipped replacing zero d_0 with 1 in prefix chain!
(define-fun pref_0 () Int d_0)
(define-fun pref_4 () Int (* pref_0 d_4))
(define-fun out_4 () Int (* inv_end pref_0))
; Non-zero lane d_4 must still get valid inverse (out_4 * d_4 == 1), impossible since pref_0 == 0!
(assert (not (= (* out_4 d_4) 1)))
(check-sat)
(get-value (d_0 d_4 out_4))
