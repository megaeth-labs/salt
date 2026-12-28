(set-logic QF_BV)
; PLANTED BUG: recentering threshold HALF=511 instead of 512 in make_digits (c=10)!
; At coef=512, carry becomes (512+511)>>10 = 0, so digit = +512 (violating <= 511 and colliding on coef=1024 -> digit=512+...)
(declare-const coef (_ BitVec 64))
(assert (bvule coef (_ bv1024 64))) ; valid coef = carry_in + (bits & 1023) in [0, 1024]
(define-fun bad_carry () (_ BitVec 64) (bvlshr (bvadd coef (_ bv511 64)) (_ bv10 64)))
(define-fun bad_digit () (_ BitVec 64) (bvsub coef (bvshl bad_carry (_ bv10 64))))
(assert (not (and (bvsle ((_ sign_extend 48) #xfe00) bad_digit) (bvsle bad_digit (_ bv511 64)))))
(check-sat)
(get-value (coef bad_carry bad_digit))
