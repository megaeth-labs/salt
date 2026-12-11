use banderwagon::{multi_scalar_mul, salt_committer::Committer, trait_defs::*, Element, Fr};
use core::ops::{Add, Mul, Neg, Sub};
use std::{vec, vec::Vec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagrangeBasis {
    domain: usize,
    values: Vec<Fr>,
}

fn combine(mut a: LagrangeBasis, b: &LagrangeBasis, sub: bool) -> LagrangeBasis {
    if a.domain == 0 {
        return if sub { -b } else { b.clone() };
    }
    if b.domain == 0 {
        return a;
    }
    assert_eq!(
        a.values.len(),
        b.values.len(),
        "LagrangeBasis op requires same length"
    );
    for (l, r) in a.values.iter_mut().zip(&b.values) {
        if sub {
            *l -= r;
        } else {
            *l += r;
        }
    }
    a
}

macro_rules! impl_op {
    ($tr:ident::$f:ident, $lhs:ty, $rhs:ty, |$a:ident, $b:ident| $body:expr) => {
        impl $tr<$rhs> for $lhs {
            type Output = LagrangeBasis;
            fn $f(self, $b: $rhs) -> LagrangeBasis {
                let $a = self;
                $body
            }
        }
    };
}

impl_op!(Add::add, LagrangeBasis, &LagrangeBasis, |a, b| combine(
    a, b, false
));
impl_op!(
    Add::add,
    LagrangeBasis,
    LagrangeBasis,
    |a, b| if a.domain == 0 { b } else { a + &b }
);
impl_op!(Sub::sub, LagrangeBasis, &LagrangeBasis, |a, b| combine(
    a, b, true
));
impl_op!(
    Sub::sub,
    LagrangeBasis,
    LagrangeBasis,
    |a, b| if a.domain == 0 { -b } else { a - &b }
);
impl_op!(Sub::sub, &LagrangeBasis, &LagrangeBasis, |a, b| a.clone()
    - b);
impl_op!(Mul::mul, LagrangeBasis, &Fr, |a, s| {
    let mut a = a;
    a.values.iter_mut().for_each(|v| *v *= s);
    a
});
impl_op!(Mul::mul, LagrangeBasis, Fr, |a, s| Mul::mul(a, &s));
impl_op!(Sub::sub, LagrangeBasis, &Fr, |a, s| {
    let mut a = a;
    a.values.iter_mut().for_each(|v| *v -= s);
    a
});
impl_op!(Sub::sub, &LagrangeBasis, &Fr, |a, s| LagrangeBasis::new(
    a.values.iter().map(|v| *v - s).collect()
));

impl Neg for LagrangeBasis {
    type Output = LagrangeBasis;
    fn neg(mut self) -> LagrangeBasis {
        self.values.iter_mut().for_each(|v| *v = -*v);
        self
    }
}
impl Neg for &LagrangeBasis {
    type Output = LagrangeBasis;
    fn neg(self) -> LagrangeBasis {
        LagrangeBasis::new(self.values.iter().map(|v| -*v).collect())
    }
}

pub struct PrecomputedWeights {
    barycentric_weights: Vec<Fr>,
    inverted_domain: Vec<Fr>,
}

impl PrecomputedWeights {
    pub fn new(domain_size: usize) -> PrecomputedWeights {
        let mut bw = vec![Fr::zero(); domain_size * 2];
        for i in 0..domain_size {
            let w = Self::compute_barycentric_weight_for(i, domain_size);
            (bw[i], bw[i + domain_size]) = (w, w);
        }
        serial_batch_inversion_and_mul(&mut bw[domain_size..], &Fr::one());

        let mid = domain_size - 1;
        let mut inv = vec![Fr::zero(); mid * 2];
        for i in 1..domain_size {
            inv[i - 1] = Fr::from(i as u128);
        }
        serial_batch_inversion_and_mul(&mut inv[..mid], &Fr::one());
        for i in 0..mid {
            inv[i + mid] = -inv[i];
        }
        PrecomputedWeights {
            barycentric_weights: bw,
            inverted_domain: inv,
        }
    }

    pub fn get_inverted_element(&self, domain_element: usize, is_negative: bool) -> Fr {
        self.inverted_domain
            [domain_element - 1 + usize::from(is_negative) * (self.inverted_domain.len() / 2)]
    }

    pub fn get_ratio_of_barycentric_weights(&self, m: usize, i: usize) -> Fr {
        self.barycentric_weights[m] * self.get_inverse_barycentric_weight(i)
    }

    pub fn get_barycentric_weight(&self, i: usize) -> Fr {
        self.barycentric_weights[i]
    }

    pub fn get_inverse_barycentric_weight(&self, i: usize) -> Fr {
        self.barycentric_weights[i + self.barycentric_weights.len() / 2]
    }

    pub fn compute_barycentric_weight_for(domain_element: usize, domain_size: usize) -> Fr {
        let x = Fr::from(domain_element as u128);
        (0..domain_size)
            .filter(|&e| e != domain_element)
            .map(|e| x - Fr::from(e as u128))
            .product()
    }
}

impl LagrangeBasis {
    pub fn new(values: Vec<Fr>) -> LagrangeBasis {
        LagrangeBasis {
            domain: values.len(),
            values,
        }
    }

    #[cfg(test)]
    pub(crate) fn zero() -> LagrangeBasis {
        LagrangeBasis {
            domain: 0,
            values: vec![],
        }
    }

    /// Accumulates `(f(X) - f(index)) / (X - index)` into `acc` in place.
    pub(crate) fn divide_by_linear_vanishing_into(
        &self,
        precomp: &PrecomputedWeights,
        index: usize,
        acc: &mut [Fr],
    ) {
        debug_assert_eq!(acc.len(), self.domain);
        let y = self.values[index];
        let (inv_pos, inv_neg) = precomp
            .inverted_domain
            .split_at(precomp.inverted_domain.len() / 2);
        let inv_w = &precomp.barycentric_weights[precomp.barycentric_weights.len() / 2..];
        let mut sum_inv = Fr::zero();
        for i in 0..index {
            let q = (self.values[i] - y) * inv_neg[index - 1 - i];
            acc[i] += q;
            sum_inv += inv_w[i] * q;
        }
        for i in (index + 1)..self.domain {
            let q = (self.values[i] - y) * inv_pos[i - index - 1];
            acc[i] += q;
            sum_inv += inv_w[i] * q;
        }
        acc[index] -= precomp.barycentric_weights[index] * sum_inv;
    }

    pub fn evaluate_in_domain(&self, index: usize) -> Fr {
        self.values[index]
    }
    pub fn len(&self) -> usize {
        self.values.len()
    }
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
    pub fn into_values(self) -> Vec<Fr> {
        self.values
    }
    pub fn values(&self) -> &[Fr] {
        &self.values
    }
    pub fn commit(&self, bases: &[Element]) -> Element {
        multi_scalar_mul(bases, &self.values)
    }
    pub fn commit_with(&self, committer: &Committer) -> Element {
        committer.msm_dense(&self.values)
    }

    pub fn add_scaled_into(&self, scalar: Fr, acc: &mut [Fr]) {
        assert_eq!(
            self.values.len(),
            acc.len(),
            "LagrangeBasis accumulation requires matching length"
        );
        for (dst, c) in acc.iter_mut().zip(&self.values) {
            *dst += scalar * c;
        }
    }

    pub fn write_le_bytes(&self, out: &mut [u8]) {
        assert_eq!(
            out.len(),
            self.values.len() * 32,
            "output buffer length must equal 32 * polynomial length"
        );
        for (bytes, limb) in out
            .chunks_exact_mut(8)
            .zip(self.values.iter().flat_map(|v| v.into_bigint().0))
        {
            bytes.copy_from_slice(&limb.to_le_bytes());
        }
    }

    pub(crate) fn evaluate_lagrange_coefficients(
        precomp: &PrecomputedWeights,
        domain_size: usize,
        point: Fr,
    ) -> Vec<Fr> {
        let (mut evals, mut diff, mut a_z) = (Vec::with_capacity(domain_size), point, Fr::one());
        for i in 0..domain_size {
            a_z *= diff;
            evals.push(precomp.get_barycentric_weight(i) * diff);
            diff -= Fr::one();
        }
        serial_batch_inversion_and_mul(&mut evals, &a_z);
        evals
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial, Polynomial};

    #[test]
    fn interp_div_ops_and_bytes() {
        let f = |n: u64| Fr::from(n);
        let num = LagrangeBasis::new(vec![-f(2), f(0), f(20), f(70)]);
        // Interpolating (-2, 0, 20, 70) at (0, 1, 2, 3) is 2x^3 + 3x^2 - 3x - 2 = (x-1)(2x^2 + 5x + 2).
        let num_c = DensePolynomial::from_coefficients_vec(vec![-f(2), -f(3), f(3), f(2)]);
        let quot_c = DensePolynomial::from_coefficients_vec(vec![f(2), f(5), f(2)]);
        let (pre, z) = (PrecomputedWeights::new(4), f(300));
        let lag = LagrangeBasis::evaluate_lagrange_coefficients(&pre, 4, z);
        assert_eq!(
            lag.into_iter()
                .zip(num.values())
                .map(|(l, y)| l * y)
                .sum::<Fr>(),
            num_c.evaluate(&z)
        );
        let mut q = vec![Fr::zero(); 4];
        num.divide_by_linear_vanishing_into(&pre, 1, &mut q);
        for (i, &qv) in q.iter().enumerate() {
            assert_eq!(qv, quot_c.evaluate(&f(i as u64)));
        }

        let (a, b) = (
            LagrangeBasis::new(vec![f(10), f(20)]),
            LagrangeBasis::new(vec![f(3), f(5)]),
        );
        let diff = LagrangeBasis::new(vec![f(7), f(15)]);
        assert_eq!(a.clone() - b.clone(), diff);
        assert_eq!(&a - &b, diff);
        assert_eq!(LagrangeBasis::zero() + b.clone(), b);
        assert_eq!(a.clone() + LagrangeBasis::zero(), a);
        assert_eq!(LagrangeBasis::zero() - b.clone(), -(&b));
        assert_eq!(LagrangeBasis::zero() - &b, -(&b));
        assert_eq!(a.clone() - LagrangeBasis::zero(), a);
        assert!(
            LagrangeBasis::zero().is_empty()
                && a.len() == 2
                && a.clone().into_values() == [f(10), f(20)]
        );

        let p = LagrangeBasis::new(vec![f(2), -f(5)]);
        let mut acc = [f(1), f(10)];
        p.add_scaled_into(f(3), &mut acc);
        assert_eq!(acc, [f(7), -f(5)]);
        let mut out = [0u8; 64];
        p.write_le_bytes(&mut out);
        for (bytes, v) in out.chunks_exact(32).zip(p.values()) {
            let mut exp = [0u8; 32];
            v.serialize_compressed(&mut exp[..]).unwrap();
            assert_eq!(bytes, exp);
        }
    }
}
