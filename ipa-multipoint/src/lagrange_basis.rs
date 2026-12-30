use banderwagon::{
    fr_simd, multi_scalar_mul, salt_committer::Committer, trait_defs::*, Element, Fr,
};

use core::ops::{Add, Mul, Neg, Sub};
use std::{vec, vec::Vec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagrangeBasis {
    // We assume that the domain starts at zero,
    // so we only need to supply the upperbound
    domain: usize,
    values: Vec<Fr>,
}

impl Add<LagrangeBasis> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn add(self, rhs: LagrangeBasis) -> Self::Output {
        if self.domain == 0 {
            return rhs;
        }
        self + &rhs
    }
}

impl Add<&LagrangeBasis> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn add(mut self, rhs: &LagrangeBasis) -> Self::Output {
        if self.domain == 0 {
            return rhs.clone();
        } else if rhs.domain == 0 {
            return self;
        }
        assert_eq!(
            self.values.len(),
            rhs.values.len(),
            "LagrangeBasis addition requires same length"
        );
        fr_simd::add_assign(&mut self.values, &rhs.values);
        self
    }
}

impl Neg for LagrangeBasis {
    type Output = LagrangeBasis;

    fn neg(mut self) -> Self::Output {
        self.values.iter_mut().for_each(|value| *value = -*value);
        self
    }
}

impl Neg for &LagrangeBasis {
    type Output = LagrangeBasis;

    fn neg(self) -> Self::Output {
        LagrangeBasis::new(self.values.iter().map(|value| -*value).collect())
    }
}

impl Mul<Fr> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn mul(mut self, rhs: Fr) -> Self::Output {
        fr_simd::mul_assign_scalar(&mut self.values, rhs);
        self
    }
}

impl Mul<&Fr> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn mul(mut self, rhs: &Fr) -> Self::Output {
        fr_simd::mul_assign_scalar(&mut self.values, *rhs);
        self
    }
}
impl Sub<&Fr> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn sub(mut self, rhs: &Fr) -> Self::Output {
        self.values.iter_mut().for_each(|values| *values -= rhs);
        self
    }
}
impl Sub<&Fr> for &LagrangeBasis {
    type Output = LagrangeBasis;

    fn sub(self, rhs: &Fr) -> Self::Output {
        LagrangeBasis::new(self.values.iter().map(|values| *values - rhs).collect())
    }
}
impl Sub<LagrangeBasis> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn sub(self, rhs: LagrangeBasis) -> Self::Output {
        if self.domain == 0 {
            return -rhs;
        }
        self - &rhs
    }
}

impl Sub<&LagrangeBasis> for LagrangeBasis {
    type Output = LagrangeBasis;

    fn sub(mut self, rhs: &LagrangeBasis) -> Self::Output {
        if self.domain == 0 {
            return -rhs;
        } else if rhs.domain == 0 {
            return self;
        }
        assert_eq!(
            self.values.len(),
            rhs.values.len(),
            "LagrangeBasis subtraction requires same length"
        );
        fr_simd::sub_assign(&mut self.values, &rhs.values);
        self
    }
}

impl Sub<&LagrangeBasis> for &LagrangeBasis {
    type Output = LagrangeBasis;

    fn sub(self, rhs: &LagrangeBasis) -> Self::Output {
        self.clone() - rhs
    }
}

pub struct PrecomputedWeights {
    // This stores A'(x_i) and 1/A'(x_i)
    barycentric_weights: Vec<Fr>,
    // This stores 1/k for k \in [-255, 255]
    inverted_domain: Vec<Fr>,
    // Contiguous layout of 1/(i - j) for (i - j) in [-(n-1), +(n-1)], with 0 at offset (n-1),
    // enabling branch-free SIMD division on domain via `&inv_diff[(n - 1 - index)..(2*n - 1 - index)]`.
    inv_diff: Vec<Fr>,
}

impl PrecomputedWeights {
    // domain_size is 256 in our case
    pub fn new(domain_size: usize) -> PrecomputedWeights {
        let mut barycentric_weights = vec![Fr::zero(); domain_size * 2];
        let midpoint = domain_size;
        for x_i in 0..domain_size {
            // computes A'(x_i)
            let a_x_i = PrecomputedWeights::compute_barycentric_weight_for(x_i, domain_size);
            barycentric_weights[x_i] = a_x_i;
            barycentric_weights[x_i + midpoint] = a_x_i.inverse().unwrap()
        }

        // We do not have 1/0 , so the domain_size for these are one less
        let mut inverted_domain = vec![Fr::zero(); (domain_size - 1) * 2];
        let midpoint = domain_size - 1;
        for x_i in 1..domain_size {
            let k = Fr::from(x_i as u128).inverse().unwrap();
            inverted_domain[x_i - 1] = k;
            inverted_domain[x_i - 1 + midpoint] = -k
        }

        let mut inv_diff = vec![Fr::zero(); domain_size * 2 - 1];
        for d in 1..domain_size {
            let k = inverted_domain[d - 1];
            inv_diff[midpoint + d] = k;
            inv_diff[midpoint - d] = -k;
        }

        PrecomputedWeights {
            barycentric_weights,
            inverted_domain,
            inv_diff,
        }
    }

    /// Returns the contiguous slice `[1 / (0 - index), ..., 0, ..., 1 / ((n - 1) - index)]`.
    #[inline]
    pub(crate) fn inv_diff_slice(&self, index: usize) -> &[Fr] {
        let n = self.barycentric_weights.len() / 2;
        let start = (n - 1) - index;
        &self.inv_diff[start..start + n]
    }

    /// Returns the contiguous slice `[1 / A'(0), ..., 1 / A'(n - 1)]`.
    #[inline]
    pub(crate) fn inverse_barycentric_weights(&self) -> &[Fr] {
        let n = self.barycentric_weights.len() / 2;
        &self.barycentric_weights[n..]
    }

    pub fn get_inverted_element(&self, domain_element: usize, is_negative: bool) -> Fr {
        let mut index = domain_element - 1;
        if is_negative {
            index += self.inverted_domain.len() / 2;
        }
        self.inverted_domain[index]
    }
    // computes A'(x_m) / A'(x_i)
    pub fn get_ratio_of_barycentric_weights(&self, m: usize, i: usize) -> Fr {
        self.barycentric_weights[m]
            * self.barycentric_weights[i + (self.barycentric_weights.len() / 2)]
    }
    // gets A'(x_i)
    pub fn get_barycentric_weight(&self, i: usize) -> Fr {
        self.barycentric_weights[i]
    }

    // gets 1 / A'(x_i)
    pub fn get_inverse_barycentric_weight(&self, i: usize) -> Fr {
        self.barycentric_weights[i + (self.barycentric_weights.len() / 2)]
    }
    // A'(x_j) where x_j = domain_element
    pub fn compute_barycentric_weight_for(domain_element: usize, domain_size: usize) -> Fr {
        let domain_element_fr = Fr::from(domain_element as u128);

        // First generate all of the values in the domain [0,domain_size]
        // then remove the element that we are computing the weight for from the range
        let weight: Fr = (0..domain_size)
            .filter(|element| element != &domain_element)
            .map(|element| Fr::from(element as u128))
            .map(|element| domain_element_fr - element)
            .product();
        weight
    }
}

impl LagrangeBasis {
    pub fn new(values: Vec<Fr>) -> LagrangeBasis {
        let domain = values.len();
        LagrangeBasis { domain, values }
    }

    #[cfg(test)]
    pub(crate) fn zero() -> LagrangeBasis {
        LagrangeBasis {
            domain: 0,
            values: vec![],
        }
    }

    // A'(x_j) where x_j = domain_element
    #[deprecated(note = "Use PrecomputedWeights::compute_barycentric_weight_for instead")]
    #[allow(unused)]
    pub(crate) fn compute_barycentric_weight_for(&self, domain_element: usize) -> Fr {
        let domain_element_fr = Fr::from(domain_element as u128);

        let domain_size = self.domain;

        // First generate all of the values in the domain [0,domain_size]
        // then remove the element that we are computing the weight for from the range
        let weight: Fr = (0..domain_size)
            .filter(|element| element != &domain_element)
            .map(|element| Fr::from(element as u128))
            .map(|element| domain_element_fr - element)
            .product();
        weight
    }

    // XXX: Maybe rename this to `divide on domain` or `divide on linear domain`
    // computes f(x) - f(x_i) / x - x_i where x_i is an element in the domain
    #[cfg(test)]
    pub(crate) fn divide_by_linear_vanishing(
        &self,
        precomp: &PrecomputedWeights,
        index: usize,
    ) -> LagrangeBasis {
        let mut q = vec![Fr::zero(); self.domain];
        self.divide_by_linear_vanishing_into(precomp, index, &mut q);
        LagrangeBasis::new(q)
    }

    /// Writes `(f(X) - f(index)) / (X - index)` in Lagrange form directly into `out` without
    /// allocating, using branch-free vectorized `Fr` arithmetic and factoring `A'(index)` outside
    /// the inner sum (`q[index] = -A'(index) * Σ_{i != index} (1 / A'(i)) * q[i]`).
    pub(crate) fn divide_by_linear_vanishing_into(
        &self,
        precomp: &PrecomputedWeights,
        index: usize,
        out: &mut [Fr],
    ) {
        assert_eq!(out.len(), self.domain);
        let y = self.values[index];
        let inv_diff = precomp.inv_diff_slice(index);
        // `inv_diff[index] == 0` so `out[index]` is set to `0` without branching.
        fr_simd::sub_scalar_mul_slice(out, &self.values, y, inv_diff);
        let weighted_sum = fr_simd::inner_product(precomp.inverse_barycentric_weights(), out);
        out[index] = -(precomp.get_barycentric_weight(index) * weighted_sum);
    }

    pub fn evaluate_in_domain(&self, index: usize) -> Fr {
        self.values[index]
    }

    /// The number of evaluations in the polynomial.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether the polynomial has no evaluations.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Consumes the polynomial and returns its evaluations over the domain.
    pub fn into_values(self) -> Vec<Fr> {
        self.values
    }

    /// Commits to this polynomial against variable `bases`.
    pub fn commit(&self, bases: &[Element]) -> Element {
        multi_scalar_mul(bases, &self.values)
    }

    /// Commits to this polynomial using a precomputed fixed-base [`Committer`].
    pub fn commit_with(&self, committer: &Committer) -> Element {
        committer.msm_dense(&self.values)
    }

    /// Adds `scalar * self` into `acc` element-wise in place.
    pub fn add_scaled_into(&self, scalar: Fr, acc: &mut [Fr]) {
        assert_eq!(
            self.values.len(),
            acc.len(),
            "LagrangeBasis accumulation requires matching length"
        );
        fr_simd::add_scaled_into(acc, &self.values, scalar);
    }

    /// Writes each evaluation's little-endian canonical limb bytes into `out`.
    pub fn write_le_bytes(&self, out: &mut [u8]) {
        const SCALAR_BYTES: usize = 32;
        assert_eq!(
            out.len(),
            self.values.len() * SCALAR_BYTES,
            "output buffer length must equal 32 * polynomial length"
        );
        fr_simd::write_le_bytes(&self.values, out);
    }

    /// The polynomial's evaluations over the domain, in order.
    pub fn values(&self) -> &[Fr] {
        &self.values
    }

    // We use this method to compute L_i(z) where z is not in the domain
    pub(crate) fn evaluate_lagrange_coefficients(
        precomp: &PrecomputedWeights,
        domain_size: usize,
        point: Fr,
    ) -> Vec<Fr> {
        let mut lagrange_evaluations: Vec<_> = (0..domain_size)
            .map(|i| precomp.get_barycentric_weight(i) * (point - Fr::from(i as u128)))
            .collect();

        let a_z: Fr = (0..domain_size)
            .map(|i| Fr::from(i as u128))
            .map(|element| point - element)
            .product();
        batch_inversion_and_mul(&mut lagrange_evaluations, &a_z);

        lagrange_evaluations
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};

    impl LagrangeBasis {
        #[cfg(test)]
        // TODO: Lets see if we can remove this way of testing
        // This is only for testing purposes
        pub(crate) fn interpolate(&self) -> ark_poly::univariate::DensePolynomial<Fr> {
            let domain: Vec<_> = (0..self.domain).map(|i| Fr::from(i as u128)).collect();
            let points: Vec<_> = domain
                .into_iter()
                .zip(self.values.iter().cloned())
                .collect();
            let polynomial = interpolate(&points).unwrap();
            DensePolynomial::from_coefficients_vec(polynomial)
        }

        pub(crate) fn evaluate_outside_domain(
            &self,
            precomp: &PrecomputedWeights,
            point: Fr,
        ) -> Fr {
            let mut summand = Fr::zero();

            // z - x_i
            let mut point_minus_domain: Vec<_> = (0..self.domain)
                .map(|i| point - Fr::from(i as u128))
                .collect();
            batch_inversion(&mut point_minus_domain);

            for (x_i, (y_i, inv_z_min_xi)) in self.values.iter().zip(point_minus_domain).enumerate()
            {
                let weight = precomp.get_inverse_barycentric_weight(x_i);
                let term = weight * y_i * inv_z_min_xi;
                summand += term;
            }
            let a_z: Fr = (0..self.domain)
                .map(|i| Fr::from(i as u128))
                .map(|element| point - element)
                .product();
            summand * a_z
        }
    }

    #[test]
    fn basic_interpolation() {
        use ark_poly::Polynomial;

        let p1 = Fr::from(8u128);
        let p2 = Fr::from(2u128);
        let lag_poly = LagrangeBasis::new(vec![p1, p2]);

        let coeff_poly = lag_poly.interpolate();

        let got_p1 = coeff_poly.evaluate(&Fr::from(0u128));
        let got_p2 = coeff_poly.evaluate(&Fr::from(1u128));

        assert_eq!(got_p1, p1);
        assert_eq!(got_p2, p2);
    }

    #[test]
    fn simple_eval_outside_domain() {
        use ark_poly::Polynomial;

        let numerator_lag =
            LagrangeBasis::new(vec![-Fr::from(2), Fr::from(0), Fr::from(12), Fr::from(40)]);
        let numerator_coeff = numerator_lag.interpolate();

        let precomp = PrecomputedWeights::new(numerator_lag.domain);

        let point = Fr::from(300u128);

        let got = numerator_lag.evaluate_outside_domain(&precomp, point);
        let expected = numerator_coeff.evaluate(&point);
        assert_eq!(got, expected);

        // Another way to evaluate a point not in the domain,
        // is to compute the lagrange coefficients first and then take the inner product of those and
        // the evaluation points

        let lag_evals =
            LagrangeBasis::evaluate_lagrange_coefficients(&precomp, numerator_lag.domain, point);

        let mut got = Fr::zero();
        for (l_i, y_i) in lag_evals.into_iter().zip(numerator_lag.values().iter()) {
            got += l_i * y_i
        }
        assert_eq!(got, expected)
    }

    #[test]
    fn simple_division() {
        let domain_size = 4;
        // (X-1))(X+1)(X+2)
        let numerator_lag =
            LagrangeBasis::new(vec![-Fr::from(2), Fr::from(0), Fr::from(12), Fr::from(40)]);
        let numerator_coeff = numerator_lag.interpolate();

        // X - 1
        let index = 1;
        let denom_coeff = DensePolynomial::from_coefficients_vec(vec![-Fr::one(), Fr::one()]);

        let precomp = PrecomputedWeights::new(domain_size);
        let quotient_lag = numerator_lag.divide_by_linear_vanishing(&precomp, index);
        let quotient_coeff = quotient_lag.interpolate();

        let quotient_expected = &numerator_coeff / &denom_coeff;

        assert_eq!(quotient_expected, quotient_coeff)
    }

    #[test]
    fn sub_handles_zero_identity_and_non_empty() {
        let a = LagrangeBasis::new(vec![Fr::from(10u64), Fr::from(20u64)]);
        let b = LagrangeBasis::new(vec![Fr::from(3u64), Fr::from(5u64)]);

        assert_eq!(
            a.clone() - b.clone(),
            LagrangeBasis::new(vec![Fr::from(7u64), Fr::from(15u64)])
        );
        assert_eq!(&a - &b, a.clone() - b.clone());
        assert_eq!(LagrangeBasis::zero() + b.clone(), b);
        assert_eq!(a.clone() + LagrangeBasis::zero(), a);
        assert_eq!(LagrangeBasis::zero() - b.clone(), -(&b));
        assert_eq!(LagrangeBasis::zero() - &b, -(&b));
        assert_eq!(a.clone() - LagrangeBasis::zero(), a);
        assert!(LagrangeBasis::zero().is_empty());
        assert_eq!(a.len(), 2);
        assert_eq!(
            a.clone().into_values(),
            vec![Fr::from(10u64), Fr::from(20u64)]
        );
    }

    #[test]
    fn add_scaled_into_and_write_le_bytes() {
        let poly = LagrangeBasis::new(vec![Fr::from(2u64), Fr::from(5u64)]);
        let mut acc = [Fr::from(1u64), Fr::from(10u64)];
        poly.add_scaled_into(Fr::from(3u64), &mut acc);
        assert_eq!(acc, [Fr::from(7u64), Fr::from(25u64)]);

        // a negated value too, so that the high limbs are nonzero
        let poly = LagrangeBasis::new(vec![Fr::from(2u64), -Fr::from(5u64)]);
        let mut out = [0u8; 64];
        poly.write_le_bytes(&mut out);
        for (bytes, value) in out.chunks_exact(32).zip(poly.values()) {
            let mut expected = [0u8; 32];
            value.serialize_compressed(&mut expected[..]).unwrap();
            assert_eq!(bytes, expected);
        }
    }

    #[test]
    fn vectorized_lagrange_ops_and_division_match_scalar_reference() {
        use ark_std::UniformRand;
        use rand_chacha::rand_core::SeedableRng;
        use rand_chacha::ChaCha20Rng;

        let mut rng = ChaCha20Rng::seed_from_u64(0x1A62_0256);
        let mut r_m1_big = Fr::MODULUS;
        r_m1_big.0[0] -= 1;
        let r_m1 = Fr::from_bigint(r_m1_big).unwrap();

        for domain in [2usize, 4, 16, 17, 32, 256] {
            let precomp = PrecomputedWeights::new(domain);
            let mut vals_a: Vec<Fr> = (0..domain).map(|_| Fr::rand(&mut rng)).collect();
            let mut vals_b: Vec<Fr> = (0..domain).map(|_| Fr::rand(&mut rng)).collect();
            vals_a[0] = Fr::zero();
            vals_a[1] = r_m1;
            vals_b[0] = r_m1;
            vals_b[1] = Fr::one();
            if domain >= 16 {
                vals_a[15] = -Fr::one();
                vals_b[15] = Fr::from((1u64 << 52) - 1);
            }

            let poly_a = LagrangeBasis::new(vals_a.clone());
            let poly_b = LagrangeBasis::new(vals_b.clone());

            // 1. add / sub / mul / add_scaled_into / write_le_bytes
            let sum_got = poly_a.clone() + &poly_b;
            let sum_want: Vec<Fr> = vals_a.iter().zip(&vals_b).map(|(&x, &y)| x + y).collect();
            assert_eq!(sum_got.values(), &sum_want[..]);

            let sub_got = poly_a.clone() - &poly_b;
            let sub_want: Vec<Fr> = vals_a.iter().zip(&vals_b).map(|(&x, &y)| x - y).collect();
            assert_eq!(sub_got.values(), &sub_want[..]);

            for factor in [
                Fr::zero(),
                Fr::one(),
                -Fr::one(),
                r_m1,
                Fr::from(1u128 << 127),
                Fr::rand(&mut rng),
            ] {
                let mul_got = poly_a.clone() * factor;
                let mul_want: Vec<Fr> = vals_a.iter().map(|&x| x * factor).collect();
                assert_eq!(mul_got.values(), &mul_want[..]);

                let mut acc_got = vals_b.clone();
                poly_a.add_scaled_into(factor, &mut acc_got);
                let mut acc_want = vals_b.clone();
                for (d, &v) in acc_want.iter_mut().zip(&vals_a) {
                    *d += factor * v;
                }
                assert_eq!(acc_got, acc_want);
            }

            let mut out_bytes = vec![0u8; domain * 32];
            poly_a.write_le_bytes(&mut out_bytes);
            for (chunk, &v) in out_bytes.chunks_exact(32).zip(&vals_a) {
                let mut want = [0u8; 32];
                v.serialize_compressed(&mut want[..]).unwrap();
                assert_eq!(chunk, want);
            }

            // 2. divide_by_linear_vanishing vs exact original scalar reference loop
            let test_indices: Vec<usize> = if domain <= 32 {
                (0..domain).collect()
            } else {
                vec![0, 1, 7, 15, 16, 17, 127, 128, 254, 255]
            };
            for index in test_indices {
                let got = poly_a.divide_by_linear_vanishing(&precomp, index);
                let mut want = vec![Fr::zero(); domain];
                let y = vals_a[index];
                for i in 0..domain {
                    if i != index {
                        let den = (i as isize) - (index as isize);
                        let den_inv = precomp.get_inverted_element(den.unsigned_abs(), den < 0);
                        let q_i = (vals_a[i] - y) * den_inv;
                        want[i] = q_i;
                        let weight_ratio = precomp.get_ratio_of_barycentric_weights(index, i);
                        want[index] -= weight_ratio * q_i;
                    }
                }
                assert_eq!(
                    got.values(),
                    &want[..],
                    "divide_by_linear_vanishing mismatch domain={domain} index={index}"
                );
            }
        }
    }

    // Taken from sapling-crypto -- O(n^2)
    fn interpolate(points: &[(Fr, Fr)]) -> Option<Vec<Fr>> {
        let max_degree_plus_one = points.len();
        assert!(
            max_degree_plus_one >= 2,
            "should interpolate for degree >= 1"
        );
        let mut coeffs = vec![Fr::zero(); max_degree_plus_one];
        // external iterator
        for (k, p_k) in points.iter().enumerate() {
            let (x_k, y_k) = p_k;
            // coeffs from 0 to max_degree - 1
            let mut contribution = vec![Fr::zero(); max_degree_plus_one];
            let mut denominator = Fr::one();
            let mut max_contribution_degree = 0;
            // internal iterator
            for (j, p_j) in points.iter().enumerate() {
                let (x_j, _) = p_j;
                if j == k {
                    continue;
                }

                let mut diff = *x_k;
                diff -= x_j;
                denominator *= diff;

                if max_contribution_degree == 0 {
                    max_contribution_degree = 1;
                    *contribution
                        .get_mut(0)
                        .expect("must have enough coefficients") -= x_j;
                    *contribution
                        .get_mut(1)
                        .expect("must have enough coefficients") += Fr::one();
                } else {
                    let mul_by_minus_x_j: Vec<Fr> = contribution
                        .iter()
                        .map(|el| {
                            let mut tmp = *el;
                            tmp *= x_j;

                            -tmp
                        })
                        .collect();

                    contribution.insert(0, Fr::zero());
                    contribution.truncate(max_degree_plus_one);

                    assert_eq!(mul_by_minus_x_j.len(), max_degree_plus_one);
                    for (i, c) in contribution.iter_mut().enumerate() {
                        let other = mul_by_minus_x_j
                            .get(i)
                            .expect("should have enough elements");
                        *c += other;
                    }
                }
            }

            denominator = denominator.inverse().expect("denominator must be non-zero");
            for (i, this_contribution) in contribution.into_iter().enumerate() {
                let c = coeffs.get_mut(i).expect("should have enough coefficients");
                let mut tmp = this_contribution;
                tmp *= denominator;
                tmp *= y_k;
                *c += tmp;
            }
        }

        Some(coeffs)
    }
}
