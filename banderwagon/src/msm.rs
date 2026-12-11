//! Precomputed wNAF multi-scalar multiplication.
use crate::Element;
use ark_ec::scalar_mul::wnaf::WnafContext;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsProjective, Fr};
use ark_ff::Zero;
use salt_macros::{iter, prelude::*};
use std::vec::Vec;

#[derive(Clone, Debug)]
pub struct MSMPrecompWnaf {
    window_size: usize,
    tables: Vec<Vec<EdwardsProjective>>,
}

impl MSMPrecompWnaf {
    pub fn new(bases: &[Element], window_size: usize) -> Self {
        let ctx = WnafContext::new(window_size);
        let tables = bases.iter().map(|b| ctx.table(b.0)).collect();
        Self {
            window_size,
            tables,
        }
    }

    pub fn mul_index(&self, scalar: Fr, index: usize) -> Element {
        let ctx = WnafContext::new(self.window_size);
        Element(ctx.mul_with_table(&self.tables[index], &scalar).unwrap())
    }

    pub fn mul(&self, scalars: &[Fr]) -> Element {
        let ctx = WnafContext::new(self.window_size);
        Element(
            scalars
                .iter()
                .zip(&self.tables)
                .filter(|(s, _)| !s.is_zero())
                .map(|(s, t)| ctx.mul_with_table(t, s).unwrap())
                .sum(),
        )
    }

    pub fn mul_par(&self, scalars: &[Fr]) -> Element {
        let ctx = WnafContext::new(self.window_size);
        Element(
            iter!(scalars)
                .zip(iter!(&self.tables))
                .filter(|(s, _)| !s.is_zero())
                .map(|(s, t)| ctx.mul_with_table(t, s).unwrap())
                .sum(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multi_scalar_mul;

    #[test]
    fn correctness_smoke_test() {
        let crs: Vec<_> = (1..=256u64)
            .map(|i| Element::prime_subgroup_generator() * Fr::from(i))
            .collect();
        let scalars: Vec<_> = (1..=256u64).map(|i| -Fr::from(i)).collect();
        let want = multi_scalar_mul(&crs, &scalars);
        let pre = MSMPrecompWnaf::new(&crs, 12);
        assert_eq!((want, want), (pre.mul(&scalars), pre.mul_par(&scalars)));
    }
}
