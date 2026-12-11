use banderwagon::{trait_defs::*, Fr};
use salt_macros::prelude::*;
use salt_macros::{chunks_mut, thread_chunk_size};
use std::{vec, vec::Vec};

/// Computes the inner product between two scalar vectors.
pub fn inner_product(a: &[Fr], b: &[Fr]) -> Fr {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(a, b)| *a * *b).sum()
}

#[inline(always)]
pub fn powers_of(point: Fr, n: usize) -> Vec<Fr> {
    if n == 0 {
        return Vec::new();
    }
    let mut powers = Vec::with_capacity(n);
    let mut cur = Fr::one();
    powers.push(cur);
    for _ in 1..n {
        cur *= point;
        powers.push(cur);
    }
    powers
}

#[inline(always)]
pub fn powers_of_par(point: Fr, n: usize) -> Vec<Fr> {
    const MIN_PARALLEL_LEN: usize = 2048;
    if n < MIN_PARALLEL_LEN {
        return powers_of(point, n);
    }
    let mut powers = vec![Fr::zero(); n];
    let chunk_size = thread_chunk_size!(n);
    let base_powers = powers_of(point.pow([chunk_size as u64]), n.div_ceil(chunk_size));
    chunks_mut!(powers, chunk_size)
        .zip(base_powers)
        .for_each(|(chunk, base)| {
            chunk[0] = base;
            for i in 1..chunk.len() {
                chunk[i] = chunk[i - 1] * point;
            }
        });
    powers
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simple_vandemonde() {
        use ark_std::{test_rng, UniformRand};
        let r = Fr::rand(&mut test_rng());
        for (i, p) in powers_of(r, 100).into_iter().enumerate() {
            assert_eq!(p, r.pow([i as u64]));
        }
    }
}
