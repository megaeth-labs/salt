//! 8-lane (2× interleaved = 16-wide) AVX-512 IFMA vector arithmetic over the Bandersnatch scalar
//! field `Fr` (253-bit prime, 5 × 52-bit limbs, `R_lane = 2^260`), with 100% bit-identical
//! portable scalar fallbacks on non-IFMA hosts.
//!
//! # Zero-Conversion Arkworks Montgomery Trick
//!
//! Every [`Fr`] in memory is 32 bytes (4 × `u64` words) storing canonical `x · 2^256 mod r < r`
//! (`R_ark = 2^256`). Because `R_lane = 2^260 = 16 · R_ark` and `R_lane / r ≈ 140.5`, loading
//! 16 consecutive `Fr` values via 8 × 64-byte loads + one `transpose8` splits them directly into
//! two 8-lane groups `(even, odd)` with zero Montgomery conversion:
//! - For scalar multiplication `s * v[i]`, we pre-scale `s` ONCE outside the loop to
//!   `s_lane = (s · 16) · 2^256 mod r = s · 2^260 mod r`; then
//!   `mont_mul_r(v_ark, s_lane) = (v · 2^256) · (s · 2^260) · 2^-260 = (s · v) · 2^256 mod r`
//!   lands directly in ark's exact `R = 2^256` Montgomery form!
//! - For element-wise multiplication `a[i] * b[i]`, shifting one operand left by 4 bits
//!   (`16 · a_ark < 16 r`, fitting in 5 × 52-bit limbs since `r < 2^253`) computes
//!   `mont_mul_r(16 · a_ark, b_ark) = (a · b) · 2^256 mod r < 1.12 r < 2r` directly in ark form!
//! - For canonical little-endian byte output (`write_le_bytes`), multiplying by constant `16`
//!   computes `mont_mul_r(v_ark, 16) = (v · 2^256) · 16 · 2^-260 = v mod r` (plain canonical
//!   integer) in one lane multiplication!

use ark_ed_on_bls12_381_bandersnatch::Fr;
use ark_ff::{Field, PrimeField, Zero};

/// Adds `scalar * values[i]` into `acc[i]` element-wise in place (`acc.len() == values.len()`).
///
/// Dispatches to 16-wide (2× interleaved 8-lane) AVX-512 IFMA on `x86_64` when available.
#[inline]
pub fn add_scaled_into(acc: &mut [Fr], values: &[Fr], scalar: Fr) {
    assert_eq!(
        acc.len(),
        values.len(),
        "fr_simd::add_scaled_into requires matching slice lengths"
    );
    if acc.is_empty() || scalar.is_zero() {
        return;
    }
    if scalar == Fr::ONE {
        add_assign(acc, values);
        return;
    }
    if scalar == -Fr::ONE {
        sub_assign(acc, values);
        return;
    }

    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if acc.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        unsafe { crate::ifma::fr::add_scaled_into(acc, values, scalar) };
        return;
    }

    for (dst, &v) in acc.iter_mut().zip(values) {
        *dst += scalar * v;
    }
}

/// Element-wise `lhs[i] += rhs[i]` in place (`lhs.len() == rhs.len()`).
#[inline]
pub fn add_assign(lhs: &mut [Fr], rhs: &[Fr]) {
    assert_eq!(
        lhs.len(),
        rhs.len(),
        "fr_simd::add_assign requires matching slice lengths"
    );
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if lhs.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        unsafe { crate::ifma::fr::add_assign(lhs, rhs) };
        return;
    }

    for (dst, &r) in lhs.iter_mut().zip(rhs) {
        *dst += r;
    }
}

/// Element-wise `lhs[i] -= rhs[i]` in place (`lhs.len() == rhs.len()`).
#[inline]
pub fn sub_assign(lhs: &mut [Fr], rhs: &[Fr]) {
    assert_eq!(
        lhs.len(),
        rhs.len(),
        "fr_simd::sub_assign requires matching slice lengths"
    );
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if lhs.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        unsafe { crate::ifma::fr::sub_assign(lhs, rhs) };
        return;
    }

    for (dst, &r) in lhs.iter_mut().zip(rhs) {
        *dst -= r;
    }
}

/// Element-wise `values[i] *= scalar` in place.
#[inline]
pub fn mul_assign_scalar(values: &mut [Fr], scalar: Fr) {
    if values.is_empty() || scalar == Fr::ONE {
        return;
    }
    if scalar.is_zero() {
        values.fill(Fr::zero());
        return;
    }
    if scalar == -Fr::ONE {
        for v in values.iter_mut() {
            *v = -*v;
        }
        return;
    }

    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if values.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        unsafe { crate::ifma::fr::mul_assign_scalar(values, scalar) };
        return;
    }

    for v in values.iter_mut() {
        *v *= scalar;
    }
}

/// Computes `out[i] = (values[i] - shift) * multipliers[i]` for all `i` in lock-step.
///
/// Used to vectorize `LagrangeBasis::divide_by_linear_vanishing` without branches.
#[inline]
pub fn sub_scalar_mul_slice(out: &mut [Fr], values: &[Fr], shift: Fr, multipliers: &[Fr]) {
    assert_eq!(out.len(), values.len());
    assert_eq!(out.len(), multipliers.len());

    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if out.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        unsafe { crate::ifma::fr::sub_scalar_mul_slice(out, values, shift, multipliers) };
        return;
    }

    for ((dst, &v), &m) in out.iter_mut().zip(values).zip(multipliers) {
        *dst = (v - shift) * m;
    }
}

/// Computes the exact field inner product `Σ a[i] * b[i]` (`a.len() == b.len()`).
#[inline]
pub fn inner_product(a: &[Fr], b: &[Fr]) -> Fr {
    assert_eq!(
        a.len(),
        b.len(),
        "fr_simd::inner_product requires matching slice lengths"
    );
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if a.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        return unsafe { crate::ifma::fr::inner_product(a, b) };
    }

    let mut acc = Fr::zero();
    for (&x, &y) in a.iter().zip(b) {
        acc += x * y;
    }
    acc
}

/// Writes the canonical 32-byte little-endian representation of every element in `values` into
/// `out` (`out.len() == 32 * values.len()`).
#[inline]
pub fn write_le_bytes(values: &[Fr], out: &mut [u8]) {
    assert_eq!(
        out.len(),
        values.len() * 32,
        "output buffer length must equal 32 * slice length"
    );
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if values.len() >= 16 && crate::ifma::available() {
        // SAFETY: `crate::ifma::available()` verified `avx512f + avx512ifma`.
        unsafe { crate::ifma::fr::write_le_bytes(values, out) };
        return;
    }

    for (bytes, value) in out.chunks_exact_mut(32).zip(values) {
        let limbs = value.into_bigint().0;
        for (dst, limb) in bytes.chunks_exact_mut(8).zip(limbs) {
            dst.copy_from_slice(&limb.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{BigInt, One, UniformRand};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::vec;
    use std::vec::Vec;

    fn edge_scalars(n: usize, seed: u64) -> Vec<Fr> {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut r_minus_1 = Fr::MODULUS;
        r_minus_1.0[0] -= 1;
        let r_m1 = Fr::from_bigint(r_minus_1).unwrap();
        let edges = [
            Fr::zero(),
            Fr::one(),
            -Fr::one(),
            r_m1,
            Fr::from(2u64),
            -Fr::from(2u64),
            Fr::from(16u64),
            Fr::from((1u64 << 52) - 1),
            Fr::from(1u64 << 52),
            Fr::from(u64::MAX),
            Fr::from(1u128 << 127),
            Fr::from(u128::MAX),
            Fr::from_bigint(BigInt([0, 0, 0, 1u64 << 60])).unwrap_or(r_m1),
            Fr::from_bigint(BigInt([u64::MAX, u64::MAX, u64::MAX, 0])).unwrap(),
        ];
        (0..n)
            .map(|i| {
                if i < edges.len() {
                    edges[i]
                } else {
                    Fr::rand(&mut rng)
                }
            })
            .collect()
    }

    #[test]
    fn fr_simd_ops_match_scalar_across_lengths_and_boundaries() {
        for n in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 48, 255, 256, 257] {
            let a = edge_scalars(n, 0xF001 + n as u64);
            let b = edge_scalars(n, 0xF101 + n as u64);
            let c = edge_scalars(n, 0xF201 + n as u64);

            for scalar in [
                Fr::zero(),
                Fr::one(),
                -Fr::one(),
                Fr::from(2u64),
                Fr::from((1u64 << 52) - 1),
                Fr::from(1u128 << 127),
                -Fr::from(17u64),
            ] {
                let mut got = a.clone();
                add_scaled_into(&mut got, &b, scalar);
                let mut want = a.clone();
                for (d, &v) in want.iter_mut().zip(&b) {
                    *d += scalar * v;
                }
                assert_eq!(got, want, "add_scaled_into n={n}");

                let mut m_got = a.clone();
                mul_assign_scalar(&mut m_got, scalar);
                let m_want: Vec<Fr> = a.iter().map(|&x| x * scalar).collect();
                assert_eq!(m_got, m_want, "mul_assign_scalar n={n}");
            }

            let mut add_got = a.clone();
            add_assign(&mut add_got, &b);
            let add_want: Vec<Fr> = a.iter().zip(&b).map(|(&x, &y)| x + y).collect();
            assert_eq!(add_got, add_want, "add_assign n={n}");

            let mut sub_got = a.clone();
            sub_assign(&mut sub_got, &b);
            let sub_want: Vec<Fr> = a.iter().zip(&b).map(|(&x, &y)| x - y).collect();
            assert_eq!(sub_got, sub_want, "sub_assign n={n}");

            let shift = if n > 0 { a[n / 2] } else { Fr::one() };
            let mut sm_got = vec![Fr::zero(); n];
            sub_scalar_mul_slice(&mut sm_got, &a, shift, &c);
            let sm_want: Vec<Fr> = a.iter().zip(&c).map(|(&v, &m)| (v - shift) * m).collect();
            assert_eq!(sm_got, sm_want, "sub_scalar_mul_slice n={n}");

            let ip_got = inner_product(&a, &b);
            let ip_want: Fr = a.iter().zip(&b).map(|(&x, &y)| x * y).sum();
            assert_eq!(ip_got, ip_want, "inner_product n={n}");

            let mut bytes_got = vec![0u8; n * 32];
            write_le_bytes(&a, &mut bytes_got);
            for (chunk, &val) in bytes_got.chunks_exact(32).zip(&a) {
                let mut expected = [0u8; 32];
                for (dst, limb) in expected.chunks_exact_mut(8).zip(val.into_bigint().0) {
                    dst.copy_from_slice(&limb.to_le_bytes());
                }
                assert_eq!(chunk, expected, "write_le_bytes n={n}");
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn avx512_fr_mont_mul_r_x2_and_ctx_match_ark_fr() {
        if !crate::element::tests::lanes_under_test() {
            return;
        }
        let m = crate::ifma::fr::fr_ctx();
        let xs = edge_scalars(32, 0xA512);
        let ys = edge_scalars(32, 0xB512);
        let zs = edge_scalars(32, 0xC512);
        // SAFETY: `lanes_under_test()` returned true, so the host has AVX-512 IFMA.
        unsafe {
            let mut got_scaled = xs.clone();
            crate::ifma::fr::add_scaled_into(&mut got_scaled, &ys, -Fr::from(19u64));
            let want_scaled: Vec<Fr> = xs
                .iter()
                .zip(&ys)
                .map(|(&a, &b)| a + (-Fr::from(19u64)) * b)
                .collect();
            assert_eq!(got_scaled, want_scaled);

            let mut got_add = xs.clone();
            crate::ifma::fr::add_assign(&mut got_add, &ys);
            let want_add: Vec<Fr> = xs.iter().zip(&ys).map(|(&a, &b)| a + b).collect();
            assert_eq!(got_add, want_add);

            let mut got_sub = xs.clone();
            crate::ifma::fr::sub_assign(&mut got_sub, &ys);
            let want_sub: Vec<Fr> = xs.iter().zip(&ys).map(|(&a, &b)| a - b).collect();
            assert_eq!(got_sub, want_sub);

            let mut got_mul = xs.clone();
            crate::ifma::fr::mul_assign_scalar(&mut got_mul, Fr::from(37u64));
            let want_mul: Vec<Fr> = xs.iter().map(|&a| a * Fr::from(37u64)).collect();
            assert_eq!(got_mul, want_mul);

            let mut got_sm = vec![Fr::zero(); xs.len()];
            crate::ifma::fr::sub_scalar_mul_slice(&mut got_sm, &xs, xs[5], &zs);
            let want_sm: Vec<Fr> = xs
                .iter()
                .zip(&zs)
                .map(|(&v, &mult)| (v - xs[5]) * mult)
                .collect();
            assert_eq!(got_sm, want_sm);

            let got_ip = crate::ifma::fr::inner_product(&xs, &ys);
            let want_ip: Fr = xs.iter().zip(&ys).map(|(&a, &b)| a * b).sum();
            assert_eq!(got_ip, want_ip);

            let mut got_bytes = vec![0u8; xs.len() * 32];
            crate::ifma::fr::write_le_bytes(&xs, &mut got_bytes);
            for (chunk, &val) in got_bytes.chunks_exact(32).zip(&xs) {
                let mut want = [0u8; 32];
                for (dst, limb) in want.chunks_exact_mut(8).zip(val.into_bigint().0) {
                    dst.copy_from_slice(&limb.to_le_bytes());
                }
                assert_eq!(chunk, want);
            }

            // Direct `mont_mul_r` vs `mont_mul_r_x2` check on raw canonical 5-limb `Fr` inputs.
            let a0 = crate::ifma::bcast(&crate::ifma::to_limbs52(&xs[1].0));
            let b0 = crate::ifma::bcast(&crate::ifma::to_limbs52(&(ys[2] * Fr::from(16u64)).0));
            let a1 = crate::ifma::bcast(&crate::ifma::to_limbs52(&xs[3].0));
            let b1 = crate::ifma::bcast(&crate::ifma::to_limbs52(&(ys[4] * Fr::from(16u64)).0));
            let (p0, p1) = crate::ifma::fr::mont_mul_r_x2(m, &a0, &b0, &a1, &b1);
            assert_eq!(
                crate::ifma::to_words(&p0),
                crate::ifma::to_words(&crate::ifma::fr::mont_mul_r(m, &a0, &b0))
            );
            assert_eq!(
                crate::ifma::to_words(&p1),
                crate::ifma::to_words(&crate::ifma::fr::mont_mul_r(m, &a1, &b1))
            );
        }
    }
}
