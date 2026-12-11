//! Bandersnatch degree-2 GLV endomorphism ($\psi^2 + 2 = 0$) and scalar decomposition.
//!
//! For every point $P$ in the Banderwagon subgroup $\mathbb{G}_r \cup (\mathbb{G}_r + (0,-1))$,
//! $\psi(P) = [\lambda_{\text{even}}] P$ with $\lambda_{\text{even}}^2 \equiv -2 \pmod r$.
//! Every scalar $k \in \mathbb{F}_r$ decomposes as $k \equiv k_1 + k_2 \lambda_{\text{even}} \pmod r$
//! with $|k_1|, |k_2| < 2^{127}$.
use ark_ed_on_bls12_381_bandersnatch::{EdwardsProjective, Fq, Fr};
use ark_ff::{BigInt, Field, PrimeField};
/// Short lattice basis $v_1 = (a_1, -b_1)$, $v_2 = (2 b_1, a_1)$ with $a_1^2 + 2 b_1^2 = r$.
const A1: u128 = 0x555f_e200_4be6_928e_4b02_f94a_9789_181f;
const B1: u128 = 0x0814_b3ee_e55e_8f5d_f8e2_591a_23d6_1f44;
/// $\lfloor a_1 \cdot 2^{254} / r + 1/2 \rfloor$ and $\lfloor b_1 \cdot 2^{254} / r + 1/2 \rfloor$.
const G1: u128 = 0xbc87_7d6c_1507_3d8c_b7ae_b1de_8fd1_d1f0;
const G2: u128 = 0x11d8_3c49_f61d_9ef7_a64e_dd79_d51d_da2b;
/// Endomorphism curve constants: $b = \sqrt{2}-1$, $c_1 = \sqrt{2}+1$, $K = \sqrt{-8}/4$.
pub(crate) const ENDO_B: Fq = Fq::new(BigInt([
    0x11f0_feb1_e8da_ef4b,
    0x2516_918b_f263_6728,
    0xd149_cacd_a650_bd7d,
    0x2123_b4c7_a719_56a2,
]));
pub(crate) const ENDO_C1: Fq = Fq::new(BigInt([
    0x11f0_feb1_e8da_ef4d,
    0x2516_918b_f263_6728,
    0xd149_cacd_a650_bd7d,
    0x2123_b4c7_a719_56a2,
]));
pub(crate) const ENDO_K: Fq = Fq::new(BigInt([
    0x96cf_8224_5cf9_382d,
    0x32bd_cb06_721c_5892,
    0x0fd8_97a1_6bf2_b9e1,
    0x5028_1ac0_f92f_c1b2,
]));
/// Exact rounded quotient $\lfloor (k \cdot g + 2^{253}) / 2^{254} \rfloor$ for 256-bit `k` and 128-bit `g`.
#[inline(always)]
fn mul_round_shr254(k: &[u64; 4], g: u128) -> u128 {
    let gl = g as u64 as u128;
    let gh = g >> 64;
    // Schoolbook 4x2 limbs -> 6 limbs (384 bits), only limbs 3..5 needed after carry propagation.
    let mut t = [0u128; 6];
    for (i, &ki) in k.iter().enumerate() {
        let kw = ki as u128;
        let p0 = kw * gl;
        let p1 = kw * gh;
        t[i] += p0 & 0xffff_ffff_ffff_ffff;
        t[i + 1] += (p0 >> 64) + (p1 & 0xffff_ffff_ffff_ffff);
        t[i + 2] += p1 >> 64;
    }
    // Add rounding bit 2^253 = bit 61 of limb 3.
    t[3] += 1u128 << 61;
    let mut carry = 0u128;
    for limb in &mut t {
        let s = *limb + carry;
        *limb = s & 0xffff_ffff_ffff_ffff;
        carry = s >> 64;
    }
    // Shift right by 254 = 3*64 + 62 bits.
    (t[3] >> 62) | (t[4] << 2) | (t[5] << 66)
}
/// Decomposes `s` into `(k1, k2)` with $|k_1|, |k_2| < 2^{127}$ and $k_1 + k_2 \lambda_{\text{even}} \equiv s \pmod r$.
#[inline]
pub(crate) fn decompose(s: &Fr) -> (i128, i128) {
    let w = s.into_bigint().0;
    let c1 = mul_round_shr254(&w, G1);
    let c2 = mul_round_shr254(&w, G2);
    // k1 = k - c1*A1 - c2*(2*B1); exact integer fits in i128, so wrapping mod 2^128 recovers it.
    let k_lo = (w[0] as u128) | ((w[1] as u128) << 64);
    let k1 = k_lo
        .wrapping_sub(c1.wrapping_mul(A1))
        .wrapping_sub(c2.wrapping_mul(B1 << 1)) as i128;
    let k2 = c1.wrapping_mul(B1).wrapping_sub(c2.wrapping_mul(A1)) as i128;
    (k1, k2)
}
/// Projective Bandersnatch endomorphism $\psi(X:Y:T:Z) = [\lambda_{\text{even}}] P$ (2S + 8M).
#[inline]
pub(crate) fn endomorphism_proj(p: &EdwardsProjective) -> EdwardsProjective {
    let y2 = p.y.square();
    let z2 = p.z.square();
    let by2 = ENDO_B * y2;
    let c1z2 = ENDO_C1 * z2;
    let nx = ENDO_K * p.x * (c1z2 - by2);
    let dx = p.y * z2;
    let ny = c1z2 - y2;
    let dy = z2 + by2;
    EdwardsProjective::new_unchecked(nx * dy, ny * dx, nx * ny, dx * dy)
}
/// 4-bit wNAF decomposition of a `< 2^127` non-negative integer (odd digits in `[-7, 7]`).
#[inline]
pub(crate) fn wnaf4(mut n: u128) -> ([i8; 128], usize) {
    let (mut out, mut len) = ([0i8; 128], 0usize);
    while n > 0 {
        if n & 1 != 0 {
            let mut d = (n & 15) as i8;
            if d >= 8 {
                d -= 16;
                n = n.wrapping_add((-d) as u128);
            } else {
                n -= d as u128;
            }
            out[len] = d;
        }
        n >>= 1;
        len += 1;
    }
    (out, len)
}
/// Scalar multiplication `s * p` using Bandersnatch GLV 2-scalar 4-bit wNAF (127 bits, ~51 adds).
pub(crate) fn mul_glv(p: EdwardsProjective, s: Fr) -> EdwardsProjective {
    let (k1, k2) = decompose(&s);
    let (p1, (w1, l1)) = (if k1 < 0 { -p } else { p }, wnaf4(k1.unsigned_abs()));
    let q = endomorphism_proj(&p);
    let (p2, (w2, l2)) = (if k2 < 0 { -q } else { q }, wnaf4(k2.unsigned_abs()));
    let build = |base: EdwardsProjective| {
        let d2 = base + base;
        let t3 = base + d2;
        let t5 = t3 + d2;
        [base, t3, t5, t5 + d2]
    };
    let (t1, t2) = (build(p1), build(p2));
    let mut acc = EdwardsProjective::default();
    for i in (0..l1.max(l2)).rev() {
        acc += acc;
        if w1[i] != 0 {
            let e = t1[(w1[i].unsigned_abs() >> 1) as usize];
            acc = if w1[i] > 0 { acc + e } else { acc - e };
        }
        if w2[i] != 0 {
            let e = t2[(w2[i].unsigned_abs() >> 1) as usize];
            acc = if w2[i] > 0 { acc + e } else { acc - e };
        }
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Element;
    use ark_ec::{CurveGroup, PrimeGroup};
    use ark_ff::{One, UniformRand, Zero};
    use rand_chacha::rand_core::SeedableRng;
    use std::vec;
    const LAMBDA_EVEN: Fr = Fr::new(BigInt([
        0xa3bf_e574_a0f3_08dc,
        0x2fca_e947_0373_ff02,
        0x1ed6_2cab_d72f_aed5,
        0x0946_75f8_802d_babe,
    ]));
    fn i128_to_fr(v: i128) -> Fr {
        let m = Fr::from(v.unsigned_abs());
        if v < 0 {
            -m
        } else {
            m
        }
    }
    #[test]
    fn glv_decompose_and_endomorphism_match() {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x61);
        let mut scalars = vec![
            Fr::zero(),
            Fr::one(),
            -Fr::one(),
            -Fr::from(2u64),
            LAMBDA_EVEN,
            -LAMBDA_EVEN,
        ];
        scalars.extend((0..500).map(|_| Fr::rand(&mut rng)));
        for s in scalars {
            let (k1, k2) = decompose(&s);
            assert!(k1.unsigned_abs() < (1u128 << 127));
            assert!(k2.unsigned_abs() < (1u128 << 127));
            assert_eq!(i128_to_fr(k1) + i128_to_fr(k2) * LAMBDA_EVEN, s);
        }
        let g = EdwardsProjective::generator();
        let t2 = EdwardsProjective::from(
            ark_ed_on_bls12_381_bandersnatch::EdwardsAffine::new_unchecked(Fq::zero(), -Fq::one()),
        );
        for k in [0u64, 1, 2, 7, 42, 999_999] {
            let p = g * Fr::from(k);
            assert_eq!(endomorphism_proj(&p), p * LAMBDA_EVEN);
            let pt = p + t2;
            assert_eq!(endomorphism_proj(&pt), pt * LAMBDA_EVEN);
            let s = Fr::rand(&mut rng);
            assert_eq!(Element(mul_glv(p, s)), Element(p * s));
            assert_eq!(Element(mul_glv(pt, s)), Element(pt * s));
        }
        assert!(endomorphism_proj(&EdwardsProjective::zero()).is_zero());
        assert!(endomorphism_proj(&t2).is_zero());
        assert_eq!(
            Element(endomorphism_proj(&g)).0.into_affine(),
            Element(g * LAMBDA_EVEN).0.into_affine()
        );
    }
}
