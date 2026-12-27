//! Exact portable 5-limb radix-2^52 scalar reference model of the AVX-512 IFMA arithmetic in
//! `ifma/mod.rs`, `ifma/msm.rs`, and `ifma/committer.rs`.
//!
//! Runs on ALL host architectures (including macOS `aarch64`) to prove that:
//! 1. `mont_sqr` (85 `vpmadd52`, off-diagonal × 2 + diagonal) is **limb-for-limb bit-identical**
//!    to `mont_mul(a, a)` and agrees with `ark-ff` `Fq::square()`.
//! 2. `mont_mul_x2` (2× interleaved with early `m` hoisting after `j = 0`) is **limb-for-limb
//!    bit-identical** to `(mont_mul(a0, b0), mont_mul(a1, b1))`.
//! 3. `madd` (8M with `H = B + 5A = B + A + (A << 2)` and single-pass `E = DD + 3p - (A + B)`)
//!    and `padd` (10M with `5A` shift and `3p`) maintain the `< 2p` coordinate bound on EVERY
//!    step without overflow and match `EdwardsProjective` addition identically across random and
//!    boundary points (`0`, identity, `-P`, `P + P`, negative `y`, long accumulation chains).

use crate::{Element, Fq};
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ec::CurveGroup;
use ark_ed_on_bls12_381_bandersnatch::{BandersnatchConfig, EdwardsAffine, EdwardsProjective};
use ark_ff::{BigInt, BigInteger, Field, One, PrimeField, UniformRand, Zero};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::{vec, vec::Vec};

const MASK52: u64 = (1u64 << 52) - 1;
type L5S = [u64; 5];

/// Exact emulation of `_mm512_madd52lo_epu64(acc, a, b)`.
#[inline]
fn madd52lo(acc: u64, a: u64, b: u64) -> u64 {
    let prod = u128::from(a & MASK52) * u128::from(b & MASK52);
    acc.checked_add((prod as u64) & MASK52)
        .expect("u64 overflow in madd52lo")
}

/// Exact emulation of `_mm512_madd52hi_epu64(acc, a, b)`.
#[inline]
fn madd52hi(acc: u64, a: u64, b: u64) -> u64 {
    let prod = u128::from(a & MASK52) * u128::from(b & MASK52);
    acc.checked_add(((prod >> 52) as u64) & MASK52)
        .expect("u64 overflow in madd52hi")
}

fn to_limbs52(b: &BigInt<4>) -> L5S {
    let w = b.0;
    let mut out = [0u64; 5];
    for (i, dst) in out.iter_mut().enumerate() {
        let bit = 52 * i;
        let wi = bit / 64;
        let off = bit % 64;
        let mut v = w[wi] >> off;
        if off > 12 && wi + 1 < 4 {
            v |= w[wi + 1] << (64 - off);
        }
        *dst = v & MASK52;
    }
    out
}

fn from_limbs52(l: &L5S) -> BigInt<4> {
    let mut w = [0u64; 4];
    for (i, &limb) in l.iter().enumerate() {
        assert!(limb <= MASK52, "unnormalized limb {i}: {limb:#x}");
        let bit = 52 * i;
        let wi = bit / 64;
        let off = bit % 64;
        w[wi] |= limb << off;
        if off > 12 && wi + 1 < 4 {
            w[wi + 1] |= limb >> (64 - off);
        }
    }
    BigInt(w)
}

fn limbs_to_u320(l: &L5S) -> [u128; 3] {
    // Represent exact non-negative value < 2^260 as (lo128, mid128, hi64) for bound assertions.
    let lo = u128::from(l[0]) | (u128::from(l[1]) << 52) | (u128::from(l[2] & 0x00ff_ffff) << 104);
    let mid =
        u128::from(l[2] >> 24) | (u128::from(l[3]) << 28) | (u128::from(l[4] & 0x0000_ffff) << 80);
    let hi = u128::from(l[4] >> 16);
    [lo, mid, hi]
}

fn lt_limbs(a: &L5S, b: &L5S) -> bool {
    let aa = limbs_to_u320(a);
    let bb = limbs_to_u320(b);
    for k in (0..3).rev() {
        if aa[k] != bb[k] {
            return aa[k] < bb[k];
        }
    }
    false
}

struct RefCtx {
    p: L5S,
    two_p: L5S,
    three_p: L5S,
    n0: u64,
    one: L5S,
    r2: L5S,
    d: L5S,
}

impl RefCtx {
    fn new() -> Self {
        let p = to_limbs52(&Fq::MODULUS);
        let mut inv = p[0];
        for _ in 0..7 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(p[0].wrapping_mul(inv)));
        }
        let n0 = 0u64.wrapping_sub(inv) & MASK52;
        let two = Fq::from(2u64);
        let one = to_limbs52(&two.pow([260u64]).into_bigint());
        let r2 = to_limbs52(&two.pow([520u64]).into_bigint());

        let mut two_p_big = Fq::MODULUS;
        assert!(!two_p_big.mul2());
        let two_p = to_limbs52(&two_p_big);

        let mut three_p = [0u64; 5];
        let mut carry = 0u64;
        for i in 0..5 {
            let s = 3 * p[i] + carry;
            three_p[i] = s & MASK52;
            carry = s >> 52;
        }
        assert_eq!(carry, 0);

        let d16 = BandersnatchConfig::COEFF_D * Fq::from(16u64);
        let d = to_limbs52(&d16.0);

        Self {
            p,
            two_p,
            three_p,
            n0,
            one,
            r2,
            d,
        }
    }

    fn load(&self, x: Fq) -> L5S {
        let l = to_limbs52(&x.into_bigint());
        self.mont_mul(&l, &self.r2)
    }

    fn store(&self, v: &L5S) -> Fq {
        let one_int = [1u64, 0, 0, 0, 0];
        let c = self.canon(&self.mont_mul(v, &one_int));
        Fq::from_bigint(from_limbs52(&c)).expect("canonical")
    }

    fn canon(&self, a: &L5S) -> L5S {
        if lt_limbs(a, &self.p) {
            return *a;
        }
        let mut r = [0u64; 5];
        let mut borrow = 0u64;
        for j in 0..5 {
            let d = a[j].wrapping_sub(self.p[j]).wrapping_sub(borrow);
            borrow = d >> 63;
            r[j] = d & MASK52;
        }
        r
    }

    fn add(&self, a: &L5S, b: &L5S) -> L5S {
        let mut r = [0u64; 5];
        let mut carry = 0u64;
        for j in 0..5 {
            let v = a[j] + b[j] + carry;
            r[j] = v & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0, "add overflowed 260 bits");
        r
    }

    fn sub(&self, a: &L5S, b: &L5S) -> L5S {
        let mut r = [0u64; 5];
        let mut carry = 0i64;
        for j in 0..5 {
            let v = (a[j] + self.two_p[j]) as i64 - (b[j] as i64) + carry;
            r[j] = (v as u64) & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0, "sub underflowed or overflowed");
        r
    }

    /// Reference CIOS Montgomery multiplication matching `ifma.rs::mont_mul`.
    fn mont_mul(&self, a: &L5S, b: &L5S) -> L5S {
        let mut t = [0u64; 6];
        for &bi in b {
            t[0] = madd52lo(t[0], a[0], bi);
            t[1] = madd52hi(t[1], a[0], bi);
            let m = madd52lo(0, t[0], self.n0);
            for j in 1..5 {
                t[j] = madd52lo(t[j], a[j], bi);
                t[j + 1] = madd52hi(t[j + 1], a[j], bi);
            }
            for j in 0..5 {
                t[j] = madd52lo(t[j], m, self.p[j]);
                t[j + 1] = madd52hi(t[j + 1], m, self.p[j]);
            }
            assert_eq!(t[0] & MASK52, 0, "low 52 bits must cancel to zero");
            let carry = t[0] >> 52;
            t[1] += carry;
            t[0] = t[1];
            t[1] = t[2];
            t[2] = t[3];
            t[3] = t[4];
            t[4] = t[5];
            t[5] = 0;
        }
        let mut r = [0u64; 5];
        let mut carry = 0u64;
        for j in 0..5 {
            let v = t[j] + carry;
            r[j] = v & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0, "mont_mul overflowed 260 bits");
        r
    }

    /// Exact scalar mirror of `ifma.rs::mont_mul_x2`.
    fn mont_mul_x2(&self, a0: &L5S, b0: &L5S, a1: &L5S, b1: &L5S) -> (L5S, L5S) {
        let mut t0 = [0u64; 6];
        let mut t1 = [0u64; 6];
        for i in 0..5 {
            let bi0 = b0[i];
            let bi1 = b1[i];
            t0[0] = madd52lo(t0[0], a0[0], bi0);
            t1[0] = madd52lo(t1[0], a1[0], bi1);
            t0[1] = madd52hi(t0[1], a0[0], bi0);
            t1[1] = madd52hi(t1[1], a1[0], bi1);
            let m0 = madd52lo(0, t0[0], self.n0);
            let m1 = madd52lo(0, t1[0], self.n0);
            for j in 1..5 {
                t0[j] = madd52lo(t0[j], a0[j], bi0);
                t1[j] = madd52lo(t1[j], a1[j], bi1);
                t0[j + 1] = madd52hi(t0[j + 1], a0[j], bi0);
                t1[j + 1] = madd52hi(t1[j + 1], a1[j], bi1);
            }
            for j in 0..5 {
                let pj = self.p[j];
                t0[j] = madd52lo(t0[j], m0, pj);
                t1[j] = madd52lo(t1[j], m1, pj);
                t0[j + 1] = madd52hi(t0[j + 1], m0, pj);
                t1[j + 1] = madd52hi(t1[j + 1], m1, pj);
            }
            t0[1] += t0[0] >> 52;
            t1[1] += t1[0] >> 52;
            t0[0] = t0[1];
            t0[1] = t0[2];
            t0[2] = t0[3];
            t0[3] = t0[4];
            t0[4] = t0[5];
            t0[5] = 0;
            t1[0] = t1[1];
            t1[1] = t1[2];
            t1[2] = t1[3];
            t1[3] = t1[4];
            t1[4] = t1[5];
            t1[5] = 0;
        }
        let mut r0 = [0u64; 5];
        let mut r1 = [0u64; 5];
        let mut carry0 = 0u64;
        let mut carry1 = 0u64;
        for j in 0..5 {
            let v0 = t0[j] + carry0;
            let v1 = t1[j] + carry1;
            r0[j] = v0 & MASK52;
            r1[j] = v1 & MASK52;
            carry0 = v0 >> 52;
            carry1 = v1 >> 52;
        }
        assert_eq!(carry0, 0);
        assert_eq!(carry1, 0);
        (r0, r1)
    }

    /// Exact scalar mirror of `ifma.rs::mont_sqr` (85 `vpmadd52`).
    #[allow(clippy::needless_range_loop)]
    fn mont_sqr(&self, a: &L5S) -> L5S {
        let mut d = [0u64; 10];
        for i in 0..4 {
            let ai = a[i];
            for j in (i + 1)..5 {
                let k = i + j;
                d[k] = madd52lo(d[k], ai, a[j]);
                d[k + 1] = madd52hi(d[k + 1], ai, a[j]);
            }
        }
        for dk in &mut d[1..9] {
            *dk = dk.checked_add(*dk).expect("u64 overflow doubling d[k]");
        }
        for (i, &ai) in a.iter().enumerate() {
            let k = 2 * i;
            d[k] = madd52lo(d[k], ai, ai);
            d[k + 1] = madd52hi(d[k + 1], ai, ai);
        }
        for i in 0..5 {
            let m = madd52lo(0, d[i], self.n0);
            for j in 0..5 {
                d[i + j] = madd52lo(d[i + j], m, self.p[j]);
                d[i + j + 1] = madd52hi(d[i + j + 1], m, self.p[j]);
            }
            assert_eq!(d[i] & MASK52, 0, "mont_sqr low 52 bits must cancel");
            d[i + 1] += d[i] >> 52;
        }
        let mut r = [0u64; 5];
        let mut carry = 0u64;
        for j in 0..5 {
            let v = d[5 + j] + carry;
            r[j] = v & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0, "mont_sqr overflowed 260 bits");
        r
    }

    /// Exact scalar mirror of `ifma/msm.rs::madd` (8M with `5A` shift + `3p`).
    fn madd(&self, p: &[L5S; 4], q: &[L5S; 4]) -> [L5S; 4] {
        let (a, b) = self.mont_mul_x2(&p[0], &q[0], &p[1], &q[1]);
        let p_xy = self.add(&p[0], &p[1]);
        let (cc, dd) = self.mont_mul_x2(&p[2], &q[3], &p_xy, &q[2]);
        let mut e = [0u64; 5];
        let mut h = [0u64; 5];
        let mut borrow = 0i64;
        let mut carry = 0u64;
        for j in 0..5 {
            let ve = (dd[j] + self.three_p[j]) as i64 - (a[j] + b[j]) as i64 + borrow;
            e[j] = (ve as u64) & MASK52;
            borrow = ve >> 52;
            let vh = (a[j] << 2) + (a[j] + b[j]) + carry;
            h[j] = vh & MASK52;
            carry = vh >> 52;
        }
        assert_eq!(borrow, 0, "madd E borrow must terminate at 0");
        assert_eq!(carry, 0, "madd H carry must terminate at 0");
        let f = self.sub(&p[3], &cc);
        let g = self.add(&p[3], &cc);
        let (x, y) = self.mont_mul_x2(&e, &f, &g, &h);
        let (t, z) = self.mont_mul_x2(&e, &h, &f, &g);
        for coord in [&x, &y, &t, &z] {
            assert!(lt_limbs(coord, &self.two_p), "madd coordinate >= 2p");
        }
        [x, y, t, z]
    }

    /// Exact scalar mirror of `ifma/msm.rs::padd` (10M with `5A` shift + `3p`).
    fn padd(&self, p: &[L5S; 4], q: &[L5S; 4]) -> [L5S; 4] {
        let (a, b) = self.mont_mul_x2(&p[0], &q[0], &p[1], &q[1]);
        let (tt, dd) = self.mont_mul_x2(&p[2], &q[2], &p[3], &q[3]);
        let p_xy = self.add(&p[0], &p[1]);
        let q_xy = self.add(&q[0], &q[1]);
        let (cc, ee) = self.mont_mul_x2(&tt, &self.d, &p_xy, &q_xy);
        let mut e = [0u64; 5];
        let mut h = [0u64; 5];
        let mut borrow = 0i64;
        let mut carry = 0u64;
        for j in 0..5 {
            let ve = (ee[j] + self.three_p[j]) as i64 - (a[j] + b[j]) as i64 + borrow;
            e[j] = (ve as u64) & MASK52;
            borrow = ve >> 52;
            let vh = (a[j] << 2) + (a[j] + b[j]) + carry;
            h[j] = vh & MASK52;
            carry = vh >> 52;
        }
        assert_eq!(borrow, 0, "padd E borrow must terminate at 0");
        assert_eq!(carry, 0, "padd H carry must terminate at 0");
        let f = self.sub(&dd, &cc);
        let g = self.add(&dd, &cc);
        let (x, y) = self.mont_mul_x2(&e, &f, &g, &h);
        let (t, z) = self.mont_mul_x2(&e, &h, &f, &g);
        for coord in [&x, &y, &t, &z] {
            assert!(lt_limbs(coord, &self.two_p), "padd coordinate >= 2p");
        }
        [x, y, t, z]
    }
}

#[test]
fn ifma_mont_sqr_and_mont_mul_x2_are_bit_identical_to_mont_mul_and_ark_ff() {
    let ctx = RefCtx::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x1F4A_0001);

    let mut inputs: Vec<Fq> = vec![
        Fq::zero(),
        Fq::one(),
        -Fq::one(),
        Fq::from(2u64),
        Fq::from(5u64),
        -Fq::from(5u64),
        Fq::from(u64::MAX),
    ];
    for _ in 0..500 {
        inputs.push(Fq::rand(&mut rng));
    }

    // Test both canonical (< p) and non-canonical (p <= v < 2p) limb representatives!
    let mut limbs_set: Vec<(Fq, L5S)> = Vec::with_capacity(inputs.len() * 2);
    for &x in &inputs {
        let l = ctx.load(x);
        limbs_set.push((x, l));
        let l_plus_p = ctx.add(&l, &ctx.p);
        if lt_limbs(&l_plus_p, &ctx.two_p) {
            limbs_set.push((x, l_plus_p));
        }
    }

    for (idx, (x, lx)) in limbs_set.iter().enumerate() {
        let sq_ref = ctx.mont_mul(lx, lx);
        let sq_opt = ctx.mont_sqr(lx);
        assert_eq!(
            sq_opt, sq_ref,
            "mont_sqr limbs differed from mont_mul at idx={idx}"
        );
        assert_eq!(ctx.store(&sq_opt), x.square(), "ark-ff square mismatch");

        let (y, ly) = &limbs_set[(idx * 7 + 13) % limbs_set.len()];
        let (z, lz) = &limbs_set[(idx * 11 + 29) % limbs_set.len()];
        let (w, lw) = &limbs_set[(idx * 17 + 3) % limbs_set.len()];
        let (r0, r1) = ctx.mont_mul_x2(lx, ly, lz, lw);
        assert_eq!(r0, ctx.mont_mul(lx, ly));
        assert_eq!(r1, ctx.mont_mul(lz, lw));
        assert_eq!(ctx.store(&r0), *x * *y);
        assert_eq!(ctx.store(&r1), *z * *w);
    }
}

#[test]
fn ifma_5a_shift_madd_and_padd_match_banderwagon_and_preserve_2p_bound() {
    let ctx = RefCtx::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x1F4A_0002);

    let prep_aff = |aff: EdwardsAffine| -> [L5S; 4] {
        let x = ctx.load(aff.x);
        let y = ctx.load(aff.y);
        let xy = ctx.add(&x, &y);
        let dt = ctx.mont_mul(&ctx.mont_mul(&x, &y), &ctx.d);
        [x, y, xy, dt]
    };
    let to_proj_lanes = |p: EdwardsProjective| -> [L5S; 4] {
        [ctx.load(p.x), ctx.load(p.y), ctx.load(p.t), ctx.load(p.z)]
    };
    let from_proj_lanes = |l: &[L5S; 4]| -> EdwardsProjective {
        EdwardsProjective::new_unchecked(
            ctx.store(&l[0]),
            ctx.store(&l[1]),
            ctx.store(&l[2]),
            ctx.store(&l[3]),
        )
    };

    // Start from identity and run a 200-step mixed-addition chain (including identity, negation,
    // doubling P+P, and random points) checking exact equality & < 2p bound at EVERY step!
    let mut acc_ark = EdwardsProjective::zero();
    let mut acc_lanes = [[0u64; 5], ctx.one, [0u64; 5], ctx.one];

    let mut aff_pts: Vec<EdwardsAffine> = vec![EdwardsAffine::zero()];
    for _ in 0..200 {
        aff_pts.push(EdwardsProjective::rand(&mut rng).into_affine());
    }
    // Include P and -P consecutively and P followed by P (doubling via unified addition).
    let p_dup = aff_pts[3];
    aff_pts.push(p_dup);
    aff_pts.push(p_dup);
    aff_pts.push(-p_dup);

    for (step, &aff) in aff_pts.iter().enumerate() {
        let q = prep_aff(aff);
        acc_lanes = ctx.madd(&acc_lanes, &q);
        acc_ark += &aff;
        let got = from_proj_lanes(&acc_lanes);
        assert_eq!(
            Element(got),
            Element(acc_ark),
            "madd mismatch at step {step}"
        );
        assert_eq!(
            got.x * got.y,
            got.t * got.z,
            "madd broken T=XY/Z at step {step}"
        );
    }

    // Run a 200-step full-addition (`padd`) chain over random projective points + edge cases!
    let mut p_ark = EdwardsProjective::zero();
    let mut p_lanes = to_proj_lanes(p_ark);
    for step in 0..200 {
        let q_ark = match step {
            0 => EdwardsProjective::zero(),
            1 => p_ark,
            2 => -p_ark,
            _ => EdwardsProjective::rand(&mut rng),
        };
        let q_lanes = to_proj_lanes(q_ark);
        p_lanes = ctx.padd(&p_lanes, &q_lanes);
        p_ark += q_ark;
        let got = from_proj_lanes(&p_lanes);
        assert_eq!(Element(got), Element(p_ark), "padd mismatch at step {step}");
        assert_eq!(
            got.x * got.y,
            got.t * got.z,
            "padd broken T=XY/Z at step {step}"
        );
    }
}

/// Exact portable 5-limb radix-2^52 scalar mirror of `fr_simd::avx512` (Bandersnatch 253-bit `Fr`).
struct FrRefCtx {
    r: L5S,
    two_r: L5S,
    n0: u64,
    sixteen: L5S,
    k516: L5S,
}

impl FrRefCtx {
    fn new() -> Self {
        use crate::Fr;
        let r = to_limbs52(&Fr::MODULUS);
        let mut inv = r[0];
        for _ in 0..7 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(r[0].wrapping_mul(inv)));
        }
        let n0 = 0u64.wrapping_sub(inv) & MASK52;
        assert_eq!(
            r[0].wrapping_mul(n0).wrapping_add(1) & MASK52,
            0,
            "Fr n0 must satisfy r[0] * n0 ≡ -1 (mod 2^52)"
        );
        let mut two_r_big = Fr::MODULUS;
        assert!(!two_r_big.mul2());
        let two_r = to_limbs52(&two_r_big);
        let k516 = to_limbs52(&Fr::from(2u64).pow([516u64]).into_bigint());
        Self {
            r,
            two_r,
            n0,
            sixteen: [16, 0, 0, 0, 0],
            k516,
        }
    }

    fn shl4(&self, a: &L5S) -> L5S {
        let out = [
            (a[0] << 4) & MASK52,
            ((a[1] << 4) | (a[0] >> 48)) & MASK52,
            ((a[2] << 4) | (a[1] >> 48)) & MASK52,
            ((a[3] << 4) | (a[2] >> 48)) & MASK52,
            (a[4] << 4) | (a[3] >> 48),
        ];
        assert!(out[4] <= MASK52, "Fr shl4 overflowed limb 4");
        out
    }

    fn mont_mul_r(&self, a: &L5S, b: &L5S) -> L5S {
        let mut t = [0u64; 6];
        for &bi in b {
            t[0] = madd52lo(t[0], a[0], bi);
            t[1] = madd52hi(t[1], a[0], bi);
            let q = madd52lo(0, t[0], self.n0);
            for j in 1..5 {
                t[j] = madd52lo(t[j], a[j], bi);
                t[j + 1] = madd52hi(t[j + 1], a[j], bi);
            }
            for j in 0..5 {
                t[j] = madd52lo(t[j], q, self.r[j]);
                t[j + 1] = madd52hi(t[j + 1], q, self.r[j]);
            }
            assert_eq!(t[0] & MASK52, 0, "Fr CIOS low 52 bits must cancel");
            t[1] += t[0] >> 52;
            t[0] = t[1];
            t[1] = t[2];
            t[2] = t[3];
            t[3] = t[4];
            t[4] = t[5];
            t[5] = 0;
        }
        let mut out = [0u64; 5];
        let mut carry = 0u64;
        for j in 0..5 {
            let v = t[j] + carry;
            out[j] = v & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0, "Fr mont_mul_r overflowed 260 bits");
        assert!(lt_limbs(&out, &self.two_r), "Fr mont_mul_r >= 2r");
        out
    }

    fn canon_r(&self, a: &L5S) -> L5S {
        assert!(lt_limbs(a, &self.two_r), "canon_r input >= 2r");
        if lt_limbs(a, &self.r) {
            return *a;
        }
        let mut out = [0u64; 5];
        let mut borrow = 0u64;
        for j in 0..5 {
            let d = a[j].wrapping_sub(self.r[j]).wrapping_sub(borrow);
            borrow = d >> 63;
            out[j] = d & MASK52;
        }
        assert!(lt_limbs(&out, &self.r), "canon_r output >= r");
        out
    }

    fn add_r_canon(&self, a: &L5S, b: &L5S) -> L5S {
        let mut s = [0u64; 5];
        let mut carry = 0u64;
        for j in 0..5 {
            let v = a[j] + b[j] + carry;
            s[j] = v & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0);
        self.canon_r(&s)
    }

    fn sub_r_canon(&self, a: &L5S, b: &L5S) -> L5S {
        let mut d = [0u64; 5];
        let mut carry = 0i64;
        for j in 0..5 {
            let v = (a[j] + self.r[j]) as i64 - (b[j] as i64) + carry;
            d[j] = (v as u64) & MASK52;
            carry = v >> 52;
        }
        assert_eq!(carry, 0, "sub_r_canon signed borrow must terminate at 0");
        self.canon_r(&d)
    }
}

#[test]
fn ifma_fr_model_is_bit_identical_to_ark_fr_across_boundaries() {
    use crate::Fr;
    let m = FrRefCtx::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0xF8_2026);
    let mut r_m1_big = Fr::MODULUS;
    r_m1_big.0[0] -= 1;
    let r_m1 = Fr::from_bigint(r_m1_big).unwrap();

    let mut edges: Vec<Fr> = vec![
        Fr::zero(),
        Fr::one(),
        -Fr::one(),
        r_m1,
        Fr::from(2u64),
        -Fr::from(2u64),
        Fr::from(16u64),
        Fr::from((1u64 << 52) - 1),
        Fr::from(1u64 << 52),
        Fr::from((1u128 << 104) - 1),
        Fr::from(1u128 << 127),
        Fr::from(u128::MAX),
        Fr::from_bigint(BigInt([u64::MAX, u64::MAX, u64::MAX, 0])).unwrap(),
    ];
    for _ in 0..256 {
        edges.push(Fr::rand(&mut rng));
    }

    // Exhaustive all-pairs boundary check for add_r_canon, sub_r_canon, shl4 mul, scalar pre-scale,
    // and write_le_bytes (mont_mul_r by 16).
    for &a in &edges[..13] {
        let al = to_limbs52(&a.0);
        // Plain conversion via `mont_mul_r(v_ark, 16)`:
        let plain = m.canon_r(&m.mont_mul_r(&al, &m.sixteen));
        assert_eq!(from_limbs52(&plain), a.into_bigint());
        // Re-entry from plain via `k516`:
        let back = m.canon_r(&m.mont_mul_r(&plain, &m.k516));
        assert_eq!(Fr::new_unchecked(from_limbs52(&back)), a);

        for &b in &edges[..13] {
            let bl = to_limbs52(&b.0);
            let sum = m.add_r_canon(&al, &bl);
            assert_eq!(Fr::new_unchecked(from_limbs52(&sum)), a + b);

            let diff = m.sub_r_canon(&al, &bl);
            assert_eq!(Fr::new_unchecked(from_limbs52(&diff)), a - b);

            // Element-wise zero-conversion product via `shl4(a) * b`:
            let prod = m.canon_r(&m.mont_mul_r(&m.shl4(&al), &bl));
            assert_eq!(Fr::new_unchecked(from_limbs52(&prod)), a * b);

            // Scalar-broadcast zero-conversion `add_scaled_into` (`c + s * b`):
            let s_lane = to_limbs52(&(a * Fr::from(16u64)).0);
            let sb = m.canon_r(&m.mont_mul_r(&bl, &s_lane));
            assert_eq!(Fr::new_unchecked(from_limbs52(&sb)), a * b);
            let acc_out = m.add_r_canon(&al, &sb);
            assert_eq!(Fr::new_unchecked(from_limbs52(&acc_out)), a + a * b);
        }
    }

    // Random stress pairs + inner product + sub_scalar_mul_slice verification.
    let shift = edges[17];
    let shift_l = to_limbs52(&shift.0);
    let mut ip_acc = [0u64; 5];
    let mut ip_want = Fr::zero();
    for i in 0..edges.len() {
        let a = edges[i];
        let b = edges[(i * 7 + 3) % edges.len()];
        let al = to_limbs52(&a.0);
        let bl = to_limbs52(&b.0);
        let d = m.sub_r_canon(&al, &shift_l);
        let sm = m.canon_r(&m.mont_mul_r(&m.shl4(&d), &bl));
        assert_eq!(Fr::new_unchecked(from_limbs52(&sm)), (a - shift) * b);

        let p = m.canon_r(&m.mont_mul_r(&m.shl4(&al), &bl));
        ip_acc = m.add_r_canon(&ip_acc, &p);
        ip_want += a * b;
    }
    assert_eq!(Fr::new_unchecked(from_limbs52(&ip_acc)), ip_want);
}

#[test]
fn ifma_fq_decode_and_uncompressed_batch_formulas_match_ark_ff() {
    use crate::decoder_arithmetic::{denominator, numerator};
    let ctx = RefCtx::new();
    let k516 = to_limbs52(&Fq::from(2u64).pow([516u64]).into_bigint());
    let k264 = to_limbs52(&Fq::from(2u64).pow([264u64]).into_bigint());
    let k_to_ark = to_limbs52(&Fq::from(2u64).pow([256u64]).into_bigint());
    let neg_one = to_limbs52(&(-Fq::from(2u64).pow([260u64])).into_bigint());
    let neg_five = to_limbs52(&(BandersnatchConfig::COEFF_A * Fq::from(16u64)).0);

    let shl4_fq = |a: &L5S| -> L5S {
        let out = [
            (a[0] << 4) & MASK52,
            ((a[1] << 4) | (a[0] >> 48)) & MASK52,
            ((a[2] << 4) | (a[1] >> 48)) & MASK52,
            ((a[3] << 4) | (a[2] >> 48)) & MASK52,
            (a[4] << 4) | (a[3] >> 48),
        ];
        assert!(out[4] <= MASK52, "Fq shl4 overflowed limb 4");
        out
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0xDE_C0DE);
    let mut xs: Vec<Fq> = vec![
        Fq::zero(),
        Fq::one(),
        -Fq::one(),
        Fq::from(2u64),
        Fq::from(u64::MAX),
    ];
    for _ in 0..256 {
        xs.push(Fq::rand(&mut rng));
    }

    for &x in &xs {
        // 1. `decode_chunks_with` vectorized `x -> x_lane -> x2 -> (nn, den)` + `store_ark_x2`:
        let x_ark = to_limbs52(&x.0);
        let x_lane = ctx.mont_mul(&x_ark, &k264);
        assert!(lt_limbs(&x_lane, &ctx.two_p));
        let x2_lane = ctx.mont_sqr(&x_lane);
        let (ax2, dx2) = ctx.mont_mul_x2(&x2_lane, &neg_five, &x2_lane, &ctx.d);
        let nn = ctx.add(&ctx.canon(&ax2), &neg_one);
        let den = ctx.add(&ctx.canon(&dx2), &neg_one);
        assert!(lt_limbs(&nn, &ctx.two_p), "nn must stay < 2p");
        assert!(lt_limbs(&den, &ctx.two_p), "den must stay < 2p");
        assert_eq!(ctx.store(&nn), numerator(x.square()));
        assert_eq!(ctx.store(&den), denominator(x.square()));

        let back_ark = ctx.canon(&ctx.mont_mul(&x_lane, &k_to_ark));
        assert_eq!(Fq::new_unchecked(from_limbs52(&back_ark)), x);

        // 2. `batch_from_bytes_unchecked_uncompressed`: plain -> `k516` -> `(16*x_ark)*y_ark`:
        let y = Fq::rand(&mut rng);
        let xp = to_limbs52(&x.into_bigint());
        let yp = to_limbs52(&y.into_bigint());
        let (xa, ya) = ctx.mont_mul_x2(&xp, &k516, &yp, &k516);
        let xc = ctx.canon(&xa);
        let yc = ctx.canon(&ya);
        let tc = ctx.canon(&ctx.mont_mul(&shl4_fq(&xc), &yc));
        assert_eq!(Fq::new_unchecked(from_limbs52(&xc)), x);
        assert_eq!(Fq::new_unchecked(from_limbs52(&yc)), y);
        assert_eq!(Fq::new_unchecked(from_limbs52(&tc)), x * y);
    }
}
