//! Scalar arithmetic shared by the point decoders (`Element::from_bytes` and `ifma`).
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::{BandersnatchConfig, EdwardsAffine, EdwardsProjective, Fq};
#[cfg(feature = "std")]
use ark_ff::{BigInt, FftField};
use ark_ff::{Field, PrimeField, Zero};
use ark_serialize::CanonicalDeserialize;

const JACOBI_K: u32 = 60;

#[inline(always)]
fn combine_shift60(f: &[u64; 4], g: &[u64; 4], a: u64, b: u64) -> [u64; 4] {
    let (a, b) = (a as u128, b as u128);
    let (mut t, mut carry) = ([0u64; 5], 0u128);
    for j in 0..4 {
        let s = a * (f[j] as u128) + b * (g[j] as u128) + carry;
        (t[j], carry) = (s as u64, s >> 64);
    }
    t[4] = carry as u64;
    core::array::from_fn(|j| (t[j] >> JACOBI_K) | (t[j + 1] << (64 - JACOBI_K)))
}

macro_rules! by_step {
    ($f0:ident, $g0:ident, $eta:ident, $jac:ident $(, $u:ident, $v:ident, $q:ident, $r:ident)?) => {{
        let odd = 0u64.wrapping_sub($g0 & 1);
        let swap = odd & (($eta >> 63) as u64);
        $jac ^= swap & (($f0 & $g0) >> 1);
        $g0 = $g0.wrapping_add($f0 & odd);
        $($q = $q.wrapping_add($u & odd); $r = $r.wrapping_add($v & odd);)?
        $f0 ^= ($f0 ^ $g0.wrapping_sub($f0)) & swap;
        $($u ^= ($u ^ $q.wrapping_sub($u)) & swap; $v ^= ($v ^ $r.wrapping_sub($v)) & swap;)?
        let sm = swap as i64;
        $eta = (($eta - 1) & !sm) | ((!$eta) & sm);
        $jac ^= ($f0 >> 1) ^ ($f0 >> 2);
        $g0 >>= 1;
        $($u <<= 1; $v <<= 1;)?
    }};
}

/// Branchless 60-bit Bernstein-Yang scalar Jacobi symbol `(a | n)` with 63-bit tail fast path.
#[inline]
fn binary_jacobi(a: [u64; 4], n: [u64; 4]) -> i8 {
    if a == [0; 4] {
        return 0;
    }
    let (mut f, mut g, mut eta, mut jac) = (n, a, -1i64, 0u64);
    while f != [1, 0, 0, 0] {
        if (f[1] | f[2] | f[3] | g[1] | g[2] | g[3] | ((f[0] | g[0]) >> 63)) == 0 {
            let (mut f0, mut g0) = (f[0], g[0]);
            while f0 != 1 {
                if g0 == 0 {
                    return 0;
                }
                by_step!(f0, g0, eta, jac);
            }
            break;
        }
        let (mut f0, mut g0, mut u, mut v, mut q, mut r) = (f[0], g[0], 1u64, 0u64, 0u64, 1u64);
        for _ in 0..JACOBI_K {
            by_step!(f0, g0, eta, jac, u, v, q, r);
        }
        (f, g) = (combine_shift60(&f, &g, u, v), combine_shift60(&f, &g, q, r));
    }
    if jac & 1 == 0 {
        1
    } else {
        -1
    }
}

#[cfg(feature = "std")]
struct SqrtTable {
    dlog_mult: u64,
    dlog_keys: [u64; 2048],
    dlog_vals: [u8; 2048],
    /// Rows `[0..2]`: `g_inv^{j*2^8}`, `g_inv^{j*2^16}`; rows `[2..6]`: `g_inv^{j * 2^{0,7,15,23}}`.
    neg_pow: [[[u64; 4]; 256]; 6],
    steps: Vec<(u8, u8)>,
    tail_sqrs: u8,
    #[cfg(target_arch = "x86_64")]
    has_bmi2_adx: bool,
}

#[cfg(all(feature = "std", target_arch = "x86_64"))]
const P: [u64; 4] = Fq::MODULUS.0;
#[cfg(all(feature = "std", target_arch = "x86_64"))]
const P_INV: u64 = 0xffff_fffe_ffff_ffff;

#[cfg(all(feature = "std", target_arch = "x86_64"))]
macro_rules! cios_mulx {
    ($p:literal, $a:literal, $b:literal, $c:literal, $d:literal, $e:literal) => {
        concat!(
            "mulx r13, rax, [",
            $p,
            "]\nadcx ",
            $a,
            ", rax\nadox ",
            $b,
            ", r13\n",
            "mulx r13, rax, [",
            $p,
            "+8]\nadcx ",
            $b,
            ", rax\nadox ",
            $c,
            ", r13\n",
            "mulx r13, rax, [",
            $p,
            "+16]\nadcx ",
            $c,
            ", rax\nadox ",
            $d,
            ", r13\n",
            "mulx r13, rax, [",
            $p,
            "+24]\nadcx ",
            $d,
            ", rax\nadox ",
            $e,
            ", r13\nadcx ",
            $e,
            ", r14\n",
        )
    };
}
#[cfg(all(feature = "std", target_arch = "x86_64"))]
macro_rules! cios_iter {
    ($off:literal, $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $ed:literal) => {
        concat!(
            "xor ",
            $ed,
            ", ",
            $ed,
            "\nmov rdx, [rsi+",
            $off,
            "]\n",
            cios_mulx!("rdi", $a, $b, $c, $d, $e),
            "mov rdx, ",
            $a,
            "\nimul rdx, r15\nxor eax, eax\n",
            cios_mulx!("rcx", $a, $b, $c, $d, $e),
        )
    };
}

/// Hand-scheduled x86_64 BMI2/ADX 4-limb CIOS Montgomery multiplication (`a * b * 2^-256 mod P`).
#[cfg(all(feature = "std", target_arch = "x86_64"))]
#[inline]
#[target_feature(enable = "bmi2,adx")]
fn fq_mul_bmi2(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (o0, o1, o2, o3): (u64, u64, u64, u64);
    // SAFETY: Caller verified `bmi2,adx`; `a`, `b`, `P` are valid 32-byte arrays and asm writes no memory.
    unsafe {
        core::arch::asm!(
            "xor r8d, r8d", "xor r9d, r9d", "xor r10d, r10d", "xor r11d, r11d", "xor r14d, r14d",
            cios_iter!(0,  "r8",  "r9",  "r10", "r11", "r12", "r12d"),
            cios_iter!(8,  "r9",  "r10", "r11", "r12", "r8",  "r8d"),
            cios_iter!(16, "r10", "r11", "r12", "r8",  "r9",  "r9d"),
            cios_iter!(24, "r11", "r12", "r8",  "r9",  "r10", "r10d"),
            "mov rax, r12", "mov r13, r8", "mov r14, r9", "mov r15, r10",
            "sub rax, [rcx]", "sbb r13, [rcx + 8]", "sbb r14, [rcx + 16]", "sbb r15, [rcx + 24]",
            "cmovnc r12, rax", "cmovnc r8, r13", "cmovnc r9, r14", "cmovnc r10, r15",
            in("rdi") a.as_ptr(), in("rsi") b.as_ptr(), in("rcx") P.as_ptr(),
            inout("r15") P_INV => _,
            out("r12") o0, out("r8") o1, out("r9") o2, out("r10") o3,
            out("r11") _, out("r13") _, out("r14") _, out("rax") _, out("rdx") _,
            options(readonly, nostack),
        );
    }
    [o0, o1, o2, o3]
}

#[cfg(feature = "std")]
macro_rules! inv_sqrt_body {
    ($self:expr, $v:expr, $mul:expr, $sqr:expr) => {{
        let (v, mut odd) = ($v, [$v; 8]);
        let v2 = $sqr(&v);
        for i in 1..8 {
            odd[i] = $mul(&odd[i - 1], &v2);
        }
        let mut s = odd[$self.steps[0].1 as usize];
        for &(sq, idx) in &$self.steps[1..] {
            for _ in 0..sq {
                s = $sqr(&s);
            }
            s = $mul(&s, &odd[idx as usize]);
        }
        for _ in 0..$self.tail_sqrs {
            s = $sqr(&s);
        }
        let b = $mul(&$sqr(&s), &v);
        let sq8 = |mut x: [u64; 4]| {
            for _ in 0..8 {
                x = $sqr(&x);
            }
            x
        };
        let b8 = sq8(b);
        let b16 = sq8(b8);
        let b24 = sq8(b16);
        let j0 = $self.dlog(b24)?;
        if j0 & 1 == 1 {
            return None;
        }
        let j1 = $self.dlog($mul(&b16, &$self.neg_pow[1][j0]))?;
        let j2 = $self.dlog($mul(
            &$mul(&b8, &$self.neg_pow[0][j0]),
            &$self.neg_pow[1][j1],
        ))?;
        let u = $mul(
            &$mul(&$self.neg_pow[2][j0 >> 1], &$self.neg_pow[3][j1]),
            &$self.neg_pow[4][j2],
        );
        let j3 = $self.dlog($mul(&b, &$sqr(&u)))?;
        s = $mul(&$mul(&s, &u), &$self.neg_pow[5][j3]);
        ($mul(&$sqr(&s), &v) == Fq::ONE.0 .0).then_some(s)
    }};
}

#[cfg(feature = "std")]
impl SqrtTable {
    fn new() -> Self {
        let g = Fq::TWO_ADIC_ROOT_OF_UNITY;
        let g24 = g.pow([1u64 << 24]);
        let mut keyed = [(0u64, 0u8); 256];
        let mut e = Fq::ONE;
        for (j, slot) in keyed.iter_mut().enumerate() {
            assert_ne!(e.0 .0[0], u64::MAX);
            *slot = (e.0 .0[0], j as u8);
            e *= g24;
        }
        let (mut dlog_keys, mut dlog_vals, mut mult) =
            ([u64::MAX; 2048], [0u8; 2048], 0x9e37_79b9_7f4a_7c15u64);
        loop {
            dlog_keys.fill(u64::MAX);
            if keyed.iter().all(|&(k, v)| {
                let s = (k.wrapping_mul(mult) >> 53) as usize;
                let ok = dlog_keys[s] == u64::MAX;
                if ok {
                    (dlog_keys[s], dlog_vals[s]) = (k, v);
                }
                ok
            }) {
                break;
            }
            mult = mult.wrapping_add(0x517c_c1b7_2722_0a95) | 1;
        }
        let g_inv = g.inverse().unwrap();
        let shifts = [8u32, 16, 0, 7, 15, 23];
        let neg_pow = core::array::from_fn(|row| {
            let (base, mut cur) = (g_inv.pow([1u64 << shifts[row]]), Fq::ONE);
            core::array::from_fn(|_| {
                let v = cur.0 .0;
                cur *= base;
                v
            })
        });
        let exp = Fq::TRACE_MINUS_ONE_DIV_TWO.0;
        let bit = |i: usize| ((exp[i / 64] >> (i % 64)) & 1) as usize;
        let mut i = 256usize;
        while i > 0 && bit(i - 1) == 0 {
            i -= 1;
        }
        let (mut steps, mut tail_sqrs) = (Vec::new(), 0u8);
        while i > 0 {
            i -= 1;
            if bit(i) == 0 {
                tail_sqrs += 1;
                continue;
            }
            let mut lo = i.saturating_sub(3);
            while bit(lo) == 0 {
                lo += 1;
            }
            let val = (lo..=i).rev().fold(0usize, |a, k| (a << 1) | bit(k));
            let n_sq = if steps.is_empty() {
                0
            } else {
                tail_sqrs + (i - lo + 1) as u8
            };
            steps.push((n_sq, (val >> 1) as u8));
            tail_sqrs = 0;
            i = lo;
        }
        Self {
            dlog_mult: mult,
            dlog_keys,
            dlog_vals,
            neg_pow,
            steps,
            tail_sqrs,
            #[cfg(target_arch = "x86_64")]
            has_bmi2_adx: std::is_x86_feature_detected!("bmi2")
                && std::is_x86_feature_detected!("adx"),
        }
    }

    #[inline(always)]
    fn dlog(&self, z: [u64; 4]) -> Option<usize> {
        let key = z[0];
        let slot = (key.wrapping_mul(self.dlog_mult) >> 53) as usize;
        (self.dlog_keys[slot] == key).then_some(self.dlog_vals[slot] as usize)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "bmi2,adx")]
    fn inv_sqrt_bmi2(&self, v: [u64; 4]) -> Option<[u64; 4]> {
        inv_sqrt_body!(self, v, fq_mul_bmi2, |a| fq_mul_bmi2(a, a))
    }

    #[inline]
    fn inv_sqrt(&self, v: Fq) -> Option<Fq> {
        #[cfg(target_arch = "x86_64")]
        if self.has_bmi2_adx {
            // SAFETY: `has_bmi2_adx` verified BMI2 and ADX CPU features.
            return unsafe { self.inv_sqrt_bmi2(v.0 .0) }.map(|w| Fq::new_unchecked(BigInt(w)));
        }
        let mul = |a: &[u64; 4], b: &[u64; 4]| {
            (Fq::new_unchecked(BigInt(*a)) * Fq::new_unchecked(BigInt(*b)))
                .0
                 .0
        };
        let sqr = |a: &[u64; 4]| Fq::new_unchecked(BigInt(*a)).square().0 .0;
        inv_sqrt_body!(self, v.0 .0, mul, sqr).map(|w| Fq::new_unchecked(BigInt(w)))
    }
}

/// Square root of `n / d` without computing `d⁻¹` on `std` (`s = (n·d)^(-1/2)`, return `s·n`).
#[inline]
pub(crate) fn sqrt_ratio(n: Fq, d: Fq) -> Option<Fq> {
    if n.is_zero() {
        return Some(Fq::zero());
    }
    #[cfg(feature = "std")]
    {
        static TABLE: std::sync::OnceLock<SqrtTable> = std::sync::OnceLock::new();
        Some(TABLE.get_or_init(SqrtTable::new).inv_sqrt(n * d)? * n)
    }
    #[cfg(not(feature = "std"))]
    {
        (n * d.inverse()?).sqrt()
    }
}

#[inline]
pub(crate) fn numerator(x_sq: Fq) -> Fq {
    BandersnatchConfig::mul_by_a(x_sq) - Fq::ONE
}
#[inline]
pub(crate) fn denominator(x_sq: Fq) -> Fq {
    BandersnatchConfig::COEFF_D * x_sq - Fq::ONE
}
#[inline]
pub(crate) fn subgroup_check(x_sq: Fq) -> bool {
    // Montgomery factor `R = 2^256 = (2^128)^2` is a square mod `q`, so `(a*R | q) == (a | q)`.
    binary_jacobi(
        (Fq::ONE - BandersnatchConfig::mul_by_a(x_sq)).0 .0,
        Fq::MODULUS.0,
    ) == 1
}
#[inline]
pub(crate) fn decode_uncompressed_unchecked(bytes: &[u8; 64]) -> EdwardsProjective {
    let p = EdwardsAffine::deserialize_uncompressed_unchecked(&bytes[..]).expect("unchecked point");
    debug_assert!(p.is_on_curve());
    p.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;

    #[test]
    fn sqrt_ratio_and_jacobi_match_ark() {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x55);
        for x in [
            Fq::zero(),
            Fq::ONE,
            -Fq::ONE,
            Fq::from(2u64),
            Fq::from(7u64),
        ] {
            assert_eq!(
                binary_jacobi(x.0 .0, Fq::MODULUS.0) == 1,
                x.legendre().is_qr()
            );
            let r = sqrt_ratio(x, Fq::ONE);
            assert!(r.is_some() == x.sqrt().is_some() && r.is_none_or(|y| y.square() == x));
        }
        for _ in 0..256 {
            let (n, d) = (Fq::rand(&mut rng), Fq::rand(&mut rng));
            if d.is_zero() {
                continue;
            }
            let (ratio, got) = (n * d.inverse().unwrap(), sqrt_ratio(n, d));
            assert!(
                got.is_some() == ratio.sqrt().is_some() && got.is_none_or(|y| y.square() == ratio)
            );
            assert_eq!(
                binary_jacobi(n.0 .0, Fq::MODULUS.0) == 1,
                n.legendre().is_qr()
            );
        }
    }
}
