//! Scalar arithmetic shared by the point decoders (`Element::from_bytes` and `ifma`).
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::{
    BandersnatchConfig, EdwardsAffine, EdwardsProjective, Fq, Fr,
};
#[cfg(feature = "std")]
use ark_ff::FftField;
use ark_ff::{BigInt, Field, PrimeField, Zero};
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
            ", r13\n",
            "adcx ",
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
#[cfg(all(feature = "std", target_arch = "x86_64"))]
macro_rules! sqr_red_step {
    ($t0:literal, $t0d:literal, $t1:literal, $t2:literal, $t3:literal, $hi:literal $(, $prev_c:literal)?) => {
        concat!(
            "mov rdx, ", $t0, "\nimul rdx, rsi\nxor eax, eax\n",
            "mulx rdi, rax, [rcx]\nadcx ", $t0, ", rax\nadox ", $t1, ", rdi\n",
            "mulx rdi, rax, [rcx + 8]\nadcx ", $t1, ", rax\nadox ", $t2, ", rdi\n",
            "mulx rdi, rax, [rcx + 16]\nadcx ", $t2, ", rax\nadox ", $t3, ", rdi\n",
            "mulx rdi, rax, [rcx + 24]\nadcx ", $t3, ", rax\n",
            "mov ", $t0d, ", 0\nadox ", $t0, ", rdi\nadc ", $t0, ", 0\n",
            $("add ", $t0, ", ", $prev_c, "\n",)?
            "add ", $hi, ", ", $t0, "\n",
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
/// Hand-scheduled x86_64 BMI2/ADX 4-limb SOS Montgomery squaring (`a^2 * 2^-256 mod P`, 26 `mulx`).
#[cfg(all(feature = "std", target_arch = "x86_64"))]
#[inline]
#[target_feature(enable = "bmi2,adx")]
fn fq_sqr_bmi2(a: &[u64; 4]) -> [u64; 4] {
    let (o0, o1, o2, o3): (u64, u64, u64, u64);
    // SAFETY: Caller verified `bmi2,adx`; `a`, `P` are valid 32-byte arrays (`a < P < 2^255`) and asm writes no memory.
    unsafe {
        core::arch::asm!(
            "mov rdx, [rdi]",
            "mulx r10, r9, [rdi + 8]",
            "mulx r11, rax, [rdi + 16]", "add r10, rax",
            "mulx r12, rax, [rdi + 24]", "adc r11, rax", "adc r12, 0",
            "xor r13d, r13d",
            "mov rdx, [rdi + 8]",
            "mulx rsi, rax, [rdi + 16]", "adcx r11, rax", "adox r12, rsi",
            "mulx rsi, rax, [rdi + 24]", "adcx r12, rax", "adox r13, rsi",
            "mov eax, 0", "adcx r13, rax",
            "mov rdx, [rdi + 16]",
            "mulx r14, rax, [rdi + 24]", "add r13, rax", "adc r14, 0",
            "xor r15d, r15d",
            "add r9, r9", "adc r10, r10", "adc r11, r11", "adc r12, r12",
            "adc r13, r13", "adc r14, r14", "adc r15, 0",
            "mov rdx, [rdi]", "mulx rsi, r8, rdx", "xor eax, eax", "adcx r9, rsi",
            "mov rdx, [rdi + 8]", "mulx rsi, rax, rdx", "adcx r10, rax", "adcx r11, rsi",
            "mov rdx, [rdi + 16]", "mulx rsi, rax, rdx", "adcx r12, rax", "adcx r13, rsi",
            "mov rdx, [rdi + 24]", "mulx rsi, rax, rdx", "adcx r14, rax", "adcx r15, rsi",
            "movabs rsi, 0xfffffffeffffffff",
            sqr_red_step!("r8",  "r8d",  "r9",  "r10", "r11", "r12"),
            "mov r8d, 0", "adc r8, 0",
            sqr_red_step!("r9",  "r9d",  "r10", "r11", "r12", "r13", "r8"),
            "mov r9d, 0", "adc r9, 0",
            sqr_red_step!("r10", "r10d", "r11", "r12", "r13", "r14", "r9"),
            "mov r10d, 0", "adc r10, 0",
            sqr_red_step!("r11", "r11d", "r12", "r13", "r14", "r15", "r10"),
            "mov rax, r12", "mov rdi, r13", "mov rsi, r14", "mov rdx, r15",
            "sub rax, [rcx]", "sbb rdi, [rcx + 8]", "sbb rsi, [rcx + 16]", "sbb rdx, [rcx + 24]",
            "cmovnc r12, rax", "cmovnc r13, rdi", "cmovnc r14, rsi", "cmovnc r15, rdx",
            inout("rdi") a.as_ptr() => _, in("rcx") P.as_ptr(),
            out("r12") o0, out("r13") o1, out("r14") o2, out("r15") o3,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            out("rax") _, out("rdx") _, out("rsi") _,
            options(readonly, nostack),
        );
    }
    [o0, o1, o2, o3]
}
/// Optimal BLS12-381 addition chain for `v^((t - 1) / 2)` (`219 S + 30 M` via `q = x^4 - x^2 + 1`).
#[cfg(feature = "std")]
macro_rules! inv_sqrt_body {
    ($self:expr, $v:expr, $mul:expr, $sqr:expr) => {{
        let v = $v;
        let sqn = |mut x: [u64; 4], n: usize| {
            for _ in 0..n {
                x = $sqr(&x);
            }
            x
        };
        let pow_k = |x: [u64; 4]| {
            let x3 = $mul(&$sqr(&x), &x);
            let x13 = $mul(&sqn(x3, 2), &x);
            $mul(&sqn($mul(&sqn(x13, 3), &x), 9), &x)
        };
        let v3 = $mul(&$sqr(&v), &v);
        let v6 = $sqr(&v3);
        let (v7, v12) = ($mul(&v6, &v), $sqr(&v6));
        let (v13, v15) = ($mul(&v12, &v), $mul(&v12, &v3));
        let b0 = sqn($mul(&sqn($mul(&sqn(v13, 3), &v), 9), &v), 32);
        let h = $mul(&sqn(pow_k(b0), 31), &b0);
        let mut p = $mul(&sqn(h, 4), &v7);
        for _ in 0..7 {
            p = $mul(&sqn(p, 4), &v15);
        }
        let p1 = $mul(&sqn(pow_k(p), 32), &p);
        let p2 = $mul(&sqn(pow_k(p1), 32), &p1);
        let mut s = $mul(&p2, &h);
        let b = $mul(&$sqr(&s), &v);
        let (b8, np) = (sqn(b, 8), &$self.neg_pow);
        let b16 = sqn(b8, 8);
        let j0 = $self.dlog(sqn(b16, 8))?;
        if j0 & 1 == 1 {
            return None;
        }
        let j1 = $self.dlog($mul(&b16, &np[1][j0]))?;
        let j2 = $self.dlog($mul(&$mul(&b8, &np[0][j0]), &np[1][j1]))?;
        let u = $mul(&$mul(&np[2][j0 >> 1], &np[3][j1]), &np[4][j2]);
        let j3 = $self.dlog($mul(&b, &$sqr(&u)))?;
        s = $mul(&$mul(&s, &u), &np[5][j3]);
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
        Self {
            dlog_mult: mult,
            dlog_keys,
            dlog_vals,
            neg_pow,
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
        inv_sqrt_body!(self, v, fq_mul_bmi2, fq_sqr_bmi2)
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
/// Fast reduction of a 32-byte little-endian unsigned integer mod `Fr::MODULUS`.
#[inline(always)]
pub fn fr_from_le_bytes(b: &[u8; 32]) -> Fr {
    const POW2_252: Fr = Fr::new(BigInt([0, 0, 0, 1u64 << 60]));
    let w: [u64; 4] =
        core::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()));
    let lo = Fr::new(BigInt([w[0], w[1], w[2], w[3] & ((1u64 << 60) - 1)]));
    let hi = w[3] >> 60;
    if hi == 0 {
        lo
    } else {
        lo + POW2_252 * Fr::from(hi)
    }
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
            let r = sqrt_ratio(x, Fq::ONE);
            assert_eq!(
                binary_jacobi(x.0 .0, Fq::MODULUS.0) == 1,
                x.legendre().is_qr()
            );
            assert!(r.is_some() == x.sqrt().is_some() && r.is_none_or(|y| y.square() == x));
        }
        for _ in 0..256 {
            let (n, d) = (Fq::rand(&mut rng), Fq::rand(&mut rng));
            if let Some(di) = d.inverse() {
                let (ratio, got) = (n * di, sqrt_ratio(n, d));
                assert!(
                    got.is_some() == ratio.sqrt().is_some()
                        && got.is_none_or(|y| y.square() == ratio)
                );
                assert_eq!(
                    binary_jacobi(n.0 .0, Fq::MODULUS.0) == 1,
                    n.legendre().is_qr()
                );
            }
        }
    }
}
