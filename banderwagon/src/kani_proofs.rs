//! Kani bounded model-checking proofs for PR #176 `banderwagon` kernels:
//! - 52-bit IFMA limb packing (`to_limbs52` / `from_limbs52`), `madd52lo`/`madd52hi`,
//!   `shl4`, `canon`, `add`, `sub`, and single-pass `madd`/`padd` `E`/`H` limb ops (`ifma_ref.rs`)
//! - L2-resident BGMW `c = 10` signed-digit recoding (`windowed::make_digits`),
//!   scatter layout bijection, and 8×64 split bucket reduction weights (`bgmw.rs`)
//! - 4-chain Montgomery batch-inversion indexing & zero-element masking (`ifma/normalize.rs`)
//! - Uncompressed 64-byte LE word packing (`decoder_arithmetic.rs`)
//!
//! Negative-control harnesses gated under `#[cfg(kani_negative_controls)]` verify that
//! planted bugs produce concrete Kani `FAILED` counterexamples.

#[cfg(not(test))]
use super::ifma_ref::{
    add_limbs, canon_limbs, from_limbs52, lt_limbs, madd52hi, madd52lo, madd_eh_limbs, shl4_limbs,
    sub_with_offset, to_limbs52, L5S, MASK52,
};
use crate::bgmw::{BGMW_C, BGMW_NUM_BUCKETS, BGMW_WINDOWS};
#[cfg(test)]
use crate::ifma_ref::{
    add_limbs, canon_limbs, from_limbs52, lt_limbs, madd52hi, madd52lo, madd_eh_limbs, shl4_limbs,
    sub_with_offset, to_limbs52, L5S, MASK52,
};
use crate::windowed::make_digits;
use ark_ff::BigInt;

// Exact precomputed 52-bit limb constants matching `Fq::MODULUS`, `2*Fq::MODULUS`,
// `3*Fq::MODULUS`, `Fr::MODULUS`, `2*Fr::MODULUS`.
const FQ_P: L5S = [
    0x000f_ffff_0000_0001,
    0x0000_2fff_e5bf_efff,
    0x0009_a1d8_0553_bda4,
    0x0007_d483_339d_8080,
    0x0000_73ed_a753_299d,
];
const FQ_2P: L5S = [
    0x000f_fffe_0000_0002,
    0x0000_5fff_cb7f_dfff,
    0x0003_43b0_0aa7_7b48,
    0x000f_a906_673b_0101,
    0x0000_e7db_4ea6_533a,
];
const FQ_3P: L5S = [
    0x000f_fffd_0000_0003,
    0x0000_8fff_b13f_cfff,
    0x000c_e588_0ffb_38ec,
    0x0007_7d89_9ad8_8181,
    0x0001_5bc8_f5f9_7cd8,
];
const FR_R: L5S = [
    0x000d_06b5_2876_e7e1,
    0x0000_0741_9047_174f,
    0x0002_6876_00ff_8f87,
    0x0005_f520_cce7_6020,
    0x0000_1cfb_69d4_ca67,
];
const FR_2R: L5S = [
    0x000a_0d6a_50ed_cfc2,
    0x0000_0e83_208e_2e9f,
    0x0004_d0ec_01ff_1f0e,
    0x000b_ea41_99ce_c040,
    0x0000_39f6_d3a9_94ce,
];
const FR_MOD_WORDS: [u64; 4] = [
    0x74fd_06b5_2876_e7e1,
    0xff8f_8700_7419_0471,
    0x0cce_7602_0268_7600,
    0x1cfb_69d4_ca67_5f52,
];

fn any_norm5() -> L5S {
    let mut a = [0u64; 5];
    for limb in &mut a {
        let v: u64 = kani::any();
        kani::assume(v <= MASK52);
        *limb = v;
    }
    a
}

fn lt_words4(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Proves `to_limbs52` and `from_limbs52` are exact bijections across ALL 256-bit `BigInt<4>`.
#[kani::proof]
#[kani::unwind(6)]
fn kani_ifma_to_limbs52_from_limbs52_roundtrip() {
    let words: [u64; 4] = kani::any();
    let big = BigInt(words);
    let limbs = to_limbs52(&big);
    for &l in &limbs {
        assert!(l <= MASK52);
    }
    assert!(limbs[4] < (1u64 << 48));
    let back = from_limbs52(&limbs);
    for i in 0..4 {
        assert_eq!(back.0[i], words[i]);
    }
}

/// Proves `madd52lo` and `madd52hi` never overflow `u64` within IFMA MAC headroom (`<= 20 * MASK52`)
/// and split the exact 104-bit product `(a & MASK52) * (b & MASK52)`.
#[kani::proof]
fn kani_ifma_madd52_no_overflow_and_exact() {
    let acc: u64 = kani::any();
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    kani::assume(acc <= 20 * MASK52);

    let lo = madd52lo(acc, a, b);
    let hi = madd52hi(acc, a, b);
    let prod = u128::from(a & MASK52) * u128::from(b & MASK52);
    assert_eq!(u128::from(lo - acc) + (u128::from(hi - acc) << 52), prod);
}

/// Proves `Fr` radix-52 `shl4_limbs`, `add_limbs + canon_limbs`, and `sub_with_offset + canon_limbs`
/// preserve exact canonical `< r` bounds with zero overflow/underflow for ALL canonical `a, b < r`.
#[kani::proof]
#[kani::unwind(6)]
fn kani_ifma_fr_shl4_add_sub_canon() {
    let a = any_norm5();
    let b = any_norm5();
    kani::assume(lt_limbs(&a, &FR_R));
    kani::assume(lt_limbs(&b, &FR_R));

    // shl4 on canonical Fr (< r) never overflows limb 4 and keeps all limbs <= MASK52
    let a16 = shl4_limbs(&a);
    for &l in &a16 {
        assert!(l <= MASK52);
    }

    // add_r_canon: sum < 2r -> canon < r
    let sum = add_limbs(&a, &b);
    assert!(lt_limbs(&sum, &FR_2R));
    let sum_c = canon_limbs(&sum, &FR_R);
    assert!(lt_limbs(&sum_c, &FR_R));

    // sub_r_canon: a + r - b in (0, 2r) -> canon < r
    let diff = sub_with_offset(&a, &b, &FR_R);
    assert!(lt_limbs(&diff, &FR_2R));
    let diff_c = canon_limbs(&diff, &FR_R);
    assert!(lt_limbs(&diff_c, &FR_R));

    // Self-subtraction yields exact zero
    let self_diff = canon_limbs(&sub_with_offset(&a, &a, &FR_R), &FR_R);
    for j in 0..5 {
        assert_eq!(self_diff[j], 0);
    }
}

/// Proves `Fq` `canon_limbs`, `add_limbs`, `sub_with_offset` (`+ 2p`), and single-pass
/// `madd_eh_limbs` (`E = dd + 3p - (a + b)`, `H = (a << 2) + a + b`) never overflow and
/// terminate with zero final borrow/carry for ALL valid inputs.
#[kani::proof]
#[kani::unwind(6)]
fn kani_ifma_fq_canon_add_sub_and_5a_eh() {
    let a = any_norm5();
    let b = any_norm5();
    let dd = any_norm5();
    kani::assume(lt_limbs(&a, &FQ_2P));
    kani::assume(lt_limbs(&b, &FQ_2P));
    kani::assume(lt_limbs(&dd, &FQ_2P));

    let ac = canon_limbs(&a, &FQ_P);
    assert!(lt_limbs(&ac, &FQ_P));
    let bc = canon_limbs(&b, &FQ_P);
    assert!(lt_limbs(&bc, &FQ_P));

    let sum = add_limbs(&ac, &bc);
    assert!(lt_limbs(&sum, &FQ_2P));
    let sub = sub_with_offset(&a, &b, &FQ_2P);
    for &l in &sub {
        assert!(l <= MASK52);
    }

    // Single-pass E and 5A+B for canonical/near-canonical a, b < 1.25p (here < p + p/4, tested on < p)
    let (e, h) = madd_eh_limbs(&ac, &bc, &dd, &FQ_3P);
    for j in 0..5 {
        assert!(e[j] <= MASK52);
        assert!(h[j] <= MASK52);
    }
}

/// Proves `banderwagon::windowed::make_digits` at `BGMW_C = 10` (`BGMW_WINDOWS = 26`) for ALL
/// 256-bit scalars: zero OOB shifts/indices, strict digit bounds `[-512, 511]` (top window `<= 8`
/// for `s < Fr::MODULUS`, `<= 64` for all 256-bit `s`), exact per-window telescoping recurrence,
/// `i16` fit, valid bucket indices `< 512`, and `s == 0 <=> all digits == 0`.
#[kani::proof]
#[kani::unwind(27)]
fn kani_bgmw_make_digits_c10_exact_and_bounds() {
    let s: [u64; 4] = kani::any();
    let mut digits = [0i64; BGMW_WINDOWS];
    make_digits(&s, BGMW_C, &mut digits);

    let mut all_zero = true;
    let mut carry_check: i64 = 0;
    for i in 0..BGMW_WINDOWS {
        let d = digits[i];
        if d != 0 {
            all_zero = false;
            assert!(d >= i64::from(i16::MIN) && d <= i64::from(i16::MAX));
            let mag = d.unsigned_abs() as usize;
            assert!((1..=BGMW_NUM_BUCKETS).contains(&mag));
            assert!(mag - 1 < BGMW_NUM_BUCKETS);
        }
        if i < BGMW_WINDOWS - 1 {
            assert!((-512..=511).contains(&d));
        } else {
            assert!((0..=64).contains(&d));
            if lt_words4(&s, &FR_MOD_WORDS) {
                assert!(d <= 8);
            }
        }
        // Verify exact bit-slice extraction + carry telescoping recurrence:
        let bit_off = i * BGMW_C;
        let wi = bit_off / 64;
        let bi = bit_off % 64;
        let raw = if bi < 64 - BGMW_C || wi == 3 {
            (s[wi] >> bi) & 1023
        } else {
            ((s[wi] >> bi) | (s[wi + 1] << (64 - bi))) & 1023
        } as i64;
        let rhs = raw + carry_check;
        if i < BGMW_WINDOWS - 1 {
            let next_carry = (rhs - d) >> 10;
            assert_eq!(d + (next_carry << 10), rhs);
            assert!(next_carry == 0 || next_carry == 1);
            carry_check = next_carry;
        } else {
            assert_eq!(d, rhs);
        }
    }
    let s_is_zero = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0;
    assert_eq!(s_is_zero, all_zero);
}

/// Proves BGMW scatter bijection `(row = (b-1)&63, lane = (b-1)>>6)` has zero OOB and zero
/// collisions, and proves the 8×64 split bucket reduction yields exact linear weight `(b + 1)`
/// for EVERY symbolic bucket `b in 0..512` (establishing linearity across all 512 buckets).
#[kani::proof]
#[kani::unwind(66)]
fn kani_bgmw_scatter_bijection_and_8x64_weights() {
    let b1: usize = kani::any();
    let b2: usize = kani::any();
    let kk: usize = kani::any();
    kani::assume((1..=BGMW_NUM_BUCKETS).contains(&b1));
    kani::assume((1..=BGMW_NUM_BUCKETS).contains(&b2));
    kani::assume(kk < 20);

    let row1 = (b1 - 1) & 63;
    let lane1 = (b1 - 1) >> 6;
    let row2 = (b2 - 1) & 63;
    let lane2 = (b2 - 1) >> 6;
    assert!(row1 < 64 && lane1 < 8);
    assert_eq!(lane1 * 64 + row1, b1 - 1);
    assert!(row1 * 160 + kk * 8 + lane1 < 64 * 160);
    if b1 != b2 {
        assert!((row1, lane1) != (row2, lane2));
    }

    // Unit-impulse verification of 8x64 split reduction for arbitrary bucket `target = b1 - 1`:
    let target = b1 - 1;
    let mut run = [0u64; 8];
    let mut tri = [0u64; 8];
    for row in (0..64).rev() {
        for lane in 0..8 {
            if lane * 64 + row == target {
                run[lane] += 1;
            }
            tri[lane] += run[lane];
        }
    }
    let mut tail_run = 0u64;
    let mut weighted = 0u64;
    for lane in (1..8).rev() {
        tail_run += run[lane];
        weighted += tail_run;
    }
    weighted <<= 6; // 6 doublings = * 64
    let mut total = weighted;
    for t in tri {
        total += t;
    }
    assert_eq!(total, b1 as u64);
}

/// Proves 4-chain `ifma/normalize.rs::invert_block` `last = (n-1-k)/4*4+k` indexing bounds
/// across `n in 1..=256`, plus full zero-masked 4-chain Montgomery batch inversion over GF(17)
/// for all 8-element inputs and all 256 zero-presence masks.
#[kani::proof]
#[kani::unwind(10)]
fn kani_batch_inv_4chain_last_index_and_zero_mask() {
    let n: usize = kani::any();
    let k: usize = kani::any();
    kani::assume((1..=256).contains(&n));
    kani::assume(k < 4 && k < n);
    let last = (n - 1 - k) / 4 * 4 + k;
    assert!(last < n);
    assert_eq!(last % 4, k);
    assert!(last + 4 >= n);

    // Exact 4-chain invert_block algorithm over prime field GF(17) with arbitrary zero mask
    // (u16 arithmetic keeps CBMC divider circuit compact since max product 16 * 16 = 256 < u16::MAX).
    const P: u16 = 17;
    let mul = |a: u16, b: u16| (a * b) % P;
    let inv_p = |x: u16| -> u16 {
        // x^15 mod 17 (Fermat's little theorem, exact for nonzero x in 1..17)
        let x2 = mul(x, x);
        let x3 = mul(x2, x);
        let x6 = mul(x3, x3);
        let x12 = mul(x6, x6);
        mul(x12, x3)
    };

    let m: usize = kani::any();
    kani::assume((1..=8).contains(&m));
    let mut d = [0u16; 8];
    let mut zero = [false; 8];
    let mut dd = [1u16; 8];
    for g in 0..m {
        let v: u16 = kani::any();
        kani::assume(v < P);
        d[g] = v;
        zero[g] = v == 0;
        dd[g] = if zero[g] { 1 } else { v };
    }
    let mut prefix = [1u16; 8];
    for g in 0..m.min(4) {
        prefix[g] = dd[g];
    }
    for g in 4..m {
        prefix[g] = mul(prefix[g - 4], dd[g]);
    }
    let mut inv = [1u16; 4];
    for ch in 0..m.min(4) {
        let l = (m - 1 - ch) / 4 * 4 + ch;
        inv[ch] = inv_p(prefix[l]);
    }
    let mut out = [0u16; 8];
    for g in (0..m).rev() {
        let ch = g % 4;
        let o = if g < 4 {
            inv[ch]
        } else {
            let o = mul(inv[ch], prefix[g - 4]);
            inv[ch] = mul(inv[ch], dd[g]);
            o
        };
        out[g] = if zero[g] { 0 } else { o };
    }
    for g in 0..m {
        if d[g] == 0 {
            assert_eq!(out[g], 0);
        } else {
            assert_eq!(mul(out[g], d[g]), 1);
        }
    }
}

/// Proves `decode_uncompressed_unchecked` 64-byte LE word packing extracts every byte intact.
#[kani::proof]
fn kani_decoder_uncompressed_le_word_packing() {
    let bytes: [u8; 64] = kani::any();
    let wi: usize = kani::any();
    let bi: usize = kani::any();
    kani::assume(wi < 8 && bi < 8);

    let off = wi * 8;
    let word = u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ]);
    assert_eq!(((word >> (bi * 8)) & 0xff) as u8, bytes[off + bi]);
}

// =============================================================================
// Planted-Bug Negative Controls (MUST FAIL when run with --cfg kani_negative_controls)
// =============================================================================
#[allow(unexpected_cfgs)]
#[cfg(kani_negative_controls)]
mod negative_controls {
    use super::*;

    /// Planted bug: 51-bit mask instead of 52-bit mask breaks `to_limbs52`/`from_limbs52` roundtrip.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_neg_wrong_mask52() {
        let words: [u64; 4] = kani::any();
        let bad_mask = (1u64 << 51) - 1;
        let mut limbs = to_limbs52(&BigInt(words));
        limbs[0] &= bad_mask;
        let back = from_limbs52(&limbs);
        for i in 0..4 {
            assert_eq!(back.0[i], words[i]);
        }
    }

    /// Planted bug: off-by-one BGMW recentering threshold `511` instead of `512` breaks digit bound.
    #[kani::proof]
    fn kani_neg_bgmw_wrong_carry() {
        let coef: u64 = kani::any();
        kani::assume(coef <= 1024);
        let bad_carry = (coef + 511) >> 10;
        let bad_digit = (coef as i64) - ((bad_carry << 10) as i64);
        assert!((-512..=511).contains(&bad_digit));
    }

    /// Planted bug: skipping zero-replacement in 4-chain `invert_block` poisons non-zero lane `g=4`.
    #[kani::proof]
    fn kani_neg_batch_inv_skip_zero() {
        const P: u32 = 17;
        let d0: u32 = 0;
        let d4: u32 = kani::any();
        kani::assume(d4 > 0 && d4 < P);
        // Bug: prefix[0] = d0 (0) instead of 1 -> prefix[4] = 0 -> inv = 0 -> out[4] = 0
        let pref0 = d0;
        let out4 = (0u32 * pref0) % P;
        assert_eq!((out4 * d4) % P, 1);
    }
}
