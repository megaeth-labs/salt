// Derived from AHash v0.8.12 - see NOTICE.md for full attribution
//! Deterministic AHash fallback implementation for consensus applications.
use super::convert::ReadFromSlice;

const PI2: [u64; 4] = [
    0x4528_21e6_38d0_1377,
    0xbe54_66cf_34e9_0c6c,
    0xc0ac_29b7_c97c_50dd,
    0x3f84_d5b5_b547_0917,
];
const MULTIPLE: u64 = 6364136223846793005;
const ROT: u32 = 23;

#[inline(always)]
fn read_small(d: &[u8]) -> [u64; 2] {
    debug_assert!(d.len() <= 8);
    if d.len() >= 4 {
        [d.read_u32().0 as u64, d.read_last_u32() as u64]
    } else if d.len() >= 2 {
        [d.read_u16().0 as u64, d[d.len() - 1] as u64]
    } else if !d.is_empty() {
        [d[0] as u64, d[0] as u64]
    } else {
        [0, 0]
    }
}

#[inline(always)]
const fn folded_multiply(s: u64, by: u64) -> u64 {
    let r = (s as u128).wrapping_mul(by as u128);
    (r as u64) ^ ((r >> 64) as u64)
}

#[derive(Debug, Clone)]
pub struct RandomState {
    pub k0: u64,
    pub k1: u64,
    pub k2: u64,
    pub k3: u64,
}

impl RandomState {
    #[inline]
    pub const fn with_seeds(k0: u64, k1: u64, k2: u64, k3: u64) -> Self {
        Self {
            k0: k0 ^ PI2[0],
            k1: k1 ^ PI2[1],
            k2: k2 ^ PI2[2],
            k3: k3 ^ PI2[3],
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeterministicHasher {
    buffer: u64,
    pad: u64,
    extra_keys: [u64; 2],
}

impl DeterministicHasher {
    #[inline(always)]
    fn update(&mut self, x: u64) {
        self.buffer = folded_multiply(x ^ self.buffer, MULTIPLE);
    }
    #[inline(always)]
    fn large_update(&mut self, x: u128) {
        let c = folded_multiply(
            (x as u64) ^ self.extra_keys[0],
            ((x >> 64) as u64) ^ self.extra_keys[1],
        );
        self.buffer = (self.buffer.wrapping_add(self.pad) ^ c).rotate_left(ROT);
    }
}

impl core::hash::Hasher for DeterministicHasher {
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.update(i as u64);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.update(i as u64);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.update(i as u64);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.update(i);
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.large_update(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }

    #[inline]
    fn write(&mut self, mut data: &[u8]) {
        self.buffer = self
            .buffer
            .wrapping_add(data.len() as u64)
            .wrapping_mul(MULTIPLE);
        if data.len() > 16 {
            self.large_update(data.read_last_u128());
            while data.len() > 16 {
                let (block, rest) = data.read_u128();
                self.large_update(block);
                data = rest;
            }
        } else if data.len() > 8 {
            self.large_update((data.read_u64().0 as u128) | ((data.read_last_u64() as u128) << 64));
        } else {
            let v = read_small(data);
            self.large_update((v[0] as u128) | ((v[1] as u128) << 64));
        }
    }

    #[inline]
    fn finish(&self) -> u64 {
        folded_multiply(self.buffer, self.pad).rotate_left((self.buffer & 63) as u32)
    }
}

impl core::hash::BuildHasher for RandomState {
    type Hasher = DeterministicHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        DeterministicHasher {
            buffer: self.k1,
            pad: self.k0,
            extra_keys: [self.k2, self.k3],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::hash::{BuildHasher, Hasher};

    #[test]
    fn write_integer_and_read_small_pinned() {
        let build = RandomState::with_seeds(1, 2, 3, 4);
        let run = |f: fn(&mut DeterministicHasher)| {
            let mut h = build.build_hasher();
            f(&mut h);
            h.finish()
        };
        assert_eq!(run(|h| h.write_u8(0xa5)), 18_003_160_624_292_972_093);
        assert_eq!(run(|h| h.write_u16(0xa5a5)), 13_293_305_771_500_139_834);
        assert_eq!(run(|h| h.write_u32(0xa5a5_a5a5)), 1_920_462_131_907_294_801);
        assert_eq!(
            run(|h| h.write_u64(0xa5a5_a5a5_a5a5_a5a5)),
            3_694_995_219_585_681_531
        );
        assert_eq!(
            run(|h| h.write_u128(0xa5a5_a5a5_a5a5_a5a5_a5a5_a5a5_a5a5_a5a5)),
            5_605_269_915_146_111_207
        );
        assert_eq!(run(|h| h.write_usize(0x1234)), 3_213_796_315_339_447_371);
        for (inp, exp) in [
            (&[][..], [0, 0]),
            (&[0xab], [0xab, 0xab]),
            (&[1, 2], [0x0201, 2]),
            (&[1, 2, 3], [0x0201, 3]),
            (&[1, 2, 3, 4], [0x0403_0201, 0x0403_0201]),
            (&[1, 2, 3, 4, 5, 6, 7], [0x0403_0201, 0x0706_0504]),
            (&[1, 2, 3, 4, 5, 6, 7, 8], [0x0403_0201, 0x0807_0605]),
        ] {
            assert_eq!(read_small(inp), exp);
        }
    }
}
