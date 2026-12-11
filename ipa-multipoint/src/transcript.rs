use banderwagon::{trait_defs::*, Element, Fr};
use sha2::{Digest, Sha256};

pub trait TranscriptProtocol {
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Fr;
    fn append_point(&mut self, label: &'static [u8], point: &Element);
    fn append_scalar(&mut self, label: &'static [u8], point: &Fr);
    fn domain_sep(&mut self, label: &'static [u8]);
}

#[cfg(all(feature = "std", target_arch = "x86_64"))]
mod shani {
    use core::arch::x86_64::*;

    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub(super) fn available() -> bool {
        std::is_x86_feature_detected!("sha") && std::is_x86_feature_detected!("sse4.1")
    }

    #[derive(Clone)]
    pub(super) struct ShaNi {
        h: [u32; 8],
        buf: [u8; 64],
        len: usize,
        total: u64,
    }

    impl ShaNi {
        pub(super) fn new() -> Self {
            Self {
                h: H0,
                buf: [0; 64],
                len: 0,
                total: 0,
            }
        }

        pub(super) fn update(&mut self, mut data: &[u8]) {
            self.total = self.total.wrapping_add(data.len() as u64);
            if self.len > 0 {
                let take = (64 - self.len).min(data.len());
                self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
                self.len += take;
                data = &data[take..];
                if self.len == 64 {
                    let blk = self.buf;
                    // SAFETY: `ShaNi` is only constructed when `available()` is true.
                    unsafe { compress(&mut self.h, &blk) };
                    self.len = 0;
                }
            }
            let (blocks, rem) = data.as_chunks::<64>();
            if !blocks.is_empty() {
                // SAFETY: `ShaNi` is only constructed when `available()` is true.
                unsafe { compress(&mut self.h, blocks.as_flattened()) };
            }
            if !rem.is_empty() {
                self.buf[..rem.len()].copy_from_slice(rem);
                self.len = rem.len();
            }
        }

        pub(super) fn finalize(&self) -> [u8; 32] {
            let mut tmp = self.clone();
            let bits = tmp.total.wrapping_mul(8);
            tmp.buf[tmp.len] = 0x80;
            tmp.len += 1;
            if tmp.len > 56 {
                tmp.buf[tmp.len..64].fill(0);
                let blk = tmp.buf;
                // SAFETY: `ShaNi` is only constructed when `available()` is true.
                unsafe { compress(&mut tmp.h, &blk) };
                tmp.len = 0;
            }
            tmp.buf[tmp.len..56].fill(0);
            tmp.buf[56..64].copy_from_slice(&bits.to_be_bytes());
            let blk = tmp.buf;
            // SAFETY: `ShaNi` is only constructed when `available()` is true.
            unsafe { compress(&mut tmp.h, &blk) };
            let mut out = [0u8; 32];
            for (dst, &w) in out.chunks_exact_mut(4).zip(&tmp.h) {
                dst.copy_from_slice(&w.to_be_bytes());
            }
            out
        }

        pub(super) fn finalize_reset(&mut self) -> [u8; 32] {
            let out = self.finalize();
            *self = Self::new();
            out
        }
    }

    #[target_feature(enable = "sha,ssse3,sse4.1")]
    unsafe fn compress(h: &mut [u32; 8], data: &[u8]) {
        let shuf = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
        let mut s0 = _mm_set_epi32(h[0] as i32, h[1] as i32, h[4] as i32, h[5] as i32);
        let mut s1 = _mm_set_epi32(h[2] as i32, h[3] as i32, h[6] as i32, h[7] as i32);
        let kp = K.as_ptr();
        macro_rules! rnds {
            ($r:expr, $m:expr) => {{
                // SAFETY: `$r < 16`, so `$r * 4 + 4 <= 64 = K.len()`.
                let k = unsafe { _mm_loadu_si128(kp.add($r * 4) as *const _) };
                let msg = _mm_add_epi32($m, k);
                s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
                s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32::<0x0E>(msg));
            }};
        }
        macro_rules! step {
            ($r:expr, $cur:ident, $next:ident, $prev:ident, $p2:ident) => {{
                rnds!($r, $cur);
                $prev = _mm_sha256msg2_epu32(
                    _mm_add_epi32($prev, _mm_alignr_epi8::<4>($p2, $next)),
                    $p2,
                );
                $cur = _mm_sha256msg1_epu32($cur, $next);
            }};
        }
        for blk in data.chunks_exact(64) {
            let (save0, save1) = (s0, s1);
            // SAFETY: `blk.len() == 64`.
            let (mut m0, mut m1, mut m2, mut m3) = unsafe {
                let p = blk.as_ptr();
                (
                    _mm_shuffle_epi8(_mm_loadu_si128(p as *const _), shuf),
                    _mm_shuffle_epi8(_mm_loadu_si128(p.add(16) as *const _), shuf),
                    _mm_shuffle_epi8(_mm_loadu_si128(p.add(32) as *const _), shuf),
                    _mm_shuffle_epi8(_mm_loadu_si128(p.add(48) as *const _), shuf),
                )
            };
            rnds!(0, m0);
            m0 = _mm_sha256msg1_epu32(m0, m1);
            rnds!(1, m1);
            m0 = _mm_sha256msg2_epu32(_mm_add_epi32(m0, _mm_alignr_epi8::<4>(m3, m2)), m3);
            m1 = _mm_sha256msg1_epu32(m1, m2);
            step!(2, m2, m3, m1, m0);
            step!(3, m3, m0, m2, m1);
            step!(4, m0, m1, m3, m2);
            step!(5, m1, m2, m0, m3);
            step!(6, m2, m3, m1, m0);
            step!(7, m3, m0, m2, m1);
            step!(8, m0, m1, m3, m2);
            step!(9, m1, m2, m0, m3);
            step!(10, m2, m3, m1, m0);
            step!(11, m3, m0, m2, m1);
            rnds!(12, m0);
            m3 = _mm_sha256msg2_epu32(_mm_add_epi32(m3, _mm_alignr_epi8::<4>(m2, m1)), m2);
            rnds!(13, m1);
            rnds!(14, m2);
            rnds!(15, m3);
            s0 = _mm_add_epi32(s0, save0);
            s1 = _mm_add_epi32(s1, save1);
        }
        let (mut t0, mut t1) = ([0u32; 4], [0u32; 4]);
        // SAFETY: `t0` and `t1` are 16 bytes each.
        unsafe {
            _mm_storeu_si128(t0.as_mut_ptr() as *mut _, s0);
            _mm_storeu_si128(t1.as_mut_ptr() as *mut _, s1);
        }
        *h = [t0[3], t0[2], t1[3], t1[2], t0[1], t0[0], t1[1], t1[0]];
    }
}

enum Hasher {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    Ni(shani::ShaNi),
    Sw(Sha256),
}

/// Streaming SHA-256 Fiat-Shamir transcript (hardware SHA-NI when available).
pub struct Transcript {
    hasher: Hasher,
}

impl Transcript {
    pub fn new(label: &'static [u8]) -> Transcript {
        let mut tr = Transcript {
            hasher: {
                #[cfg(all(feature = "std", target_arch = "x86_64"))]
                if shani::available() {
                    Hasher::Ni(shani::ShaNi::new())
                } else {
                    Hasher::Sw(Sha256::new())
                }
                #[cfg(not(all(feature = "std", target_arch = "x86_64")))]
                Hasher::Sw(Sha256::new())
            },
        };
        tr.append_raw(label);
        tr
    }

    pub fn append_u64(&mut self, label: &'static [u8], number: u64) {
        self.append_raw(label);
        self.append_raw(&number.to_be_bytes());
    }

    pub fn append_raw(&mut self, message: &[u8]) {
        match &mut self.hasher {
            #[cfg(all(feature = "std", target_arch = "x86_64"))]
            Hasher::Ni(h) => h.update(message),
            Hasher::Sw(h) => h.update(message),
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_digest(&self) -> [u8; 32] {
        match &self.hasher {
            #[cfg(all(feature = "std", target_arch = "x86_64"))]
            Hasher::Ni(h) => h.finalize(),
            Hasher::Sw(h) => h.clone().finalize().into(),
        }
    }
}

impl TranscriptProtocol for Transcript {
    fn challenge_scalar(&mut self, label: &'static [u8]) -> Fr {
        self.domain_sep(label);
        let digest: [u8; 32] = match &mut self.hasher {
            #[cfg(all(feature = "std", target_arch = "x86_64"))]
            Hasher::Ni(h) => h.finalize_reset(),
            Hasher::Sw(h) => h.finalize_reset().into(),
        };
        let scalar = Fr::from_le_bytes_mod_order(&digest);
        self.append_scalar(label, &scalar);
        scalar
    }

    fn append_point(&mut self, label: &'static [u8], point: &Element) {
        self.append_raw(label);
        self.append_raw(&point.to_bytes());
    }

    fn append_scalar(&mut self, label: &'static [u8], scalar: &Fr) {
        let mut bytes = [0u8; 32];
        scalar.serialize_compressed(&mut bytes[..]).unwrap();
        self.append_raw(label);
        self.append_raw(&bytes);
    }

    fn domain_sep(&mut self, label: &'static [u8]) {
        self.append_raw(label);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_fr(s: &Fr) -> std::string::String {
        let mut b = [0u8; 32];
        s.serialize_compressed(&mut b[..]).unwrap();
        hex::encode(b)
    }

    #[test]
    fn test_vectors() {
        let mut tr = Transcript::new(b"simple_protocol");
        let (c0, c1) = (
            tr.challenge_scalar(b"simple_challenge"),
            tr.challenge_scalar(b"simple_challenge"),
        );
        assert_ne!(c0, c1);
        assert_eq!(
            hex_fr(&c0),
            "c2aa02607cbdf5595f00ee0dd94a2bbff0bed6a2bf8452ada9011eadb538d003"
        );
        let check = |f: fn(&mut Transcript), exp: &str| {
            let mut tr = Transcript::new(b"simple_protocol");
            f(&mut tr);
            assert_eq!(hex_fr(&tr.challenge_scalar(b"simple_challenge")), exp);
        };
        check(
            |t| {
                t.append_scalar(b"five", &Fr::from(5_u128));
                t.append_scalar(b"five again", &Fr::from(5_u128));
            },
            "498732b694a8ae1622d4a9347535be589e4aee6999ffc0181d13fe9e4d037b0b",
        );
        check(
            |t| {
                t.append_scalar(b"-1", &-Fr::one());
                t.domain_sep(b"separate me");
                t.append_scalar(b"-1 again", &-Fr::one());
                t.domain_sep(b"separate me again");
                t.append_scalar(b"now 1", &Fr::one());
            },
            "14f59938e9e9b1389e74311a464f45d3d88d8ac96adf1c1129ac466de088d618",
        );
        check(
            |t| t.append_point(b"generator", &Element::prime_subgroup_generator()),
            "8c2dafe7c0aabfa9ed542bb2cbf0568399ae794fc44fdfd7dff6cc0e6144921c",
        );
        for len in [0usize, 1, 55, 56, 63, 64, 65, 128, 1000, 70_000] {
            let msg: std::vec::Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let mut tr = Transcript::new(b"");
            msg.chunks(19).for_each(|c| tr.append_raw(c));
            assert_eq!(tr.pending_digest(), <[u8; 32]>::from(Sha256::digest(&msg)));
        }
    }
}
