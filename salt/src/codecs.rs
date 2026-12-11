//! [`reth_codecs`] fixed-width encodings for [`SaltKey`] and [`SaltValue`].

use crate::{SaltKey, SaltValue, MAX_SALT_VALUE_BYTES};
use bytes::{Buf, BufMut};
use reth_codecs::{Compact, Compress, Decompress, DecompressError};
use std::vec::Vec;

impl Compact for SaltKey {
    #[inline]
    fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        buf.put_u64(self.0);
        8
    }
    #[inline]
    fn from_compact(mut buf: &[u8], _len: usize) -> (Self, &[u8]) {
        (Self(buf.get_u64()), buf)
    }
}

impl Compact for SaltValue {
    #[inline]
    fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        buf.put_slice(&self.data[..]);
        MAX_SALT_VALUE_BYTES
    }
    #[inline]
    fn from_compact(buf: &[u8], _len: usize) -> (Self, &[u8]) {
        let mut data = [0u8; MAX_SALT_VALUE_BYTES];
        data.copy_from_slice(&buf[..MAX_SALT_VALUE_BYTES]);
        (Self { data }, &buf[MAX_SALT_VALUE_BYTES..])
    }
}

macro_rules! impl_compression_for_compact {
    ($($name:ty),+) => {$(
        impl Compress for $name {
            type Compressed = Vec<u8>;
            fn compress_to_buf<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) { let _ = Compact::to_compact(self, buf); }
        }
        impl Decompress for $name {
            fn decompress(value: &[u8]) -> Result<Self, DecompressError> { Ok(Compact::from_compact(value, value.len()).0) }
        }
    )+};
}
impl_compression_for_compact!(SaltKey, SaltValue);

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn compact_and_compress_roundtrip() {
        assert_eq!(MAX_SALT_VALUE_BYTES, 94);
        let key = SaltKey(0x0102_0304_0506_0708);
        let mut buf = vec![];
        assert_eq!(key.to_compact(&mut buf), 8);
        assert_eq!(buf, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(key.compress(), buf);
        assert_eq!(SaltKey::decompress(&buf).unwrap(), key);
        buf.push(0xaa);
        assert_eq!(SaltKey::from_compact(&buf, 8), (key, [0xaa].as_slice()));

        let val = SaltValue::new(&[0x11, 0x22], &[0x33, 0x44, 0x55]);
        let mut buf = vec![];
        assert_eq!(val.to_compact(&mut buf), MAX_SALT_VALUE_BYTES);
        assert_eq!(&buf[..7], &[2, 3, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(buf[7..].iter().all(|&b| b == 0));
        assert_eq!(val.clone().compress(), buf);
        assert_eq!(SaltValue::decompress(&buf).unwrap(), val);
        buf.push(0xaa);
        assert_eq!(
            SaltValue::from_compact(&buf, MAX_SALT_VALUE_BYTES),
            (val, [0xaa].as_slice())
        );
    }
}
