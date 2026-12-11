// Derived from AHash v0.8.12 - see NOTICE.md for full attribution
//! Explicit little-endian byte-slice readers for the deterministic hasher.

macro_rules! def_read {
    ($($f:ident : $t:ty : $n:expr),* ; $($lf:ident : $lt:ty : $ln:expr),*) => {
        pub(crate) trait ReadFromSlice {
            $(fn $f(&self) -> ($t, &[u8]);)*
            $(fn $lf(&self) -> $lt;)*
        }
        impl ReadFromSlice for [u8] {
            $(#[inline(always)] fn $f(&self) -> ($t, &[u8]) {
                let (v, r) = self.split_at($n);
                (<$t>::from_le_bytes(v.try_into().unwrap()), r)
            })*
            $(#[inline(always)] fn $lf(&self) -> $lt {
                <$lt>::from_le_bytes(self[self.len() - $ln..].try_into().unwrap())
            })*
        }
    };
}

def_read!(
    read_u16: u16: 2, read_u32: u32: 4, read_u64: u64: 8, read_u128: u128: 16;
    read_last_u32: u32: 4, read_last_u64: u64: 8, read_last_u128: u128: 16
);
