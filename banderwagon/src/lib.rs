#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]
#[cfg(not(feature = "std"))]
extern crate alloc as std;
mod decoder_arithmetic;
mod element;
mod glv;
#[cfg(all(feature = "std", target_arch = "x86_64"))]
mod ifma;
#[cfg(all(feature = "std", target_arch = "x86_64"))]
mod ifma_committer;
#[cfg(all(feature = "std", target_arch = "x86_64"))]
mod ifma_msm;
#[cfg(all(feature = "std", target_arch = "x86_64"))]
mod ifma_normalize;
mod lanes;
pub mod msm;
pub mod platform;
pub mod salt_committer;
pub use ark_ed_on_bls12_381_bandersnatch::Fq;
use ark_ff::BigInteger256;
pub use decoder_arithmetic::fr_from_le_bytes;
pub use element::{
    batch_normalize, fold_bases_affine, fr_from_le_bytes_batch, fr_lincomb_into,
    fr_to_le_bytes_batch, multi_scalar_mul, multi_scalar_mul_affine, AffineElement, Element, Fr,
};
pub use trait_defs::*;
pub mod trait_defs {
    pub use ark_ff::{
        batch_inversion, batch_inversion_and_mul, serial_batch_inversion_and_mul, Field, One,
        PrimeField, Zero,
    };
    pub use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, SerializationError};
}
pub const fn fr_from_u64_limbs(limbs: [u64; 4]) -> Fr {
    Fr::new(BigInteger256::new(limbs))
}
/// Maps arbitrary bytes to a valid Banderwagon element via big-endian reduction mod `q`.
pub fn try_reduce_to_element(bytes: &[u8]) -> Option<Element> {
    let x_coord = Fq::from_be_bytes_mod_order(bytes);
    let mut out = [0u8; 32];
    x_coord.serialize_compressed(&mut out[..]).unwrap();
    out.reverse();
    Element::from_bytes(out).ok()
}
