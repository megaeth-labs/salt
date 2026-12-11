//! Common Reference String (CRS) for Pedersen polynomial commitments.
use crate::{default_crs, lagrange_basis::LagrangeBasis};
use banderwagon::{salt_committer::Committer, try_reduce_to_element, Element, SerializationError};
use std::{string::String, vec::Vec};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum CrsError {
    #[error("Empty input: CRS requires at least one point")]
    EmptyInput,
    #[error("Invalid hex encoding: {0}")]
    HexDecode(hex::FromHexError),
    #[error("Invalid byte length: expected 32 bytes, got {0}")]
    InvalidLength(usize),
    #[error("Point deserialization failed: {0}")]
    Deserialization(SerializationError),
}

impl From<hex::FromHexError> for CrsError {
    fn from(e: hex::FromHexError) -> Self {
        Self::HexDecode(e)
    }
}
impl From<SerializationError> for CrsError {
    fn from(e: SerializationError) -> Self {
        Self::Deserialization(e)
    }
}

#[allow(non_snake_case)]
#[derive(Debug, Clone)]
pub struct CRS {
    pub n: usize,
    pub G: Vec<Element>,
    pub Q: Element,
}

impl Default for CRS {
    fn default() -> Self {
        let raw = hex::decode(default_crs::DEFAULT_CRS_HEX).expect("default CRS hex");
        let (chunks, rem) = raw.as_chunks::<32>();
        debug_assert!(rem.is_empty());
        CRS::from_bytes(chunks).expect("default CRS should be valid")
    }
}

impl CRS {
    #[allow(non_snake_case)]
    pub fn new(n: usize, seed: &'static [u8]) -> CRS {
        let mut pts = generate_random_elements(n + 1, seed);
        let set: hashbrown::HashSet<_> = pts.iter().map(Element::to_bytes).collect();
        assert_eq!(set.len(), pts.len(), "crs has duplicated points");
        let Q = pts.pop().unwrap();
        CRS { n, G: pts, Q }
    }

    pub fn max_number_of_elements(&self) -> usize {
        self.n
    }

    #[allow(non_snake_case)]
    pub fn from_bytes(bytes: &[[u8; 32]]) -> Result<CRS, CrsError> {
        if bytes.is_empty() {
            return Err(CrsError::EmptyInput);
        }
        let mut pts = Element::from_bytes_batch_serial(bytes)?;
        let Q = pts.pop().unwrap();
        Ok(CRS {
            n: pts.len(),
            G: pts,
            Q,
        })
    }

    pub fn from_hex(hex_encoded_crs: &[&str]) -> Result<CRS, CrsError> {
        let bytes: Vec<[u8; 32]> = hex_encoded_crs
            .iter()
            .map(|h| {
                hex::decode(h)?
                    .try_into()
                    .map_err(|v: Vec<u8>| CrsError::InvalidLength(v.len()))
            })
            .collect::<Result<_, _>>()?;
        CRS::from_bytes(&bytes)
    }

    pub fn to_bytes(&self) -> Vec<[u8; 32]> {
        self.G
            .iter()
            .chain(core::iter::once(&self.Q))
            .map(Element::to_bytes)
            .collect()
    }

    pub fn to_hex(&self) -> Vec<String> {
        self.to_bytes().into_iter().map(hex::encode).collect()
    }

    pub fn commit_lagrange_poly(&self, polynomial: &LagrangeBasis) -> Element {
        polynomial.commit(&self.G)
    }

    /// Fixed-base tables over `[G[0..n], Q]` for accelerated proving and verification.
    pub fn committer(&self, window_size: usize) -> Committer {
        let bases: Vec<Element> = self
            .G
            .iter()
            .copied()
            .chain(core::iter::once(self.Q))
            .collect();
        Committer::new(&bases, window_size)
    }
}

impl core::ops::Index<usize> for CRS {
    type Output = Element;
    fn index(&self, index: usize) -> &Self::Output {
        &self.G[index]
    }
}

fn generate_random_elements(n: usize, seed: &'static [u8]) -> Vec<Element> {
    use sha2::{Digest, Sha256};
    (0u64..)
        .filter_map(|i| {
            let mut h = Sha256::new();
            h.update(seed);
            h.update(i.to_be_bytes());
            try_reduce_to_element(&h.finalize())
        })
        .take(n)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crs_consistency_and_roundtrip() {
        use sha2::{Digest, Sha256};
        let pts = generate_random_elements(256, b"MAKE_ETHEREUM_GREAT_AGAIN");
        assert_eq!(
            hex::encode(pts[0].to_bytes()),
            "2816c0c3ac2555ec31fd5790f97bec3ec9b87d25136507bae595567416e76b80"
        );
        assert_eq!(
            hex::encode(pts[255].to_bytes()),
            "046e3ca0b403c4bb91b27583d57d305945cae298ce18386cd0c0a0d5d76871ab"
        );
        let mut h = Sha256::new();
        pts.iter().for_each(|p| h.update(p.to_bytes()));
        assert_eq!(
            hex::encode(h.finalize()),
            "e0d59418bbe04c1f4ec7493a9ed30497982d4ab5480d68b5e8ce426dd756d136"
        );
        let bytes = CRS::new(256, b"eth_verkle_oct_2021").to_bytes();
        assert_eq!(bytes, CRS::from_bytes(&bytes).unwrap().to_bytes());
    }
}
