//! Proof commitment types and their wire serialization.

use crate::{
    proof::{ProofError, ProofResult},
    types::{CommitmentBytes, NodeId},
};
use banderwagon::{AffineElement, Element};
use core::fmt;
use serde::{
    de::{MapAccess, Visitor},
    ser::SerializeMap,
    Deserialize, Deserializer, Serialize, Serializer,
};
use std::{format, vec::Vec};

/// Serde wrapper for a banderwagon commitment with validation and compression.
///
/// This type ensures security by validating elements during deserialization
/// via `Element::from_bytes()`. Once validated, the point is stored directly, in affine
/// coordinates ([`AffineElement`], 64 bytes: every decoded point has `Z = 1`, and every reader —
/// the verifier's multi-scalar multiplication, the transcript, the scalar-field map, the trie
/// update — takes affine coordinates or re-enters projective form with one multiplication),
/// enabling efficient operations without repeated validation.
///
/// Serialization compresses the 64-byte uncompressed format to 32 bytes for
/// storage/transmission.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(transparent)]
pub struct SerdeCommitment(pub(crate) AffineElement);

impl SerdeCommitment {
    /// Returns the commitment as a 64-byte uncompressed representation.
    ///
    /// This is used when interfacing with code that expects `CommitmentBytes`.
    pub fn as_bytes(&self) -> CommitmentBytes {
        self.0.to_bytes_uncompressed()
    }

    /// The commitment in projective form (`(x, y, x · y, 1)`).
    pub fn to_element(&self) -> Element {
        self.0.to_element()
    }
}

impl From<Element> for SerdeCommitment {
    fn from(e: Element) -> Self {
        SerdeCommitment(AffineElement::from(e))
    }
}

impl Serialize for SerdeCommitment {
    /// Serializes the commitment from uncompressed (64-byte) to compressed (32-byte) format.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.to_bytes().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SerdeCommitment {
    /// Deserializes from compressed (32-byte) format and validates the element.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        AffineElement::from_bytes(bytes)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("invalid element bytes"))
    }
}

/// The proof's node commitments: the node ids in ascending order and, beside them, each node's
/// commitment, so a commitment is found by binary search and named by its position — the position
/// the verifier's queries carry (`SaltProof::create_indexed_queries`) and the slice the verifier
/// hands its multi-scalar multiplication without a copy. A witness holds tens of thousands of these;
/// 72 bytes each here (a `BTreeMap<NodeId, SerdeCommitment>` held each 128-byte projective point in a
/// map node). Wire format: a map of `NodeId` to 32-byte compressed point in key order, as before.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathCommitments {
    ids: Vec<NodeId>,
    commitments: Vec<SerdeCommitment>,
}

impl PathCommitments {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// The position of `node_id`'s commitment.
    pub fn position(&self, node_id: NodeId) -> Option<usize> {
        self.ids.binary_search(&node_id).ok()
    }

    /// The index of `node_id`'s commitment, or the same error a missing commitment gives.
    pub(crate) fn index_of(&self, node_id: NodeId) -> ProofResult<u32> {
        self.position(node_id)
            .map(|i| i as u32)
            .ok_or_else(|| ProofError::StateReadError {
                reason: format!("Missing commitment for node ID {node_id}"),
            })
    }

    pub fn get(&self, node_id: NodeId) -> Option<&SerdeCommitment> {
        self.position(node_id).map(|i| &self.commitments[i])
    }

    pub fn contains_key(&self, node_id: NodeId) -> bool {
        self.position(node_id).is_some()
    }

    /// The node ids, ascending.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &NodeId> + '_ {
        self.ids.iter()
    }

    /// The node ids, ascending.
    pub fn ids(&self) -> &[NodeId] {
        &self.ids
    }

    /// Returns whether the stored ascending node IDs match `sorted_ids`.
    pub(crate) fn ids_eq(&self, sorted_ids: &[NodeId]) -> bool {
        self.ids.as_slice() == sorted_ids
    }

    /// The commitments in key order.
    pub fn values(&self) -> impl ExactSizeIterator<Item = &SerdeCommitment> + '_ {
        self.commitments.iter()
    }

    /// The commitments in key order, as affine points (the verifier's bases).
    pub fn points(&self) -> &[AffineElement] {
        // SAFETY: `SerdeCommitment` is `repr(transparent)` over `AffineElement`.
        unsafe {
            core::slice::from_raw_parts(
                self.commitments.as_ptr() as *const AffineElement,
                self.commitments.len(),
            )
        }
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&NodeId, &SerdeCommitment)> + '_ {
        self.ids.iter().zip(self.commitments.iter())
    }

    /// Sets `node_id`'s commitment, returning the one it replaces.
    ///
    /// O(n): the id and commitment vectors shift to keep key order. To build a collection,
    /// collect from an iterator ([`FromIterator`]) instead of inserting entry by entry.
    pub fn insert(
        &mut self,
        node_id: NodeId,
        commitment: SerdeCommitment,
    ) -> Option<SerdeCommitment> {
        match self.ids.binary_search(&node_id) {
            Ok(i) => Some(core::mem::replace(&mut self.commitments[i], commitment)),
            Err(i) => {
                self.ids.insert(i, node_id);
                self.commitments.insert(i, commitment);
                None
            }
        }
    }

    /// Removes `node_id`'s commitment and returns it. O(n), as [`PathCommitments::insert`].
    pub fn remove(&mut self, node_id: NodeId) -> Option<SerdeCommitment> {
        let i = self.position(node_id)?;
        self.ids.remove(i);
        Some(self.commitments.remove(i))
    }

    /// From ids and commitments already in ascending key order without duplicates (checked in
    /// debug builds); the general case is [`FromIterator`].
    fn from_sorted(ids: Vec<NodeId>, commitments: Vec<SerdeCommitment>) -> Self {
        debug_assert_eq!(ids.len(), commitments.len());
        debug_assert!(ids.windows(2).all(|w| w[0] < w[1]));
        Self { ids, commitments }
    }
}

impl FromIterator<(NodeId, SerdeCommitment)> for PathCommitments {
    /// Any order; a later entry for the same id replaces the earlier one, as a map's `insert`.
    fn from_iter<I: IntoIterator<Item = (NodeId, SerdeCommitment)>>(iter: I) -> Self {
        let (ids, commitments) = sorted_last_wins(iter.into_iter().collect());
        Self { ids, commitments }
    }
}

/// `entries` in id order as an id vector and a value vector, a repeated id keeping its last
/// entry: what inserting them into a map one by one and reading it back gives.
fn sorted_last_wins<T>(mut entries: Vec<(NodeId, T)>) -> (Vec<NodeId>, Vec<T>) {
    // stable, so the entries of one id stay in their order and the last one wins below
    entries.sort_by_key(|(id, _)| *id);
    let mut ids = Vec::with_capacity(entries.len());
    let mut values = Vec::with_capacity(entries.len());
    for (id, value) in entries {
        if ids.last() == Some(&id) {
            *values.last_mut().unwrap() = value;
        } else {
            ids.push(id);
            values.push(value);
        }
    }
    (ids, values)
}

impl<const N: usize> From<[(NodeId, SerdeCommitment); N]> for PathCommitments {
    fn from(entries: [(NodeId, SerdeCommitment); N]) -> Self {
        entries.into_iter().collect()
    }
}

impl Serialize for PathCommitments {
    /// A map of `NodeId` to 32-byte compressed point, in ascending key order.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.ids.len()))?;
        for (id, c) in self.iter() {
            map.serialize_entry(id, c)?;
        }
        map.end()
    }
}

/// Parallel deserialization for [`PathCommitments`] — the witness-decode hot path, since every
/// point pays a modular sqrt (decompression) plus a subgroup check in [`Element::from_bytes`] and
/// a witness carries one per path node. Wire format is unchanged (a map of `NodeId` to a 32-byte
/// compressed point); only deserialization uses batch decoding, because serializing
/// already-normalized commitments (`Z = 1`) is cheap and batch normalization measured slower on
/// real witnesses. The entries are read straight into the id and byte vectors (the wire order is
/// ascending; any other order is sorted, a repeated id keeping its last entry, as a map would) and
/// the points decoded by [`AffineElement::from_bytes_batch`] into the commitment vector.
impl<'de> Deserialize<'de> for PathCommitments {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;

        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = (Vec<NodeId>, Vec<[u8; 32]>);

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of node id to 32-byte commitment")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                // The declared length is untrusted. Cap the initial reservation;
                // larger valid maps grow as their entries are read.
                let n = map.size_hint().unwrap_or(0).min(65_536);
                let mut ids: Vec<NodeId> = Vec::with_capacity(n);
                let mut bytes: Vec<[u8; 32]> = Vec::with_capacity(n);
                let mut sorted = true;
                while let Some((id, b)) = map.next_entry::<NodeId, [u8; 32]>()? {
                    sorted &= ids.last().is_none_or(|last| *last < id);
                    ids.push(id);
                    bytes.push(b);
                }
                if !sorted {
                    return Ok(sorted_last_wins(ids.into_iter().zip(bytes).collect()));
                }
                Ok((ids, bytes))
            }
        }

        let (ids, bytes) = d.deserialize_map(EntriesVisitor)?;

        // The batch decode returns the points in the order of `bytes`, beside `ids`, and stops at the
        // first point it rejects. Wrapping them reuses the vector's buffer (`SerdeCommitment` is
        // `repr(transparent)` over `AffineElement`).
        let commitments = AffineElement::from_bytes_batch(&bytes)
            .map_err(|_| serde::de::Error::custom("invalid element bytes"))?
            .into_iter()
            .map(SerdeCommitment)
            .collect();
        Ok(PathCommitments::from_sorted(ids, commitments))
    }
}

/// Compatibility serde module delegating to [`PathCommitments`]'s [`Deserialize`] implementation.
pub mod parents_commitments_serde {
    use super::PathCommitments;
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathCommitments, D::Error> {
        PathCommitments::deserialize(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use banderwagon::Fr;
    use std::{collections::BTreeMap, string::ToString};

    #[test]
    fn serde_commitment_round_trips() {
        let element = Element::prime_subgroup_generator() * Fr::from(42u64);
        let commitment = SerdeCommitment::from(element);
        assert_eq!(commitment.to_element(), element);
        assert_eq!(commitment.as_bytes(), element.to_bytes_uncompressed());

        let config = bincode::config::standard();
        let encoded = bincode::serde::encode_to_vec(commitment, config).unwrap();
        let (decoded, _): (SerdeCommitment, _) =
            bincode::serde::decode_from_slice(&encoded, config).unwrap();
        assert_eq!(decoded, commitment);
    }

    /// The views of a map built from an array follow key order, a repeated id keeping its last
    /// entry.
    #[test]
    fn path_commitments_views_follow_key_order() {
        let commitment =
            |n: u64| SerdeCommitment::from(Element::prime_subgroup_generator() * Fr::from(n));
        assert!(PathCommitments::new().ids_eq(&[]));

        let map =
            PathCommitments::from([(5, commitment(1)), (2, commitment(2)), (5, commitment(3))]);
        assert!(map.ids_eq(&[2, 5]));
        assert!(!map.ids_eq(&[2]));
        assert!(map.keys().eq(&[2, 5]));
        assert!(map.values().copied().eq([commitment(2), commitment(3)]));
    }

    /// `PathCommitments` answers as the map it replaced: empty until an entry is inserted,
    /// holding the ids inserted and no others, an insert under a held id replacing its entry.
    #[test]
    fn path_commitments_answer_as_a_map() {
        let generator = Element::prime_subgroup_generator();
        let first = SerdeCommitment::from(generator * Fr::from(2u64));
        let second = SerdeCommitment::from(generator * Fr::from(3u64));

        let mut commitments = PathCommitments::new();
        assert!(commitments.is_empty());
        assert_eq!(commitments.len(), 0);
        assert!(!commitments.contains_key(7));

        assert_eq!(commitments.insert(7, first), None);
        assert_eq!(commitments.insert(3, second), None);
        assert!(!commitments.is_empty());
        assert_eq!(commitments.ids(), &[3, 7]);
        assert!(commitments.contains_key(7));
        assert!(!commitments.contains_key(5));
        assert_eq!(commitments.get(7), Some(&first));

        assert_eq!(commitments.insert(7, second), Some(first));
        assert_eq!(commitments.len(), 2);
        assert_eq!(commitments.remove(3), Some(second));
        assert_eq!(commitments.remove(3), None);
        assert_eq!(commitments.ids(), &[7]);
    }

    /// `PathCommitments` decodes a wire map as a `BTreeMap` of the same entries does: in key
    /// order whatever the wire order, a repeated id keeping its last entry.
    #[test]
    fn path_commitments_decode_as_a_map_in_any_wire_order() {
        // (node id, the multiple of the generator its commitment is)
        let cases: [&[(NodeId, u64)]; 5] = [
            &[],
            &[(1, 10), (3, 30), (5, 50)],
            &[(5, 50), (3, 30), (1, 10)],
            &[(5, 50), (5, 51)],
            &[(5, 50), (1, 10), (5, 51), (3, 30)],
        ];
        for case in cases {
            let mut wire = (case.len() as u64).to_le_bytes().to_vec();
            for &(id, multiple) in case {
                let point = Element::prime_subgroup_generator() * Fr::from(multiple);
                wire.extend_from_slice(&id.to_le_bytes());
                wire.extend_from_slice(&point.to_bytes());
            }

            let (decoded, consumed): (PathCommitments, usize) =
                bincode::serde::decode_from_slice(&wire, bincode::config::legacy()).unwrap();
            assert_eq!(consumed, wire.len(), "{case:?}");
            let (reference, _): (BTreeMap<NodeId, SerdeCommitment>, usize) =
                bincode::serde::decode_from_slice(&wire, bincode::config::legacy()).unwrap();
            assert_eq!(decoded.len(), reference.len(), "{case:?}");
            assert!(decoded.iter().eq(reference.iter()), "{case:?}");
        }
    }

    /// A value that is not a map is refused with what was expected in its place.
    #[test]
    fn path_commitments_decode_names_the_expected_map() {
        let error = serde_json::from_str::<PathCommitments>("7")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("a map of node id to 32-byte commitment"),
            "{error}"
        );
    }

    #[test]
    fn test_serde_commitment_rejects_invalid_compressed_point() {
        let bytes = [0xffu8; 32];
        let result: Result<(SerdeCommitment, usize), _> =
            bincode::serde::decode_from_slice(&bytes, bincode::config::legacy());

        assert!(result.is_err());
    }

    /// The `parents_commitments` map decodes through the batch path to the commitments it was
    /// encoded from, and a single invalid compressed point fails the whole map, wherever it is:
    /// bytes that are not a field element, or an `x` no point of the subgroup has.
    #[test]
    fn test_parents_commitments_serde_rejects_an_invalid_point() {
        #[derive(Deserialize)]
        struct Parents(
            #[serde(deserialize_with = "parents_commitments_serde::deserialize")] PathCommitments,
        );
        fn encode<T: Serialize>(map: &T) -> Vec<u8> {
            bincode::serde::encode_to_vec(map, bincode::config::legacy()).unwrap()
        }
        fn decode(
            points: &BTreeMap<NodeId, [u8; 32]>,
        ) -> Result<PathCommitments, bincode::error::DecodeError> {
            bincode::serde::decode_from_slice::<Parents, _>(
                &encode(points),
                bincode::config::legacy(),
            )
            .map(|(parents, _)| parents.0)
        }

        // more points than one decode task holds, so that the batch splits them
        let commitments: PathCommitments = (0..300u64)
            .map(|i| {
                let element = Element::prime_subgroup_generator() * Fr::from(i + 1);
                (i, SerdeCommitment::from(element))
            })
            .collect();
        let points: BTreeMap<NodeId, [u8; 32]> = commitments
            .iter()
            .map(|(id, commitment)| (*id, commitment.0.to_bytes()))
            .collect();
        assert_eq!(encode(&points), encode(&commitments));
        assert_eq!(decode(&points).unwrap(), commitments);

        let not_a_field_element = [0xffu8; 32];
        let off_the_subgroup = (2..u8::MAX)
            .map(|x| {
                let mut bytes = [0u8; 32];
                bytes[31] = x;
                bytes
            })
            .find(|bytes| Element::from_bytes(*bytes).is_err())
            .expect("a small x that does not decode");
        for invalid in [not_a_field_element, off_the_subgroup] {
            for id in [0, 150, 299] {
                let mut points = points.clone();
                points.insert(id, invalid);
                let error = decode(&points).expect_err("an invalid point fails the map");
                assert!(
                    error.to_string().contains("invalid element bytes"),
                    "{error}"
                );
            }
        }
    }
}
