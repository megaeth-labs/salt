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
/// Validated banderwagon commitment stored in affine form (64B), serialized compressed (32B).
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(transparent)]
pub struct SerdeCommitment(pub(crate) AffineElement);
impl SerdeCommitment {
    pub fn as_bytes(&self) -> CommitmentBytes {
        self.0.to_bytes_uncompressed()
    }
    pub fn to_element(&self) -> Element {
        self.0.to_element()
    }
}
impl From<Element> for SerdeCommitment {
    fn from(e: Element) -> Self {
        Self(AffineElement::from(e))
    }
}
impl Serialize for SerdeCommitment {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.to_bytes().serialize(s)
    }
}
impl<'de> Deserialize<'de> for SerdeCommitment {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        AffineElement::from_bytes(<[u8; 32]>::deserialize(d)?)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("invalid element bytes"))
    }
}
/// Ascending `(NodeId, SerdeCommitment)` parallel vectors; wire-compatible with a sorted map.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathCommitments {
    ids: Vec<NodeId>,
    commitments: Vec<AffineElement>,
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
    pub fn position(&self, id: NodeId) -> Option<usize> {
        self.ids.binary_search(&id).ok()
    }
    pub(crate) fn index_of(&self, id: NodeId) -> ProofResult<u32> {
        self.position(id)
            .map(|i| i as u32)
            .ok_or_else(|| ProofError::StateReadError {
                reason: format!("Missing commitment for node ID {id}"),
            })
    }
    fn serde_slice(&self) -> &[SerdeCommitment] {
        // SAFETY: `SerdeCommitment` is `#[repr(transparent)]` over `AffineElement`.
        unsafe {
            core::slice::from_raw_parts(self.commitments.as_ptr().cast(), self.commitments.len())
        }
    }
    pub fn get(&self, id: NodeId) -> Option<&SerdeCommitment> {
        self.position(id).map(|i| &self.serde_slice()[i])
    }
    pub fn contains_key(&self, id: NodeId) -> bool {
        self.position(id).is_some()
    }
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &NodeId> + '_ {
        self.ids.iter()
    }
    pub fn ids(&self) -> &[NodeId] {
        &self.ids
    }
    pub(crate) fn ids_eq(&self, sorted: &[NodeId]) -> bool {
        self.ids.as_slice() == sorted
    }
    pub fn values(&self) -> impl ExactSizeIterator<Item = &SerdeCommitment> + '_ {
        self.serde_slice().iter()
    }
    pub fn points(&self) -> &[AffineElement] {
        &self.commitments
    }
    pub(crate) fn to_bytes_batch(&self) -> Vec<[u8; 32]> {
        AffineElement::batch_to_bytes(&self.commitments)
    }
    pub(crate) fn hash_children(
        &self,
        ids: impl Iterator<Item = NodeId>,
    ) -> ProofResult<Vec<banderwagon::Fr>> {
        let comms = ids
            .map(|id| self.index_of(id).map(|i| self.commitments[i as usize]))
            .collect::<ProofResult<Vec<_>>>()?;
        Ok(AffineElement::batch_map_to_scalar_field(&comms))
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_indexed(
        &self,
        proof: &ipa_multipoint::multiproof::MultiPointProof,
        crs: &ipa_multipoint::crs::CRS,
        committer: &banderwagon::salt_committer::Committer,
        precomp: &ipa_multipoint::lagrange_basis::PrecomputedWeights,
        comm_bytes: &[[u8; 32]],
        queries: &[ipa_multipoint::multiproof::IndexedQuery],
        tr: &mut ipa_multipoint::transcript::Transcript,
    ) -> bool {
        proof.check_indexed_with_committer_and_bytes(
            crs,
            committer,
            precomp,
            &self.commitments,
            comm_bytes,
            queries,
            tr,
        )
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&NodeId, &SerdeCommitment)> + '_ {
        self.ids.iter().zip(self.serde_slice().iter())
    }
    pub fn insert(&mut self, id: NodeId, c: SerdeCommitment) -> Option<SerdeCommitment> {
        match self.ids.binary_search(&id) {
            Ok(i) => Some(SerdeCommitment(core::mem::replace(
                &mut self.commitments[i],
                c.0,
            ))),
            Err(i) => {
                self.ids.insert(i, id);
                self.commitments.insert(i, c.0);
                None
            }
        }
    }
    pub fn remove(&mut self, id: NodeId) -> Option<SerdeCommitment> {
        let i = self.position(id)?;
        self.ids.remove(i);
        Some(SerdeCommitment(self.commitments.remove(i)))
    }
}
fn sorted_last_wins<T>(mut entries: Vec<(NodeId, T)>) -> (Vec<NodeId>, Vec<T>) {
    entries.sort_by_key(|(id, _)| *id);
    let (mut ids, mut vals) = (
        Vec::with_capacity(entries.len()),
        Vec::with_capacity(entries.len()),
    );
    for (id, v) in entries {
        if ids.last() == Some(&id) {
            *vals.last_mut().unwrap() = v;
        } else {
            ids.push(id);
            vals.push(v);
        }
    }
    (ids, vals)
}
impl FromIterator<(NodeId, SerdeCommitment)> for PathCommitments {
    fn from_iter<I: IntoIterator<Item = (NodeId, SerdeCommitment)>>(it: I) -> Self {
        let (ids, commitments) =
            sorted_last_wins(it.into_iter().map(|(id, c)| (id, c.0)).collect());
        Self { ids, commitments }
    }
}
impl<const N: usize> From<[(NodeId, SerdeCommitment); N]> for PathCommitments {
    fn from(entries: [(NodeId, SerdeCommitment); N]) -> Self {
        entries.into_iter().collect()
    }
}
impl Serialize for PathCommitments {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.ids.len()))?;
        if self.ids.len() >= 128 {
            let bytes = AffineElement::batch_to_bytes(self.points());
            for (id, b) in self.ids.iter().zip(&bytes) {
                m.serialize_entry(id, b)?;
            }
        } else {
            for (id, c) in self.iter() {
                m.serialize_entry(id, c)?;
            }
        }
        m.end()
    }
}
impl<'de> Deserialize<'de> for PathCommitments {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PathCommitments;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of node id to 32-byte commitment")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let hint = map.size_hint().unwrap_or(0).min(65_536);
                let (mut ids, mut sorted) = (Vec::with_capacity(hint.min(4096)), true);
                let bad = || serde::de::Error::custom("invalid element bytes");
                let commitments = {
                    #[cfg(feature = "parallel")]
                    {
                        use core::sync::atomic::{AtomicBool, Ordering};
                        type Part = (usize, Result<Vec<AffineElement>, ()>);
                        const PIPE_CHUNK: usize = 128;
                        // Defer bulk allocation until the first full chunk arrives so hostile/truncated
                        // length headers stay strictly bounded (< 4 MiB).
                        let mut cur = Vec::with_capacity(PIPE_CHUNK);
                        while cur.len() < PIPE_CHUNK {
                            let Some((id, b)) = map.next_entry::<NodeId, [u8; 32]>()? else {
                                let pts =
                                    AffineElement::from_bytes_batch(&cur).map_err(|_| bad())?;
                                let (ids, commitments) = if sorted {
                                    (ids, pts)
                                } else {
                                    sorted_last_wins(ids.into_iter().zip(pts).collect())
                                };
                                return Ok(PathCommitments { ids, commitments });
                            };
                            sorted &= ids.last().is_none_or(|last| *last < id);
                            ids.push(id);
                            cur.push(b);
                        }
                        let cap = hint.max(PIPE_CHUNK);
                        ids.reserve(cap.saturating_sub(ids.len()));
                        let mut out = Vec::<AffineElement>::with_capacity(cap);
                        let any_err = AtomicBool::new(false);
                        let overflow = std::sync::Mutex::new(Vec::<Part>::new());
                        let (mut direct_written, mut n_ovf, mut tail) = (0usize, 0usize, None);
                        {
                            let mut dst_rem = &mut out.spare_capacity_mut()[..cap];
                            rayon::in_place_scope(|s| -> Result<(), A::Error> {
                                loop {
                                    let ch = core::mem::replace(
                                        &mut cur,
                                        Vec::with_capacity(PIPE_CHUNK),
                                    );
                                    let len = ch.len();
                                    if dst_rem.len() >= len {
                                        let (d_ch, d_rest) =
                                            core::mem::take(&mut dst_rem).split_at_mut(len);
                                        dst_rem = d_rest;
                                        direct_written += len;
                                        let err = &any_err;
                                        s.spawn(move |_| {
                                            if AffineElement::decode_batch_serial_into(&ch, d_ch)
                                                .is_err()
                                            {
                                                err.store(true, Ordering::Relaxed);
                                            }
                                        });
                                    } else {
                                        let (idx, d) = (n_ovf, &overflow);
                                        n_ovf += 1;
                                        s.spawn(move |_| {
                                            let r = AffineElement::from_bytes_batch_serial(&ch)
                                                .map_err(|_| ());
                                            d.lock().unwrap().push((idx, r));
                                        });
                                    }
                                    while cur.len() < PIPE_CHUNK {
                                        let Some((id, b)) = map.next_entry::<NodeId, [u8; 32]>()?
                                        else {
                                            break;
                                        };
                                        sorted &= ids.last().is_none_or(|last| *last < id);
                                        ids.push(id);
                                        cur.push(b);
                                    }
                                    if cur.len() < PIPE_CHUNK {
                                        break;
                                    }
                                }
                                if !cur.is_empty() {
                                    if n_ovf == 0 && dst_rem.len() >= cur.len() {
                                        let len = cur.len();
                                        let d_ch = &mut dst_rem[..len];
                                        direct_written += len;
                                        if AffineElement::decode_batch_serial_into(&cur, d_ch)
                                            .is_err()
                                        {
                                            any_err.store(true, Ordering::Relaxed);
                                        }
                                    } else {
                                        tail = Some(
                                            AffineElement::from_bytes_batch_serial(&cur)
                                                .map_err(|_| ()),
                                        );
                                    }
                                }
                                Ok(())
                            })?;
                        }
                        if any_err.load(Ordering::Relaxed) {
                            return Err(bad());
                        }
                        // SAFETY: every slot in `out[..direct_written]` was initialized with `Ok` above.
                        unsafe { out.set_len(direct_written) };
                        let mut parts = overflow.into_inner().unwrap();
                        if !parts.is_empty() || tail.is_some() {
                            parts.sort_unstable_by_key(|(i, _)| *i);
                            out.reserve(ids.len().saturating_sub(out.len()));
                            for r in parts.into_iter().map(|(_, r)| r).chain(tail) {
                                out.extend(r.map_err(|_| bad())?);
                            }
                        }
                        out
                    }
                    #[cfg(not(feature = "parallel"))]
                    {
                        let mut bytes = Vec::with_capacity(hint.min(4096));
                        while let Some((id, b)) = map.next_entry::<NodeId, [u8; 32]>()? {
                            sorted &= ids.last().is_none_or(|last| *last < id);
                            ids.push(id);
                            bytes.push(b);
                        }
                        AffineElement::from_bytes_batch(&bytes).map_err(|_| bad())?
                    }
                };
                let (ids, commitments) = if sorted {
                    (ids, commitments)
                } else {
                    sorted_last_wins(ids.into_iter().zip(commitments).collect())
                };
                Ok(PathCommitments { ids, commitments })
            }
        }
        d.deserialize_map(V)
    }
}
/// Compatibility serde module delegating to [`PathCommitments::deserialize`].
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
    use crate::proof::test_utils::{dec_legacy, enc_legacy};
    use banderwagon::Fr;
    use std::{collections::BTreeMap, string::ToString};
    #[test]
    fn serde_map_wire_order_and_rejection() {
        let g = Element::prime_subgroup_generator();
        let c = |n: u64| SerdeCommitment::from(g * Fr::from(n));
        let e = g * Fr::from(42u64);
        assert_eq!(
            (c(42).to_element(), c(42).as_bytes()),
            (e, e.to_bytes_uncompressed())
        );
        assert_eq!(
            dec_legacy::<SerdeCommitment>(&enc_legacy(&c(42))).unwrap(),
            c(42)
        );
        assert!(dec_legacy::<SerdeCommitment>(&[0xffu8; 32]).is_err());
        let map = PathCommitments::from([(5, c(1)), (2, c(2)), (5, c(3))]);
        assert!(PathCommitments::new().ids_eq(&[]) && map.ids_eq(&[2, 5]) && !map.ids_eq(&[2]));
        assert!(map.keys().eq(&[2, 5]) && map.values().copied().eq([c(2), c(3)]));
        let mut pc = PathCommitments::new();
        assert!(pc.is_empty() && pc.insert(7, c(2)).is_none() && pc.insert(3, c(3)).is_none());
        assert_eq!(
            (pc.ids(), pc.get(7), pc.contains_key(5)),
            (&[3, 7][..], Some(&c(2)), false)
        );
        assert_eq!(
            (pc.insert(7, c(3)), pc.remove(3), pc.remove(3), pc.ids()),
            (Some(c(2)), Some(c(3)), None, &[7][..])
        );
        let err = serde_json::from_str::<PathCommitments>("7")
            .unwrap_err()
            .to_string();
        assert!(err.contains("a map of node id to 32-byte commitment"));
        for case in [
            &[][..],
            &[(1u64, 10u64), (3, 30), (5, 50)],
            &[(5, 50), (3, 30), (1, 10)],
            &[(5, 50), (1, 10), (5, 51), (3, 30)],
        ] {
            let mut wire = (case.len() as u64).to_le_bytes().to_vec();
            for &(id, m) in case {
                wire.extend_from_slice(&id.to_le_bytes());
                wire.extend_from_slice(&(g * Fr::from(m)).to_bytes());
            }
            let (dec, n): (PathCommitments, usize) =
                bincode::serde::decode_from_slice(&wire, bincode::config::legacy()).unwrap();
            let ref_m: BTreeMap<NodeId, SerdeCommitment> = dec_legacy(&wire).unwrap();
            assert!(n == wire.len() && dec.len() == ref_m.len() && dec.iter().eq(ref_m.iter()));
        }
        #[derive(Deserialize)]
        struct Parents(
            #[serde(deserialize_with = "parents_commitments_serde::deserialize")] PathCommitments,
        );
        let dec_m =
            |m: &BTreeMap<NodeId, [u8; 32]>| dec_legacy::<Parents>(&enc_legacy(m)).map(|p| p.0);
        let comms: PathCommitments = (0..300u64).map(|i| (i, c(i + 1))).collect();
        let pts: BTreeMap<_, _> = comms.iter().map(|(&id, c)| (id, c.0.to_bytes())).collect();
        assert_eq!(
            (enc_legacy(&pts), dec_m(&pts).unwrap()),
            (enc_legacy(&comms), comms.clone())
        );
        let off = (2..u8::MAX)
            .map(|x| {
                let mut b = [0u8; 32];
                b[31] = x;
                b
            })
            .find(|b| Element::from_bytes(*b).is_err())
            .unwrap();
        for invalid in [[0xffu8; 32], off] {
            for id in [0, 150, 299] {
                let mut bad = pts.clone();
                bad.insert(id, invalid);
                assert!(dec_m(&bad)
                    .unwrap_err()
                    .to_string()
                    .contains("invalid element bytes"));
            }
        }
        // Hostile truncated length header must fail cleanly without pre-allocating gigabytes.
        assert!(dec_legacy::<PathCommitments>(&u64::MAX.to_le_bytes()).is_err());
        // Deserializer without size_hint exercises direct + overflow + tail chunks.
        let json = serde_json::to_string(&comms).unwrap();
        assert_eq!(
            serde_json::from_str::<PathCommitments>(&json).unwrap(),
            comms
        );
    }
}
