use bincode::config::legacy;
use salt::{proof::SerdeCommitment, types::NodeId, SaltProof};
use std::collections::BTreeMap;
/// The parent map decoded entry by entry through `SerdeCommitment`'s own deserializer (the scalar
/// path, one point at a time) — the reference the parallel, in-place decode is compared against.
#[derive(serde::Deserialize)]
struct ParentsCommitmentsFixture {
    inner: BTreeMap<NodeId, SerdeCommitment>,
}
fn proof_fixtures() -> [(&'static str, &'static [u8]); 2] {
    [
        (
            "6906405",
            include_bytes!("../benches/fixtures/6906405.proof"),
        ),
        (
            "6906412",
            include_bytes!("../benches/fixtures/6906412.proof"),
        ),
    ]
}
#[test]
fn committed_proof_fixtures_decode_and_reencode_deterministically() {
    for (name, bytes) in proof_fixtures() {
        let (proof, consumed): (SaltProof, usize) =
            bincode::serde::decode_from_slice(bytes, legacy()).expect(name);
        assert!(
            consumed == bytes.len()
                && proof.parents_commitments.contains_key(0)
                && !proof.levels.is_empty(),
            "{name}"
        );
        let enc = bincode::serde::encode_to_vec(&proof, legacy()).expect(name);
        let enc2 = bincode::serde::encode_to_vec(&proof, legacy()).expect(name);
        assert!(enc.as_slice() == bytes && enc == enc2, "{name}");
        let map_b =
            bincode::serde::encode_to_vec(&proof.parents_commitments, legacy()).expect(name);
        let (dec, used): (ParentsCommitmentsFixture, usize) =
            bincode::serde::decode_from_slice(&map_b, legacy()).expect(name);
        assert_eq!(
            (used, dec.inner.len()),
            (map_b.len(), proof.parents_commitments.len())
        );
        for ((id, c), (pid, pc)) in dec.inner.iter().zip(proof.parents_commitments.iter()) {
            assert_eq!((id, c, c.as_bytes()), (pid, pc, pc.as_bytes()), "{name}");
        }
        assert!(proof
            .parents_commitments
            .ids()
            .windows(2)
            .all(|w| w[0] < w[1]));
    }
}
