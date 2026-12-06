//! Non-tautological round-trip and negative codec tests for the hand-rolled
//! `Serialize`, `Deserialize`, and `Compact` implementations in `salt/src`.
//!
//! `EXERCISED_CODECS` lists every manual codec covered by this suite. Note that
//! `reth_codecs::Compact` / `Decompress` short-buffer panics are pre-existing
//! storage-codec behavior outside the negative-decoding assertions below.

use banderwagon::{Element, Fr};
use bincode::config::standard;
use hashbrown::HashMap as HbHashMap;
use rustc_hash::FxBuildHasher;
use salt::{
    constant::{MAX_BUCKET_SIZE, MAX_SUBTREE_LEVELS, MIN_BUCKET_SIZE, NUM_META_BUCKETS},
    fx_hashmap_serde,
    proof::{
        prover::parents_commitments_serde, PathCommitments, SerdeCommitment, SerdeMultiPointProof,
    },
    types::{BucketId, BucketMeta, NodeId, SaltError, SaltValue, MAX_SALT_VALUE_BYTES},
    EphemeralSaltState, MemStore, StateRoot, Witness,
};
use serde::{ser::SerializeMap, Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};

type SaltFxHashMap<K, V> = HbHashMap<K, V, FxBuildHasher>;

/// Registry of every hand-rolled serde/codec item in `salt/src/` exercised here.
const EXERCISED_CODECS: &[&str] = &[
    "BucketMeta",
    "Compact:SaltKey",
    "Compact:SaltValue",
    "PathCommitments",
    "SerdeCommitment",
    "SerdeMultiPointProof",
    "deserialize_checked_data",
    "fx_hashmap_serde",
    "parents_commitments_serde",
];

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct LevelsWrapper {
    #[serde(with = "fx_hashmap_serde")]
    levels: SaltFxHashMap<BucketId, u8>,
}

#[derive(Serialize)]
struct RawSaltValue {
    #[serde(with = "serde_arrays")]
    data: [u8; MAX_SALT_VALUE_BYTES],
}

#[derive(Debug, PartialEq, Deserialize)]
struct CompatParentsWrapper(
    #[serde(deserialize_with = "parents_commitments_serde::deserialize")] PathCommitments,
);

/// Serializes an arbitrary sequence of `(K, V)` pairs as a serde map in exact
/// slice order (allowing unsorted and duplicate keys on the wire).
struct RawMapEntries<K, V>(Vec<(K, V)>);

impl<K: Serialize, V: Serialize> Serialize for RawMapEntries<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

#[test]
fn exercised_codecs_registry_is_sorted_and_unique() {
    assert!(!EXERCISED_CODECS.is_empty());
    assert!(
        EXERCISED_CODECS.windows(2).all(|w| w[0] < w[1]),
        "EXERCISED_CODECS must stay strictly sorted without duplicates"
    );
}

#[test]
fn bucket_meta_round_trip_and_corruption() {
    let original = BucketMeta {
        nonce: 0x1234_5678,
        capacity: 4096,
        used: None,
    };

    let bytes = bincode::serde::encode_to_vec(original, standard()).unwrap();
    assert_eq!(bytes.len(), 12);
    let (decoded, consumed): (BucketMeta, usize) =
        bincode::serde::decode_from_slice(&bytes, standard()).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(decoded, original);

    let json = serde_json::to_string(&original).unwrap();
    let from_json: BucketMeta = serde_json::from_str(&json).unwrap();
    assert_eq!(from_json, original);

    // Valid capacity boundaries must round-trip cleanly.
    for valid_capacity in [1, MIN_BUCKET_SIZE as u64, MAX_BUCKET_SIZE] {
        let meta = BucketMeta {
            nonce: 7,
            capacity: valid_capacity,
            used: None,
        };
        let wire = bincode::serde::encode_to_vec(meta, standard()).unwrap();
        let (round_tripped, _): (BucketMeta, usize) =
            bincode::serde::decode_from_slice(&wire, standard()).unwrap();
        assert_eq!(round_tripped, meta);
    }

    // Mutating the wire bytes must alter the decoded metadata (proves non-tautological check).
    let mut flipped = bytes;
    flipped[0] ^= 0xff;
    let (mutated, _): (BucketMeta, usize) =
        bincode::serde::decode_from_slice(&flipped, standard()).unwrap();
    assert_ne!(mutated, original);

    // 1-byte truncated payload must be rejected.
    assert!(
        bincode::serde::decode_from_slice::<BucketMeta, _>(&flipped[..11], standard()).is_err()
    );

    // Serde Deserialize must reject invalid capacities (0, MAX_BUCKET_SIZE + 1, u64::MAX).
    for invalid_capacity in [0, MAX_BUCKET_SIZE + 1, u64::MAX] {
        let bad_meta = BucketMeta {
            nonce: 11,
            capacity: invalid_capacity,
            used: None,
        };
        let bad_wire = bincode::serde::encode_to_vec(bad_meta.to_bytes(), standard()).unwrap();
        assert!(
            bincode::serde::decode_from_slice::<BucketMeta, _>(&bad_wire, standard()).is_err(),
            "bincode deserialize must reject capacity={invalid_capacity}"
        );

        let bad_json = serde_json::to_string(&bad_meta.to_bytes()).unwrap();
        assert!(
            serde_json::from_str::<BucketMeta>(&bad_json).is_err(),
            "json deserialize must reject capacity={invalid_capacity}"
        );
    }

    // Both borrowed (&SaltValue) and owned (SaltValue) TryFrom must match on happy and error paths.
    let valid_sv = SaltValue::from(original);
    assert_eq!(BucketMeta::try_from(&valid_sv), Ok(original));
    assert_eq!(BucketMeta::try_from(valid_sv), Ok(original));

    let with_extra = SaltValue::new(&original.to_bytes(), b"junk");
    let non_empty_err = Err(SaltError::InvalidFormat {
        message: "BucketMeta SaltValue must have empty value field",
    });
    assert_eq!(BucketMeta::try_from(&with_extra), non_empty_err);
    assert_eq!(BucketMeta::try_from(with_extra), non_empty_err);

    // Off-by-one key_len overrun (key_len == 93, value_len == 0, data_len == 95).
    let mut overrun_key = SaltValue::from(original);
    overrun_key.data[0] = (MAX_SALT_VALUE_BYTES - 1) as u8;
    overrun_key.data[1] = 0;
    let overrun_err = Err(SaltError::InvalidFormat {
        message: "SaltValue key_len overruns MAX_SALT_VALUE_BYTES",
    });
    assert_eq!(BucketMeta::try_from(&overrun_key), overrun_err);
    assert_eq!(BucketMeta::try_from(overrun_key), overrun_err);

    // Overrunning key_len combined with non-zero value_len.
    let mut overrun_both = SaltValue::from(original);
    overrun_both.data[0] = MAX_SALT_VALUE_BYTES as u8;
    overrun_both.data[1] = 1;
    assert_eq!(BucketMeta::try_from(&overrun_both), non_empty_err);
    assert_eq!(BucketMeta::try_from(overrun_both), non_empty_err);

    // Exact max buffer (data_len == 94, key_len == 92, value_len == 0) must fail 12-byte check.
    let mut exact_max = SaltValue::from(original);
    exact_max.data[0] = (MAX_SALT_VALUE_BYTES - 2) as u8;
    exact_max.data[1] = 0;
    let wrong_len_err = Err(SaltError::InvalidFormat {
        message: "BucketMeta requires exactly 12 bytes",
    });
    assert_eq!(BucketMeta::try_from(&exact_max), wrong_len_err);
    assert_eq!(BucketMeta::try_from(exact_max), wrong_len_err);

    // Invalid capacity inside SaltValue must be rejected by both borrowed and owned paths.
    for invalid_capacity in [0, MAX_BUCKET_SIZE + 1] {
        let sv = SaltValue::from(BucketMeta {
            nonce: 1,
            capacity: invalid_capacity,
            used: None,
        });
        let cap_err = Err(SaltError::InvalidFormat {
            message: "BucketMeta capacity must be in 1..=MAX_BUCKET_SIZE",
        });
        assert_eq!(BucketMeta::try_from(&sv), cap_err);
        assert_eq!(BucketMeta::try_from(sv), cap_err);
    }
}

#[test]
fn salt_value_deserialize_checked_data_round_trip_and_bounds() {
    let original = SaltValue::new(
        b"account_address_20b!",
        b"balance_payload_40_bytes_representative!",
    );
    let bytes = bincode::serde::encode_to_vec(&original, standard()).unwrap();
    let (decoded, consumed): (SaltValue, usize) =
        bincode::serde::decode_from_slice(&bytes, standard()).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(decoded, original);
    assert_eq!(decoded.key(), b"account_address_20b!");
    assert_eq!(decoded.value(), b"balance_payload_40_bytes_representative!");

    // Exact maximum accepted layout (2 + 20 + 72 = 94 == MAX_SALT_VALUE_BYTES).
    let max_account = SaltValue::new(&[0x11; 20], &[0x22; 72]);
    assert_eq!(max_account.data_len(), MAX_SALT_VALUE_BYTES);
    let max_wire = bincode::serde::encode_to_vec(&max_account, standard()).unwrap();
    let (max_decoded, max_consumed): (SaltValue, usize) =
        bincode::serde::decode_from_slice(&max_wire, standard()).unwrap();
    assert_eq!(max_consumed, max_wire.len());
    assert_eq!(max_decoded, max_account);
    assert_eq!(max_decoded.key(), &[0x11; 20]);
    assert_eq!(max_decoded.value(), &[0x22; 72]);

    let max_json = serde_json::to_string(&max_account).unwrap();
    let max_from_json: SaltValue = serde_json::from_str(&max_json).unwrap();
    assert_eq!(max_from_json, max_account);

    // 1-byte truncated payload must be rejected.
    assert!(bincode::serde::decode_from_slice::<SaltValue, _>(
        &bytes[..bytes.len() - 1],
        standard()
    )
    .is_err());

    // Wire payloads with 2 + key_len + value_len > MAX_SALT_VALUE_BYTES must fail decode,
    // including the exact off-by-one boundaries (95 bytes).
    for (key_len, value_len) in [(20u8, 73u8), (93u8, 0u8), (60u8, 40u8)] {
        let mut bad_raw = [0u8; MAX_SALT_VALUE_BYTES];
        bad_raw[0] = key_len;
        bad_raw[1] = value_len;
        let bad_bytes =
            bincode::serde::encode_to_vec(&RawSaltValue { data: bad_raw }, standard()).unwrap();
        assert!(
            bincode::serde::decode_from_slice::<SaltValue, _>(&bad_bytes, standard()).is_err(),
            "overrunning SaltValue (key_len={key_len}, value_len={value_len}) must be rejected"
        );
    }
}

#[test]
fn serde_commitment_round_trip_and_rejects_invalid_point() {
    let elem = Element::prime_subgroup_generator() * Fr::from(9_876_543u64);
    let original = SerdeCommitment::from(elem);

    let bytes = bincode::serde::encode_to_vec(original, standard()).unwrap();
    assert_eq!(bytes.len(), 32);
    let (decoded, consumed): (SerdeCommitment, usize) =
        bincode::serde::decode_from_slice(&bytes, standard()).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(decoded, original);
    assert_eq!(decoded.as_bytes(), original.as_bytes());
    assert!(bincode::serde::decode_from_slice::<SerdeCommitment, _>(
        &bytes[..bytes.len() - 1],
        standard()
    )
    .is_err());

    let bad = [0xffu8; 32];
    let bad_wire = bincode::serde::encode_to_vec(bad, standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<SerdeCommitment, _>(&bad_wire, standard()).is_err()
    );
}

#[test]
fn path_commitments_and_compat_serde_round_trip_and_ordering() {
    let g = Element::prime_subgroup_generator();
    let c1 = SerdeCommitment::from(g * Fr::from(3u64));
    let c2 = SerdeCommitment::from(g * Fr::from(11u64));
    let c3 = SerdeCommitment::from(g * Fr::from(29u64));
    let c4 = SerdeCommitment::from(g * Fr::from(53u64));

    let original = PathCommitments::from([(42, c2), (0, c1), (999, c3)]);
    let wire = bincode::serde::encode_to_vec(&original, standard()).unwrap();

    let (decoded, consumed): (PathCommitments, usize) =
        bincode::serde::decode_from_slice(&wire, standard()).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, original);
    assert_eq!(decoded.ids(), &[0, 42, 999]);

    let (compat, compat_consumed): (CompatParentsWrapper, usize) =
        bincode::serde::decode_from_slice(&wire, standard()).unwrap();
    assert_eq!(compat_consumed, wire.len());
    assert_eq!(compat.0, original);

    // 1-byte truncation must be rejected by both deserializers.
    assert!(bincode::serde::decode_from_slice::<PathCommitments, _>(
        &wire[..wire.len() - 1],
        standard()
    )
    .is_err());
    assert!(
        bincode::serde::decode_from_slice::<CompatParentsWrapper, _>(
            &wire[..wire.len() - 1],
            standard()
        )
        .is_err()
    );

    // Unsorted and duplicate-id wire entries must trigger the `sorted_last_wins` branch:
    // entries are sorted by NodeId and the last value for a repeated id wins.
    let unsorted_with_dup = RawMapEntries(vec![
        (42 as NodeId, c1),
        (0 as NodeId, c2),
        (42 as NodeId, c3),
        (999 as NodeId, c4),
    ]);
    let unsorted_wire = bincode::serde::encode_to_vec(&unsorted_with_dup, standard()).unwrap();
    let expected_unsorted = PathCommitments::from([(0, c2), (42, c3), (999, c4)]);

    let (decoded_unsorted, unsorted_consumed): (PathCommitments, usize) =
        bincode::serde::decode_from_slice(&unsorted_wire, standard()).unwrap();
    assert_eq!(unsorted_consumed, unsorted_wire.len());
    assert_eq!(decoded_unsorted, expected_unsorted);
    assert_eq!(decoded_unsorted.ids(), &[0, 42, 999]);
    assert_eq!(decoded_unsorted.get(42), Some(&c3));

    let (compat_unsorted, compat_unsorted_consumed): (CompatParentsWrapper, usize) =
        bincode::serde::decode_from_slice(&unsorted_wire, standard()).unwrap();
    assert_eq!(compat_unsorted_consumed, unsorted_wire.len());
    assert_eq!(compat_unsorted.0, expected_unsorted);

    // Consecutive duplicate ids (non-decreasing, not strictly increasing) must also take
    // `sorted_last_wins` and retain the last entry.
    let dup_only = RawMapEntries(vec![(7 as NodeId, c1), (7 as NodeId, c3)]);
    let dup_wire = bincode::serde::encode_to_vec(&dup_only, standard()).unwrap();
    let (decoded_dup, _): (PathCommitments, usize) =
        bincode::serde::decode_from_slice(&dup_wire, standard()).unwrap();
    assert_eq!(decoded_dup.ids(), &[7]);
    assert_eq!(decoded_dup.get(7), Some(&c3));

    // Invalid compressed point in sorted wire map must be rejected by both deserializers.
    let mut bad_map = BTreeMap::<NodeId, [u8; 32]>::new();
    bad_map.insert(0, [0xffu8; 32]);
    let bad_wire = bincode::serde::encode_to_vec(&bad_map, standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<PathCommitments, _>(&bad_wire, standard()).is_err()
    );
    assert!(
        bincode::serde::decode_from_slice::<CompatParentsWrapper, _>(&bad_wire, standard())
            .is_err()
    );

    // Invalid compressed point in an unsorted wire map must also be rejected after sorting.
    let c1_bytes: [u8; 32] = bincode::serde::encode_to_vec(c1, standard())
        .unwrap()
        .try_into()
        .unwrap();
    let bad_unsorted = RawMapEntries(vec![(99 as NodeId, [0xffu8; 32]), (1 as NodeId, c1_bytes)]);
    let bad_unsorted_wire = bincode::serde::encode_to_vec(&bad_unsorted, standard()).unwrap();
    assert!(bincode::serde::decode_from_slice::<PathCommitments, _>(
        &bad_unsorted_wire,
        standard()
    )
    .is_err());
    assert!(
        bincode::serde::decode_from_slice::<CompatParentsWrapper, _>(
            &bad_unsorted_wire,
            standard()
        )
        .is_err()
    );
}

#[test]
fn fx_hashmap_serde_round_trip_determinism_and_validation() {
    let mut map_a = SaltFxHashMap::default();
    map_a.insert(0 as BucketId, 1u8);
    map_a.insert(NUM_META_BUCKETS as BucketId, 2u8);
    map_a.insert(NUM_META_BUCKETS as BucketId + 77, MAX_SUBTREE_LEVELS as u8);

    // Insert in opposite order to verify deterministic serialization.
    let mut map_b = SaltFxHashMap::default();
    map_b.insert(NUM_META_BUCKETS as BucketId + 77, MAX_SUBTREE_LEVELS as u8);
    map_b.insert(NUM_META_BUCKETS as BucketId, 2u8);
    map_b.insert(0 as BucketId, 1u8);

    let wire_a = bincode::serde::encode_to_vec(
        &LevelsWrapper {
            levels: map_a.clone(),
        },
        standard(),
    )
    .unwrap();
    let wire_b =
        bincode::serde::encode_to_vec(&LevelsWrapper { levels: map_b }, standard()).unwrap();
    assert_eq!(wire_a, wire_b, "fx_hashmap_serde must emit canonical order");

    let (decoded, consumed): (LevelsWrapper, usize) =
        bincode::serde::decode_from_slice(&wire_a, standard()).unwrap();
    assert_eq!(consumed, wire_a.len());
    assert_eq!(decoded.levels, map_a);
    assert!(bincode::serde::decode_from_slice::<LevelsWrapper, _>(
        &wire_a[..wire_a.len() - 1],
        standard()
    )
    .is_err());

    // Reject out-of-range level (0 and MAX_SUBTREE_LEVELS + 1) and meta bucket with level != 1.
    for (bucket, bad_level) in [
        (NUM_META_BUCKETS as BucketId, 0u8),
        (NUM_META_BUCKETS as BucketId, (MAX_SUBTREE_LEVELS as u8) + 1),
        (0 as BucketId, 2u8),
    ] {
        let mut raw = BTreeMap::new();
        raw.insert(bucket, bad_level);
        let bad_wire = bincode::serde::encode_to_vec(&raw, standard()).unwrap();
        assert!(
            bincode::serde::decode_from_slice::<LevelsWrapper, _>(&bad_wire, standard()).is_err(),
            "expected rejection for bucket={bucket}, level={bad_level}"
        );
    }

    // Reject duplicate BucketId entries on the wire (both differing and identical valid levels).
    for dup_entries in [
        vec![
            (NUM_META_BUCKETS as BucketId, 1u8),
            (NUM_META_BUCKETS as BucketId, 2u8),
        ],
        vec![(0 as BucketId, 1u8), (0 as BucketId, 1u8)],
    ] {
        let dup_wire =
            bincode::serde::encode_to_vec(RawMapEntries(dup_entries), standard()).unwrap();
        let err = bincode::serde::decode_from_slice::<LevelsWrapper, _>(&dup_wire, standard())
            .expect_err("duplicate BucketId must be rejected");
        assert!(
            err.to_string().contains("duplicate BucketId"),
            "unexpected error for duplicate BucketId: {err}"
        );
    }

    let dup_json = format!(
        r#"{{"levels":{{"{b}":1,"{b}":2}}}}"#,
        b = NUM_META_BUCKETS as BucketId
    );
    assert!(
        serde_json::from_str::<LevelsWrapper>(&dup_json).is_err(),
        "json deserialize must reject duplicate BucketId"
    );
}

#[test]
fn serde_multipoint_proof_round_trip_and_corruption() {
    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let kvs: HashMap<_, _> = [
        (b"alpha_key".to_vec(), Some(b"alpha_val".to_vec())),
        (b"beta_key".to_vec(), Some(b"beta_val".to_vec())),
    ]
    .into_iter()
    .collect();
    let state_updates = state.update_fin(&kvs).unwrap();
    store.update_state(state_updates.clone());

    let mut root = StateRoot::new(&store);
    let (_, trie_updates) = root.update_fin(&state_updates).unwrap();
    store.update_trie(trie_updates);

    let witness = Witness::create(
        [],
        &[b"alpha_key".to_vec(), b"missing_key".to_vec()],
        &BTreeMap::new(),
        &store,
    )
    .unwrap();
    let original: SerdeMultiPointProof = witness.salt_witness.proof.proof.clone();

    let wire = bincode::serde::encode_to_vec(&original, standard()).unwrap();
    let (decoded, consumed): (SerdeMultiPointProof, usize) =
        bincode::serde::decode_from_slice(&wire, standard()).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, original);

    // 1-byte truncation of the outer wire payload must be rejected.
    assert!(
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(
            &wire[..wire.len() - 1],
            standard()
        )
        .is_err()
    );

    // Short garbage proof vector must be rejected.
    let truncated_vec = vec![0xdeu8, 0xad, 0xbe, 0xef];
    let bad_wire = bincode::serde::encode_to_vec(&truncated_vec, standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&bad_wire, standard())
            .is_err()
    );

    // Valid-length inner proof payload: verify off-by-one lengths and single-bit flips are rejected.
    let raw_proof = original.0.to_bytes().unwrap();

    let short_inner =
        bincode::serde::encode_to_vec(&raw_proof[..raw_proof.len() - 1], standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&short_inner, standard())
            .is_err(),
        "proof payload 1 byte too short must be rejected"
    );

    let mut long_payload = raw_proof.clone();
    long_payload.push(0);
    let long_inner = bincode::serde::encode_to_vec(&long_payload, standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&long_inner, standard())
            .is_err(),
        "proof payload 1 byte too long must be rejected"
    );

    // Single-bit flip in the high bit of leading big-endian compressed point `D` (byte 0)
    // makes `x` exceed the base field modulus while keeping the exact valid proof length.
    let mut bad_point = raw_proof.clone();
    bad_point[0] ^= 0x80;
    let bad_point_wire = bincode::serde::encode_to_vec(&bad_point, standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&bad_point_wire, standard())
            .is_err(),
        "single-bit flip in valid-length proof point must be rejected"
    );

    // Single-bit flip in the high bit of the trailing IPA scalar `a` makes it non-canonical
    // while keeping the exact valid proof length.
    let mut bad_scalar = raw_proof.clone();
    let last_idx = bad_scalar.len() - 1;
    bad_scalar[last_idx] ^= 0x80;
    let bad_scalar_wire = bincode::serde::encode_to_vec(&bad_scalar, standard()).unwrap();
    assert!(
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&bad_scalar_wire, standard())
            .is_err(),
        "single-bit flip in valid-length proof scalar must be rejected"
    );

    // Single-bit flip in the LSB of scalar `a`: if it decodes, it must differ from original
    // and fail cryptographic proof verification.
    let mut perturbed_scalar = raw_proof;
    let lsb_idx = perturbed_scalar.len() - 32;
    perturbed_scalar[lsb_idx] ^= 0x01;
    let perturbed_wire = bincode::serde::encode_to_vec(&perturbed_scalar, standard()).unwrap();
    if let Ok((tampered_proof, _)) =
        bincode::serde::decode_from_slice::<SerdeMultiPointProof, _>(&perturbed_wire, standard())
    {
        assert_ne!(tampered_proof, original);
        let mut tampered_witness = witness.salt_witness.clone();
        tampered_witness.proof.proof = tampered_proof;
        assert!(tampered_witness.verify_proof().is_err());
    }
}

#[cfg(feature = "reth-codecs")]
#[test]
fn reth_codecs_compact_and_compress_round_trip() {
    use reth_codecs::{Compact, Compress, Decompress};
    use salt::types::SaltKey;

    let key = SaltKey::from((NUM_META_BUCKETS as BucketId + 19, 0x0012_3456_789au64));
    let mut buf = Vec::new();
    let written = key.to_compact(&mut buf);
    assert_eq!(written, 8);
    assert_eq!(buf, key.0.to_be_bytes());
    buf.push(0x55);
    let (decoded_key, rest) = SaltKey::from_compact(&buf, written);
    assert_eq!(decoded_key, key);
    assert_eq!(rest, &[0x55]);
    assert_eq!(SaltKey::decompress(&key.compress()).unwrap(), key);

    let mut bad_key_buf = key.compress();
    bad_key_buf[7] ^= 1;
    assert_ne!(SaltKey::decompress(&bad_key_buf).unwrap(), key);

    let val = SaltValue::new(b"compact_k", b"compact_v_payload");
    let mut vbuf = Vec::new();
    let vwritten = val.to_compact(&mut vbuf);
    assert_eq!(vwritten, MAX_SALT_VALUE_BYTES);
    assert_eq!(vbuf.len(), MAX_SALT_VALUE_BYTES);
    vbuf.push(0x99);
    let (decoded_val, vrest) = SaltValue::from_compact(&vbuf, vwritten);
    assert_eq!(decoded_val, val);
    assert_eq!(vrest, &[0x99]);
    assert_eq!(SaltValue::decompress(&val.clone().compress()).unwrap(), val);

    let mut bad_val_buf = val.clone().compress();
    bad_val_buf[2] ^= 0xff;
    assert_ne!(SaltValue::decompress(&bad_val_buf).unwrap(), val);
}
