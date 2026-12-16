//! End-to-end soundness regression tests for `SaltProof`, `SaltWitness`, and `Witness`
//! covering proof key bounds, witness bijection, and metadata decoding invariants.

use std::collections::BTreeMap;
use std::ops::{Range, RangeInclusive};

use banderwagon::{Element, Fr, PrimeField};
use ipa_multipoint::{
    crs::CRS,
    lagrange_basis::{LagrangeBasis, PrecomputedWeights},
    multiproof::{MultiPoint, ProverQuery},
    transcript::Transcript,
};
use salt::{
    bucket_metadata_key,
    constant::{
        default_commitment, BUCKET_SLOT_BITS, DOMAIN_SIZE, EMPTY_SLOT_HASH, MAX_BUCKET_SIZE,
        MAX_SUBTREE_LEVELS, META_BUCKET_SIZE, MIN_BUCKET_SIZE, NUM_META_BUCKETS, ROOT_NODE_ID,
        STARTING_NODE_ID, TRIE_WIDTH_BITS,
    },
    hasher,
    proof::{SerdeCommitment, SerdeMultiPointProof},
    traits::{StateReader, TrieReader},
    BucketId, BucketMeta, CommitmentBytes, EphemeralSaltState, MemStore, NodeId, ProofError,
    SaltError, SaltKey, SaltProof, SaltValue, SaltWitness, StateRoot, StateUpdates, Witness,
};

fn meta(capacity: u64) -> BucketMeta {
    BucketMeta {
        nonce: 0,
        capacity,
        used: None,
    }
}

fn commit(store: &MemStore, updates: StateUpdates) -> [u8; 32] {
    let (root, trie_updates) = StateRoot::new(store).update_fin(&updates).unwrap();
    store.update_state(updates);
    store.update_trie(trie_updates);
    root
}

/// Initializes a store with an optional bucket resize and explicit `(slot_id, key, val)` entries.
fn setup_bucket(
    bucket_id: BucketId,
    capacity: u64,
    entries: &[(u64, &[u8], &[u8])],
) -> (MemStore, [u8; 32]) {
    let store = MemStore::new();
    let mut data: BTreeMap<SaltKey, (Option<SaltValue>, Option<SaltValue>)> = entries
        .iter()
        .map(|&(slot, k, v)| {
            (
                SaltKey::from((bucket_id, slot)),
                (None, Some(SaltValue::new(k, v))),
            )
        })
        .collect();
    if capacity != MIN_BUCKET_SIZE as u64 {
        data.insert(
            bucket_metadata_key(bucket_id),
            (
                Some(BucketMeta::default().into()),
                Some(meta(capacity).into()),
            ),
        );
    }
    let root = commit(&store, StateUpdates { data });
    (store, root)
}

/// Wrapper over `MemStore` overriding `metadata(target_bucket)` so tests can craft genuine IPA
/// proofs whose `levels` or slot bounds diverge from the witnessed `BucketMeta`.
#[derive(Debug)]
struct OverrideMeta<'a>(&'a MemStore, BucketId, BucketMeta);

impl StateReader for OverrideMeta<'_> {
    type Error = SaltError;
    fn value(&self, key: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        self.0.value(key)
    }
    fn entries(
        &self,
        r: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        self.0.entries(r)
    }
    fn metadata(&self, id: BucketId) -> Result<BucketMeta, Self::Error> {
        if id == self.1 {
            Ok(self.2)
        } else {
            self.0.metadata(id)
        }
    }
    fn plain_value_fast(&self, key: &[u8]) -> Result<SaltKey, Self::Error> {
        self.0.plain_value_fast(key)
    }
}

impl TrieReader for OverrideMeta<'_> {
    type Error = SaltError;
    fn commitment(&self, id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        self.0.commitment(id)
    }
    fn node_entries(
        &self,
        r: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        self.0.node_entries(r)
    }
}

/// Builds a cryptographically valid 1-key `SaltProof` opening a metadata slot to `slot_fr`.
fn build_forged_meta_slot_proof(meta_key: SaltKey, slot_fr: Fr) -> SaltProof {
    let crs = CRS::default();
    let weights = PrecomputedWeights::new(DOMAIN_SIZE);
    let default_meta = SaltValue::from(BucketMeta::default());
    let default_meta_fr = Fr::from_le_bytes_mod_order(
        blake3::Hasher::new()
            .update(default_meta.key())
            .finalize()
            .as_bytes(),
    );

    let mut node = STARTING_NODE_ID[3] + meta_key.bucket_id() as NodeId;
    let mut l3_evals = vec![default_meta_fr; DOMAIN_SIZE];
    l3_evals[meta_key.slot_id() as usize] = slot_fr;
    let l3_poly = LagrangeBasis::new(l3_evals);
    let mut path = vec![(
        node,
        crs.commit_lagrange_poly(&l3_poly),
        l3_poly,
        meta_key.slot_id() as usize,
    )];

    for lvl in (0..3).rev() {
        let rel = node - STARTING_NODE_ID[lvl + 1];
        let pos = (rel as usize) % DOMAIN_SIZE;
        let parent = STARTING_NODE_ID[lvl] + (rel >> TRIE_WIDTH_BITS);
        let def_id = if lvl == 0 {
            STARTING_NODE_ID[1] + 1
        } else {
            node
        };
        let default_child = Element::from_bytes_unchecked_uncompressed(default_commitment(def_id))
            .map_to_scalar_field();
        let mut evals = vec![default_child; DOMAIN_SIZE];
        if lvl == 0 {
            evals[0] =
                Element::from_bytes_unchecked_uncompressed(default_commitment(STARTING_NODE_ID[1]))
                    .map_to_scalar_field();
        }
        evals[pos] = path.last().unwrap().1.map_to_scalar_field();
        let poly = LagrangeBasis::new(evals);
        path.push((parent, crs.commit_lagrange_poly(&poly), poly, pos));
        node = parent;
    }

    path.reverse();
    let parents_commitments = path
        .iter()
        .map(|(n, c, _, _)| (*n, SerdeCommitment::from(*c)))
        .collect();
    let queries = path
        .into_iter()
        .map(|(_, commitment, poly, point)| ProverQuery {
            result: poly.evaluate_in_domain(point),
            commitment,
            poly: poly.into(),
            point,
        })
        .collect();
    SaltProof {
        parents_commitments,
        proof: SerdeMultiPointProof(MultiPoint::open(
            crs,
            &weights,
            &mut Transcript::new(b"st"),
            queries,
        )),
        levels: [(meta_key.bucket_id(), 1u8)].into_iter().collect(),
    }
}

#[test]
fn rejects_level1_out_of_range_slot_collision() {
    let store = MemStore::new();
    let updates = EphemeralSaltState::new(&store)
        .update_fin(&BTreeMap::from([(
            b"level1-key".to_vec(),
            Some(b"honest".to_vec()),
        )]))
        .unwrap();
    let honest_key = *updates
        .data
        .keys()
        .find(|k| !k.is_in_meta_bucket())
        .unwrap();
    let root = commit(&store, updates);

    let mut sw = SaltWitness::create(&[honest_key], &store).unwrap();
    assert_eq!(sw.state_root().unwrap(), root);
    assert!(sw.verify_proof().is_ok());

    let far_key = SaltKey::from((honest_key.bucket_id(), honest_key.slot_id() + 256));
    sw.kvs
        .insert(far_key, Some(SaltValue::new(b"forged-key", b"forged-val")));

    for res in [
        sw.proof.check(&sw.kvs, root),
        sw.verify_proof(),
        Witness::from(sw).verify(),
    ] {
        assert!(
            matches!(res, Err(ProofError::InvalidSaltKey { key, capacity: 256 }) if key == far_key)
        );
    }
}

#[test]
fn rejects_expanded_bucket_out_of_range_slots() {
    let plain_key = b"expanded-bucket-key";
    let bucket_id = hasher::bucket_id(plain_key);
    let meta_key = bucket_metadata_key(bucket_id);

    for (capacity, level) in [(65_536u64, 2u8), (524_288u64, 3u8)] {
        let honest_key = SaltKey::from((bucket_id, 5));
        let (store, _) = setup_bucket(bucket_id, capacity, &[(5, plain_key, b"v")]);

        let mut sw = SaltWitness::create(&[meta_key, honest_key], &store).unwrap();
        assert_eq!(sw.proof.levels[&bucket_id], level);
        assert!(Witness::from(sw.clone()).verify().is_ok());

        let max_slots = 1u64 << (usize::from(level) * TRIE_WIDTH_BITS);
        let wrap_key = SaltKey::from((bucket_id, max_slots));
        sw.kvs
            .insert(wrap_key, Some(SaltValue::new(plain_key, b"forged")));
        let forged_leaf = ((bucket_id as NodeId) << BUCKET_SLOT_BITS)
            + (max_slots >> 8)
            + STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1];
        sw.proof.parents_commitments.insert(
            forged_leaf,
            SerdeCommitment::from(Element::prime_subgroup_generator()),
        );

        for res in [sw.verify_proof(), Witness::from(sw).verify()] {
            assert!(matches!(
                res,
                Err(ProofError::InvalidSaltKey { key, capacity }) if key == wrap_key && capacity == max_slots
            ));
        }
    }
}

#[test]
fn rejects_out_of_range_metadata_slots() {
    let valid_meta_key = bucket_metadata_key(NUM_META_BUCKETS as BucketId + 3);
    let base_sw = SaltWitness::create(&[valid_meta_key], &MemStore::new()).unwrap();
    assert!(base_sw.verify_proof().is_ok());

    for bad_slot in [
        META_BUCKET_SIZE as u64,
        300,
        (1u64 << 32) | valid_meta_key.slot_id(),
    ] {
        let bad_key = SaltKey::from((valid_meta_key.bucket_id(), bad_slot));
        let mut tampered = base_sw.clone();
        tampered
            .kvs
            .insert(bad_key, Some(BucketMeta::default().into()));
        for res in [tampered.verify_proof(), Witness::from(tampered).verify()] {
            assert!(matches!(
                res,
                Err(ProofError::InvalidSaltKey { key, capacity })
                    if key == bad_key && capacity == META_BUCKET_SIZE as u64
            ));
        }
    }
}

#[test]
fn rejects_subtree_capacity_gap_with_valid_ipa_proof() {
    let plain_key = b"cap-512-key";
    let bucket_id = hasher::bucket_id(plain_key);
    let meta_key = bucket_metadata_key(bucket_id);
    let (store, root) = setup_bucket(bucket_id, 512, &[(3, plain_key, b"val")]);

    // Both the exact boundary (`slot_id == meta.capacity`) and a strictly larger gap slot
    // (`slot_id > meta.capacity`) inside a level-2 subtree (max 65_536) must be rejected.
    for bad_slot in [512u64, 513] {
        let gap_key = SaltKey::from((bucket_id, bad_slot));
        let proof = SaltProof::create(
            [meta_key, gap_key],
            &OverrideMeta(&store, bucket_id, meta(65_536)),
        )
        .unwrap();
        let kvs = BTreeMap::from([(meta_key, Some(meta(512).into())), (gap_key, None)]);
        assert!(proof.check(&kvs, root).is_ok());

        let sw = SaltWitness { kvs, proof };
        for res in [sw.verify_proof(), Witness::from(sw).verify()] {
            assert!(
                matches!(res, Err(ProofError::InvalidSaltKey { key, capacity: 512 }) if key == gap_key)
            );
        }
    }
}

#[test]
fn rejects_non_zero_salt_value_padding_with_valid_ipa_proof() {
    let plain_key = b"non-zero-padding-key";
    let bucket_id = hasher::bucket_id(plain_key);
    let data_key = SaltKey::from((bucket_id, 0));
    let (store, root) = setup_bucket(bucket_id, MIN_BUCKET_SIZE as u64, &[(0, plain_key, b"val")]);

    let mut sw = SaltWitness::create(&[data_key], &store).unwrap();
    assert!(sw.proof.check(&sw.kvs, root).is_ok());
    assert!(Witness::from(sw.clone()).verify().is_ok());

    // Corrupting only trailing padding leaves `slot_to_field` (and the IPA proof) unchanged.
    let padded = sw.kvs.get_mut(&data_key).unwrap().as_mut().unwrap();
    padded.data[salt::MAX_SALT_VALUE_BYTES - 1] = 0xFF;

    for res in [
        sw.proof.check(&sw.kvs, root),
        sw.verify_proof(),
        Witness::from(sw).verify(),
    ] {
        assert!(matches!(
            res,
            Err(ProofError::StateReadError { reason }) if reason.contains("Malformed SaltValue")
        ));
    }
}

#[test]
fn rejects_levels_mismatching_bucket_meta() {
    let plain_key = b"level-mismatch-key";
    let bucket_id = hasher::bucket_id(plain_key);
    let meta_key = bucket_metadata_key(bucket_id);
    let data_key = SaltKey::from((bucket_id, 0));
    let (store, _) = setup_bucket(bucket_id, 512, &[(0, plain_key, b"v")]);

    // Revert metadata branch to default (`capacity = 256`) while keeping bucket_id's L2 subtree.
    store.update_state(StateUpdates {
        data: BTreeMap::from([(meta_key, (Some(meta(512).into()), None))]),
    });
    let meta_nodes = [
        STARTING_NODE_ID[3] + meta_key.bucket_id() as NodeId,
        STARTING_NODE_ID[2] + (meta_key.bucket_id() as NodeId >> TRIE_WIDTH_BITS),
        STARTING_NODE_ID[1],
    ];
    store.update_trie(
        meta_nodes
            .into_iter()
            .map(|n| (n, ([0; 64], default_commitment(n))))
            .collect(),
    );
    let l0_evals: Vec<Fr> = (0..DOMAIN_SIZE)
        .map(|i| {
            let child = STARTING_NODE_ID[1] + i as NodeId;
            Element::from_bytes_unchecked_uncompressed(store.commitment(child).unwrap())
                .map_to_scalar_field()
        })
        .collect();
    let new_root = CRS::default()
        .commit_lagrange_poly(&LagrangeBasis::new(l0_evals))
        .to_bytes_uncompressed();
    store.update_trie(vec![(ROOT_NODE_ID, ([0; 64], new_root))]);

    let proof = SaltProof::create(
        [meta_key, data_key],
        &OverrideMeta(&store, bucket_id, meta(512)),
    )
    .unwrap();
    let kvs = BTreeMap::from([
        (meta_key, Some(BucketMeta::default().into())),
        (data_key, Some(SaltValue::new(plain_key, b"v"))),
    ]);
    assert!(proof.check(&kvs, salt::hash_commitment(new_root)).is_ok());

    let sw = SaltWitness { kvs, proof };
    for res in [sw.verify_proof(), Witness::from(sw).verify()] {
        assert!(matches!(res, Err(ProofError::StateReadError { .. })));
    }
}

#[test]
fn rejects_wrong_bucket_and_duplicate_plain_keys() {
    let plain_key = b"ownership-and-dup-key";
    let real_bucket = hasher::bucket_id(plain_key);
    let wrong_bucket = if real_bucket == NUM_META_BUCKETS as BucketId {
        real_bucket + 1
    } else {
        real_bucket - 1
    };

    // Wrong-bucket plain key: rejected by `Witness::verify` and ignored by `direct_find`.
    let (store, _) = setup_bucket(
        wrong_bucket,
        MIN_BUCKET_SIZE as u64,
        &[(0, plain_key, b"stolen")],
    );
    let sw = SaltWitness::create(&[SaltKey::from((wrong_bucket, 0))], &store).unwrap();
    assert!(sw.verify_proof().is_ok());
    let witness = Witness::from(sw);
    assert!(matches!(
        witness.verify(),
        Err(ProofError::InvalidLookupTable { .. })
    ));
    assert!(EphemeralSaltState::new(&witness).find(plain_key).is_err());

    // Duplicate plain key across two slots of the real bucket.
    let (store, _) = setup_bucket(
        real_bucket,
        MIN_BUCKET_SIZE as u64,
        &[(1, plain_key, b"val-a"), (2, plain_key, b"val-b")],
    );
    let sw = SaltWitness::create(
        &[
            SaltKey::from((real_bucket, 1)),
            SaltKey::from((real_bucket, 2)),
        ],
        &store,
    )
    .unwrap();
    assert!(sw.verify_proof().is_ok());
    assert!(matches!(
        Witness::from(sw).verify(),
        Err(ProofError::InvalidLookupTable { .. })
    ));
}

#[test]
fn rejects_none_and_invalid_metadata_with_valid_ipa_proof() {
    let bucket_id = NUM_META_BUCKETS as BucketId + 5;
    let meta_key = bucket_metadata_key(bucket_id);

    let cases = [
        None,
        Some(meta(0).into()),
        Some(meta(MAX_BUCKET_SIZE + 1).into()),
        Some(SaltValue::new(
            &BucketMeta::default().to_bytes(),
            b"trailing",
        )),
        Some(SaltValue::new(b"short", b"")),
    ];

    for entry in cases {
        let slot_fr = match &entry {
            None => Fr::from_le_bytes_mod_order(&EMPTY_SLOT_HASH),
            Some(v) => {
                let mut h = blake3::Hasher::new();
                h.update(v.key());
                h.update(v.value());
                Fr::from_le_bytes_mod_order(h.finalize().as_bytes())
            }
        };
        let sw = SaltWitness {
            kvs: BTreeMap::from([(meta_key, entry)]),
            proof: build_forged_meta_slot_proof(meta_key, slot_fr),
        };
        assert!(sw.proof.check(&sw.kvs, sw.state_root().unwrap()).is_ok());
        assert!(matches!(
            sw.metadata(bucket_id),
            Err(SaltError::InvalidFormat { .. })
        ));
        for res in [sw.verify_proof(), Witness::from(sw).verify()] {
            assert!(matches!(res, Err(ProofError::StateReadError { .. })));
        }
    }
}

#[test]
fn honest_witnesses_across_levels_1_through_4_verify() {
    let key_present = b"honest-multilevel-present-key".to_vec();
    let key_absent = b"honest-multilevel-absent-key".to_vec();
    let bucket_id = hasher::bucket_id(&key_present);

    for &(capacity, expected_level) in &[
        (MIN_BUCKET_SIZE as u64, 1u8),
        (512, 2),
        (65_536, 2),
        (524_288, 3),
        (33_554_432, 4),
    ] {
        let slot = hasher::hash_with_nonce(&key_present, 0) % capacity;
        let (store, root) =
            setup_bucket(bucket_id, capacity, &[(slot, &key_present, b"honest-val")]);

        let lookups = [key_present.clone(), key_absent.clone()];
        let witness = Witness::create([bucket_id], &lookups, &BTreeMap::new(), &store).unwrap();
        assert_eq!(witness.state_root().unwrap(), root);
        assert_eq!(
            witness.salt_witness.proof.levels[&bucket_id],
            expected_level
        );
        assert!(witness.verify().is_ok());

        let bytes = bincode::serde::encode_to_vec(&witness.salt_witness, bincode::config::legacy())
            .unwrap();
        let (decoded, _): (SaltWitness, _) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::legacy()).unwrap();
        let rebuilt = Witness::from(decoded);
        assert_eq!(rebuilt, witness);
        assert!(rebuilt.verify().is_ok());
    }
}

#[test]
fn rejects_kv_hash_resplit_under_policy() {
    // Precomputed same-bucket pair: `hasher::bucket_id(&ADDR) == hasher::bucket_id(&(ADDR || SLOT))`.
    const ADDR: [u8; 20] = [0x11; 20];
    const SLOT: [u8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
        0x0b, 0x4f, 0xec,
    ];
    let evm_policy = |k: &[u8], v: &[u8]| matches!((k.len(), v.len()), (20, 40 | 72) | (52, 32));

    let mut storage_key = [0u8; 52];
    storage_key[..20].copy_from_slice(&ADDR);
    storage_key[20..].copy_from_slice(&SLOT);
    let bucket_id = hasher::bucket_id(&storage_key);
    assert_eq!(hasher::bucket_id(&ADDR), bucket_id);

    let val32 = [0x22u8; 32];
    let store = MemStore::new();
    let updates = EphemeralSaltState::new(&store)
        .update_fin(&BTreeMap::from([(
            storage_key.to_vec(),
            Some(val32.to_vec()),
        )]))
        .unwrap();
    let salt_key = *updates
        .data
        .keys()
        .find(|k| !k.is_in_meta_bucket())
        .unwrap();
    commit(&store, updates);

    let honest = Witness::create(
        [bucket_id],
        &[storage_key.to_vec()],
        &BTreeMap::new(),
        &store,
    )
    .unwrap();
    assert!(honest.verify_with(evm_policy).is_ok());

    // Re-split `SaltValue(ADDR || SLOT, val32)` into `SaltValue(ADDR, SLOT || val32)` in place:
    // `blake3(key || value)` is identical, so the IPA commitment proof still verifies.
    let mut forged_val = [0u8; 64];
    forged_val[..32].copy_from_slice(&SLOT);
    forged_val[32..].copy_from_slice(&val32);
    let mut forged_sw = honest.salt_witness;
    forged_sw
        .kvs
        .insert(salt_key, Some(SaltValue::new(&ADDR, &forged_val)));
    let forged = Witness::from(forged_sw);

    // Without a split-unambiguous policy, the re-split witness verifies and hides `storage_key`.
    assert!(forged.verify().is_ok());
    assert_eq!(
        EphemeralSaltState::new(&forged)
            .plain_value(&storage_key)
            .unwrap(),
        None
    );
    assert_eq!(
        EphemeralSaltState::new(&forged).plain_value(&ADDR).unwrap(),
        Some(forged_val.to_vec())
    );
    // With an EVM shape policy, the re-split (20, 64) entry is rejected.
    assert!(matches!(
        forged.verify_with(evm_policy),
        Err(ProofError::StateReadError { .. })
    ));
}

#[test]
fn rejects_reserved_metadata_buckets() {
    let store = MemStore::new();
    let empty_root = StateRoot::rebuild(&store).unwrap().0;

    // The lowest valid data-bucket metadata slot `(256, 0)` succeeds and verifies.
    let first_valid_meta = bucket_metadata_key(NUM_META_BUCKETS as BucketId);
    assert_eq!(first_valid_meta, SaltKey::from((256u32, 0u64)));
    let valid_sw = SaltWitness::create(&[first_valid_meta], &store).unwrap();
    assert_eq!(valid_sw.state_root().unwrap(), empty_root);
    assert!(valid_sw.verify_proof().is_ok());
    assert!(Witness::from(valid_sw).verify().is_ok());

    // Reserved metadata buckets `0..256` do not address any valid data bucket.
    for reserved_key in [SaltKey::from((0u32, 0u64)), SaltKey::from((255u32, 255u64))] {
        // Prover must return InvalidSaltKey cleanly instead of panicking in `store.metadata`.
        assert!(matches!(
            SaltWitness::create(&[reserved_key], &store),
            Err(ProofError::InvalidSaltKey { key, capacity })
                if key == reserved_key && capacity == META_BUCKET_SIZE as u64
        ));

        // Even with a valid raw IPA proof opening the reserved slot against the empty root,
        // `SaltWitness::verify_proof` and `Witness::verify` must reject it explicitly.
        let proof = SaltProof::create([reserved_key], &store).unwrap();
        let kvs = BTreeMap::from([(reserved_key, Some(BucketMeta::default().into()))]);
        assert!(proof.check(&kvs, empty_root).is_ok());

        let sw = SaltWitness { kvs, proof };
        for res in [sw.verify_proof(), Witness::from(sw).verify()] {
            assert!(matches!(
                res,
                Err(ProofError::InvalidSaltKey { key, capacity })
                    if key == reserved_key && capacity == META_BUCKET_SIZE as u64
            ));
        }
    }
}
