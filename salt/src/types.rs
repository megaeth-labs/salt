//! Core SALT types: [`SaltKey`], [`SaltValue`], [`BucketMeta`], [`NodeId`], [`CommitmentBytes`], [`ScalarBytes`].

use crate::constant::{
    BUCKET_SLOT_BITS, BUCKET_SLOT_ID_MASK, MAX_BUCKET_SIZE, MAX_SUBTREE_LEVELS, MIN_BUCKET_SIZE,
    MIN_BUCKET_SIZE_BITS, NUM_BUCKETS, NUM_META_BUCKETS, TRIE_WIDTH,
};
use core::ops::RangeInclusive;
use derive_more::{Deref, DerefMut};
use serde::{Deserialize, Serialize};
use std::{
    boxed::Box,
    format,
    string::{String, ToString},
};
use thiserror::Error;

pub type CommitmentBytes = [u8; 64];
pub type ScalarBytes = [u8; 32];
pub type BucketId = u32;
pub type SlotId = u64;
pub type NodeId = u64;

/// Hash a 64-byte commitment into its 32-byte compressed format.
pub fn hash_commitment(commitment: CommitmentBytes) -> ScalarBytes {
    use banderwagon::{CanonicalSerialize, Element};
    let mut bytes = [0u8; 32];
    Element::from_bytes_unchecked_uncompressed(commitment)
        .map_to_scalar_field()
        .serialize_compressed(&mut bytes[..])
        .expect("Failed to serialize scalar to bytes");
    bytes
}

#[derive(Error, Debug, Clone, PartialEq)]
pub enum SaltError {
    #[error("Invalid data format: {message}")]
    InvalidFormat { message: &'static str },
    #[error("{what} not available in witness")]
    NotInWitness { what: &'static str },
    #[error("Operation '{operation}' not supported")]
    UnsupportedOperation { operation: &'static str },
    #[error("{0}")]
    UnchainedTransition(Box<UnchainedTransition>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnchainedTransition {
    pub key: SaltKey,
    pub expected: Option<SaltValue>,
    pub actual: Option<SaltValue>,
}

pub(crate) fn describe_value(key: &SaltKey, val: &SaltValue) -> String {
    if val.data_len() > MAX_SALT_VALUE_BYTES {
        return format!(
            "[MALFORMED] key_len: {}, value_len: {}, Raw: {}",
            val.data[0],
            val.data[1],
            hex::encode(val.data)
        );
    }
    let raw = hex::encode(&val.data[..val.data_len()]);
    if key.is_in_meta_bucket() {
        match BucketMeta::try_from(val) {
            Ok(m) => format!(
                "[METADATA] Nonce: {}, Capacity: {}, Used: {:?}",
                m.nonce, m.capacity, m.used
            ),
            Err(_) => format!("[METADATA - DECODE ERROR] Raw: {raw}"),
        }
    } else {
        format!(
            "Raw: {raw}, Plain Key: {:?}, Plain Value: {:?}",
            String::from_utf8_lossy(val.key()),
            String::from_utf8_lossy(val.value())
        )
    }
}

impl std::fmt::Display for UnchainedTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let show = |v: &Option<SaltValue>| {
            v.as_ref()
                .map_or_else(|| "None".to_string(), |sv| describe_value(&self.key, sv))
        };
        let kind = if self.key.is_in_meta_bucket() {
            "METADATA"
        } else {
            "DATA"
        };
        write!(
            f,
            "Invalid State Transition: Key {} (bucket: {}, slot: {}, type: {kind})\nEXPECTED (existing entry's new_value): {}\nACTUAL (incoming old_value): {}",
            self.key.0, self.key.bucket_id(), self.key.slot_id(), show(&self.expected), show(&self.actual)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BucketMeta {
    pub nonce: u32,
    pub capacity: u64,
    pub used: Option<u64>,
}

impl Default for BucketMeta {
    fn default() -> Self {
        Self {
            nonce: 0,
            capacity: MIN_BUCKET_SIZE as u64,
            used: None,
        }
    }
}

impl TryFrom<&[u8]> for BucketMeta {
    type Error = SaltError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let b: &[u8; 12] = bytes.try_into().map_err(|_| SaltError::InvalidFormat {
            message: "BucketMeta requires exactly 12 bytes",
        })?;
        let nonce = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let capacity = u64::from_le_bytes(b[4..12].try_into().unwrap());
        Self::is_valid_capacity(capacity)
            .then_some(Self {
                nonce,
                capacity,
                used: None,
            })
            .ok_or(SaltError::InvalidFormat {
                message: "BucketMeta capacity must be in 1..=MAX_BUCKET_SIZE",
            })
    }
}

impl TryFrom<&SaltValue> for BucketMeta {
    type Error = SaltError;
    fn try_from(v: &SaltValue) -> Result<Self, Self::Error> {
        Self::try_from(v.key())
    }
}
impl TryFrom<SaltValue> for BucketMeta {
    type Error = SaltError;
    fn try_from(v: SaltValue) -> Result<Self, Self::Error> {
        Self::try_from(v.key())
    }
}

impl BucketMeta {
    pub const fn is_valid_capacity(capacity: u64) -> bool {
        capacity != 0 && capacity <= MAX_BUCKET_SIZE
    }
    pub fn to_bytes(&self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&self.nonce.to_le_bytes());
        b[4..12].copy_from_slice(&self.capacity.to_le_bytes());
        b
    }
    pub fn is_default(&self) -> bool {
        self.nonce == 0 && self.capacity == MIN_BUCKET_SIZE as u64
    }
}

impl Serialize for BucketMeta {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_bytes().serialize(s)
    }
}
impl<'de> Deserialize<'de> for BucketMeta {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        BucketMeta::try_from(&<[u8; 12]>::deserialize(d)?[..]).map_err(serde::de::Error::custom)
    }
}

/// 64-bit storage key: high 24 bits `bucket_id` | low 40 bits `slot_id`.
#[derive(
    Clone,
    Copy,
    Deref,
    DerefMut,
    Debug,
    Default,
    PartialEq,
    Eq,
    Deserialize,
    Serialize,
    PartialOrd,
    Ord,
    Hash,
)]
pub struct SaltKey(pub u64);

impl SaltKey {
    #[inline]
    pub const fn bucket_id(&self) -> BucketId {
        (self.0 >> BUCKET_SLOT_BITS) as BucketId
    }
    #[inline]
    pub const fn slot_id(&self) -> SlotId {
        self.0 & BUCKET_SLOT_ID_MASK
    }
    pub const fn is_in_meta_bucket(&self) -> bool {
        self.bucket_id() < NUM_META_BUCKETS as BucketId
    }
    pub fn bucket_range(start: BucketId, end: BucketId) -> RangeInclusive<SaltKey> {
        SaltKey::from((start, 0))..=SaltKey::from((end, BUCKET_SLOT_ID_MASK))
    }
}

impl From<(BucketId, SlotId)> for SaltKey {
    #[inline]
    fn from((b, s): (BucketId, SlotId)) -> Self {
        Self(((b as u64) << BUCKET_SLOT_BITS) + s)
    }
}
impl From<u64> for SaltKey {
    #[inline]
    fn from(v: u64) -> Self {
        Self(v)
    }
}

pub const MAX_SALT_VALUE_BYTES: usize = 94;

/// Length-prefixed encoding: `key_len`(1) | `value_len`(1) | `key` | `value`, zero-padded to 94B.
#[derive(Clone, Debug, Deref, DerefMut, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaltValue {
    #[deref]
    #[deref_mut]
    #[serde(
        serialize_with = "serde_arrays::serialize",
        deserialize_with = "deserialize_checked_data"
    )]
    pub data: [u8; MAX_SALT_VALUE_BYTES],
}

fn deserialize_checked_data<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<[u8; MAX_SALT_VALUE_BYTES], D::Error> {
    let data = serde_arrays::deserialize(d)?;
    if 2 + data[0] as usize + data[1] as usize > MAX_SALT_VALUE_BYTES {
        return Err(serde::de::Error::custom(
            "SaltValue key_len + value_len overruns MAX_SALT_VALUE_BYTES",
        ));
    }
    Ok(data)
}

impl SaltValue {
    pub fn new(key: &[u8], value: &[u8]) -> Self {
        let mut data = [0u8; MAX_SALT_VALUE_BYTES];
        (data[0], data[1]) = (key.len() as u8, value.len() as u8);
        data[2..2 + key.len()].copy_from_slice(key);
        data[2 + key.len()..2 + key.len() + value.len()].copy_from_slice(value);
        Self { data }
    }
    pub fn key(&self) -> &[u8] {
        &self.data[2..2 + self.data[0] as usize]
    }
    pub fn value(&self) -> &[u8] {
        let k = self.data[0] as usize;
        &self.data[2 + k..2 + k + self.data[1] as usize]
    }
    pub fn data_len(&self) -> usize {
        2 + self.data[0] as usize + self.data[1] as usize
    }
}

impl From<BucketMeta> for SaltValue {
    fn from(v: BucketMeta) -> Self {
        Self::new(&v.to_bytes(), &[])
    }
}

pub fn get_local_number(node_id: NodeId) -> u64 {
    node_id & BUCKET_SLOT_ID_MASK
}

#[inline]
pub fn is_subtree_node(node_id: NodeId) -> bool {
    let bid = node_id >> BUCKET_SLOT_BITS;
    assert!(
        bid == 0 || bid >= NUM_META_BUCKETS as u64,
        "metadata buckets cannot have subtrees (bucket_id: {bid})"
    );
    bid != 0
}

pub const fn leftmost_node(level: u32) -> Option<u64> {
    let width = TRIE_WIDTH as u128;
    match width.checked_pow(level) {
        Some(pow) if (pow - 1) / (width - 1) <= u64::MAX as u128 => {
            Some(((pow - 1) / (width - 1)) as u64)
        }
        _ => None,
    }
}

pub fn get_bfs_level(bfs_number: u64) -> usize {
    (0..=8)
        .rev()
        .find(|&l| leftmost_node(l).is_some_and(|x| bfs_number >= x))
        .unwrap() as usize
}

pub(crate) fn subtree_root_level(mut capacity: u64) -> usize {
    let mut level = MAX_SUBTREE_LEVELS - 1;
    while capacity > MIN_BUCKET_SIZE as u64 {
        level -= 1;
        capacity = (capacity + MIN_BUCKET_SIZE as u64 - 1) >> MIN_BUCKET_SIZE_BITS;
    }
    level
}

pub const METADATA_KEYS_RANGE: RangeInclusive<SaltKey> =
    SaltKey(0)..=SaltKey(((NUM_META_BUCKETS - 1) as u64) << BUCKET_SLOT_BITS | BUCKET_SLOT_ID_MASK);

#[inline]
pub fn is_valid_data_bucket(bucket_id: BucketId) -> bool {
    (NUM_META_BUCKETS as BucketId..NUM_BUCKETS as BucketId).contains(&bucket_id)
}

#[inline]
pub fn bucket_metadata_key(bucket_id: BucketId) -> SaltKey {
    assert!(
        is_valid_data_bucket(bucket_id),
        "invalid data bucket_id {bucket_id}"
    );
    SaltKey::from((
        bucket_id >> MIN_BUCKET_SIZE_BITS,
        (bucket_id as SlotId) % MIN_BUCKET_SIZE as SlotId,
    ))
}

#[inline]
pub fn bucket_id_from_metadata_key(key: SaltKey) -> BucketId {
    assert!(
        METADATA_KEYS_RANGE.contains(&key),
        "SaltKey {key:?} not in metadata range"
    );
    (key.bucket_id() << MIN_BUCKET_SIZE_BITS) + key.slot_id() as BucketId
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::test_utils::{dec_legacy, enc_legacy};

    #[test]
    fn key_meta_value_and_bfs_invariants() {
        let k = SaltKey::from((0x123456, 0x789ABCDEF0));
        assert_eq!((k.bucket_id(), k.slot_id()), (0x123456, 0x789ABCDEF0));
        assert_eq!(k.0, (0x123456u64 << 40) + 0x789ABCDEF0);
        assert!(SaltKey::from((100, 50)).is_in_meta_bucket());
        assert!(!SaltKey::from((70000, 50)).is_in_meta_bucket());
        let sb = NUM_META_BUCKETS as BucketId;
        let r = SaltKey::bucket_range(sb, sb + 2);
        assert_eq!(*r.start(), (sb, 0).into());
        assert_eq!(*r.end(), (sb + 2, BUCKET_SLOT_ID_MASK).into());

        let meta = BucketMeta {
            nonce: 0x12345678,
            capacity: 0x123456789A,
            used: Some(100),
        };
        let b = meta.to_bytes();
        let rec = BucketMeta::try_from(&b[..]).unwrap();
        assert_eq!(
            (rec.nonce, rec.capacity, rec.used),
            (meta.nonce, meta.capacity, None)
        );
        let enc = enc_legacy(&meta);
        assert_eq!(enc.as_slice(), &b[..]);
        assert_eq!(dec_legacy::<BucketMeta>(&enc).unwrap(), rec);
        for c in [1, MIN_BUCKET_SIZE as u64, MAX_BUCKET_SIZE] {
            let m = BucketMeta {
                nonce: 7,
                capacity: c,
                used: None,
            };
            assert!(BucketMeta::is_valid_capacity(c));
            assert_eq!(BucketMeta::try_from(&m.to_bytes()[..]).unwrap().capacity, c);
        }
        for c in [0, MAX_BUCKET_SIZE + 1, u64::MAX] {
            let m = BucketMeta {
                nonce: 7,
                capacity: c,
                used: None,
            };
            assert!(!BucketMeta::is_valid_capacity(c));
            assert!(BucketMeta::try_from(&m.to_bytes()[..]).is_err());
        }
        assert!(BucketMeta::try_from(&[1u8; 10][..]).is_err());
        assert!(BucketMeta::try_from(&[1u8; 20][..]).is_err());
        let bm = BucketMeta {
            nonce: 0xDEADBEEF,
            capacity: 1024,
            used: None,
        };
        assert_eq!(
            BucketMeta::try_from(SaltValue::from(BucketMeta {
                used: Some(100),
                ..bm
            }))
            .unwrap(),
            bm
        );

        let val = SaltValue::new(&[0x11; 20], &[0x22; 72]);
        let enc = enc_legacy(&val);
        assert_eq!(enc.as_slice(), &val.data[..]);
        assert_eq!(dec_legacy::<SaltValue>(&enc).unwrap(), val);
        assert_eq!(
            serde_json::from_str::<SaltValue>(&serde_json::to_string(&val).unwrap()).unwrap(),
            val
        );
        let (mut bad, mut kbad) = (val.data, [0u8; MAX_SALT_VALUE_BYTES]);
        (bad[1], kbad[0]) = (73, u8::MAX);
        assert!(dec_legacy::<SaltValue>(&bad).is_err() && dec_legacy::<SaltValue>(&kbad).is_err());
        assert_eq!(
            dec_legacy::<SaltValue>(&[0u8; MAX_SALT_VALUE_BYTES]).unwrap(),
            SaltValue::new(&[], &[])
        );

        for (bid, mb, slot) in [
            (sb, 256, 0),
            (100000, 390, 160),
            (NUM_BUCKETS as u32 - 1, 65535, 255),
        ] {
            let mk = bucket_metadata_key(bid);
            assert_eq!(
                (
                    mk.bucket_id(),
                    mk.slot_id(),
                    bucket_id_from_metadata_key(mk)
                ),
                (mb, slot, bid)
            );
        }
        assert!([0, 1, 16843008].into_iter().all(|n| !is_subtree_node(n)));
        assert!([65536u64 << 40, (16777215u64 << 40) | 500]
            .into_iter()
            .all(is_subtree_node));
        for (l, e) in [
            (0, Some(0)),
            (2, Some(257)),
            (4, Some(16843009)),
            (8, Some(72340172838076673)),
            (9, None),
        ] {
            assert_eq!(leftmost_node(l), e);
        }
        for (n, l) in [
            (0, 0),
            (1, 1),
            (256, 1),
            (257, 2),
            (65793, 3),
            (u64::MAX, 8),
        ] {
            assert_eq!(get_bfs_level(n), l);
        }
        for (c, e) in [
            (1, 4),
            (256, 4),
            (257, 3),
            (65536, 3),
            (65537, 2),
            (16777217, 1),
            (MAX_BUCKET_SIZE, 0),
        ] {
            assert_eq!(subtree_root_level(c), e);
        }

        let mo = UnchainedTransition {
            key: bucket_metadata_key(sb),
            expected: Some(
                BucketMeta {
                    nonce: 7,
                    capacity: 512,
                    used: None,
                }
                .into(),
            ),
            actual: Some(SaltValue::new(b"not-meta", b"bad")),
        }
        .to_string();
        assert!(
            mo.contains("type: METADATA")
                && mo.contains("[METADATA] Nonce: 7, Capacity: 512, Used: None")
        );
        assert!(mo.contains("[METADATA - DECODE ERROR] Raw: "));
        let mixed = SaltValue::new(b"pre\xffend", b"\x80ok");
        let do_ = UnchainedTransition {
            key: (sb + 1, 3).into(),
            expected: Some(mixed.clone()),
            actual: None,
        }
        .to_string();
        assert!(
            do_.contains("type: DATA")
                && do_.contains(&hex::encode(&mixed.data[..mixed.data_len()]))
        );
    }

    #[test]
    #[should_panic]
    fn panic_invalid_bucket_meta_and_subtree_namespace() {
        bucket_metadata_key(NUM_META_BUCKETS as BucketId - 1);
    }
    #[test]
    #[should_panic(expected = "SaltKey")]
    fn panic_non_meta_key() {
        bucket_id_from_metadata_key(SaltKey::from((NUM_META_BUCKETS as u32, 0u64)));
    }
    #[test]
    #[should_panic(expected = "metadata buckets cannot have subtrees")]
    fn panic_meta_subtree_node() {
        is_subtree_node(1u64 << BUCKET_SLOT_BITS);
    }
}
