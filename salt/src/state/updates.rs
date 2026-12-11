//! Tracks state changes as `(old, new)` value pairs for atomic updates and rollbacks.
use crate::types::{describe_value, SaltError, SaltKey, SaltValue, UnchainedTransition};
use derive_more::Deref;
use serde::{Deserialize, Serialize};
use std::{
    boxed::Box,
    collections::{btree_map::Entry, BTreeMap},
};

/// Tracks state changes as `(old, new)` pairs, automatically dropping no-op entries.
#[derive(Clone, Deref, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct StateUpdates {
    #[deref]
    pub data: BTreeMap<SaltKey, (Option<SaltValue>, Option<SaltValue>)>,
}

impl StateUpdates {
    pub fn add(
        &mut self,
        salt_key: SaltKey,
        old_value: Option<SaltValue>,
        new_value: Option<SaltValue>,
    ) {
        self.try_add(salt_key, old_value, new_value)
            .unwrap_or_else(|e| panic!("{e}"));
    }

    pub fn try_add(
        &mut self,
        key: SaltKey,
        old_val: Option<SaltValue>,
        new_val: Option<SaltValue>,
    ) -> Result<(), SaltError> {
        match self.data.entry(key) {
            Entry::Occupied(mut e) => {
                if old_val != e.get().1 {
                    return Err(SaltError::UnchainedTransition(Box::new(
                        UnchainedTransition {
                            key,
                            expected: e.get().1.clone(),
                            actual: old_val,
                        },
                    )));
                }
                if e.get().0 == new_val {
                    e.remove();
                } else {
                    e.get_mut().1 = new_val;
                }
            }
            Entry::Vacant(e) if old_val != new_val => {
                e.insert((old_val, new_val));
            }
            Entry::Vacant(_) => {}
        }
        Ok(())
    }

    pub fn merge(&mut self, other: Self) {
        self.try_merge(other).unwrap_or_else(|e| panic!("{e}"));
    }

    pub fn try_merge(&mut self, other: Self) -> Result<(), SaltError> {
        for (k, (o, n)) in other.data {
            self.try_add(k, o, n)?;
        }
        Ok(())
    }

    pub fn inverse(mut self) -> Self {
        self.data
            .values_mut()
            .for_each(|(o, n)| core::mem::swap(o, n));
        self
    }
}

impl std::fmt::Debug for StateUpdates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (mut ins, mut upd, mut del) = (0, 0, 0);
        for (k, (ov, nv)) in &self.data {
            match (ov.is_some(), nv.is_some()) {
                (false, true) => ins += 1,
                (true, false) => del += 1,
                (true, true) => upd += 1,
                _ => {}
            }
            writeln!(
                f,
                "Key {}: OLD={} NEW={}",
                k.0,
                ov.as_ref()
                    .map_or_else(|| "None".into(), |v| describe_value(k, v)),
                nv.as_ref()
                    .map_or_else(|| "None (deleted)".into(), |v| describe_value(k, v))
            )?;
        }
        writeln!(
            f,
            "Total entries: {}\nInserts: {ins}\nUpdates: {upd}\nDeletes: {del}",
            self.data.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bucket_metadata_key, constant::NUM_META_BUCKETS, types::MAX_SALT_VALUE_BYTES, BucketMeta,
    };
    use std::string::ToString;

    fn sv(p: u8) -> SaltValue {
        SaltValue::new(&[p; 32], &[p; 32])
    }

    #[test]
    fn add_merge_inverse_and_debug() {
        let mut u = StateUpdates::default();
        let ([v1, v2, v3], [k0, k1, k2]) =
            ([sv(1), sv(2), sv(3)], [SaltKey(0), SaltKey(1), SaltKey(2)]);
        u.add(k0, None, Some(v1.clone()));
        u.add(k0, Some(v1.clone()), Some(v2.clone()));
        u.add(k0, Some(v2.clone()), None);
        u.add(k0, None, None);
        assert!(u.data.is_empty());

        u.add(k1, None, Some(v1.clone()));
        let mut o = StateUpdates::default();
        o.add(k1, Some(v1.clone()), Some(v2.clone()));
        o.add(k2, Some(v2.clone()), Some(v3.clone()));
        u.merge(StateUpdates::default());
        assert_eq!(u.try_merge(o), Ok(()));
        assert_eq!(u.data[&k1], (None, Some(v2.clone())));
        assert_eq!(u.data[&k2], (Some(v2.clone()), Some(v3.clone())));
        assert_eq!(u, u.clone().inverse().inverse());
        let mut rev = StateUpdates::default();
        rev.add(k1, Some(v2.clone()), None);
        assert!(u.try_merge(rev).is_ok() && !u.data.contains_key(&k1));
        let mut bad = StateUpdates::default();
        bad.add(k2, Some(v1.clone()), Some(v2));
        let exp_err = UnchainedTransition {
            key: k2,
            expected: Some(v3),
            actual: Some(v1),
        };
        assert_eq!(
            u.try_merge(bad),
            Err(SaltError::UnchainedTransition(Box::new(exp_err)))
        );

        let dk = SaltKey::from((70000, 50));
        let ut = |e, a| {
            UnchainedTransition {
                key: dk,
                expected: e,
                actual: a,
            }
            .to_string()
        };
        let out = ut(Some(SaltValue::new(b"key", b"value")), None);
        assert!(
            !out.contains("[MALFORMED]")
                && out.contains("Plain Key: \"key\"")
                && out.contains("Plain Value: \"value\"")
                && out.contains("ACTUAL (incoming old_value): None")
        );
        let full = SaltValue::new(&[0xAB; 32], &[0xCD; MAX_SALT_VALUE_BYTES - 34]);
        let fo = ut(Some(full.clone()), None);
        assert!(!fo.contains("[MALFORMED]") && fo.contains(&hex::encode(full.data)));
        let mut mal = SaltValue::new(b"", b"");
        (mal.data[0], mal.data[1]) = (0xFF, 0xFF);
        let mo = ut(None, Some(mal.clone()));
        assert!(
            mo.contains("[MALFORMED] key_len: 255, value_len: 255")
                && mo.contains(&hex::encode(mal.data))
        );

        let (mut du, b) = (StateUpdates::default(), NUM_META_BUCKETS as u32 + 1);
        du.add((b, 0).into(), None, Some(SaltValue::new(b"k1", b"v1")));
        du.add(
            (b, 1).into(),
            Some(SaltValue::new(b"k2", b"old")),
            Some(SaltValue::new(b"k2", b"new")),
        );
        du.add((b, 2).into(), Some(SaltValue::new(b"k3", b"bye")), None);
        du.add(
            bucket_metadata_key(b),
            None,
            Some(
                BucketMeta {
                    nonce: 2,
                    capacity: 512,
                    used: None,
                }
                .into(),
            ),
        );
        let s = std::format!("{du:?}");
        assert!([
            "Total entries: 4",
            "Inserts: 2",
            "Updates: 1",
            "Deletes: 1",
            "Plain Key: \"k1\"",
            "Plain Value: \"new\"",
            "None (deleted)",
            "[METADATA] Nonce: 2, Capacity: 512, Used: None"
        ]
        .into_iter()
        .all(|n| s.contains(n)));
    }

    #[test]
    #[should_panic(expected = "Invalid State Transition")]
    fn add_panics_on_non_chaining() {
        let mut u = StateUpdates::default();
        u.add(SaltKey(0), Some(sv(1)), Some(sv(2)));
        u.add(SaltKey(0), Some(sv(3)), Some(sv(1)));
    }
    #[test]
    #[should_panic(expected = "Invalid State Transition")]
    fn merge_panics_on_non_chaining() {
        let (mut u, mut o) = (StateUpdates::default(), StateUpdates::default());
        u.add(SaltKey(0), None, Some(sv(1)));
        o.add(SaltKey(0), Some(sv(2)), Some(sv(3)));
        u.merge(o);
    }
}
