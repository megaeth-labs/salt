//! End-to-end fuzz testing for SALT blockchain state management.
#![cfg(feature = "std")]

use serde::{Deserialize, Serialize};

/// State modification referencing a key in the pre-generated KV pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Operation {
    Insert(u16, u8),
    Delete(u16),
}

/// Simulated block with incremental mini-block mutations and read lookups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub mini_blocks: Vec<Vec<Operation>>,
    pub lookups: Vec<u16>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        constant::{NUM_BUCKETS, NUM_META_BUCKETS},
        proof::test_utils::{dec_legacy, enc_legacy},
        traits::StateReader,
        types::{BucketId, SaltKey},
        EphemeralSaltState, MemStore, SaltValue, SaltWitness, StateRoot, StateUpdates, Witness,
    };
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::collections::BTreeMap;

    fn env<T: std::str::FromStr>(key: &str, default: T) -> T {
        std::env::var(key)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    fn e2e_test(blocks: &[Block]) {
        let pool: Vec<_> = (0..env("RANDOM_KV_POOL_SIZE", 4096))
            .map(|i| (format!("key_{i:05x}").into_bytes(), vec![i as u8]))
            .collect();
        let (db, mut ref_state) = (MemStore::new(), BTreeMap::new());
        let mut pre_root = StateRoot::rebuild(&db).unwrap().0;

        for block in blocks {
            let (mut state, mut trie, mut su) = (
                EphemeralSaltState::new(&db),
                StateRoot::new(&db),
                StateUpdates::default(),
            );
            let lookup_res: Vec<_> = block
                .lookups
                .iter()
                .map(|&idx| {
                    let key = &pool[idx as usize % pool.len()].0;
                    let got = state.plain_value(key).unwrap();
                    assert_eq!(got, ref_state.get(key).cloned());
                    (key.clone(), got)
                })
                .collect();
            let lookups: Vec<_> = lookup_res.iter().map(|(k, _)| k.clone()).collect();
            let mut all_mods = BTreeMap::new();
            for mini in &block.mini_blocks {
                let kvs: Vec<_> = mini
                    .iter()
                    .map(|op| match *op {
                        Operation::Insert(i, v) => {
                            (pool[i as usize % pool.len()].0.clone(), Some(vec![v]))
                        }
                        Operation::Delete(i) => (pool[i as usize % pool.len()].0.clone(), None),
                    })
                    .collect();
                for (k, v) in &kvs {
                    all_mods.insert(k.clone(), v.clone());
                    match v {
                        Some(val) => {
                            ref_state.insert(k.clone(), val.clone());
                        }
                        None => {
                            ref_state.remove(k);
                        }
                    }
                }
                let mu = state.update(kvs.iter().map(|(k, v)| (k, v))).unwrap();
                trie.update(&mu).unwrap();
                su.merge(mu);
            }
            let cu = state.canonicalize().unwrap();
            trie.update(&cu).unwrap();
            let (post_root, tu) = trie.finalize().unwrap();
            su.merge(cu);

            let wit = Witness::create([], &lookups, &all_mods, &db).unwrap();
            db.update_state(su);
            db.update_trie(tu);

            let wit =
                Witness::from(dec_legacy::<SaltWitness>(&enc_legacy(&wit.salt_witness)).unwrap());
            wit.verify().unwrap();
            assert_eq!(wit.state_root().unwrap(), pre_root);
            let mut ws = EphemeralSaltState::new(&wit);
            assert!(lookup_res
                .iter()
                .all(|(k, e)| &ws.plain_value(k).unwrap() == e));
            let (mut wsu, mut ins_del) = (StateUpdates::default(), BTreeMap::new());
            for (pk, pv) in all_mods {
                if let (Ok(Some((sk, old))), Some(nv)) = (ws.find(&pk), &pv) {
                    ws.update_value(&mut wsu, sk, Some(old), Some(SaltValue::new(&pk, nv)));
                } else {
                    ins_del.insert(pk, pv);
                }
            }
            wsu.merge(ws.update_fin(&ins_del).unwrap());
            assert_eq!(StateRoot::new(&wit).update_fin(&wsu).unwrap().0, post_root);
            pre_root = post_root;
        }
        assert_eq!(StateRoot::rebuild(&db).unwrap().0, pre_root);
        let mut st = EphemeralSaltState::new(&db);
        assert!(ref_state
            .iter()
            .all(|(k, v)| st.plain_value(k).unwrap().as_ref() == Some(v)));
        let range =
            SaltKey::bucket_range(NUM_META_BUCKETS as BucketId, (NUM_BUCKETS - 1) as BucketId);
        assert_eq!(db.entries(range).unwrap().len(), ref_state.len());
    }

    #[test]
    #[ignore]
    fn test_e2e_random_stress() {
        let (iters, nb, nm, no, nl) = (
            env("RANDOM_ITERATIONS", 100),
            env("RANDOM_BLOCKS", 3),
            env("RANDOM_MINI_BLOCKS", 10),
            env("RANDOM_OPS", 100),
            env("RANDOM_LOOKUPS", 50),
        );
        for iter in 0..iters {
            let mut rng = StdRng::seed_from_u64(iter as u64);
            let blocks: Vec<_> = (0..nb)
                .map(|_| Block {
                    mini_blocks: (0..nm)
                        .map(|_| {
                            (0..no)
                                .map(|_| {
                                    if rng.random_bool(0.7) {
                                        Operation::Insert(rng.random(), rng.random())
                                    } else {
                                        Operation::Delete(rng.random())
                                    }
                                })
                                .collect()
                        })
                        .collect(),
                    lookups: (0..nl).map(|_| rng.random()).collect(),
                })
                .collect();
            if let Err(err) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e2e_test(&blocks)))
            {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let file = format!("random_stress_failure_{ts}.json");
                if let Ok(json) = serde_json::to_string_pretty(&blocks) {
                    let _ = std::fs::write(&file, json);
                    eprintln!("Failed at iteration {iter}; saved to {file}");
                }
                std::panic::resume_unwind(err);
            }
        }
    }

    #[test]
    #[ignore]
    fn replay_test_failure() {
        let file = std::env::var("TEST_FAILURE").expect("TEST_FAILURE must be set");
        let blocks: Vec<Block> =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        e2e_test(&blocks);
    }
}
