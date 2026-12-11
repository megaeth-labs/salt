//! SALT Proof & Witness Performance Benchmarks.

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use rand::{rngs::StdRng, Rng, SeedableRng};
use salt::{
    types::*, EphemeralSaltState, MemStore, NodePolyCache, SaltProof, SaltWitness, StateRoot,
    Witness,
};
use std::{collections::BTreeMap, hint::black_box, sync::OnceLock, time::Duration};

const INITIAL_KEYS: usize = 50_000;
type PlainUpdates = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

struct Setup {
    store: MemStore,
    plain_keys: Vec<Vec<u8>>,
    salt_keys: Vec<SaltKey>,
    root: ScalarBytes,
}

fn mock_data(rng: &mut StdRng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.random()).collect()
}

fn setup() -> &'static Setup {
    static SETUP: OnceLock<Setup> = OnceLock::new();
    SETUP.get_or_init(|| {
        let mut rng = StdRng::seed_from_u64(42);
        let kvs: hashbrown::HashMap<Vec<u8>, Option<Vec<u8>>> = (0..INITIAL_KEYS)
            .map(|_| (mock_data(&mut rng, 32), Some(mock_data(&mut rng, 32))))
            .collect();
        let store = MemStore::new();
        let updates = EphemeralSaltState::new(&store).update_fin(&kvs).unwrap();
        store.update_state(updates.clone());
        let (root, tu) = StateRoot::new(&store).update_fin(&updates).unwrap();
        store.update_trie(tu);
        Setup {
            store,
            plain_keys: kvs.keys().cloned().collect(),
            salt_keys: updates
                .data
                .keys()
                .copied()
                .filter(|k| !k.is_in_meta_bucket())
                .collect(),
            root,
        }
    })
}

fn proof_keys(s: &Setup, n: usize) -> Vec<SaltKey> {
    let mut keys: Vec<_> = s
        .salt_keys
        .iter()
        .step_by(s.salt_keys.len() / n)
        .copied()
        .take(n)
        .collect();
    keys.extend([
        SaltKey::from((16_777_215, 1)),
        SaltKey::from((16_777_215, 254)),
    ]);
    keys.sort_unstable();
    keys.dedup();
    keys
}

fn bench_salt_proof(c: &mut Criterion) {
    let s = setup();
    for (name, cold) in [
        ("salt_proof/create", false),
        ("salt_proof/create-cold", true),
    ] {
        let mut g = c.benchmark_group(name);
        g.sample_size(10).measurement_time(Duration::from_secs(10));
        for n in [16usize, 256, 2048] {
            let keys = proof_keys(s, n);
            g.bench_with_input(BenchmarkId::from_parameter(n), &keys, |b, keys| {
                if cold {
                    b.iter_batched(
                        || NodePolyCache::global().clear(),
                        |()| black_box(SaltProof::create(keys.iter().copied(), &s.store).unwrap()),
                        BatchSize::PerIteration,
                    );
                } else {
                    b.iter(|| {
                        black_box(SaltProof::create(keys.iter().copied(), &s.store).unwrap())
                    });
                }
            });
        }
        g.finish();
    }

    let mut g = c.benchmark_group("salt_proof/check");
    g.sample_size(10).measurement_time(Duration::from_secs(10));
    for n in [16usize, 256, 2048] {
        let SaltWitness { kvs, proof } = SaltWitness::create(&proof_keys(s, n), &s.store).unwrap();
        g.bench_with_input(
            BenchmarkId::from_parameter(n),
            &(proof, kvs),
            |b, (p, k)| b.iter(|| p.check(black_box(k), s.root).unwrap()),
        );
    }
    g.finish();
}

fn witness_workload(s: &Setup, n: usize, rng: &mut StdRng) -> (Vec<Vec<u8>>, PlainUpdates) {
    let (half, hits) = (n / 2, (n / 2) * 2 / 3);
    let step = (s.plain_keys.len() / half.max(1)).max(1);
    let mut lookups: Vec<_> = s
        .plain_keys
        .iter()
        .step_by(step)
        .take(hits)
        .cloned()
        .collect();
    lookups.extend((0..half - hits).map(|_| mock_data(rng, 32)));
    let mut updates: BTreeMap<_, _> = s
        .plain_keys
        .iter()
        .skip(1)
        .step_by(step)
        .take(half / 2)
        .map(|k| (k.clone(), Some(mock_data(rng, 32))))
        .collect();
    while updates.len() < half {
        updates.insert(mock_data(rng, 32), Some(mock_data(rng, 32)));
    }
    (lookups, updates)
}

fn bench_witness(c: &mut Criterion) {
    let (s, mut rng) = (setup(), StdRng::seed_from_u64(7));
    for (name, cold) in [("witness/create", false), ("witness/create-cold", true)] {
        let mut g = c.benchmark_group(name);
        g.sample_size(10).measurement_time(Duration::from_secs(15));
        for n in [256usize, 1024] {
            let input = witness_workload(s, n, &mut rng);
            g.bench_with_input(BenchmarkId::from_parameter(n), &input, |b, (l, u)| {
                if cold {
                    b.iter_batched(
                        || NodePolyCache::global().clear(),
                        |()| black_box(Witness::create([], l.iter(), u, &s.store).unwrap()),
                        BatchSize::PerIteration,
                    );
                } else {
                    b.iter(|| black_box(Witness::create([], l.iter(), u, &s.store).unwrap()));
                }
            });
        }
        g.finish();
    }
    let mut g = c.benchmark_group("witness/verify");
    g.sample_size(10).measurement_time(Duration::from_secs(15));
    for n in [256usize, 1024] {
        let (l, u) = witness_workload(s, n, &mut rng);
        let w = Witness::create([], l.iter(), &u, &s.store).unwrap();
        assert_eq!(w.state_root().unwrap(), s.root);
        g.bench_with_input(BenchmarkId::from_parameter(n), &w, |b, w| {
            b.iter(|| w.verify().unwrap())
        });
    }
    g.finish();
}

criterion_group!(benches, bench_salt_proof, bench_witness);
criterion_main!(benches);
