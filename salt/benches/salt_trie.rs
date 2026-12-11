//! SALT Trie Performance Benchmarks.

use criterion::{criterion_group, criterion_main, Criterion};
use rand::{rngs::StdRng, Rng, SeedableRng};
use rayon::ThreadPoolBuilder;
use salt::{
    constant::{
        default_commitment, MIN_BUCKET_SIZE, NUM_BUCKETS, NUM_KV_BUCKETS, NUM_META_BUCKETS,
    },
    empty_salt::EmptySalt,
    state::updates::*,
    traits::*,
    trie::trie::StateRoot,
    types::*,
};
use std::{
    collections::HashSet,
    hint::black_box,
    ops::{Range, RangeInclusive},
    time::Duration,
};

fn gen_state_updates(num: usize, l: usize, rng: &mut StdRng) -> Vec<StateUpdates> {
    (0..num)
        .map(|_| {
            let (mut updates, mut used) = (StateUpdates::default(), HashSet::new());
            for _ in 0..l {
                let key = loop {
                    let bid =
                        rng.random_range(NUM_META_BUCKETS as BucketId..NUM_BUCKETS as BucketId);
                    let slot = rng.random_range(0..MIN_BUCKET_SIZE as SlotId);
                    let k = SaltKey::from((bid, slot));
                    if used.insert(k) {
                        break k;
                    }
                };
                updates.add(
                    key,
                    None,
                    Some(SaltValue::new(
                        &rng.random::<[u8; 20]>(),
                        &rng.random::<[u8; 32]>(),
                    )),
                );
            }
            updates
        })
        .collect()
}

fn benchmark_trie_updates(c: &mut Criterion) {
    let mut rng = StdRng::seed_from_u64(42);
    let _ = StateRoot::new(&EmptySalt);

    for batch_size in [100_000, 10_000, 1_000] {
        let mut group = c.benchmark_group(format!("update {batch_size} KVs"));
        group.throughput(criterion::Throughput::Elements(batch_size as u64));
        group.measurement_time(Duration::from_secs(30));
        for num_threads in [1, 2, 4, 8, 16] {
            group.bench_function(format!("{num_threads} threads"), |b| {
                let pool = ThreadPoolBuilder::new()
                    .num_threads(num_threads)
                    .build()
                    .unwrap();
                b.iter_batched(
                    || gen_state_updates(1, batch_size, &mut rng),
                    |inputs| {
                        pool.install(|| {
                            black_box(
                                StateRoot::new(&EmptySalt)
                                    .with_deferred_levels(3)
                                    .update_fin(&inputs.into_iter().next().unwrap())
                                    .unwrap(),
                            )
                        })
                    },
                    criterion::BatchSize::SmallInput,
                );
            });
        }
        group.finish();
    }

    c.bench_function("salt trie incremental update 10 * 100 KVs", |b| {
        b.iter_batched(
            || gen_state_updates(10, 100, &mut rng),
            |inputs| {
                black_box({
                    let mut trie = StateRoot::new(&EmptySalt).with_deferred_levels(3);
                    for su in inputs {
                        trie.update(&su).unwrap();
                    }
                    trie.finalize().unwrap()
                })
            },
            criterion::BatchSize::SmallInput,
        );
    });

    c.bench_function("salt trie update 10 * 100 KVs", |b| {
        b.iter_batched(
            || gen_state_updates(10, 100, &mut rng),
            |inputs| {
                for su in inputs {
                    StateRoot::new(&EmptySalt)
                        .with_deferred_levels(3)
                        .update_fin(&su)
                        .unwrap();
                }
                black_box(())
            },
            criterion::BatchSize::SmallInput,
        );
    });

    c.bench_function("salt trie update 100k expansion KVs", |b| {
        b.iter_batched(
            || gen_state_updates(1, 100_000, &mut rng),
            |inputs| {
                black_box(
                    StateRoot::new(&MockExpandedBuckets::new(65536 * 16, 512))
                        .with_deferred_levels(3)
                        .update_fin(&inputs.into_iter().next().unwrap())
                        .unwrap(),
                )
            },
            criterion::BatchSize::SmallInput,
        );
    });
}

fn benchmark_trie_rebuild(c: &mut Criterion) {
    let _ = StateRoot::new(&EmptySalt);
    for num_kvs in [1_000_000, 10_000_000] {
        c.bench_function(&format!("rebuild {num_kvs} KVs"), |b| {
            b.iter(|| black_box(StateRoot::rebuild(&MockRebuildReader::new(num_kvs)).unwrap()));
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockExpandedBuckets {
    expanded_bucket_count: u64,
    expanded_capacity: u64,
}
impl MockExpandedBuckets {
    pub fn new(expanded_bucket_count: u64, expanded_capacity: u64) -> Self {
        Self {
            expanded_bucket_count,
            expanded_capacity,
        }
    }
}
impl TrieReader for MockExpandedBuckets {
    type Error = SaltError;
    fn commitment(&self, id: NodeId) -> Result<CommitmentBytes, Self::Error> {
        Ok(default_commitment(id))
    }
    fn node_entries(
        &self,
        _: Range<NodeId>,
    ) -> Result<Vec<(NodeId, CommitmentBytes)>, Self::Error> {
        Ok(vec![])
    }
}
impl StateReader for MockExpandedBuckets {
    type Error = SaltError;
    fn value(&self, _: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        Ok(None)
    }
    fn entries(
        &self,
        _: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        Ok(vec![])
    }
    fn metadata(&self, bid: BucketId) -> Result<BucketMeta, Self::Error> {
        assert!(bid >= NUM_META_BUCKETS as BucketId);
        let cap = if u64::from(bid) < NUM_META_BUCKETS as u64 + self.expanded_bucket_count {
            self.expanded_capacity
        } else {
            MIN_BUCKET_SIZE as u64
        };
        Ok(BucketMeta {
            capacity: cap,
            used: Some(0),
            ..Default::default()
        })
    }
    fn plain_value_fast(&self, _: &[u8]) -> Result<SaltKey, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "MockExpandedBuckets::plain_value_fast",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockRebuildReader {
    num_kvs: u64,
}
impl MockRebuildReader {
    pub fn new(num_kvs: u64) -> Self {
        Self { num_kvs }
    }
}
impl StateReader for MockRebuildReader {
    type Error = SaltError;
    fn value(&self, _: SaltKey) -> Result<Option<SaltValue>, Self::Error> {
        Ok(None)
    }
    fn metadata(&self, bid: BucketId) -> Result<BucketMeta, Self::Error> {
        assert!(bid >= NUM_META_BUCKETS as BucketId);
        Ok(BucketMeta::default())
    }
    fn plain_value_fast(&self, _: &[u8]) -> Result<SaltKey, Self::Error> {
        Err(SaltError::UnsupportedOperation {
            operation: "MockRebuildReader::plain_value_fast",
        })
    }
    fn entries(
        &self,
        range: RangeInclusive<SaltKey>,
    ) -> Result<Vec<(SaltKey, SaltValue)>, Self::Error> {
        let (sk, ek) = (*range.start(), *range.end());
        let (sb, eb) = (sk.bucket_id(), ek.bucket_id());
        let (per, rem) = (
            self.num_kvs / NUM_KV_BUCKETS as u64,
            self.num_kvs % NUM_KV_BUCKETS as u64,
        );
        let mut out = Vec::new();
        for bid in sb..=eb {
            if bid < NUM_META_BUCKETS as BucketId {
                continue;
            }
            let s0 = if bid == sb { sk.slot_id() } else { 0 };
            let s1 = if bid == eb {
                ek.slot_id()
            } else {
                (MIN_BUCKET_SIZE - 1) as SlotId
            };
            let cnt = per + u64::from((bid - NUM_META_BUCKETS as BucketId) < rem as BucketId);
            for i in 0..cnt {
                let slot = (i % MIN_BUCKET_SIZE as u64) as SlotId;
                if slot >= s0 && slot <= s1 {
                    out.push(((bid, slot).into(), SaltValue::new(&[1u8; 32], &[1u8; 32])));
                }
            }
        }
        Ok(out)
    }
}

criterion_group!(benches, benchmark_trie_updates, benchmark_trie_rebuild);
criterion_main!(benches);
