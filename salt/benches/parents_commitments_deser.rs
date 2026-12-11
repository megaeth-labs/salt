//! Microbenchmarks over real mainnet `SaltProof` fixtures (`benches/fixtures/*.proof`).

use bincode::config::legacy;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use salt::{
    proof::{PathCommitments, SerdeCommitment},
    types::NodeId,
    SaltProof,
};
use std::{collections::BTreeMap, hint::black_box};

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/benches/fixtures");

#[derive(serde::Deserialize)]
struct ParallelMap {
    inner: PathCommitments,
}

struct Case {
    label: String,
    count: u64,
    proof: SaltProof,
    proof_bytes: Vec<u8>,
    map_wire: Vec<u8>,
}

fn corpus() -> Vec<Case> {
    let mut paths: Vec<_> = std::fs::read_dir(FIXTURES_DIR)
        .unwrap_or_else(|e| panic!("read fixtures dir {FIXTURES_DIR}: {e}"))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("proof"))
        .collect();
    assert!(!paths.is_empty(), "no .proof fixtures in {FIXTURES_DIR}");
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let proof_bytes = std::fs::read(&path).expect("read fixture");
            let (proof, _): (SaltProof, usize) =
                bincode::serde::decode_from_slice(&proof_bytes, legacy()).expect("decode proof");
            let stem = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let count = proof.parents_commitments.len() as u64;
            let map_wire = bincode::serde::encode_to_vec(&proof.parents_commitments, legacy())
                .expect("encode map");
            Case {
                label: format!("{stem}/{count}"),
                count,
                proof,
                proof_bytes,
                map_wire,
            }
        })
        .collect()
}

fn bench(c: &mut Criterion) {
    let corpus = corpus();

    let mut g = c.benchmark_group("parents_commitments_deser");
    g.sample_size(10);
    for case in &corpus {
        g.throughput(Throughput::Elements(case.count));
        g.bench_with_input(
            BenchmarkId::new("sequential", &case.label),
            &case.map_wire,
            |b, bytes| {
                b.iter(|| {
                    black_box(
                        bincode::serde::decode_from_slice::<BTreeMap<NodeId, SerdeCommitment>, _>(
                            black_box(bytes),
                            legacy(),
                        )
                        .expect("decode")
                        .0,
                    )
                });
            },
        );
        g.bench_with_input(
            BenchmarkId::new("parallel", &case.label),
            &case.map_wire,
            |b, bytes| {
                b.iter(|| {
                    black_box(
                        bincode::serde::decode_from_slice::<ParallelMap, _>(
                            black_box(bytes),
                            legacy(),
                        )
                        .expect("decode")
                        .0
                        .inner,
                    )
                });
            },
        );
    }
    g.finish();

    let mut g = c.benchmark_group("salt_proof_codec");
    g.sample_size(10);
    for case in &corpus {
        g.throughput(Throughput::Elements(case.count));
        g.bench_with_input(
            BenchmarkId::new("serialize", &case.label),
            &case.proof,
            |b, proof| {
                b.iter(|| {
                    black_box(
                        bincode::serde::encode_to_vec(black_box(proof), legacy()).expect("encode"),
                    )
                });
            },
        );
        g.bench_with_input(
            BenchmarkId::new("deserialize", &case.label),
            &case.proof_bytes,
            |b, bytes| {
                b.iter(|| {
                    black_box(
                        bincode::serde::decode_from_slice::<SaltProof, _>(
                            black_box(bytes),
                            legacy(),
                        )
                        .expect("decode")
                        .0,
                    )
                });
            },
        );
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
