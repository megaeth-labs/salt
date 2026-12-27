use super::*;
use crate::proof::test_utils::*;
use crate::{
    mem_store::MemStore,
    proof::prover::PRECOMPUTED_WEIGHTS,
    state::state::EphemeralSaltState,
    trie::trie::{StateRoot, DEFAULT_CRS},
};
use banderwagon::{Fr, PrimeField, Zero};
use hashbrown::HashMap;
use ipa_multipoint::{crs::CRS, multiproof::MultiPoint, transcript::Transcript};
use rand::{rngs::StdRng, SeedableRng};

mod cache_and_subtrie;
mod refresh;

fn setup_test_store() -> (MemStore, SaltKey) {
    let mut rng = StdRng::seed_from_u64(42);
    let key = mock_data(&mut rng, 52);
    let value = mock_data(&mut rng, 32);
    let kvs: HashMap<_, _> = [(key, Some(value))].iter().cloned().collect();

    let store = MemStore::new();
    let mut state = EphemeralSaltState::new(&store);
    let updates = state.update_fin(&kvs).unwrap();
    store.update_state(updates.clone());

    let mut trie = StateRoot::new(&store);
    let (_, trie_updates) = trie.update_fin(&updates).unwrap();
    store.update_trie(trie_updates);

    (store, *updates.data.keys().next().unwrap())
}

fn verify_ipa_proof(queries: Vec<ProverQuery>) -> bool {
    let crs = CRS::default();
    let proof = MultiPoint::open(
        crs.clone(),
        &PRECOMPUTED_WEIGHTS,
        &mut Transcript::new(b"st"),
        queries.clone(),
    );
    proof.check(
        &crs,
        &PRECOMPUTED_WEIGHTS,
        &queries.into_iter().map(Into::into).collect::<Vec<_>>(),
        &mut Transcript::new(b"st"),
    )
}

/// A cache bounded to four polynomials per shard, with the pieces the cache tests share:
/// node `i` of one shard, a commitment made of one byte, and a polynomial to store.
fn small_cache() -> (
    NodePolyCache,
    impl Fn(usize) -> NodeId,
    impl Fn(u8) -> CommitmentBytes,
    Arc<LagrangeBasis>,
) {
    use node_poly_cache::SHARDS;
    (
        NodePolyCache::with_capacity(4 * SHARDS),
        // Nodes `7 + i * SHARDS` share one shard.
        |i| (7 + i * SHARDS) as NodeId,
        |byte| [byte; 64],
        Arc::new(LagrangeBasis::new(vec![Fr::zero(); DOMAIN_SIZE])),
    )
}

/// `count` nodes with random polynomials, each read at the commitment its polynomial opens
/// to. The commitments come from the CRS directly, not from the committer the checks under
/// test use, and a node's physical id differs from its logical one.
fn committed_nodes(seed: u64, count: usize) -> (Vec<ParentNode>, Vec<Arc<LagrangeBasis>>) {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..count as NodeId)
        .map(|logical| {
            let poly = LagrangeBasis::new(
                (0..DOMAIN_SIZE)
                    .map(|_| Fr::from_le_bytes_mod_order(&mock_data(&mut rng, 32)))
                    .collect(),
            );
            let bytes = DEFAULT_CRS
                .commit_lagrange_poly(&poly)
                .to_bytes_uncompressed();
            let node = ParentNode {
                logical,
                physical: logical + 1000,
                bytes,
                commitment: Element::from_bytes_unchecked_uncompressed(bytes),
            };
            (node, Arc::new(poly))
        })
        .unzip()
}

/// `poly` with the evaluation at `index` zeroed, which no longer opens to `poly`'s
/// commitment: a random evaluation is not zero.
fn zeroed_at(poly: &LagrangeBasis, index: usize) -> LagrangeBasis {
    let mut evaluations: Vec<Fr> = (0..DOMAIN_SIZE)
        .map(|i| poly.evaluate_in_domain(i))
        .collect();
    assert!(!evaluations[index].is_zero());
    evaluations[index] = Fr::zero();
    LagrangeBasis::new(evaluations)
}
