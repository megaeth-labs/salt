use super::*;
use crate::{constant::MAX_BUCKET_SIZE, mem_store::MemStore, state::state::EphemeralSaltState};
use banderwagon::Zero;
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use salt_macros::sort_unstable_by;
use std::format;

mod incremental_and_expansion;
mod rebuild_and_commitments;

const KV_BUCKET_OFFSET: NodeId = NUM_META_BUCKETS as NodeId;
type SuEntry = (SaltKey, (Option<SaltValue>, Option<SaltValue>));

fn bucket_meta(nonce: u32, capacity: SlotId) -> BucketMeta {
    BucketMeta {
        nonce,
        capacity,
        ..Default::default()
    }
}

fn sv(b: u8) -> SaltValue {
    SaltValue::new(&[b; 32], &[b; 32])
}

fn cap_upd(bid: BucketId, old_cap: SlotId, new_cap: SlotId) -> SuEntry {
    (
        bucket_metadata_key(bid),
        (
            Some(bucket_meta(0, old_cap).into()),
            Some(bucket_meta(0, new_cap).into()),
        ),
    )
}

fn commit_and_check(
    trie: &mut StateRoot<MemStore>,
    store: &MemStore,
    su: StateUpdates,
) -> [u8; 32] {
    let (r, tu) = trie.update_fin(&su).unwrap();
    store.update_state(su);
    store.update_trie(tu);
    assert_eq!(r, StateRoot::rebuild(store).unwrap().0);
    r
}

fn su_of(entries: impl IntoIterator<Item = SuEntry>) -> StateUpdates {
    StateUpdates {
        data: entries.into_iter().collect(),
    }
}

impl<'a, Store: TrieReader + StateReader<Error = <Store as TrieReader>::Error>>
    StateRoot<'a, Store>
{
    fn update_internal_nodes(
        &self,
        cu: TrieUpdates,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error> {
        let d = self.updates_to_deltas(&cu);
        Ok(self.update_internal_from_deltas(d, false)?.0)
    }
    fn update_bucket_subtrees(
        &mut self,
        su: &StateUpdates,
    ) -> Result<TrieUpdates, <Store as TrieReader>::Error> {
        Ok(self.update_bucket_subtrees_with_deltas(su, false)?.0)
    }
}
