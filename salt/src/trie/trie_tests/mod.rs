use super::*;
use crate::{
    constant::{MAX_BUCKET_SIZE, MIN_BUCKET_SIZE_BITS},
    mem_store::MemStore,
    state::state::EphemeralSaltState,
};
use banderwagon::Zero;
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use std::format;

mod incremental_and_expansion;
mod rebuild_and_commitments;

const KV_BUCKET_OFFSET: NodeId = NUM_META_BUCKETS as NodeId;

fn bucket_meta(nonce: u32, capacity: SlotId) -> BucketMeta {
    BucketMeta {
        nonce,
        capacity,
        ..Default::default()
    }
}
