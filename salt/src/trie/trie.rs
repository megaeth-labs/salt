//! State root computation and incremental trie updates.

#[cfg(test)]
use crate::constant::EMPTY_SLOT_HASH;
use crate::{
    constant::{
        default_commitment, BUCKET_SLOT_BITS, MAIN_TRIE_LEVELS, MAX_SUBTREE_LEVELS,
        META_BUCKET_SIZE, MIN_BUCKET_SIZE, NUM_BUCKETS, NUM_META_BUCKETS, STARTING_NODE_ID,
        TRIE_WIDTH,
    },
    empty_salt::EmptySalt,
    state::updates::StateUpdates,
    traits::*,
    trie::{
        kv_hash::{kv_hash_some, kv_hash_values_batch, EMPTY_SLOT_FR},
        node_utils::*,
    },
    types::*,
    Lazy,
};
#[cfg(test)]
use banderwagon::PrimeField;
use banderwagon::{platform, salt_committer::Committer, Element, Fr};
use core::ops::Range;
use hashbrown::{HashMap, HashSet};
use ipa_multipoint::crs::CRS;
use rustc_hash::FxBuildHasher;
use salt_macros::{
    chunks, chunks_mut, into_iter, iter, num_threads, prelude::*, sort_unstable_by_key,
};
use std::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
type FxHashSet<K> = HashSet<K, FxBuildHasher>;
pub(crate) static DEFAULT_CRS: Lazy<CRS> = Lazy::new(CRS::default);
static SHARED_COMMITTER: Lazy<Arc<Committer>> = Lazy::new(|| Arc::new(build_shared_committer()));
static DEFAULT_META_FR: Lazy<Fr> = Lazy::new(|| kv_hash_some(&BucketMeta::default().into()));
pub(crate) fn shared_committer() -> &'static Committer {
    SHARED_COMMITTER.as_ref()
}
/// Builds the shared committer outside the global rayon pool (issue #146) to prevent deadlock.
fn build_shared_committer() -> Committer {
    let build = || DEFAULT_CRS.committer(platform::precomp_window_size());
    #[cfg(feature = "parallel")]
    {
        let abort = |msg: core::fmt::Arguments<'_>| -> ! {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "fatal: salt committer init: {msg}");
            std::process::abort()
        };
        let pool = rayon::ThreadPoolBuilder::new()
            .build()
            .unwrap_or_else(|e| abort(format_args!("pool: {e}")));
        std::thread::Builder::new()
            .name("salt-committer-init".into())
            .spawn(move || pool.install(build))
            .unwrap_or_else(|e| abort(format_args!("spawn: {e}")))
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    }
    #[cfg(not(feature = "parallel"))]
    {
        build()
    }
}
/// Records updates to trie node commitments as `(node_id, (old, new))`.
pub type TrieUpdates = Vec<(NodeId, (CommitmentBytes, CommitmentBytes))>;
type LevelOutput = (TrieUpdates, Vec<(NodeId, Fr)>);
type StateUpdateRef<'a> = (&'a SaltKey, &'a (Option<SaltValue>, Option<SaltValue>));
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LevelContractionOp {
    level: usize,
    update_range: (u64, u64),
    immediate_boundary: u64,
}
/// Manages computation and incremental updates of SALT trie commitments.
#[derive(Debug)]
pub struct StateRoot<'a, Store> {
    store: &'a Store,
    updates: FxHashMap<NodeId, (CommitmentBytes, CommitmentBytes)>,
    cache: FxHashMap<NodeId, CommitmentBytes>,
    pending_cache: Vec<(NodeId, CommitmentBytes)>,
    bucket_capacity_cache: FxHashMap<BucketId, u64>,
    committer: Arc<Committer>,
    min_par_batch_size: usize,
    deferred_levels: usize,
}
impl<'a, Store> StateRoot<'a, Store>
where
    Store: TrieReader + StateReader<Error = <Store as TrieReader>::Error>,
{
    pub fn new(store: &'a Store) -> Self {
        Self {
            store,
            updates: FxHashMap::default(),
            cache: FxHashMap::default(),
            pending_cache: Vec::new(),
            bucket_capacity_cache: FxHashMap::default(),
            committer: Arc::clone(&SHARED_COMMITTER),
            min_par_batch_size: 64,
            deferred_levels: 1,
        }
    }
    pub fn with_min_par_batch_size(mut self, min_task_size: usize) -> Self {
        self.min_par_batch_size = min_task_size.max(1);
        self
    }
    pub fn with_deferred_levels(mut self, levels: usize) -> Self {
        assert!(
            levels > 0 && levels < MAIN_TRIE_LEVELS,
            "deferred_levels must be in [1, {MAIN_TRIE_LEVELS}), got {levels}"
        );
        self.deferred_levels = levels;
        self
    }
    fn flush_pending_cache(&mut self) {
        if !self.pending_cache.is_empty() {
            self.cache.reserve(self.pending_cache.len());
            self.cache.extend(self.pending_cache.drain(..));
        }
    }
    pub fn update(
        &mut self,
        state_updates: &StateUpdates,
    ) -> Result<(), <Store as TrieReader>::Error> {
        self.flush_pending_cache();
        let steps = MAIN_TRIE_LEVELS.saturating_sub(self.deferred_levels + 1);
        let (sub_u, mut deltas) =
            self.update_bucket_subtrees_with_deltas(state_updates, steps > 0)?;
        self.apply_updates_to_caches(sub_u);
        for s in 0..steps {
            let (lu, next) = self.update_internal_from_deltas(deltas, s + 1 < steps)?;
            self.apply_updates_to_caches(lu);
            deltas = next;
        }
        Ok(())
    }
    pub fn finalize(&mut self) -> Result<(ScalarBytes, TrieUpdates), <Store as TrieReader>::Error> {
        self.flush_pending_cache();
        let mut updates: TrieUpdates = core::mem::take(&mut self.updates).into_iter().collect();
        let start = self.deferred_levels + 1;
        let deltas = self.updates_to_deltas(&Self::drop_updates_below_level(&updates, start));
        let root_hash = self.propagate_main_trie(&mut updates, deltas, start)?;
        self.pending_cache.extend(
            Self::drop_updates_below_level(&updates, self.deferred_levels)
                .into_iter()
                .map(|(id, (_, n))| (id, n)),
        );
        Ok((root_hash, updates))
    }
    pub fn update_fin(
        &mut self,
        state_updates: &StateUpdates,
    ) -> Result<(ScalarBytes, TrieUpdates), <Store as TrieReader>::Error> {
        if !self.updates.is_empty() {
            self.update(state_updates)?;
            return self.finalize();
        }
        self.flush_pending_cache();
        let (l3, deltas) = self.update_bucket_subtrees_with_deltas(state_updates, true)?;
        let (root_hash, mut levels) = self.propagate_levels(deltas, MAIN_TRIE_LEVELS)?;
        levels.insert(0, l3);
        let all = parallel_concat(levels, 0);
        if all.len() >= 4096 {
            let (cs, base) = (self.par_batch_size(all.len()), self.pending_cache.len());
            self.pending_cache.reserve(all.len());
            let spare = &mut self.pending_cache.spare_capacity_mut()[..all.len()];
            chunks!(all, cs)
                .zip(chunks_mut!(spare, cs))
                .for_each(|(src, dst)| {
                    for (s, d) in src.iter().zip(dst.iter_mut()) {
                        d.write((s.0, s.1 .1));
                    }
                });
            // SAFETY: every slot in `spare[..all.len()]` was initialized by the loop above.
            unsafe { self.pending_cache.set_len(base + all.len()) };
        } else {
            self.pending_cache.reserve(all.len());
            self.pending_cache
                .extend(all.iter().map(|&(id, (_, c))| (id, c)));
        }
        Ok((root_hash, all))
    }
    fn propagate_levels(
        &self,
        mut deltas: Vec<(NodeId, Fr)>,
        start: usize,
    ) -> Result<(ScalarBytes, Vec<TrieUpdates>), <Store as TrieReader>::Error> {
        let mut levels = Vec::with_capacity(start);
        for level in (0..start - 1).rev() {
            let (lu, next) = self.update_internal_from_deltas(deltas, level > 0)?;
            levels.push(lu);
            deltas = next;
        }
        let root_c = match levels.last().and_then(|v| v.last()) {
            Some(&(0, (_, c))) => c,
            _ => self.commitment(0)?,
        };
        Ok((hash_commitment(root_c), levels))
    }
    fn propagate_main_trie(
        &self,
        acc: &mut TrieUpdates,
        deltas: Vec<(NodeId, Fr)>,
        start: usize,
    ) -> Result<ScalarBytes, <Store as TrieReader>::Error> {
        let (root_hash, levels) = self.propagate_levels(deltas, start)?;
        acc.reserve(levels.iter().map(Vec::len).sum());
        levels.into_iter().for_each(|lu| acc.extend(lu));
        Ok(root_hash)
    }
    fn apply_updates_to_caches(&mut self, updates: TrieUpdates) {
        if !updates.is_empty() {
            self.cache.reserve(updates.len());
            self.updates.reserve(updates.len());
        }
        for (id, (old, new)) in updates {
            self.cache.insert(id, new);
            self.updates
                .entry(id)
                .and_modify(|c| c.1 = new)
                .or_insert((old, new));
        }
    }
    fn drop_updates_below_level(
        updates: &[(NodeId, (CommitmentBytes, CommitmentBytes))],
        level: usize,
    ) -> TrieUpdates {
        let t = STARTING_NODE_ID[level];
        updates.iter().filter(|(id, _)| *id < t).copied().collect()
    }
    fn update_bucket_subtrees_with_deltas(
        &mut self,
        state_updates: &StateUpdates,
        need_l3: bool,
    ) -> Result<LevelOutput, <Store as TrieReader>::Error> {
        if state_updates.data.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let min_b = MIN_BUCKET_SIZE as u64;
        let cap_of = |v: &Option<SaltValue>| {
            BucketMeta::try_from(v.as_ref().expect("meta exists"))
                .expect("meta valid")
                .capacity
        };
        let mut sc_map: BTreeMap<BucketId, SubtrieChangeInfo> = state_updates
            .data
            .range(METADATA_KEYS_RANGE)
            .map(|(k, (o, n))| {
                let bid = bucket_id_from_metadata_key(*k);
                let sc = SubtrieChangeInfo::new(bid, cap_of(o), cap_of(n));
                self.bucket_capacity_cache.insert(bid, sc.new_cap);
                (bid, sc)
            })
            .collect();
        let (mut entries, mut uncached, mut has_exp, mut last_bid) = (
            Vec::with_capacity(state_updates.data.len()),
            Vec::new(),
            false,
            u32::MAX,
        );
        for (k, v) in &state_updates.data {
            entries.push((k, v));
            let bid = k.bucket_id();
            if bid != last_bid && bid >= NUM_META_BUCKETS as BucketId {
                last_bid = bid;
                if !sc_map.contains_key(&bid) {
                    if let Some(&cap) = self.bucket_capacity_cache.get(&bid) {
                        has_exp |= cap > min_b;
                    } else {
                        uncached.push(bid);
                    }
                }
            }
        }
        let read_lvls = |c: &[BucketId]| {
            c.iter()
                .map(|&b| self.store.get_subtree_levels(b).map(|l| l as u8))
                .collect::<Result<Vec<_>, _>>()
        };
        let ulevels: Vec<u8> = if uncached.len() >= 256 {
            let parts = chunks!(uncached, self.par_batch_size(uncached.len()))
                .map(read_lvls)
                .collect::<Result<Vec<_>, _>>()?;
            parallel_concat(parts, 0)
        } else {
            read_lvls(&uncached)?
        };
        if sc_map.is_empty() && !has_exp && ulevels.iter().all(|&l| l <= 1) {
            return self.update_leaf_nodes(
                &entries,
                |k| k.bucket_id() as NodeId + STARTING_NODE_ID[MAIN_TRIE_LEVELS - 1],
                need_l3,
            );
        }
        let (mut uncomputed, mut extra): (TrieUpdates, [TrieUpdates; MAX_SUBTREE_LEVELS]) =
            Default::default();
        let (mut exp_kvs, mut non_exp_kvs) = (
            Vec::with_capacity(entries.len()),
            Vec::with_capacity(entries.len()),
        );
        let (mut need_handle, mut last_bid, mut is_exp, mut cur_cap, mut cur_u) =
            (FxHashSet::default(), u32::MAX, false, min_b, 0usize);
        for (k, v) in entries {
            let bid = k.bucket_id();
            if last_bid != bid && bid >= NUM_META_BUCKETS as BucketId {
                last_bid = bid;
                if let Some(&sc) = sc_map.get(&bid) {
                    self.cache.insert(sc.old_id, self.commitment(sc.root_id)?);
                    (is_exp, cur_cap) = (true, sc.new_cap);
                    if sc.new_cap > sc.old_cap {
                        let mut visited = FxHashSet::default();
                        for seg in sc.old_cap.div_ceil(min_b)..sc.new_cap.div_ceil(min_b) {
                            let mut node = ((bid as NodeId) << BUCKET_SLOT_BITS)
                                + STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1]
                                + seg;
                            while visited.insert(node) && self.commitment(node).is_err() {
                                self.cache.insert(node, default_commitment(node));
                                if node == sc.new_id {
                                    break;
                                }
                                node = get_parent_node(&node);
                            }
                        }
                    }
                    let min_lvl = sc.old_lvl.max(sc.new_lvl);
                    if sc.new_cap == sc.old_cap {
                        is_exp = sc.new_cap > min_b;
                        if is_exp {
                            need_handle.insert(bid);
                        }
                    } else if k.slot_id() < min_b.pow((MAX_SUBTREE_LEVELS - min_lvl) as u32) {
                        need_handle.insert(bid);
                    }
                } else {
                    cur_cap = self
                        .bucket_capacity_cache
                        .get(&bid)
                        .copied()
                        .unwrap_or_else(|| {
                            cur_u += 1;
                            (TRIE_WIDTH as NodeId).pow(ulevels[cur_u - 1] as u32)
                        });
                    is_exp = cur_cap > min_b;
                    if is_exp {
                        need_handle.insert(bid);
                        let sc = SubtrieChangeInfo::new(bid, cur_cap, cur_cap);
                        self.cache.insert(sc.old_id, self.commitment(sc.root_id)?);
                        sc_map.insert(bid, sc);
                    }
                }
            }
            if !is_exp {
                non_exp_kvs.push((k, v));
            } else if k.slot_id() < cur_cap {
                exp_kvs.push((k, v));
            }
        }
        let mut triggers: [FxHashMap<BucketId, SubtrieChangeInfo>; MAX_SUBTREE_LEVELS] =
            Default::default();
        let (mut trie_u, mut l3_d) = self.update_leaf_nodes(
            &non_exp_kvs,
            |k| k.bucket_id() as NodeId + STARTING_NODE_ID[MAIN_TRIE_LEVELS - 1],
            need_l3,
        )?;
        let non_exp_len = trie_u.len();
        for (&bid, &sc) in &sc_map {
            if sc.new_cap < sc.old_cap {
                let base = (bid as NodeId) << BUCKET_SLOT_BITS;
                for op in compute_contraction_ops(sc.old_cap, sc.new_cap) {
                    let end = op.immediate_boundary + base + STARTING_NODE_ID[op.level];
                    let us: Vec<_> = into_iter!((op.update_range.0..op.update_range.1))
                        .filter_map(|i| {
                            let nid = base + i + STARTING_NODE_ID[op.level];
                            let (o, n) = (
                                self.commitment(nid).expect("node exists"),
                                default_commitment(nid),
                            );
                            (n != o).then_some((nid, (o, n)))
                        })
                        .collect();
                    let sp = us.partition_point(|n| n.0 < end);
                    uncomputed.extend(&us[sp..]);
                    extra[op.level].extend(&us[..sp]);
                }
            }
            if !need_handle.contains(&bid) && sc.old_lvl > sc.new_lvl {
                extra[sc.old_lvl].push((
                    sc.old_id,
                    (default_commitment(sc.old_id), self.commitment(sc.root_id)?),
                ));
                need_handle.insert(bid);
            }
            if need_handle.contains(&bid) {
                triggers[sc.new_lvl].insert(bid, sc);
                if sc.old_lvl > sc.new_lvl {
                    triggers[sc.old_lvl].insert(bid, sc);
                }
            } else if sc.old_lvl < sc.new_lvl {
                uncomputed.push((
                    sc.root_id,
                    (self.commitment(sc.root_id)?, self.commitment(sc.new_id)?),
                ));
            }
        }
        let mut sub_c = if need_handle.is_empty() {
            vec![]
        } else {
            self.update_leaf_nodes(
                &exp_kvs,
                |k| {
                    ((k.bucket_id() as NodeId) << BUCKET_SLOT_BITS)
                        + (k.slot_id() >> 8)
                        + STARTING_NODE_ID[MAX_SUBTREE_LEVELS - 1]
                },
                false,
            )?
            .0
        };
        for level in (0..MAX_SUBTREE_LEVELS).rev() {
            if !triggers[level].is_empty() {
                let mut next = Vec::with_capacity(sub_c.len());
                for (nid, (o, n)) in sub_c {
                    match triggers[level].get(&((nid >> BUCKET_SLOT_BITS) as BucketId)) {
                        Some(sc) if sc.new_lvl == level => {
                            assert_eq!(sc.new_id, nid);
                            trie_u.push((
                                sc.root_id,
                                (self.commitment(sc.root_id).expect("root exists"), n),
                            ));
                        }
                        Some(sc) => next.push((nid, (default_commitment(sc.old_id), n))),
                        None => next.push((nid, (o, n))),
                    }
                }
                sub_c = next;
            }
            sub_c.extend(&extra[level]);
            trie_u.extend(&sub_c);
            if level == 0 || triggers[..level].iter().all(|t| t.is_empty()) {
                break;
            }
            let d = self.updates_to_deltas(&sub_c);
            sub_c = self
                .update_internal_from_deltas(d, false)
                .expect("subtrie internal")
                .0;
        }
        trie_u.extend(uncomputed);
        if need_l3 && trie_u.len() > non_exp_len {
            let extra_l3 = Self::drop_updates_below_level(&trie_u[non_exp_len..], MAIN_TRIE_LEVELS);
            l3_d.extend(self.updates_to_deltas(&extra_l3));
        }
        Ok((trie_u, l3_d))
    }
    /// Runs `run_chunk` over `target_id`-aligned chunks of `items` in parallel and concatenates results.
    fn eval_chunks<T: Sync>(
        &self,
        items: &[T],
        target_id: impl Fn(&T) -> NodeId + Sync,
        need_fr: bool,
        run_chunk: impl Fn(&[T]) -> Result<LevelOutput, <Store as TrieReader>::Error> + Sync,
    ) -> Result<LevelOutput, <Store as TrieReader>::Error> {
        if items.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let bs = self
            .par_batch_size(items.len())
            .max(items.len().div_ceil(2 * num_threads!()));
        let chunks = aligned_chunks_by(items, bs, &target_id);
        if chunks.len() == 1 {
            return run_chunk(&items[chunks[0].clone()]);
        }
        let parts = iter!(chunks)
            .map(|r| run_chunk(&items[r.clone()]))
            .collect::<Result<Vec<_>, _>>()?;
        let (us, fs): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
        Ok((
            parallel_concat(us, 0),
            if need_fr {
                parallel_concat(fs, 0)
            } else {
                Vec::new()
            },
        ))
    }
    fn update_leaf_nodes<N: Fn(&SaltKey) -> NodeId + Sync + Send>(
        &self,
        su: &[StateUpdateRef],
        to_id: N,
        need_fr: bool,
    ) -> Result<LevelOutput, <Store as TrieReader>::Error> {
        let empty = *EMPTY_SLOT_FR;
        self.eval_chunks(
            su,
            |(k, _)| to_id(k),
            need_fr,
            |slice| {
                let mut vals = Vec::with_capacity(slice.len() * 2);
                for &(_, (o, n)) in slice {
                    vals.extend(n.as_ref().into_iter().chain(o.as_ref()));
                }
                let mut frs = vec![empty; vals.len()];
                kv_hash_values_batch(&vals, &mut frs);
                let mut it = frs.into_iter();
                let mut csr = CsrBatch::with_capacity(slice.len());
                for &(k, (o, n)) in slice {
                    let hn = n.as_ref().map_or(empty, |_| it.next().unwrap());
                    let ho = o.as_ref().map_or(empty, |_| it.next().unwrap());
                    let id = to_id(k);
                    let pos = (k.slot_id() % TRIE_WIDTH as SlotId) as u8;
                    csr.push(id, pos, hn - ho, || self.commitment(id))?;
                }
                Ok(csr.commit(&self.committer, need_fr))
            },
        )
    }
    fn updates_to_deltas(&self, updates: &TrieUpdates) -> Vec<(NodeId, Fr)> {
        if updates.is_empty() {
            return Vec::new();
        }
        let bs = self.par_batch_size(updates.len());
        let eval = |cu: &[(NodeId, (CommitmentBytes, CommitmentBytes))]| {
            let flat: Vec<_> = cu.iter().flat_map(|&(_, (o, n))| [o, n]).collect();
            Element::hash_commitments(&flat)
                .chunks_exact(2)
                .zip(cu)
                .map(|(h, &(id, _))| (id, h[1] - h[0]))
                .collect::<Vec<_>>()
        };
        if updates.len() <= bs {
            eval(updates)
        } else {
            parallel_concat(chunks!(updates, bs).map(eval).collect(), 0)
        }
    }
    fn update_internal_from_deltas(
        &self,
        mut cd: Vec<(NodeId, Fr)>,
        need_fr: bool,
    ) -> Result<LevelOutput, <Store as TrieReader>::Error> {
        if cd.windows(2).any(|w| w[0].0 > w[1].0) {
            if cd.len() <= self.min_par_batch_size {
                cd.sort_unstable_by_key(|&(id, _)| id);
            } else {
                sort_unstable_by_key!(cd, |&(id, _)| id);
            }
        }
        self.eval_chunks(
            &cd,
            |(id, _)| get_parent_node(id),
            need_fr,
            |slice| {
                let mut csr = CsrBatch::with_capacity(slice.len());
                for &(id, s) in slice {
                    let pid = get_parent_node(&id);
                    csr.push(pid, vc_position_in_parent(&id) as u8, s, || {
                        self.commitment(pid)
                    })?;
                }
                Ok(csr.commit(&self.committer, need_fr))
            },
        )
    }
    fn par_batch_size(&self, n: usize) -> usize {
        self.min_par_batch_size.max(n.div_ceil(10 * num_threads!()))
    }

    #[cfg(test)]
    fn aligned_chunks<T>(deltas: &[(NodeId, T)], ts: usize) -> Vec<Range<usize>> {
        aligned_chunks_by(deltas, ts, |&(id, _)| id)
    }
    #[inline(always)]
    fn commitment(&self, id: NodeId) -> Result<CommitmentBytes, <Store as TrieReader>::Error> {
        match self.cache.get(&id) {
            Some(&c) => Ok(c),
            None => self.store.commitment(id),
        }
    }
}
struct CsrBatch {
    ids: Vec<NodeId>,
    old_cs: Vec<CommitmentBytes>,
    offsets: Vec<u32>,
    pos: Vec<u8>,
    sc: Vec<Fr>,
    cur: NodeId,
}
impl CsrBatch {
    fn with_capacity(n: usize) -> Self {
        Self {
            ids: Vec::with_capacity(n),
            old_cs: Vec::with_capacity(n),
            offsets: Vec::with_capacity(n + 1),
            pos: Vec::with_capacity(n),
            sc: Vec::with_capacity(n),
            cur: NodeId::MAX,
        }
    }
    #[inline]
    fn push<E>(
        &mut self,
        id: NodeId,
        p: u8,
        s: Fr,
        old: impl FnOnce() -> Result<CommitmentBytes, E>,
    ) -> Result<(), E> {
        if id != self.cur {
            self.cur = id;
            self.offsets.push(self.pos.len() as u32);
            self.ids.push(id);
            self.old_cs.push(old()?);
        }
        self.pos.push(p);
        self.sc.push(s);
        Ok(())
    }
    fn commit(mut self, committer: &Committer, need_fr: bool) -> LevelOutput {
        self.offsets.push(self.pos.len() as u32);
        let (new_cs, dfrs) =
            committer.commit_add_nodes(&self.old_cs, &self.offsets, &self.pos, &self.sc, need_fr);
        let pairs = self.old_cs.into_iter().zip(new_cs);
        let us = self.ids.iter().copied().zip(pairs).collect();
        let fs = if need_fr {
            self.ids.into_iter().zip(dfrs).collect()
        } else {
            Vec::new()
        };
        (us, fs)
    }
}
fn aligned_chunks_by<T>(items: &[T], ts: usize, key: impl Fn(&T) -> NodeId) -> Vec<Range<usize>> {
    let (mut bounds, mut next) = (Vec::with_capacity(items.len() / ts + 2), ts);
    bounds.push(0);
    while next < items.len() {
        while next < items.len() && key(&items[next]) == key(&items[next - 1]) {
            next += 1;
        }
        if next < items.len() {
            bounds.push(next);
            next += ts;
        }
    }
    bounds.push(items.len());
    bounds.windows(2).map(|w| w[0]..w[1]).collect()
}
fn parallel_concat<T: Copy + Send + Sync>(parts: Vec<Vec<T>>, extra_cap: usize) -> Vec<T> {
    let total: usize = parts.iter().map(Vec::len).sum();
    if total == 0 {
        return Vec::with_capacity(extra_cap);
    }
    if total < 4096 || parts.len() <= 1 {
        let mut out = Vec::with_capacity(total + extra_cap);
        for p in parts {
            out.extend_from_slice(&p);
        }
        return out;
    }
    let mut out = Vec::<T>::with_capacity(total + extra_cap);
    let mut rem = &mut out.spare_capacity_mut()[..total];
    let mut slices = Vec::with_capacity(parts.len());
    for p in &parts {
        let (head, tail) = rem.split_at_mut(p.len());
        slices.push(head);
        rem = tail;
    }
    into_iter!(slices).zip(parts).for_each(|(dst, src)| {
        // SAFETY: `dst` and `src` have identical length and `T: Copy` needs no drop.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr().cast(), src.len());
        }
    });
    // SAFETY: `slices` partitioned `spare_capacity_mut()[..total]` and every slice was written above.
    unsafe { out.set_len(total) };
    out
}
impl StateRoot<'_, EmptySalt> {
    /// Reconstructs the entire trie from scratch using data stored in the database.
    pub fn rebuild<S: StateReader>(reader: &S) -> Result<(ScalarBytes, TrieUpdates), S::Error> {
        Lazy::force(&SHARED_COMMITTER);
        const CHUNK_SIZE: usize = META_BUCKET_SIZE * 64;
        let (def_meta_fr, empty_fr) = (*DEFAULT_META_FR, *EMPTY_SLOT_FR);
        let parts = into_iter!((NUM_META_BUCKETS..NUM_BUCKETS))
            .step_by(CHUNK_SIZE)
            .map(|start| -> Result<LevelOutput, S::Error> {
                let end = NUM_BUCKETS.min(start + CHUNK_SIZE) - 1;
                let meta = reader.entries(SaltKey::bucket_range(
                    (start / META_BUCKET_SIZE) as BucketId,
                    (end / META_BUCKET_SIZE) as BucketId,
                ))?;
                let data =
                    reader.entries(SaltKey::bucket_range(start as BucketId, end as BucketId))?;
                if meta.is_empty() && data.is_empty() {
                    return Ok((Vec::new(), Vec::new()));
                }
                if meta.iter().any(|(_, v)| {
                    BucketMeta::try_from(v).expect("meta valid").capacity > MIN_BUCKET_SIZE as u64
                }) {
                    let mut map: BTreeMap<_, _> = meta
                        .into_iter()
                        .map(|(k, v)| (k, (Some(BucketMeta::default().into()), Some(v))))
                        .collect();
                    map.extend(data.into_iter().map(|(k, v)| (k, (None, Some(v)))));
                    return Ok(StateRoot::new(&EmptySalt)
                        .update_bucket_subtrees_with_deltas(&StateUpdates { data: map }, true)
                        .unwrap());
                }
                let total = meta.len() + data.len();
                let mut refs = Vec::with_capacity(total);
                refs.extend(meta.iter().map(|(_, v)| v));
                refs.extend(data.iter().map(|(_, v)| v));
                let mut frs = vec![empty_fr; total];
                kv_hash_values_batch(&refs, &mut frs);
                let mut csr = CsrBatch::with_capacity(total);
                for (entries, slice, base_fr) in [
                    (&meta[..], &frs[..meta.len()], def_meta_fr),
                    (&data[..], &frs[meta.len()..], empty_fr),
                ] {
                    for ((k, _), &h) in entries.iter().zip(slice) {
                        let id = k.bucket_id() as NodeId + STARTING_NODE_ID[MAIN_TRIE_LEVELS - 1];
                        csr.push(
                            id,
                            (k.slot_id() % TRIE_WIDTH as SlotId) as u8,
                            h - base_fr,
                            || Ok::<_, S::Error>(default_commitment(id)),
                        )?;
                    }
                }
                Ok(csr.commit(shared_committer(), true))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (us, ds): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
        let (mut all, deltas) = (parallel_concat(us, 65_800), parallel_concat(ds, 0));
        let root_hash = StateRoot::new(&EmptySalt)
            .propagate_main_trie(&mut all, deltas, MAIN_TRIE_LEVELS)
            .unwrap();
        Ok((root_hash, all))
    }
}
pub(crate) use crate::trie::kv_hash::kv_hash;
fn compute_contraction_ops(old_cap: u64, new_cap: u64) -> Vec<LevelContractionOp> {
    debug_assert!(old_cap > new_cap);
    let (old_top, new_top, min_b) = (
        subtree_root_level(old_cap),
        subtree_root_level(new_cap),
        MIN_BUCKET_SIZE as u64,
    );
    let (mut start, mut end, mut out) = (
        new_cap,
        old_cap,
        Vec::with_capacity(MAX_SUBTREE_LEVELS - old_top - 1),
    );
    for level in (old_top + 1..MAX_SUBTREE_LEVELS).rev() {
        end = end.div_ceil(min_b);
        let immediate_boundary = if level > new_top {
            start = start.div_ceil(min_b);
            (start.div_ceil(min_b) * min_b).min(end)
        } else {
            start = 0;
            0
        };
        out.push(LevelContractionOp {
            level,
            update_range: (start, end),
            immediate_boundary,
        });
    }
    out
}
#[derive(Debug, Clone, Copy)]
struct SubtrieChangeInfo {
    old_cap: u64,
    old_lvl: usize,
    old_id: NodeId,
    new_cap: u64,
    new_lvl: usize,
    new_id: NodeId,
    root_id: NodeId,
}
impl SubtrieChangeInfo {
    fn new(bid: BucketId, old_cap: u64, new_cap: u64) -> Self {
        let (old_lvl, new_lvl, prefix) = (
            subtree_root_level(old_cap),
            subtree_root_level(new_cap),
            (bid as NodeId) << BUCKET_SLOT_BITS,
        );
        Self {
            old_cap,
            old_lvl,
            old_id: prefix + STARTING_NODE_ID[old_lvl],
            new_cap,
            new_lvl,
            new_id: prefix + STARTING_NODE_ID[new_lvl],
            root_id: bucket_root_node_id(bid),
        }
    }
}

#[cfg(test)]
#[path = "trie_tests/mod.rs"]
mod tests;
