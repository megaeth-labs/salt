use salt::proof::PathCommitments;
use serde::de::DeserializeOwned;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    panic::catch_unwind,
};
const HOSTILE_PEAK_LIMIT: usize = 4 << 20;
struct ThreadCounting;
thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}
unsafe impl GlobalAlloc for ThreadCounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = LIVE.try_with(|l| {
            l.set(l.get() + layout.size() as isize);
            let _ = PEAK.try_with(|p| p.set(p.get().max(l.get())));
        });
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = LIVE.try_with(|l| l.set(l.get() - layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: ThreadCounting = ThreadCounting;
fn assert_bounded_err<T: DeserializeOwned>(wire: &[u8], tag: u64) {
    let run = |f: fn(&[u8]) -> Result<(T, usize), _>| {
        LIVE.set(0);
        PEAK.set(0);
        let res = catch_unwind(|| f(wire));
        assert!(
            res.is_ok() && res.unwrap().is_err(),
            "panic or ok for {tag}"
        );
        let peak = PEAK.get() as usize;
        assert!(peak <= HOSTILE_PEAK_LIMIT, "length {tag} held {peak} bytes");
    };
    run(|w| bincode::serde::decode_from_slice(w, bincode::config::legacy()));
    run(|w| bincode::serde::decode_from_slice(w, bincode::config::legacy().with_limit::<1024>()));
}
#[test]
fn hostile_and_fabricated_lengths_return_bounded_errors() {
    for n in [1u64 << 56, u64::MAX] {
        let mut wire = [0u64, n]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>();
        for id in 0u64..2 {
            wire.extend_from_slice(&id.to_le_bytes());
            wire.extend_from_slice(&[0u8; 32]);
        }
        assert_eq!(wire.len(), 96);
        assert_bounded_err::<salt::SaltWitness>(&wire, n);
    }
    for n in [0, 1, 65_535, 65_536, 65_537, 1u64 << 56, u64::MAX] {
        assert_bounded_err::<salt::SaltProof>(&n.to_le_bytes(), n);
    }
}
#[test]
fn valid_map_larger_than_initial_cap_still_decodes() {
    let n = 65_537u64;
    let mut wire = n.to_le_bytes().to_vec();
    for id in 0..n {
        wire.extend_from_slice(&id.to_le_bytes());
        wire.extend_from_slice(&[0u8; 32]);
    }
    let cfg = bincode::config::legacy();
    let (map, consumed): (PathCommitments, usize) =
        bincode::serde::decode_from_slice(&wire, cfg).unwrap();
    assert_eq!((map.len(), consumed), (n as usize, wire.len()));
    assert_eq!(bincode::serde::encode_to_vec(&map, cfg).unwrap(), wire);
}
