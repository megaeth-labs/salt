#![no_std]
//! Feature-gated parallelism macros (`parallel` -> rayon, otherwise sequential).

pub mod prelude {
    #[cfg(not(feature = "parallel"))]
    pub use core::iter::{IntoIterator, Iterator};
    #[cfg(feature = "parallel")]
    pub use rayon::iter::{IndexedParallelIterator, IntoParallelIterator, ParallelIterator};
}

macro_rules! def_par {
    ($(#[$m:meta])* $name:ident { $(($($pat:tt)*) => { $($par:tt)* } | { $($seq:tt)* });+ $(;)? }) => {
        $(#[$m])*
        #[macro_export]
        macro_rules! $name {
            $(($($pat)*) => {{
                #[cfg(feature = "parallel")]
                { $($par)* }
                #[cfg(not(feature = "parallel"))]
                { $($seq)* }
            }};)+
        }
    };
}

/// Chunk size spreading `len` items across [`num_threads!`], clamped to `>= 1`.
#[macro_export]
macro_rules! thread_chunk_size {
    ($len:expr) => {
        ($len).div_ceil($crate::num_threads!()).max(1)
    };
}

def_par!(/// Number of worker threads (`rayon::current_num_threads()` under `parallel`, else 1).
    num_threads { () => { rayon::current_num_threads() } | { 1 } });
def_par!(/// Parallel or sequential `into_iter`.
    into_iter { ($e:expr) => { $e.into_par_iter() } | { $e.into_iter() } });
def_par!(/// Parallel or sequential `iter` (with optional `min_len` under `parallel`).
iter {
    ($e:expr) => { use rayon::iter::IntoParallelRefIterator as _; $e.par_iter() } | { $e.iter() };
    ($e:expr, $m:expr) => { use rayon::iter::IntoParallelRefIterator as _; $e.par_iter().with_min_len($m) } | { $e.iter() }
});
def_par!(/// Parallel or sequential `chunks_mut`.
    chunks_mut { ($e:expr, $s:expr) => { use rayon::prelude::ParallelSliceMut as _; $e.par_chunks_mut($s) } | { $e.chunks_mut($s) } });
def_par!(/// Parallel or sequential `chunks`.
    chunks { ($e:expr, $s:expr) => { use rayon::prelude::ParallelSlice as _; $e.par_chunks($s) } | { $e.chunks($s) } });
def_par!(/// Parallel `reduce` or sequential `fold`.
    reduce { ($e:expr, $d:expr, $op:expr) => { $e.reduce($d, $op) } | { $e.fold($d(), $op) } });
def_par!(/// Parallel or sequential unstable sort.
    sort_unstable { ($e:expr) => { use rayon::prelude::ParallelSliceMut as _; $e.par_sort_unstable() } | { $e.sort_unstable() } });
def_par!(/// Parallel or sequential unstable sort by comparator.
    sort_unstable_by { ($e:expr, $op:expr) => { use rayon::prelude::ParallelSliceMut as _; $e.par_sort_unstable_by($op) } | { $e.sort_unstable_by($op) } });
def_par!(/// Parallel or sequential unstable sort by key.
    sort_unstable_by_key { ($e:expr, $op:expr) => { use rayon::prelude::ParallelSliceMut as _; $e.par_sort_unstable_by_key($op) } | { $e.sort_unstable_by_key($op) } });
def_par!(/// Parallel `rayon::join` or sequential tuple evaluation.
    join { ($l:expr, $r:expr) => { rayon::join($l, $r) } | { let (mut l, mut r) = ($l, $r); (l(), r()) } });
