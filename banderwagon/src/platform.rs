//! Platform-specific configuration values shared across crates.

#[cfg(all(target_os = "zkvm", target_arch = "riscv32"))]
pub const DEFAULT_PRECOMP_WINDOW_SIZE: usize = 3;

#[cfg(not(all(target_os = "zkvm", target_arch = "riscv32")))]
pub const DEFAULT_PRECOMP_WINDOW_SIZE: usize = 11;

/// Committer window on AVX-512 IFMA hosts (26 windows, ~1.28 MB per base).
pub const LANE_PRECOMP_WINDOW_SIZE: usize = 10;

/// Returns the committer window size for this host.
pub fn precomp_window_size() -> usize {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if crate::ifma::available() {
        return LANE_PRECOMP_WINDOW_SIZE;
    }
    DEFAULT_PRECOMP_WINDOW_SIZE
}
