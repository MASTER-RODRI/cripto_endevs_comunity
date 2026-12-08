//! libFuzzer target: `dual_slot`.
//!
//! The body lives in `pq_fuzz_support::dual_slot` so the deterministic fallback harness runs exactly
//! the same code; see `fuzz/README.md`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pq_fuzz_support::dual_slot(data);
});
