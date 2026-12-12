//! T14 — the ABI's `&`/`&mut` contract is now enforced at runtime.
//!
//! The contract already split the handle entry points into four *shared* ones
//! (`cn_mesh_seal_realtime`, `cn_mesh_open_realtime`, `cn_mesh_open_persisted`,
//! `cn_mesh_get_integrity_sha256`) and three *exclusive* ones (`cn_mesh_seal_wal_frame`,
//! `cn_mesh_export_dualslot_state`, `cn_mesh_import_dualslot_state`) plus `cn_mesh_free`, and it
//! says several shared calls may run at once. Nothing enforced it: mixing the two classes was a
//! silent data race, and freeing with a call in flight was a use-after-free.
//!
//! `CnMeshHandle::enter` now takes a reader/writer lock before the reference is formed. The critical
//! property to protect is the one that must NOT change: **the four shared entry points still run
//! concurrently**. A guard that quietly serialised them would "fix" a safety bug by removing a
//! documented feature, and the first test below exists to catch exactly that.

use cripto_endevs_comunity::ffi::{
    CnMeshHandle, cn_mesh_free, cn_mesh_new_ex, cn_mesh_seal_realtime, cn_mesh_seal_wal_frame,
};

const DRIFT_MS: u64 = 60_000;

/// Builds a live handle. The seed is deliberately not constant: `MasterSeed::from_bytes` rejects
/// all-identical seeds, and a test that used one would fail for the wrong reason.
fn live_handle() -> *mut CnMeshHandle {
    let mut seed = [0x5Au8; 32];
    seed[31] = 0x01;
    let mut handle: *mut CnMeshHandle = std::ptr::null_mut();
    let code = unsafe {
        cn_mesh_new_ex(
            seed.as_ptr(),
            32,
            std::ptr::null(),
            0,
            7,
            1,
            DRIFT_MS,
            &mut handle,
        )
    };
    assert_eq!(code, 0, "handle construction must succeed");
    assert!(!handle.is_null());
    handle
}

fn seal_shared(handle: *mut CnMeshHandle, now_ms: u64) -> i32 {
    let mut out = vec![0u8; 58 + 8];
    let mut out_len = 0usize;
    unsafe {
        cn_mesh_seal_realtime(
            handle as *const CnMeshHandle,
            b"payload1".as_ptr(),
            8,
            std::ptr::null(),
            0,
            now_ms,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    }
}

fn seal_exclusive(handle: *mut CnMeshHandle, now_ms: u64) -> i32 {
    let mut out = vec![0u8; 2048];
    let mut out_len = 0usize;
    unsafe {
        cn_mesh_seal_wal_frame(
            handle,
            b"payload1".as_ptr(),
            8,
            std::ptr::null(),
            0,
            now_ms,
            out.as_mut_ptr(),
            out.len(),
            &mut out_len,
        )
    }
}

#[test]
fn sequential_shared_calls_still_work() {
    let handle = live_handle();

    for index in 0..5u64 {
        let code = seal_shared(handle, 1_000 + index);
        assert!(code > 0, "sequential shared seal must succeed, got {code}");
    }

    unsafe { cn_mesh_free(handle) };
}

#[test]
fn shared_calls_run_concurrently_as_the_contract_allows() {
    // The load-bearing regression test. If the access guard were a plain mutex, or if the reader
    // count were mishandled, one of these threads would see `-34` and the check below would fire.
    let handle = live_handle();
    let raw = handle as usize;

    let workers: Vec<_> = (0..4)
        .map(|worker| {
            std::thread::spawn(move || {
                let handle = raw as *mut CnMeshHandle;
                let mut sealed = 0u32;
                for index in 0..25u64 {
                    let code = seal_shared(handle, 5_000 + worker * 100 + index);
                    assert!(
                        code > 0,
                        "a shared call must be allowed to run alongside other shared calls, got {code}"
                    );
                    sealed += 1;
                }
                sealed
            })
        })
        .collect();

    let mut total = 0;
    for worker in workers {
        total += worker.join().expect("worker must not panic");
    }
    assert_eq!(total, 100);

    unsafe { cn_mesh_free(handle) };
}

#[test]
fn overlapping_exclusive_calls_are_reported_not_corrupted() {
    // Exclusive calls are supposed to be one at a time. Four threads racing them must never corrupt
    // the node: each call either wins (`0`) or is refused (`-34`), and nothing else.
    let handle = live_handle();
    let raw = handle as usize;

    let workers: Vec<_> = (0..4)
        .map(|worker| {
            std::thread::spawn(move || {
                let handle = raw as *mut CnMeshHandle;
                let mut codes = Vec::with_capacity(25);
                for index in 0..25u64 {
                    codes.push(seal_exclusive(handle, 9_000 + worker * 100 + index));
                }
                codes
            })
        })
        .collect();

    for worker in workers {
        for code in worker.join().expect("worker must not panic") {
            // These entry points return the number of bytes written on success (`> 0`), not `0`:
            // `cn_mesh_seal_wal_frame` reports the frame length. So success is positive and the only
            // acceptable failure here is the concurrency code.
            assert!(
                code > 0 || code == -34,
                "an overlapping exclusive call must be refused with -34, not fail as {code}"
            );
        }
    }

    // The writer flag must have been released by every guard, including on the refused paths and
    // during unwinding. If it leaked, this call would be refused forever.
    let code = seal_shared(handle, 20_000);
    assert!(
        code > 0,
        "the handle must be usable after contention, got {code}"
    );

    unsafe { cn_mesh_free(handle) };
}

#[test]
fn every_surface_knows_the_concurrent_use_code() {
    let sources = [
        ("the C header", include_str!("../bindings/c/cryptonugget.h")),
        (
            "TypeScript",
            include_str!("../bindings/typescript/cryptonugget.ts"),
        ),
        (
            "Java",
            include_str!("../bindings/java/CryptoNuggetBridge.java"),
        ),
        (
            "C#",
            include_str!("../bindings/csharp/CryptoNuggetInterop.cs"),
        ),
    ];
    for (name, source) in sources {
        assert!(
            source.contains("-34"),
            "{name} must know the concurrent-use code -34"
        );
    }
    assert_eq!(
        cripto_endevs_comunity::Error::UsoConcurrente.to_ffi_code(),
        -34
    );
}
