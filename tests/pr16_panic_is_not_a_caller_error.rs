//! T9 — a panic caught at the FFI boundary is not the caller's mistake.
//!
//! Every FFI entry point wraps its body in `catch_unwind`, and every one of them used to report a
//! caught panic as `Error::FfiParametroInvalido` (`-16`), the same code it uses for a null pointer
//! or an undersized buffer. A C, C#, Java or TypeScript caller therefore could not tell "I called
//! this wrong" from "the library has a bug", and the natural reaction to `-16` — fix the arguments
//! and retry — is exactly the wrong reaction to a panic.
//!
//! `Error::Panico` (`-33`) separates the two. These tests pin the separation at both ends: the value
//! itself, and the source invariant that no panic arm drifts back.

use cripto_endevs_comunity::Error;

const FFI_SOURCE: &str = include_str!("../src/ffi.rs");
const C_HEADER: &str = include_str!("../bindings/c/cryptonugget.h");
const TYPESCRIPT: &str = include_str!("../bindings/typescript/cryptonugget.ts");
const JAVA: &str = include_str!("../bindings/java/CryptoNuggetBridge.java");
const CSHARP: &str = include_str!("../bindings/csharp/CryptoNuggetInterop.cs");

#[test]
fn a_panic_has_its_own_code_and_does_not_alias_a_caller_error() {
    assert_eq!(Error::Panico.to_ffi_code(), -33);
    assert_eq!(Error::FfiParametroInvalido.to_ffi_code(), -16);
    assert_ne!(
        Error::Panico.to_ffi_code(),
        Error::FfiParametroInvalido.to_ffi_code(),
        "a caught panic must not be reported as a bad argument"
    );
}

#[test]
fn the_new_codes_do_not_collide_with_the_pq_range() {
    // `-17..-30` belong to the pq module. `-31` I/O, `-32` message ceiling, `-33` panic. If any of
    // these lands inside the pq range, a C caller has one integer with two meanings.
    for code in [
        Error::Io(String::new()).to_ffi_code(),
        Error::LimiteMensajesPorClave.to_ffi_code(),
        Error::Panico.to_ffi_code(),
    ] {
        assert!(
            !(-30..=-17).contains(&code),
            "code {code} collides with the pq range -17..-30"
        );
    }
}

#[test]
fn every_panic_arm_reports_a_panic_code() {
    // The invariant in the source: a `catch_unwind` fallback must never return the bad-argument
    // code. Textual because the alternative is provoking a real panic through the ABI, which is not
    // reachable from a test without planting a bug first.
    assert!(
        !FFI_SOURCE.contains("unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())"),
        "a caught panic is back to being reported as a bad argument"
    );
    let panic_arms = FFI_SOURCE
        .matches("unwrap_or_else(|_| Error::Panico.to_ffi_code())")
        .count();
    assert!(
        panic_arms >= 25,
        "expected the panic arms to still be there, found {panic_arms}"
    );
}

#[test]
fn all_five_surfaces_know_the_same_codes() {
    for (name, source) in [
        ("the C header", C_HEADER),
        ("TypeScript", TYPESCRIPT),
        ("Java", JAVA),
        ("C#", CSHARP),
    ] {
        assert!(
            source.contains("-33"),
            "{name} must know the panic code -33"
        );
    }
    // And none of them may still map I/O onto the pq range.
    for (name, source) in [
        ("the C header", C_HEADER),
        ("TypeScript", TYPESCRIPT),
        ("Java", JAVA),
        ("C#", CSHARP),
    ] {
        assert!(
            !source.contains("IO = -17") && !source.contains("Io = -17"),
            "{name} still maps I/O onto -17, which is a pq code"
        );
    }
}

#[cfg(feature = "pq")]
#[test]
fn the_reporting_constructor_tells_the_caller_what_went_wrong() {
    use cripto_endevs_comunity::ffi::{cn_mesh_free, cn_mesh_new_ex};

    let mut handle: *mut cripto_endevs_comunity::ffi::CnMeshHandle = std::ptr::null_mut();

    // A null seed is the caller's mistake, not a panic.
    let code = unsafe {
        cn_mesh_new_ex(
            std::ptr::null(),
            32,
            std::ptr::null(),
            0,
            1,
            1,
            1_000,
            &mut handle,
        )
    };
    assert_eq!(code, -16, "a null seed must report the bad-argument code");
    assert!(handle.is_null());

    // A null out-pointer is also the caller's mistake.
    //
    // The seed below is deliberately NOT constant: `MasterSeed::from_bytes` rejects all-zero and
    // all-identical seeds as trivially predictable, so `[0x5A; 32]` would fail for the right reason
    // and hide a regression in the constructor.
    let mut seed = [0x5Au8; 32];
    seed[31] = 0x01;
    let code = unsafe {
        cn_mesh_new_ex(
            seed.as_ptr(),
            32,
            std::ptr::null(),
            0,
            1,
            1,
            1_000,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(
        code, -16,
        "a null out-handle must report the bad-argument code"
    );

    // A valid call reports success and hands back a handle.
    let code = unsafe {
        cn_mesh_new_ex(
            seed.as_ptr(),
            32,
            std::ptr::null(),
            0,
            1,
            1,
            1_000,
            &mut handle,
        )
    };
    assert_eq!(code, 0, "a valid construction must succeed");
    assert!(!handle.is_null());
    unsafe { cn_mesh_free(handle) };
}
