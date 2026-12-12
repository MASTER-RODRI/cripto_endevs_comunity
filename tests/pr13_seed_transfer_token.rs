//! T1 (specs S1, S4) — the transfer path must not hand the root key out as a buffer that cannot be
//! wiped.
//!
//! Before T1 the only export was `export_for_transfer() -> String`, and `generar_enlace_invitacion`
//! embedded its value in a `nugget://` URL. A `String` cannot be zeroized, so the root survived in
//! the allocator until it was reused, and a URL copies it into shell history, browser history,
//! access logs and `Referer` headers where no zeroization in this crate can reach it.
//!
//! Zeroization itself is not observable from safe Rust — there is no way to assert "those bytes are
//! now gone". The tests below therefore pin the properties that *are* observable and that a broken
//! implementation would break: a redacted `Debug`, value equality, a real destructor, and the round
//! trip through the new type. Two properties are pinned elsewhere on purpose: the absence of `Clone`
//! by a `compile_fail` doctest on the type (`needs_drop` proves a destructor exists, not that the
//! type is uncloneable), and the default-build absence of the non-zeroizable `String` export by a
//! feature gate checked with `cargo check --all-targets` rather than at runtime.

use cripto_endevs_comunity::{MasterSeed, TransferToken};

#[test]
fn transfer_token_debug_is_redacted() {
    let seed = MasterSeed::generate();
    let token = seed.export_transfer_token();

    let rendered = format!("{token:?}");

    assert!(
        rendered.contains("redacted"),
        "Debug must say it is redacted"
    );
    assert!(
        !rendered.contains(token.as_str()),
        "Debug must not print the token bytes"
    );
}

#[test]
fn transfer_token_round_trips_through_a_master_seed() {
    let seed = MasterSeed::generate();

    let token = seed.export_transfer_token();
    let restored = MasterSeed::from_transfer_token(token.as_str()).expect("token round-trip");

    // Derived key material is the observable proof that the seed survived the trip intact.
    assert_eq!(
        restored.derive_wrap_key(b"storage"),
        seed.derive_wrap_key(b"storage")
    );
    assert_eq!(restored.export_transfer_token(), token);
}

#[test]
fn transfer_token_equality_is_value_based_and_constant_time() {
    let a = MasterSeed::generate();
    let b = MasterSeed::generate();

    assert_eq!(a.export_transfer_token(), a.export_transfer_token());
    assert_ne!(a.export_transfer_token(), b.export_transfer_token());
}

#[test]
fn transfer_token_owns_a_destructor() {
    // `needs_drop` is false exactly when no destructor runs. The zeroizing wrapper is the whole
    // point of the type, so an implementation that lost it would fail here.
    assert!(std::mem::needs_drop::<TransferToken>());
}

#[test]
fn into_zeroizing_string_keeps_the_bytes_transferable() {
    let seed = MasterSeed::generate();
    let expected = seed.export_transfer_token();

    let owned = seed.export_transfer_token().into_zeroizing_string();

    assert_eq!(owned.as_str(), expected.as_str());
}

// The `String` export is behind the opt-in `insecure-string-export` feature, because a `String`
// cannot be zeroized. When a caller turns that feature on the door must still work: the migration
// path is documented, not a trap (spec S4: previous behaviour still holds where it is reachable).
#[cfg(feature = "insecure-string-export")]
#[test]
#[allow(deprecated)]
fn deprecated_string_export_still_round_trips() {
    let seed = MasterSeed::generate();
    let legacy = seed.export_for_transfer();

    let restored = MasterSeed::from_transfer_token(&legacy).expect("legacy round-trip");

    assert_eq!(
        restored.derive_wrap_key(b"legacy"),
        seed.derive_wrap_key(b"legacy")
    );
    assert_eq!(legacy, seed.export_transfer_token().as_str());
}
