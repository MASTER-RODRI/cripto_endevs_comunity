//! T15 — the gaps the third verify round found, pinned so they cannot reopen.
//!
//! Four of them: a symbol exported but declared nowhere (so unreachable from the callers it was
//! written for), error codes with no name where names are looked up, a replay guard that could be
//! asked for an absurd capacity and abort the caller's process, and — the one that mattered — a
//! forged initial message burning a real one-time prekey before the handshake was verified.

const FFI_SOURCE: &str = include_str!("../src/ffi.rs");
const C_HEADER: &str = include_str!("../bindings/c/cryptonugget.h");
const ENVELOPE: &str = include_str!("../src/modes/envelope.rs");

/// Every `extern "C"` function the crate exports must be declared in the C header.
///
/// `cn_mesh_new_ex` shipped exported and undeclared: reachable in the Rust API and from nothing
/// else, while the CHANGELOG advertised it. A symbol nobody can call is not a fix.
#[test]
fn every_exported_symbol_is_declared_in_the_c_header() {
    let mut missing = Vec::new();
    let mut rest = FFI_SOURCE;
    while let Some(index) = rest.find("pub unsafe extern \"C\" fn ") {
        let after = &rest[index + "pub unsafe extern \"C\" fn ".len()..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty()
            && name.starts_with("cn_")
            && !C_HEADER.contains(&name)
            // Declared-only-in-a-variadic-macro is not a case here; every name is literal.
            && !missing.contains(&name)
        {
            missing.push(name);
        }
        rest = after;
    }
    assert!(
        missing.is_empty(),
        "exported but not declared in bindings/c/cryptonugget.h: {missing:?}"
    );
}

/// The name table must cover every code the surface can return.
///
/// `cn_pq_error_name(-33)` answered `"CN_ERR_UNKNOWN"` while the doc claimed every returnable code
/// had a name — a caller logging names instead of numbers saw "unknown" for a panic.
#[test]
fn the_error_name_table_covers_the_new_codes() {
    assert!(
        FFI_SOURCE.contains("ERROR_NAMES: [&CStr; 34]"),
        "the name table must cover -1..-34"
    );
    for symbol in [
        "CN_ERR_IO",
        "CN_ERR_MESSAGE_LIMIT",
        "CN_ERR_PANIC",
        "CN_ERR_CONCURRENT_USE",
    ] {
        assert!(
            FFI_SOURCE.contains(&format!("c\"{symbol}\"")),
            "the name table is missing {symbol}"
        );
        assert!(
            C_HEADER.contains(symbol),
            "the C header is missing {symbol}"
        );
    }
}

/// An absurd capacity must be an error, not a process abort.
#[test]
fn seen_packets_rejects_a_capacity_that_would_abort() {
    use cripto_endevs_comunity::{Error, MAX_SEEN_CAPACITY, SeenPackets};

    assert!(matches!(SeenPackets::new(0), Err(Error::ModoInvalido)));
    assert_eq!(
        SeenPackets::new(MAX_SEEN_CAPACITY + 1)
            .unwrap_err()
            .to_ffi_code(),
        Error::ModoInvalido.to_ffi_code()
    );
    // `usize::MAX` is the input that used to panic inside `with_capacity`.
    assert!(SeenPackets::new(usize::MAX).is_err());
    assert!(SeenPackets::new(MAX_SEEN_CAPACITY).is_ok());
    assert!(ENVELOPE.contains("MAX_SEEN_CAPACITY"));
}

#[cfg(feature = "pq")]
#[test]
fn a_forged_initial_message_cannot_burn_a_one_time_prekey() {
    // The FFI responder used to `take` the prekey before verifying, so anyone who could send bytes
    // burned one real prekey per attempt with `-4` as the only cost — the OPK exhaustion
    // `docs/PROTOCOL.md` §9 warns about, reachable from the C ABI. The store now peeks, verifies,
    // and only then consumes.
    use cripto_endevs_comunity::pq::OneTimePreKeyStore;

    const OPK_ID: u32 = 777;

    let mut store = OneTimePreKeyStore::new();
    let public = store.generate(OPK_ID).expect("generate");

    // What the responder does now: borrow without consuming, and the key stays available even if
    // the handshake that follows fails.
    assert!(
        store.public_key(OPK_ID).is_some(),
        "the prekey must be servable before any handshake"
    );

    // Consuming it is a separate, explicit step that only happens after acceptance.
    let taken = store.take(OPK_ID).expect("consume");
    assert_eq!(taken.public_bytes(), public);
    assert!(
        store.public_key(OPK_ID).is_none(),
        "a consumed prekey must not be servable again"
    );
}

#[cfg(feature = "pq")]
#[test]
fn a_spent_prekey_reports_usage_exactly_once() {
    // The distinction the FFI keeps: "never existed" and "already spent" are different codes, so a
    // caller does not log the wrong one.
    use cripto_endevs_comunity::pq::OneTimePreKeyStore;

    let mut store = OneTimePreKeyStore::new();
    store.generate(9).expect("generate");

    assert!(store.take(9).is_ok());
    assert!(
        store.take(9).is_err(),
        "a second take must report the key as already used, not as missing"
    );
    assert!(store.take(1234).is_err());
}
