//! S2 — the short-circuiting comparison forms must not come back.
//!
//! An independent verifier proved the point that this file exists for: `pr14`'s assertions pass
//! identically with `!=` and with `ct_eq`, because both reject the same inputs — the difference is
//! *cost*, not outcome, and no black-box test can observe cost from inside a unit test. So the
//! invariant is pinned where it actually lives: in the source.
//!
//! These are deliberately textual checks. That is the honest instrument for this property: a revert
//! to `!=` is exactly what they exist to catch, and they catch it on the commit that does it, which
//! a behavioural test cannot. `include_str!` keeps them honest — they read the real files, not a
//! copy.

const CHRONO: &str = include_str!("../src/modes/chrono.rs");
const RATCHET: &str = include_str!("../src/pq/ratchet.rs");
const HANDSHAKE: &str = include_str!("../src/pq/handshake.rs");
const SEED: &str = include_str!("../src/seed.rs");

#[test]
fn both_chrono_open_paths_compare_the_derived_nonce_in_constant_time() {
    // `open_realtime` and `open_persisted_record` both compare a nonce derived from the secret
    // `packet_prk` against the bytes the peer sent, and both decide whether to touch the AEAD at all.
    assert!(
        !CHRONO.contains("expected_nonce !="),
        "a short-circuiting `expected_nonce !=` is back in src/modes/chrono.rs"
    );
    assert_eq!(
        CHRONO
            .matches("expected_nonce.ct_eq(&packet.nonce)")
            .count(),
        2,
        "both open paths must compare the derived nonce with ct_eq"
    );
}

#[test]
fn both_x25519_low_order_checks_compare_in_constant_time() {
    for (name, source) in [("ratchet", RATCHET), ("handshake", HANDSHAKE)] {
        assert!(
            !source.contains("shared == [0u8; X25519_KEY_BYTES]"),
            "{name}: the short-circuiting all-zero test is back"
        );
        assert!(
            source.contains("shared.ct_eq(&[0u8; X25519_KEY_BYTES])"),
            "{name}: the low-order check must use ct_eq"
        );
    }
}

#[test]
fn accept_initial_seed_validation_compares_in_constant_time() {
    // `MasterSeed::from_bytes` gates acceptance of secret material. The `all(|&b| b == first)` form
    // short-circuits on the first differing byte and leaks how many leading bytes are equal.
    //
    // The needles below quote code only, never the banned shape with its `iter()` chain: this test
    // reads the whole file through `include_str!`, comments included, and a comment that quotes the
    // old form must not be able to fail (or pass) the check.
    assert!(
        !SEED.contains("iter().all(|&b| b == first)"),
        "the short-circuiting all-equal seed check is back in src/seed.rs"
    );
    assert!(
        SEED.contains("byte.ct_eq(&first).unwrap_u8()"),
        "the all-equal seed check must accumulate a constant-time comparison"
    );
}

#[test]
fn transfer_token_equality_compares_in_constant_time() {
    assert!(
        SEED.contains("self.0.as_bytes().ct_eq(other.0.as_bytes())"),
        "TransferToken::eq must compare in constant time"
    );
}
