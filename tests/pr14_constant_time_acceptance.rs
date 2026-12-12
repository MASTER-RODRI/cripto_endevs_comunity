//! T2 (specs S2, S4) — what these tests pin, and what they do not.
//!
//! Be precise about the claim, because the first version of this file was wrong about it and an
//! independent verifier proved it wrong: **these tests pass identically with `!=` and with
//! `ct_eq`.** They were run against the pre-change commit, where the code still compared with `!=`,
//! and they passed 4/4. That is not a defect in the assertions — it is what they can assert.
//!
//! Constant-timeness is not observable from safe Rust: no clock, no cache counter and no branch
//! trace is available to a unit test. Every single-byte mutation below is rejected either way, so
//! this file pins **behaviour**: that acceptance does not depend on *which* byte differs, that the
//! unmutated control still opens (so the harness is not just rejecting everything), and that an
//! all-zero ratchet public key is refused. Those are worth having and they would catch a wrong
//! rejection path.
//!
//! The invariant that actually distinguishes the two implementations is pinned where it lives, in
//! the source, by `tests/pr15_source_invariants.rs` — which does fail when a site is reverted to
//! `!=`. Do not read this file as evidence that the comparison is constant-time.

use cripto_endevs_comunity::{ChronoMeshNode, Error, MasterSeed};

const CONTEXT: &[u8] = b"pr14:constant-time";
const MAX_DRIFT_MS: u64 = 60_000;
const NOW_MS: u64 = 1_700_000_000_000;

/// A fresh sender/receiver pair: same seed and context, distinct `node_id` (the receiver rejects a
/// packet whose `node_id` equals its own as a reflection, so the two must differ).
fn fresh_pair() -> (ChronoMeshNode, ChronoMeshNode) {
    let seed = MasterSeed::generate();
    let sender = ChronoMeshNode::new(&seed, CONTEXT, 1, 1, MAX_DRIFT_MS);
    let receiver = ChronoMeshNode::new(&seed, CONTEXT, 2, 1, MAX_DRIFT_MS);
    (sender, receiver)
}

#[test]
fn control_an_untampered_packet_still_opens() {
    let (sender, receiver) = fresh_pair();

    let packet = sender.seal_realtime(b"hello", b"", NOW_MS).expect("seal");
    let opened = receiver.open_realtime(&packet, b"", NOW_MS).expect("open");

    assert_eq!(opened, b"hello");
}

#[test]
fn a_tampered_nonce_is_rejected_at_every_byte_position() {
    // The derived nonce is 12 bytes. Flipping any one of them must produce exactly the same
    // rejection: a comparison that short-circuits would still reject, but its cost would vary with
    // the position, which is the oracle this test's invariant rules out.
    for position in 0..12usize {
        let (sender, receiver) = fresh_pair();
        let mut packet = sender.seal_realtime(b"payload", b"", NOW_MS).expect("seal");

        packet.nonce[position] ^= 0x01;

        let outcome = receiver.open_realtime(&packet, b"", NOW_MS);
        assert!(
            matches!(outcome, Err(Error::Autenticacion)),
            "nonce byte {position} must be rejected with `Autenticacion`, got {outcome:?}"
        );
    }
}

#[test]
fn a_wholly_replaced_nonce_is_rejected() {
    // The extreme of the same rule: a nonce with no relation to the derived one. This is the case
    // `open_persisted_record` reaches from a record read back from disk.
    let (sender, receiver) = fresh_pair();
    let mut packet = sender.seal_realtime(b"payload", b"", NOW_MS).expect("seal");

    packet.nonce = [0xAB; 12];

    assert!(matches!(
        receiver.open_realtime(&packet, b"", NOW_MS),
        Err(Error::Autenticacion)
    ));
}

#[cfg(feature = "pq")]
#[test]
fn an_all_zero_ratchet_public_key_is_not_accepted() {
    // The X25519 all-zero output of a low-order point contributes nothing to the root key. The
    // handshake twin of this check is pinned to its exact variant in `tests/pr9_pq_handshake.rs`;
    // here the same check runs inside the ratchet, reached through the wire header's `dh_pub`.
    use cripto_endevs_comunity::pq::{
        HEADER_BYTES, IDENTITY_SEED_BYTES, Identity, PreKeyBundle, SessionState, SignedPreKey,
        X25519SecretKey, accept_initial, initial_message, open, seal,
    };

    let alice_identity = Identity::from_seed(&[0x11; IDENTITY_SEED_BYTES]);
    let bob_identity = Identity::from_seed(&[0x22; IDENTITY_SEED_BYTES]);
    const SPK_ID: u32 = 7;
    let bob_signed_prekey = X25519SecretKey::generate().expect("spk");
    let signed_prekey = SignedPreKey::sign(&bob_identity, SPK_ID, bob_signed_prekey.public_bytes());
    let bundle = PreKeyBundle::new(&bob_identity, &signed_prekey, None).expect("bundle");

    let alice_ephemeral = X25519SecretKey::generate().expect("ephemeral");
    let (message, alice_secrets) =
        initial_message(&alice_identity, &bundle, &alice_ephemeral).expect("initial message");
    let accepted = accept_initial(
        &bob_identity,
        SPK_ID,
        &bob_signed_prekey,
        None,
        &message.to_bytes(),
    )
    .expect("accept");
    let bob_secrets = accepted.into_session();

    let mut alice = SessionState::for_initiator(&alice_secrets).expect("alice state");
    let mut bob = SessionState::for_responder(&bob_secrets, &bob_signed_prekey).expect("bob state");

    let mut packet = seal(&mut alice, b"hello", b"").expect("seal");
    assert!(packet.len() > HEADER_BYTES);

    // `dh_pub` is the 32-byte field at offset 2 of the v4 header (§4). Zeroing it makes the DH
    // output all-zero, which the ratchet must refuse rather than fold into the root key.
    packet[2..2 + 32].fill(0);

    let outcome = open(&mut bob, &packet, b"");
    assert!(
        outcome.is_err(),
        "an all-zero ratchet public key must not open, got {outcome:?}"
    );
}
