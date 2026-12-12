//! T7 and T8 — the two gaps the assessment left open, closed additively.
//!
//! **T7:** `StatelessEnvelope` cannot defend against a replay by design — it holds no state, so
//! resending a packet yields the same plaintext and the AEAD accepts it again. That is the price of
//! the property that makes it useful, and the crate only warned about it ("store IDs or hashes
//! yourself"). `SeenPackets` is that piece, bounded and opt-in.
//!
//! **T8:** `accept_initial` takes the one-time prekey by *reference*, so it cannot burn one — but a
//! caller had no way to learn *which* id the message consumed without re-parsing the initial
//! message, which pushed integrators into deleting the prekey before verifying the handshake. A
//! forged message then burned a real prekey per attempt: the OPK exhaustion `docs/PROTOCOL.md` §9
//! warns about. `AcceptedInitial::one_time_prekey_id` is the affordance that was missing.

use cripto_endevs_comunity::{Error, MasterSeed, SeenPackets, StatelessEnvelope};

const AAD: &[u8] = b"pr17";

fn envelope() -> StatelessEnvelope {
    StatelessEnvelope::new(&MasterSeed::generate())
}

// --- T7: replay of a sealed envelope ----------------------------------------

#[test]
fn a_replayed_envelope_is_accepted_without_a_guard() {
    // The documented status quo, pinned so nobody mistakes the guard for built-in behaviour: the
    // envelope mode has no memory, so the same packet opens twice.
    let envelope = envelope();
    let packet = envelope.seal(b"payload", AAD).expect("seal");

    assert_eq!(envelope.open(&packet, AAD).expect("first open"), b"payload");
    assert_eq!(
        envelope.open(&packet, AAD).expect("second open"),
        b"payload",
        "StatelessEnvelope is stateless by design; this is the gap SeenPackets exists to close"
    );
}

#[test]
fn a_replayed_envelope_is_refused_by_the_guard() {
    let envelope = envelope();
    let mut guard = SeenPackets::new(64).expect("guard");

    let packet = envelope.seal(b"payload", AAD).expect("seal");

    assert_eq!(
        guard
            .open_once(&envelope, &packet, AAD)
            .expect("first open"),
        b"payload"
    );
    assert!(
        matches!(
            guard.open_once(&envelope, &packet, AAD),
            Err(Error::Repetido)
        ),
        "the second delivery of the same packet must be refused"
    );
}

#[test]
fn distinct_envelopes_all_open_once() {
    let envelope = envelope();
    let mut guard = SeenPackets::new(64).expect("guard");

    for index in 0..8u8 {
        let packet = envelope.seal(&[index], AAD).expect("seal");
        assert_eq!(
            guard.open_once(&envelope, &packet, AAD).expect("open"),
            vec![index]
        );
    }
}

#[test]
fn a_forged_packet_does_not_poison_the_guard() {
    // The nonce is only recorded after authentication. If it were recorded first, an attacker who
    // observed the real nonce could send garbage under it once and permanently block the legitimate
    // message — the same mistake the replay-mode counter avoids.
    let envelope = envelope();
    let mut guard = SeenPackets::new(64).expect("guard");

    let packet = envelope.seal(b"payload", AAD).expect("seal");

    let mut forged = packet.clone();
    forged.ciphertext[0] ^= 0xFF;
    assert!(guard.open_once(&envelope, &forged, AAD).is_err());

    assert_eq!(
        guard
            .open_once(&envelope, &packet, AAD)
            .expect("the genuine packet must still open"),
        b"payload"
    );
}

#[test]
fn a_zero_capacity_guard_is_refused() {
    // A zero-capacity guard accepts everything and only pretends to protect.
    assert!(matches!(SeenPackets::new(0), Err(Error::ModoInvalido)));
}

#[test]
fn the_bound_is_a_window_and_that_is_documented_by_behaviour() {
    // Honest limit: with capacity 2, an entry evicted by two newer ones can be replayed again. This
    // is a window, not a guarantee, and the test states it rather than hiding it.
    let envelope = envelope();
    let mut guard = SeenPackets::new(2).expect("guard");

    let first = envelope.seal(b"one", AAD).expect("seal");
    let second = envelope.seal(b"two", AAD).expect("seal");
    let third = envelope.seal(b"three", AAD).expect("seal");

    guard.open_once(&envelope, &first, AAD).expect("one");
    guard.open_once(&envelope, &second, AAD).expect("two");
    guard.open_once(&envelope, &third, AAD).expect("three");

    // `first` was evicted by the third entry.
    assert!(
        guard.open_once(&envelope, &first, AAD).is_ok(),
        "an evicted nonce is out of the window by design"
    );
}

// --- T8: which one-time prekey did the handshake consume ---------------------

#[cfg(feature = "pq")]
#[test]
fn the_accepted_handshake_reports_the_one_time_prekey_it_used() {
    use cripto_endevs_comunity::pq::{
        IDENTITY_SEED_BYTES, Identity, PreKeyBundle, SignedPreKey, X25519SecretKey, accept_initial,
        initial_message,
    };

    const SPK_ID: u32 = 11;
    const OPK_ID: u32 = 4242;

    let alice = Identity::from_seed(&[0xA1; IDENTITY_SEED_BYTES]);
    let bob = Identity::from_seed(&[0xB2; IDENTITY_SEED_BYTES]);

    let bob_spk = X25519SecretKey::generate().expect("spk");
    let signed_prekey = SignedPreKey::sign(&bob, SPK_ID, bob_spk.public_bytes());
    let bob_opk = X25519SecretKey::generate().expect("opk");

    let bundle = PreKeyBundle::new(&bob, &signed_prekey, Some((bob_opk.public_bytes(), OPK_ID)))
        .expect("bundle");

    let alice_ephemeral = X25519SecretKey::generate().expect("ephemeral");
    let (message, _alice_secrets) =
        initial_message(&alice, &bundle, &alice_ephemeral).expect("initial message");

    let accepted = accept_initial(
        &bob,
        SPK_ID,
        &bob_spk,
        Some((OPK_ID, &bob_opk)),
        &message.to_bytes(),
    )
    .expect("accept");

    assert_eq!(
        accepted.one_time_prekey_id(),
        Some(OPK_ID),
        "the caller must be able to delete exactly the prekey this handshake consumed"
    );
}

#[cfg(feature = "pq")]
#[test]
fn a_handshake_without_a_one_time_prekey_reports_none() {
    use cripto_endevs_comunity::pq::{
        IDENTITY_SEED_BYTES, Identity, PreKeyBundle, SignedPreKey, X25519SecretKey, accept_initial,
        initial_message,
    };

    const SPK_ID: u32 = 12;

    let alice = Identity::from_seed(&[0xA3; IDENTITY_SEED_BYTES]);
    let bob = Identity::from_seed(&[0xB4; IDENTITY_SEED_BYTES]);

    let bob_spk = X25519SecretKey::generate().expect("spk");
    let signed_prekey = SignedPreKey::sign(&bob, SPK_ID, bob_spk.public_bytes());
    let bundle = PreKeyBundle::new(&bob, &signed_prekey, None).expect("bundle");

    let alice_ephemeral = X25519SecretKey::generate().expect("ephemeral");
    let (message, _) = initial_message(&alice, &bundle, &alice_ephemeral).expect("initial message");

    let accepted =
        accept_initial(&bob, SPK_ID, &bob_spk, None, &message.to_bytes()).expect("accept");

    assert_eq!(
        accepted.one_time_prekey_id(),
        None,
        "no one-time prekey was consumed, so there is nothing to delete"
    );
}
