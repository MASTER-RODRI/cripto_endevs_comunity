//! T5 — PQXDH initial handshake (`docs/PROTOCOL.md` §5, specs S3 and S7).
//!
//! The module under test is gated behind the default-on `pq` cargo feature, so this file is
//! gated too: `cargo test --no-default-features` must still build.
//!
//! Byte offsets below are the §5.2 layout documented on
//! `InitialMessage::to_bytes`: `version ‖ flags ‖ a_ik_dh ‖ a_ek ‖ a_ik_kem ‖ spk_id ‖
//! [opk_id] ‖ kem_ct ‖ ciphertext`, all integers big-endian. This file pins them from the
//! outside, because a peer implementation has to agree on them.
#![cfg(feature = "pq")]

use cripto_endevs_comunity::pq::{
    AcceptedInitial, HandshakeError, IDENTITY_SEED_BYTES, INITIAL_MESSAGE_BYTES,
    INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY, INITIAL_MESSAGE_VERSION, INITIAL_MESSAGE_WITH_OPK_BYTES,
    Identity, InitialMessage, ML_KEM_768_CIPHERTEXT_BYTES, ML_KEM_768_ENCAPSULATION_KEY_BYTES,
    PreKeyBundle, SignedPreKey, X25519_KEY_BYTES, X25519SecretKey, accept_initial, initial_message,
};

/// `flags` byte of the initial message.
const FLAGS_OFFSET: usize = 1;
/// `a_ik_dh` starts right after `version ‖ flags`.
const A_IK_DH_OFFSET: usize = 2;
/// `a_ek` follows `a_ik_dh`.
const A_EK_OFFSET: usize = A_IK_DH_OFFSET + X25519_KEY_BYTES;
/// `a_ik_kem` follows `a_ek`.
const A_IK_KEM_OFFSET: usize = A_EK_OFFSET + X25519_KEY_BYTES;
/// `spk_id` follows `a_ik_kem`.
const SPK_ID_OFFSET: usize = A_IK_KEM_OFFSET + ML_KEM_768_ENCAPSULATION_KEY_BYTES;
/// `opk_id` follows `spk_id`, only when the one-time-prekey flag is set.
const OPK_ID_OFFSET: usize = SPK_ID_OFFSET + 4;
/// `kem_ct` follows `opk_id`, or `spk_id` when there is none.
const KEM_CT_OFFSET_WITHOUT_OPK: usize = SPK_ID_OFFSET + 4;
/// Signature of the AEAD-protected plaintext, which is the tail of the message.
const CIPHERTEXT_BYTES: usize = 96 + 16;

const SPK_ID: u32 = 9;
const OPK_ID: u32 = 77;

/// A responder with a signed prekey and, optionally, one one-time prekey.
struct Responder {
    identity: Identity,
    spk_id: u32,
    spk_secret: X25519SecretKey,
    opk: Option<(u32, X25519SecretKey)>,
}

impl Responder {
    /// `seed` selects a distinct long-term identity.
    fn new(seed: u8, with_opk: bool) -> Self {
        Self {
            identity: Identity::from_seed(&[seed; IDENTITY_SEED_BYTES]),
            spk_id: SPK_ID,
            // Fixed secret material keeps the tests deterministic.
            spk_secret: X25519SecretKey::from([0x20 + seed; X25519_KEY_BYTES]),
            opk: with_opk.then(|| {
                (
                    OPK_ID,
                    X25519SecretKey::from([0x40 + seed; X25519_KEY_BYTES]),
                )
            }),
        }
    }

    fn bundle(&self) -> PreKeyBundle {
        let spk = SignedPreKey::sign(
            &self.identity,
            self.spk_id,
            self.spk_secret.public_bytes(),
            *self.identity.kem_encapsulation_key(),
        );
        let opk = self
            .opk
            .as_ref()
            .map(|(id, secret)| (secret.public_bytes(), *id));
        PreKeyBundle::new(&self.identity, &spk, opk).expect("a freshly signed bundle is valid")
    }

    fn accept(&self, encoded: &[u8]) -> Result<AcceptedInitial, HandshakeError> {
        let opk = self.opk.as_ref().map(|(id, secret)| (*id, secret));
        accept_initial(&self.identity, self.spk_id, &self.spk_secret, opk, encoded)
    }
}

fn initiator_identity() -> Identity {
    Identity::from_seed(&[3u8; IDENTITY_SEED_BYTES])
}

/// A deterministic ephemeral keypair; tests that need liveness use `generate` instead.
fn fixed_ephemeral() -> X25519SecretKey {
    X25519SecretKey::from([0x11u8; X25519_KEY_BYTES])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn initiator_session(
    initiator: &Identity,
    bundle: &PreKeyBundle,
    ephemeral: &X25519SecretKey,
) -> (InitialMessage, [u8; 32]) {
    let (message, session) =
        initial_message(initiator, bundle, ephemeral).expect("handshake message");
    (message, *session.root_key())
}

#[test]
fn round_trip_without_one_time_prekey_derives_the_same_root_key() {
    let responder = Responder::new(5, false);
    let initiator = initiator_identity();
    let bundle = responder.bundle();
    assert_eq!(bundle.opk_id(), None);

    let ephemeral = fixed_ephemeral();
    let (message, initiator_root) = initiator_session(&initiator, &bundle, &ephemeral);
    assert_eq!(message.opk_id(), None);
    assert_eq!(message.flags(), 0);

    let encoded = message.to_bytes();
    assert_eq!(encoded.len(), INITIAL_MESSAGE_BYTES);
    assert_eq!(
        &encoded
            [KEM_CT_OFFSET_WITHOUT_OPK..KEM_CT_OFFSET_WITHOUT_OPK + ML_KEM_768_CIPHERTEXT_BYTES],
        message.kem_ct(),
        "kem_ct sits right after spk_id when there is no one-time prekey"
    );
    assert_eq!(
        InitialMessage::from_bytes(&encoded).expect("the message decodes"),
        message,
        "encode/decode must round-trip byte for byte"
    );

    let accepted = responder
        .accept(&encoded)
        .expect("the responder accepts the handshake");
    assert_eq!(
        accepted.session().root_key(),
        &initiator_root,
        "SK must agree on both sides"
    );
    assert_eq!(
        accepted.session().initial_ratchet_public(),
        bundle.spk_dh(),
        "§5.3 hands B.spk_dh to the ratchet on both sides"
    );
    assert_eq!(accepted.initiator().dh, initiator.dh_public());
    assert_eq!(accepted.initiator().kem, *initiator.kem_encapsulation_key());
    assert_eq!(accepted.initiator().sig, initiator.signing_public());
}

#[test]
fn round_trip_with_one_time_prekey_derives_the_same_root_key() {
    let responder = Responder::new(5, true);
    let initiator = initiator_identity();
    let bundle = responder.bundle();

    let (message, initiator_root) = initiator_session(&initiator, &bundle, &fixed_ephemeral());
    assert_eq!(message.opk_id(), Some(OPK_ID));
    assert_eq!(message.flags(), INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY);

    let encoded = message.to_bytes();
    assert_eq!(encoded.len(), INITIAL_MESSAGE_WITH_OPK_BYTES);
    assert_eq!(encoded[FLAGS_OFFSET], INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY);
    assert_eq!(
        &encoded[OPK_ID_OFFSET..OPK_ID_OFFSET + 4],
        &OPK_ID.to_be_bytes(),
        "opk_id is big-endian at its documented offset"
    );
    assert_eq!(
        InitialMessage::from_bytes(&encoded).expect("decodes"),
        message
    );

    let accepted = responder
        .accept(&encoded)
        .expect("the responder accepts the handshake");
    assert_eq!(accepted.session().root_key(), &initiator_root);
}

#[test]
fn the_two_handshake_shapes_are_not_interchangeable() {
    // A responder that only holds a signed prekey cannot answer a message that claims a
    // one-time prekey, and a message without one is not silently answered with a spare.
    let with_opk = Responder::new(5, true);
    let bundle = with_opk.bundle();
    let (message, _) = initiator_session(&initiator_identity(), &bundle, &fixed_ephemeral());
    let encoded = message.to_bytes();

    let without_opk = Responder::new(5, false);
    assert_eq!(
        without_opk.accept(&encoded).unwrap_err(),
        HandshakeError::UnknownOneTimePreKey { id: OPK_ID }
    );

    let plain = Responder::new(5, false);
    let (plain_message, _) =
        initiator_session(&initiator_identity(), &plain.bundle(), &fixed_ephemeral());
    let plain_encoded = plain_message.to_bytes();
    let opk_secret = X25519SecretKey::from([0x51u8; X25519_KEY_BYTES]);
    assert_eq!(
        accept_initial(
            &plain.identity,
            plain.spk_id,
            &plain.spk_secret,
            Some((OPK_ID, &opk_secret)),
            &plain_encoded,
        )
        .unwrap_err(),
        HandshakeError::UnexpectedOneTimePreKey { id: OPK_ID }
    );
}

#[test]
fn a_different_ephemeral_key_yields_a_different_root() {
    let responder = Responder::new(5, true);
    let bundle = responder.bundle();
    let initiator = initiator_identity();

    let (_, first) = initiator_session(&initiator, &bundle, &fixed_ephemeral());
    let (_, second) = initiator_session(
        &initiator,
        &bundle,
        &X25519SecretKey::from([0x12u8; X25519_KEY_BYTES]),
    );
    assert_ne!(
        first, second,
        "the ephemeral key must contribute to SK (§5.1 DH2, DH3)"
    );
}

#[test]
fn a_different_responder_identity_yields_a_different_root() {
    // "Different context" in the task's sense: §5 defines no context string, so the only
    // responder-side context is the identity the message is addressed to.
    let initiator = initiator_identity();
    let (_, first) = initiator_session(
        &initiator,
        &Responder::new(5, true).bundle(),
        &fixed_ephemeral(),
    );
    let (_, second) = initiator_session(
        &initiator,
        &Responder::new(6, true).bundle(),
        &fixed_ephemeral(),
    );
    assert_ne!(first, second);
}

#[test]
fn a_different_signed_prekey_yields_a_different_root() {
    let initiator = initiator_identity();
    let responder = Responder::new(5, true);

    let mut other = Responder::new(5, true);
    other.spk_secret = X25519SecretKey::from([0x21u8; X25519_KEY_BYTES]);

    let (_, first) = initiator_session(&initiator, &responder.bundle(), &fixed_ephemeral());
    let (_, second) = initiator_session(&initiator, &other.bundle(), &fixed_ephemeral());
    assert_ne!(
        first, second,
        "§5.1 DH1/DH3 are bound to B.spk_dh, so a rotated prekey changes SK"
    );
}

#[test]
fn tampering_any_handshake_field_fails_with_a_typed_error() {
    let responder = Responder::new(5, true);
    let initiator = initiator_identity();
    let (message, _) = initiator_session(&initiator, &responder.bundle(), &fixed_ephemeral());
    let encoded = message.to_bytes();
    assert_eq!(encoded.len(), INITIAL_MESSAGE_WITH_OPK_BYTES);

    // Fields whose tampering is caught by an exact check first, so the variant is pinned.
    for (offset, field) in [
        (A_IK_DH_OFFSET, "a_ik_dh"),
        (A_EK_OFFSET, "a_ek"),
        (SPK_ID_OFFSET, "spk_id"),
        (OPK_ID_OFFSET, "opk_id"),
        (OPK_ID_OFFSET + 4, "kem_ct"),
        (encoded.len() - CIPHERTEXT_BYTES, "ciphertext"),
        (encoded.len() - 1, "transcript signature"),
    ] {
        let mut tampered = encoded.clone();
        tampered[offset] ^= 0x01;
        let error = responder
            .accept(&tampered)
            .err()
            .unwrap_or_else(|| panic!("a tampered {field} must not be accepted"));
        // Never `Ok`, and always a typed error from this module.
        assert!(
            matches!(
                error,
                HandshakeError::InvalidConfirmation
                    | HandshakeError::UnknownSignedPreKey { .. }
                    | HandshakeError::UnknownOneTimePreKey { .. }
                    | HandshakeError::InvalidTranscriptSignature
                    | HandshakeError::InvalidEncapsulationKey
            ),
            "a tampered {field} produced an unexpected error: {error:?}"
        );
    }

    // `spk_id` and `opk_id` are looked up before any key material is touched, so their
    // failures are exact.
    let mut tampered = encoded.clone();
    tampered[SPK_ID_OFFSET] ^= 0x01;
    assert_eq!(
        responder.accept(&tampered).unwrap_err(),
        HandshakeError::UnknownSignedPreKey {
            id: u32::from_be_bytes([
                tampered[SPK_ID_OFFSET],
                tampered[SPK_ID_OFFSET + 1],
                tampered[SPK_ID_OFFSET + 2],
                tampered[SPK_ID_OFFSET + 3],
            ])
        }
    );

    let mut tampered = encoded.clone();
    tampered[OPK_ID_OFFSET] ^= 0x01;
    assert_eq!(
        responder.accept(&tampered).unwrap_err(),
        HandshakeError::UnknownOneTimePreKey {
            id: u32::from_be_bytes([
                tampered[OPK_ID_OFFSET],
                tampered[OPK_ID_OFFSET + 1],
                tampered[OPK_ID_OFFSET + 2],
                tampered[OPK_ID_OFFSET + 3],
            ])
        }
    );

    // A modified KEM ciphertext and a modified confirmation ciphertext both fail the
    // confirmation step, and neither is distinguished from the other.
    let mut tampered = encoded.clone();
    tampered[OPK_ID_OFFSET + 4] ^= 0x01;
    assert_eq!(
        responder.accept(&tampered).unwrap_err(),
        HandshakeError::InvalidConfirmation
    );
    let mut tampered = encoded.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        responder.accept(&tampered).unwrap_err(),
        HandshakeError::InvalidConfirmation
    );

    // `a_ik_kem` is either rejected as non-canonical or changes the associated data, so the
    // error depends on the flipped bit; what must never happen is acceptance.
    for bit in 0..8 {
        let mut tampered = encoded.clone();
        tampered[A_IK_KEM_OFFSET] ^= 1 << bit;
        assert!(
            responder.accept(&tampered).is_err(),
            "a tampered a_ik_kem (bit {bit}) must not be accepted"
        );
    }

    // The untampered message is still accepted, so the failures above are not the harness.
    assert!(responder.accept(&encoded).is_ok());
}

#[test]
fn a_different_flags_byte_is_rejected() {
    let responder = Responder::new(5, true);
    let (message, _) = initiator_session(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    );
    let encoded = message.to_bytes();

    for flags in [0x02u8, 0x04, 0x81, 0xFF] {
        let mut tampered = encoded.clone();
        tampered[FLAGS_OFFSET] = flags;
        assert_eq!(
            InitialMessage::from_bytes(&tampered).unwrap_err(),
            HandshakeError::UnsupportedFlags(flags)
        );
    }

    // The flag and the length must agree: clearing bit 0 on a message that carries an
    // `opk_id` leaves four unexplained bytes.
    let mut tampered = encoded.clone();
    tampered[FLAGS_OFFSET] = 0;
    assert_eq!(
        InitialMessage::from_bytes(&tampered).unwrap_err(),
        HandshakeError::UnsupportedFlags(0)
    );
}

#[test]
fn an_unknown_one_time_prekey_id_is_a_typed_error() {
    let responder = Responder::new(5, true);
    let (message, _) = initiator_session(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    );
    let encoded = message.to_bytes();

    // The responder cannot supply the id the message asks for.
    assert_eq!(
        accept_initial(
            &responder.identity,
            responder.spk_id,
            &responder.spk_secret,
            None,
            &encoded,
        )
        .unwrap_err(),
        HandshakeError::UnknownOneTimePreKey { id: OPK_ID }
    );

    // It supplies a different one: also rejected, not used anyway.
    let other = X25519SecretKey::from([0x99u8; X25519_KEY_BYTES]);
    assert_eq!(
        accept_initial(
            &responder.identity,
            responder.spk_id,
            &responder.spk_secret,
            Some((OPK_ID + 1, &other)),
            &encoded,
        )
        .unwrap_err(),
        HandshakeError::UnknownOneTimePreKey { id: OPK_ID }
    );

    // An unknown signed prekey id is reported as such instead of failing later.
    assert_eq!(
        accept_initial(
            &responder.identity,
            responder.spk_id + 1,
            &responder.spk_secret,
            None,
            &encoded,
        )
        .unwrap_err(),
        HandshakeError::UnknownSignedPreKey { id: SPK_ID }
    );
}

#[test]
fn a_non_canonical_a_ik_kem_is_rejected() {
    let responder = Responder::new(5, false);
    let (message, _) = initiator_session(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    );
    let mut encoded = message.to_bytes();
    // 12-bit coefficients above q = 3329 do not round-trip, so this is not a canonical key.
    encoded[A_IK_KEM_OFFSET..A_IK_KEM_OFFSET + ML_KEM_768_ENCAPSULATION_KEY_BYTES]
        .copy_from_slice(&[0xFFu8; ML_KEM_768_ENCAPSULATION_KEY_BYTES]);

    assert_eq!(
        InitialMessage::from_bytes(&encoded),
        Err(HandshakeError::InvalidEncapsulationKey),
        "the consumer must canonical-check a_ik_kem even though producers are permissive"
    );
    assert_eq!(
        responder.accept(&encoded).unwrap_err(),
        HandshakeError::InvalidEncapsulationKey
    );
}

#[test]
fn a_low_order_one_time_prekey_is_rejected() {
    // X25519 with a low-order point yields an all-zero secret, which contributes nothing to
    // §5.1; the handshake must abort instead of mixing zero bytes into SK.
    let identity = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);
    let spk_secret = X25519SecretKey::from([0x20u8; X25519_KEY_BYTES]);
    let spk = SignedPreKey::sign(
        &identity,
        SPK_ID,
        spk_secret.public_bytes(),
        *identity.kem_encapsulation_key(),
    );
    let bundle = PreKeyBundle::new(&identity, &spk, Some(([0u8; X25519_KEY_BYTES], OPK_ID)))
        .expect("bundle");
    assert_eq!(
        initial_message(&initiator_identity(), &bundle, &fixed_ephemeral()).unwrap_err(),
        HandshakeError::NonContributoryKeyAgreement
    );
}

#[test]
fn every_truncation_is_rejected_without_panicking() {
    for with_opk in [false, true] {
        let responder = Responder::new(5, with_opk);
        let (message, _) = initiator_session(
            &initiator_identity(),
            &responder.bundle(),
            &fixed_ephemeral(),
        );
        let encoded = message.to_bytes();

        for len in 0..encoded.len() {
            // A truncation that happens to land on the *other* valid total (2454 bytes of a
            // 2458-byte message) is caught by the flag/length disagreement instead; both are
            // typed refusals.
            let expected = match (with_opk, len == INITIAL_MESSAGE_BYTES) {
                (true, true) => None,
                _ => Some(len),
            };
            match InitialMessage::from_bytes(&encoded[..len]) {
                Err(HandshakeError::InvalidMessageLength { actual }) => {
                    assert_eq!(Some(actual), expected, "truncation to {len} bytes")
                }
                Err(HandshakeError::UnsupportedFlags(flags)) if flags == 1 => {
                    assert_eq!(expected, None, "truncation to {len} bytes")
                }
                other => panic!("truncation to {len} bytes was not rejected: {other:?}"),
            }
            assert!(
                responder.accept(&encoded[..len]).is_err(),
                "the responder must reject a message truncated to {len} bytes"
            );
        }
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let responder = Responder::new(5, true);
    let (message, _) = initiator_session(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    );

    let mut encoded = message.to_bytes();
    encoded.push(0);
    let total = encoded.len();
    assert_eq!(
        InitialMessage::from_bytes(&encoded),
        Err(HandshakeError::InvalidMessageLength { actual: total })
    );
    assert!(responder.accept(&encoded).is_err());

    // Dropping the four `opk_id` bytes leaves a length that *is* valid, so the flag/length
    // disagreement is what rejects it; either way four unexplained bytes never parse.
    let mut encoded = message.to_bytes();
    encoded.truncate(INITIAL_MESSAGE_BYTES);
    assert_eq!(
        InitialMessage::from_bytes(&encoded),
        Err(HandshakeError::UnsupportedFlags(
            INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY
        ))
    );
    assert!(responder.accept(&encoded).is_err());
}

#[test]
fn a_wrong_version_is_rejected() {
    let responder = Responder::new(5, false);
    let (message, _) = initiator_session(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    );
    let mut encoded = message.to_bytes();
    encoded[0] = INITIAL_MESSAGE_VERSION + 1;
    assert_eq!(
        InitialMessage::from_bytes(&encoded),
        Err(HandshakeError::UnsupportedVersion(
            INITIAL_MESSAGE_VERSION + 1
        ))
    );
}

#[test]
fn single_byte_mutations_never_produce_an_accepted_handshake() {
    let responder = Responder::new(5, true);
    let (message, _) = initiator_session(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    );
    let encoded = message.to_bytes();

    // Every byte once: the parser must not panic on any single-byte change, and nothing that
    // parses can be a handshake a responder accepts.
    for offset in 0..encoded.len() {
        let mut mutated = encoded.clone();
        mutated[offset] ^= 0x01;
        let _ = InitialMessage::from_bytes(&mutated);
    }

    // Every bit of the framing bytes, where a mutation changes what the parser *decides*
    // (version, flags, spk_id, opk_id) instead of only the AEAD inputs.
    let framing = (0..2).chain(SPK_ID_OFFSET..SPK_ID_OFFSET + 8);
    for offset in framing {
        for bit in 0..8 {
            let mut mutated = encoded.clone();
            mutated[offset] ^= 1 << bit;
            let _ = InitialMessage::from_bytes(&mutated);
        }
    }

    // Sampled across every region of the message at the full `accept_initial` cost: the
    // header, `a_ik_kem`, `kem_ct` and the confirmation ciphertext. A single-bit change that
    // is accepted would be a break of the handshake binding, so none may be.
    for offset in (0..encoded.len()).step_by(16) {
        let mut mutated = encoded.clone();
        mutated[offset] ^= 0x01;
        assert!(
            responder.accept(&mutated).is_err(),
            "a single-bit change at offset {offset} was accepted"
        );
    }
}

#[test]
fn an_identical_handshake_run_twice_produces_different_session_secrets() {
    // The same identities and the same ephemeral key must still not yield the same session:
    // the ML-KEM encapsulation contributes fresh randomness to §5.1, so `SK` differs and the
    // confirmation ciphertext differs with it. This is also what keeps the fixed
    // confirmation nonce safe.
    let responder = Responder::new(5, true);
    let initiator = initiator_identity();
    let bundle = responder.bundle();
    let ephemeral = fixed_ephemeral();

    let (first_message, first_session) = initiator_message(&initiator, &bundle, &ephemeral);
    let (second_message, second_session) = initiator_message(&initiator, &bundle, &ephemeral);

    assert_ne!(first_session, second_session, "session secrets must differ");
    assert_ne!(
        first_message.ciphertext(),
        second_message.ciphertext(),
        "the confirmation ciphertext must differ too"
    );
    assert_eq!(
        first_message.kem_ct().len(),
        ML_KEM_768_CIPHERTEXT_BYTES,
        "the KEM ciphertext is fixed-size"
    );
    assert_ne!(
        first_message.kem_ct(),
        second_message.kem_ct(),
        "each handshake encapsulates freshly"
    );

    // Both are still real handshakes on their own.
    let first_accepted = responder
        .accept(&first_message.to_bytes())
        .expect("first handshake");
    let second_accepted = responder
        .accept(&second_message.to_bytes())
        .expect("second handshake");
    assert_eq!(first_accepted.session().root_key(), &first_session);
    assert_eq!(second_accepted.session().root_key(), &second_session);
}

/// `initial_message` returning the session too, keeping the test above readable.
fn initiator_message(
    initiator: &Identity,
    bundle: &PreKeyBundle,
    ephemeral: &X25519SecretKey,
) -> (InitialMessage, [u8; 32]) {
    let (message, session) = initial_message(initiator, bundle, ephemeral).expect("handshake");
    (message, *session.root_key())
}

#[test]
fn a_generated_ephemeral_key_works_end_to_end() {
    let responder = Responder::new(5, false);
    let ephemeral = X25519SecretKey::generate().expect("entropy from the OS source");
    let (message, initiator_root) =
        initiator_session(&initiator_identity(), &responder.bundle(), &ephemeral);
    assert_eq!(
        message.a_ek(),
        &ephemeral.public_bytes(),
        "a_ek is the ephemeral public key"
    );

    let accepted = responder.accept(&message.to_bytes()).expect("accept");
    assert_eq!(accepted.session().root_key(), &initiator_root);
}

#[test]
fn session_secrets_never_appear_in_debug_output() {
    let responder = Responder::new(5, false);
    let (_, session) = initial_message(
        &initiator_identity(),
        &responder.bundle(),
        &fixed_ephemeral(),
    )
    .expect("handshake");
    let root = *session.root_key();

    let text = format!("{session:?}");
    assert!(
        text.contains("redacted"),
        "session Debug must redact: {text}"
    );
    assert!(
        !text.contains(&hex(&root)),
        "session Debug leaked the root key: {text}"
    );
}

#[test]
fn wire_sizes_match_the_protocol() {
    assert_eq!(INITIAL_MESSAGE_VERSION, 4);
    assert_eq!(INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY, 0x01);
    assert_eq!(INITIAL_MESSAGE_BYTES, 2454);
    assert_eq!(INITIAL_MESSAGE_WITH_OPK_BYTES, 2458);
}
