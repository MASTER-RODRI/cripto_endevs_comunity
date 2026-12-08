//! T7 — wire v4 packet codec, the §4 associated data and the seal/open API
//! (`docs/PROTOCOL.md` §2, §4, §6.2, §7, §7.1; specs S1 and S7).
//!
//! The module under test is gated behind the default-on `pq` cargo feature, so this file is
//! gated too: `cargo test --no-default-features` must still build.
//!
//! Every test drives the codec through its public interface, from a real §5 handshake, and
//! asserts on observable behaviour: whether a packet opens, which typed error a rejected packet
//! produces, and whether the session moved. Nothing here reads internal storage —
//! [`SessionState`] keeps its secrets private on purpose, so the "byte-identical" snapshot of
//! §7.1 is taken through every observable accessor plus `Debug`, which reports the receive
//! generation that advances on each commit. `src/pq/ratchet_verify.rs` takes the same snapshot
//! from inside the crate, where the private fields are reachable; here the strongest snapshot
//! the public API allows is used, and `a_rejected_packet_does_not_consume_the_receiving_state`
//! backs it with the behavioural proof that the legitimate packet still opens.

#![cfg(feature = "pq")]

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use cripto_endevs_comunity::pq::{
    HEADER_BYTES, HEADER_FLAG_USER_AAD, Header, IDENTITY_SEED_BYTES, Identity, PacketError,
    PacketErrorKind, PreKeyBundle, RatchetError, SessionSecrets, SessionState, SignedPreKey,
    WIRE_VERSION_V4, X25519_KEY_BYTES, X25519SecretKey, accept_initial, initial_message, open,
    seal,
};

const SPK_ID: u32 = 9;

/// Size of the AES-256-GCM tag (§1, §4), appended to the ciphertext.
const TAG_BYTES: usize = 16;

/// A §5 handshake that can be replayed to build fresh ratchet states for the same session.
///
/// `SessionSecrets` has no public constructor, so the state of §7 is always reached the way a
/// real application reaches it: through the handshake of §5.3. The initial responder state is
/// deterministic (no entropy is drawn in `for_responder`), so `fresh_responder` reproduces the
/// exact starting point of a conversation between tampering attempts.
struct Handshake {
    initiator_secrets: SessionSecrets,
    responder_secrets: SessionSecrets,
    spk_secret: X25519SecretKey,
}

impl Handshake {
    fn new() -> Self {
        Self::seeded(
            &[5u8; IDENTITY_SEED_BYTES],
            &[3u8; IDENTITY_SEED_BYTES],
            0x20,
            0x11,
        )
    }

    /// A second, unrelated session: nothing it seals can authenticate against `Handshake::new`.
    fn other() -> Self {
        Self::seeded(
            &[9u8; IDENTITY_SEED_BYTES],
            &[7u8; IDENTITY_SEED_BYTES],
            0x40,
            0x22,
        )
    }

    fn seeded(
        responder_seed: &[u8; IDENTITY_SEED_BYTES],
        initiator_seed: &[u8; IDENTITY_SEED_BYTES],
        spk_byte: u8,
        ephemeral_byte: u8,
    ) -> Self {
        let responder = Identity::from_seed(responder_seed);
        let initiator = Identity::from_seed(initiator_seed);
        let spk_secret = X25519SecretKey::from([spk_byte; X25519_KEY_BYTES]);
        let spk = SignedPreKey::sign(&responder, SPK_ID, spk_secret.public_bytes());
        let bundle = PreKeyBundle::new(&responder, &spk, None).expect("a signed bundle is valid");
        let ephemeral = X25519SecretKey::from([ephemeral_byte; X25519_KEY_BYTES]);

        let (message, initiator_secrets) =
            initial_message(&initiator, &bundle, &ephemeral).expect("handshake");
        let accepted = accept_initial(&responder, SPK_ID, &spk_secret, None, &message.to_bytes())
            .expect("the responder accepts its own prekey");
        let responder_secrets = accepted.into_session();

        // §5.3: both sides must agree on the root key before any ratchet state makes sense.
        assert_eq!(
            initiator_secrets.root_key(),
            responder_secrets.root_key(),
            "both sides derive the same SK"
        );

        Self {
            initiator_secrets,
            responder_secrets,
            spk_secret,
        }
    }

    fn initiator(&self) -> SessionState {
        SessionState::for_initiator(&self.initiator_secrets).expect("initiator state")
    }

    fn responder(&self) -> SessionState {
        SessionState::for_responder(&self.responder_secrets, &self.spk_secret)
            .expect("responder state")
    }

    fn pair(&self) -> (SessionState, SessionState) {
        (self.initiator(), self.responder())
    }
}

/// Everything §7.1's "the state MUST NOT change" can show from outside the module.
///
/// The counters, the public keys and the skipped-key count are accessors; `debug` carries the
/// rest of what `Debug` exposes, including the receive generation, which advances on every
/// successful commit and is therefore the one signal that a plan was committed at all.
#[derive(Debug, PartialEq, Eq)]
struct StateView {
    debug: String,
    sending_public_key: [u8; X25519_KEY_BYTES],
    remote_public_key: Option<[u8; X25519_KEY_BYTES]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: usize,
}

fn view(state: &SessionState) -> StateView {
    StateView {
        debug: format!("{state:?}"),
        sending_public_key: *state.sending_public_key(),
        remote_public_key: state.remote_public_key().copied(),
        ns: state.sending_chain_length(),
        nr: state.receiving_chain_length(),
        pn: state.previous_chain_length(),
        skipped: state.skipped_key_count(),
    }
}

/// Parses the header out of a packet the way any peer would.
fn header_of(packet: &[u8]) -> Header {
    Header::from_bytes(&packet[..HEADER_BYTES]).expect("a sealed packet starts with a header")
}

/// §4's associated data, written out here rather than taken from the module under test.
fn documented_aad(header_bytes: &[u8], user_aad: &[u8]) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"CN4:ad");
    aad.extend_from_slice(header_bytes);
    aad.extend_from_slice(user_aad);
    aad
}

// ---------------------------------------------------------------------------------------
// 1. A full round trip in both directions (§4, §6.2, S1)
// ---------------------------------------------------------------------------------------

#[test]
fn a_full_round_trip_carries_several_messages_in_both_directions() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();

    for round in 0..3u8 {
        let from_a = format!("initiator message {round}").into_bytes();
        let packet = seal(&mut a, &from_a, b"").expect("A has a sending chain");
        assert!(
            packet.len() > HEADER_BYTES + TAG_BYTES,
            "the packet is header, ciphertext and tag"
        );
        assert_eq!(
            open(&mut b, &packet, b"").expect("B accepts what A sealed"),
            from_a
        );

        // §5.3: B answers only after A's first message, and from then on both directions run.
        let from_b = format!("responder message {round}").into_bytes();
        let packet = seal(&mut b, &from_b, b"").expect("B has a sending chain after receiving");
        assert_eq!(
            open(&mut a, &packet, b"").expect("A accepts what B sealed"),
            from_b
        );
    }

    // Both directions completed a ratchet step per round (§6.1), so each side's receiving
    // chain holds only the last message and the sending chain starts over after each step.
    // The counter values are a consequence of §6.1, not bookkeeping of this codec: assert them
    // so a codec that skipped or double-counted a step cannot pass.
    assert_eq!(a.sending_chain_length(), 0);
    assert_eq!(b.sending_chain_length(), 1);
    assert_eq!(a.receiving_chain_length(), 1);
    assert_eq!(b.receiving_chain_length(), 1);
    assert_eq!(a.previous_chain_length(), 1);
    assert_eq!(b.previous_chain_length(), 1);
    assert_eq!(
        a.skipped_key_count(),
        0,
        "in-order delivery skips no message key"
    );
    assert_eq!(b.skipped_key_count(), 0);
}

#[test]
fn the_packet_is_the_documented_framing_and_associated_data() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();
    let plaintext = b"framing";
    let user_aad = b"channel-context";

    let packet = seal(&mut a, plaintext, user_aad).expect("A has a sending chain");
    assert_eq!(
        packet.len(),
        HEADER_BYTES + plaintext.len() + TAG_BYTES,
        "header ‖ ciphertext ‖ tag, with nothing else"
    );
    assert_eq!(packet[0], WIRE_VERSION_V4, "the version byte of §4");
    assert_eq!(
        packet[1], HEADER_FLAG_USER_AAD,
        "flags bit 1 marks the user AAD this packet carries"
    );

    // The ratchet's own message key, obtained the way any receiver obtains it, must open the
    // packet under exactly "CN4:ad" ‖ header ‖ user_aad. That pins the key, the deterministic
    // nonce and the AAD in one observation.
    let header = header_of(&packet);
    let pending = b.receive(&header).expect("B has a plan for this header");
    let cipher = Aes256Gcm::new_from_slice(pending.keys().key()).expect("a 32-byte AES-256 key");
    let ciphertext = &packet[HEADER_BYTES..];
    let opened = cipher
        .decrypt(
            Nonce::from_slice(pending.keys().nonce()),
            Payload {
                msg: ciphertext,
                aad: &documented_aad(&packet[..HEADER_BYTES], user_aad),
            },
        )
        .expect("the documented AAD authenticates the packet under the ratchet's own key");
    assert_eq!(opened, plaintext);

    // Nothing covered may be omitted: without the prefix the same ciphertext must not open.
    let mut without_prefix = packet[..HEADER_BYTES].to_vec();
    without_prefix.extend_from_slice(user_aad);
    assert!(
        cipher
            .decrypt(
                Nonce::from_slice(pending.keys().nonce()),
                Payload {
                    msg: ciphertext,
                    aad: &without_prefix,
                },
            )
            .is_err(),
        "the CN4:ad prefix is part of the associated data"
    );

    // Dropping the plan instead of committing it leaves the key unretired (§7.1), so the
    // packet still opens through the public API, and it opens exactly once.
    drop(pending);
    assert_eq!(
        open(&mut b, &packet, user_aad).expect("still derivable"),
        plaintext
    );
}

// ---------------------------------------------------------------------------------------
// 2. Empty, large and binary plaintexts
// ---------------------------------------------------------------------------------------

#[test]
fn empty_large_and_binary_plaintexts_round_trip() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();

    // Empty: the packet is exactly a header and a tag.
    let empty = seal(&mut a, b"", b"").expect("A has a sending chain");
    assert_eq!(empty.len(), HEADER_BYTES + TAG_BYTES);
    assert_eq!(open(&mut b, &empty, b"").expect("empty plaintext"), b"");

    // Large: 1 MiB, well past any buffer the codec holds of its own.
    let large: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
    let packet = seal(&mut a, &large, b"").expect("A has a sending chain");
    assert_eq!(packet.len(), HEADER_BYTES + large.len() + TAG_BYTES);
    assert_eq!(open(&mut b, &packet, b"").expect("large plaintext"), large);

    // Binary, deliberately not valid UTF-8: every byte value, including 0x00, 0x80..=0xff.
    let binary: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    assert!(
        std::str::from_utf8(&binary).is_err(),
        "the payload is not UTF-8"
    );
    let packet = seal(&mut a, &binary, b"").expect("A has a sending chain");
    assert_eq!(
        open(&mut b, &packet, b"").expect("binary plaintext"),
        binary
    );
}

#[test]
fn a_packet_shorter_than_header_and_tag_is_a_typed_framing_error() {
    let fixture = Handshake::new();
    let (_a, mut b) = fixture.pair();
    let before = view(&b);

    // One byte less than the minimum the §4 framing allows: a header plus a whole tag.
    let stunted = vec![0u8; HEADER_BYTES + TAG_BYTES - 1];
    assert_eq!(
        open(&mut b, &stunted, b"").unwrap_err(),
        PacketError::PacketTooShort {
            actual: HEADER_BYTES + TAG_BYTES - 1,
            minimum: HEADER_BYTES + TAG_BYTES,
        }
    );
    assert_eq!(view(&b), before, "a framing error must not move the state");
}

// ---------------------------------------------------------------------------------------
// 3. User AAD round trip, and a mismatch
// ---------------------------------------------------------------------------------------

#[test]
fn user_aad_round_trips_and_a_mismatch_fails_without_moving_the_state() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();

    // Empty AAD: flags bit 1 is clear.
    let packet = seal(&mut a, b"no aad", b"").expect("A has a sending chain");
    assert_eq!(header_of(&packet).flags(), 0);
    assert_eq!(open(&mut b, &packet, b"").expect("empty AAD"), b"no aad");

    // Non-empty AAD: flags bit 1 is set, and the value is bound to the message.
    let user_aad = b"user AAD";
    let packet = seal(&mut a, b"with aad", user_aad).expect("A has a sending chain");
    assert_eq!(header_of(&packet).flags(), HEADER_FLAG_USER_AAD);
    assert_eq!(
        open(&mut b, &packet, user_aad).expect("matching AAD"),
        b"with aad"
    );

    // A different AAD for an AAD-bearing message: rejected, and nothing moves.
    let packet = seal(&mut a, b"bound", user_aad).expect("A has a sending chain");
    let before = view(&b);
    assert_eq!(
        open(&mut b, &packet, b"other AAD").unwrap_err(),
        PacketError::AuthenticationFailed
    );
    assert_eq!(view(&b), before, "the AAD is checked before any commit");
    assert_eq!(
        open(&mut b, &packet, user_aad).expect("the right AAD still opens it"),
        b"bound"
    );

    // A non-empty AAD supplied for a message sealed with none, and the reverse: both fail
    // because the AAD is part of what the tag covers.
    let packet = seal(&mut a, b"no aad", b"").expect("A has a sending chain");
    assert_eq!(
        open(&mut b, &packet, b"unexpected").unwrap_err(),
        PacketError::AuthenticationFailed
    );
    let packet = seal(&mut a, b"with aad", user_aad).expect("A has a sending chain");
    assert_eq!(
        open(&mut b, &packet, b"").unwrap_err(),
        PacketError::AuthenticationFailed
    );
}

// ---------------------------------------------------------------------------------------
// 4. Tampering with every authenticated field
// ---------------------------------------------------------------------------------------

/// One single-bit mutation of a valid packet, with the exact outcome it must produce.
struct Tamper {
    name: &'static str,
    /// Byte offset to flip.
    offset: fn(&[u8]) -> usize,
    expected: PacketError,
}

const TAMPERED_FIELDS: &[Tamper] = &[
    Tamper {
        name: "version",
        // §4 offset 0: not v4, so the header parser refuses it.
        offset: |_| 0,
        expected: PacketError::UnsupportedVersion(WIRE_VERSION_V4 ^ 0x01),
    },
    Tamper {
        name: "flags reserved bit 0",
        // §4 offset 1, the reserved bit: the header parser's rule, not a new one here.
        offset: |_| 1,
        expected: PacketError::UnsupportedFlags(0x01),
    },
    Tamper {
        name: "dh_pub",
        // §4 offset 2..34.
        offset: |_| 2,
        expected: PacketError::AuthenticationFailed,
    },
    Tamper {
        name: "pn",
        // §4 offset 34..38, least significant byte.
        offset: |_| 37,
        expected: PacketError::AuthenticationFailed,
    },
    Tamper {
        name: "n",
        // §4 offset 38..42, least significant byte.
        offset: |_| 41,
        expected: PacketError::AuthenticationFailed,
    },
    Tamper {
        name: "ciphertext body",
        offset: |_| HEADER_BYTES,
        expected: PacketError::AuthenticationFailed,
    },
    Tamper {
        name: "tag",
        offset: |packet| packet.len() - 1,
        expected: PacketError::AuthenticationFailed,
    },
];

#[test]
fn every_authenticated_field_rejects_a_one_bit_flip_and_leaves_the_state_untouched() {
    let fixture = Handshake::new();
    let (mut a, _) = fixture.pair();
    let plaintext = b"attack surface";
    let packet = seal(&mut a, plaintext, b"").expect("A has a sending chain");

    for tamper in TAMPERED_FIELDS {
        // A fresh responder per case: `for_responder` draws no entropy, so every case starts
        // from the same state as the last one and each mutation is judged on its own.
        let mut b = fixture.responder();
        let before = view(&b);

        let mut mutated = packet.clone();
        let offset = (tamper.offset)(&mutated);
        mutated[offset] ^= 0x01;
        assert_ne!(mutated, packet, "{}: the mutation applied", tamper.name);

        let error = open(&mut b, &mutated, b"").unwrap_err();
        assert_eq!(error, tamper.expected, "{}: wrong typed error", tamper.name);
        assert_eq!(
            view(&b),
            before,
            "{}: a rejected packet moved the session",
            tamper.name
        );

        // The behavioural proof behind the snapshot: the untouched packet still opens, so no
        // chain key, root key or cached message key was disturbed by the rejection.
        assert_eq!(
            open(&mut b, &packet, b"").expect("the original packet still opens"),
            plaintext,
            "{}: the rejection consumed or corrupted the session",
            tamper.name
        );
        assert_ne!(
            view(&b),
            before,
            "{}: the accepted packet was supposed to advance the state",
            tamper.name
        );
    }

    // §4: bit 1 of `flags` is meaningful, and flipping it is caught by the AEAD because the
    // flag byte is inside the authenticated header.
    let mut b = fixture.responder();
    let before = view(&b);
    let mut mutated = packet.clone();
    mutated[1] ^= HEADER_FLAG_USER_AAD;
    assert_eq!(
        open(&mut b, &mutated, b"").unwrap_err(),
        PacketError::AuthenticationFailed
    );
    assert_eq!(view(&b), before);
}

// ---------------------------------------------------------------------------------------
// 5. Truncation sweep over the whole packet
// ---------------------------------------------------------------------------------------

#[test]
fn every_truncation_is_a_typed_error_and_no_length_panics() {
    let fixture = Handshake::new();
    let (mut a, _) = fixture.pair();
    let packet = seal(&mut a, b"truncate me", b"").expect("A has a sending chain");
    assert!(packet.len() > HEADER_BYTES + TAG_BYTES);

    let mut b = fixture.responder();
    let before = view(&b);

    for length in 0..packet.len() {
        let error = match open(&mut b, &packet[..length], b"") {
            Ok(plaintext) => panic!(
                "the truncation to {length} bytes opened {} bytes of plaintext",
                plaintext.len()
            ),
            Err(error) => error,
        };
        let expected_kind = if length < HEADER_BYTES + TAG_BYTES {
            PacketErrorKind::Malformed
        } else {
            PacketErrorKind::AuthenticationFailed
        };
        assert_eq!(
            error.kind(),
            expected_kind,
            "length {length}: unexpected error {error}"
        );
        if length < HEADER_BYTES {
            assert!(
                matches!(error, PacketError::HeaderTooShort { actual } if actual == length),
                "length {length}: expected HeaderTooShort, got {error}"
            );
        } else if length < HEADER_BYTES + TAG_BYTES {
            assert!(
                matches!(error, PacketError::PacketTooShort { actual, minimum }
                    if actual == length && minimum == HEADER_BYTES + TAG_BYTES),
                "length {length}: expected PacketTooShort, got {error}"
            );
        }
        assert_eq!(
            view(&b),
            before,
            "length {length}: a truncated packet moved the session"
        );
    }

    // After every truncation, the complete packet still opens.
    assert_eq!(
        open(&mut b, &packet, b"").expect("the full packet still opens"),
        b"truncate me"
    );
}

// ---------------------------------------------------------------------------------------
// 6. Trailing bytes
// ---------------------------------------------------------------------------------------

#[test]
fn trailing_bytes_after_the_tag_are_rejected() {
    let fixture = Handshake::new();
    let (mut a, _) = fixture.pair();
    let packet = seal(&mut a, b"exact", b"").expect("A has a sending chain");

    for extra in [1usize, 15, 16, 17, 64] {
        let mut b = fixture.responder();
        let before = view(&b);
        let mut padded = packet.clone();
        padded.extend(std::iter::repeat_n(0u8, extra));

        assert_eq!(
            open(&mut b, &padded, b"").unwrap_err(),
            PacketError::AuthenticationFailed,
            "{extra} trailing bytes: the tag is no longer the last 16 bytes"
        );
        assert_eq!(view(&b), before, "{extra} trailing bytes moved the state");
        assert_eq!(
            open(&mut b, &packet, b"").expect("the unpadded packet still opens"),
            b"exact"
        );
    }
}

// ---------------------------------------------------------------------------------------
// 7. A rejected packet does not consume the ratchet state (§7.1)
// ---------------------------------------------------------------------------------------

#[test]
fn a_rejected_packet_does_not_consume_the_receiving_state() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();

    let first = seal(&mut a, b"first", b"").expect("A has a sending chain");
    let second = seal(&mut a, b"second", b"").expect("A has a sending chain");

    assert_eq!(
        open(&mut b, &first, b"").expect("the first message"),
        b"first"
    );
    let before = view(&b);

    // Corrupt the second message: the authenticated message is refused, and the session must
    // still be exactly where it was, so the legitimate packet that follows is readable.
    let mut corrupted = second.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x80;
    assert_eq!(
        open(&mut b, &corrupted, b"").unwrap_err(),
        PacketError::AuthenticationFailed
    );
    assert_eq!(view(&b), before, "a forgery must move nothing (§7.1)");
    assert_eq!(
        open(&mut b, &second, b"").expect("the legitimate packet still opens"),
        b"second"
    );
}

// ---------------------------------------------------------------------------------------
// 8. Replay
// ---------------------------------------------------------------------------------------

#[test]
fn a_replayed_packet_is_rejected_as_a_replay_and_changes_nothing() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();

    let first = seal(&mut a, b"once", b"").expect("A has a sending chain");
    assert_eq!(
        open(&mut b, &first, b"").expect("the first delivery"),
        b"once"
    );
    let before = view(&b);

    let error = open(&mut b, &first, b"").unwrap_err();
    assert_eq!(
        error,
        PacketError::Replay {
            n: 0,
            chain_length: 1,
        },
        "a replay is its own error category, not a decryption failure"
    );
    assert_eq!(error.kind(), PacketErrorKind::Replay);
    assert_eq!(view(&b), before, "a replay must not move the state");

    // The channel is still usable in both directions after the rejected replay.
    let second = seal(&mut a, b"twice", b"").expect("A has a sending chain");
    assert_eq!(
        open(&mut b, &second, b"").expect("the next message"),
        b"twice"
    );
    let reply = seal(&mut b, b"ack", b"").expect("B has a sending chain");
    assert_eq!(
        open(&mut a, &reply, b"").expect("A accepts the reply"),
        b"ack"
    );
}

// ---------------------------------------------------------------------------------------
// 9. Out-of-order delivery through the skipped-key cache (§6.3)
// ---------------------------------------------------------------------------------------

#[test]
fn out_of_order_delivery_uses_the_skipped_key_cache() {
    let fixture = Handshake::new();
    let (mut a, mut b) = fixture.pair();

    let packets: Vec<Vec<u8>> = (0..3u8)
        .map(|i| seal(&mut a, &[b'm', b'0' + i], b"").expect("A has a sending chain"))
        .collect();

    // Deliver 2, 0, 1: the first arrival skips the keys of 0 and 1 into the cache, and both
    // are then consumed from it.
    assert_eq!(
        open(&mut b, &packets[2], b"").expect("message 2 arrives first"),
        b"m2"
    );
    assert_eq!(
        b.skipped_key_count(),
        2,
        "the keys of messages 0 and 1 were cached"
    );
    assert_eq!(
        open(&mut b, &packets[0], b"").expect("message 0 from the cache"),
        b"m0"
    );
    assert_eq!(
        open(&mut b, &packets[1], b"").expect("message 1 from the cache"),
        b"m1"
    );
    assert_eq!(b.skipped_key_count(), 0, "every cached key was consumed");

    // A cached key is single-use: replaying the reordered message is a replay, not a success.
    assert_eq!(
        open(&mut b, &packets[0], b"").unwrap_err().kind(),
        PacketErrorKind::Replay
    );
}

// ---------------------------------------------------------------------------------------
// 10. A packet from another session
// ---------------------------------------------------------------------------------------

#[test]
fn a_packet_from_another_session_is_rejected_and_does_not_disturb_the_session() {
    let fixture = Handshake::new();
    let stranger = Handshake::other();
    let (mut a, mut b) = fixture.pair();
    let (mut other_a, _) = stranger.pair();

    // Establish a receiving chain at B, so the foreign packet is judged against a live session
    // rather than against a responder that has nothing to advance yet.
    let first = seal(&mut a, b"ours", b"").expect("A has a sending chain");
    assert_eq!(open(&mut b, &first, b"").expect("first message"), b"ours");
    let before = view(&b);

    let foreign = seal(&mut other_a, b"not ours", b"").expect("the stranger has a chain");
    assert_eq!(
        open(&mut b, &foreign, b"").unwrap_err(),
        PacketError::AuthenticationFailed,
        "a foreign packet carries a dh_pub B has never seen; the forged ratchet step must not authenticate"
    );
    assert_eq!(
        view(&b),
        before,
        "the forged ratchet step of §6.1 must not move the state (§7.1)"
    );

    let next = seal(&mut a, b"still ours", b"").expect("A has a sending chain");
    assert_eq!(
        open(&mut b, &next, b"").expect("the real sender is unaffected"),
        b"still ours"
    );
    let reply = seal(&mut b, b"still here", b"").expect("B has a sending chain");
    assert_eq!(
        open(&mut a, &reply, b"").expect("and A agrees"),
        b"still here"
    );
}

// ---------------------------------------------------------------------------------------
// Typed errors on the sealing side
// ---------------------------------------------------------------------------------------

#[test]
fn sealing_before_the_handshake_has_yielded_a_sending_chain_is_a_typed_error() {
    let fixture = Handshake::new();
    let mut b = fixture.responder();
    let before = view(&b);

    assert_eq!(
        seal(&mut b, b"too early", b"").unwrap_err(),
        PacketError::Ratchet(RatchetError::NoSendingChain),
        "§5.3: the responder sends only after receiving"
    );
    assert_eq!(view(&b), before, "a refused seal moves nothing");
}
