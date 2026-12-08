//! T6 — Double Ratchet core and the 42-byte v4 header (`docs/PROTOCOL.md` §4, §6, §7; specs
//! S1 and S7).
//!
//! The module under test is gated behind the default-on `pq` cargo feature, so this file is
//! gated too: `cargo test --no-default-features` must still build.
//!
//! Every test drives the module through its public interface, from a real §5 handshake, and
//! asserts on observable behaviour: which message key a header selects, whether a ciphertext
//! opens, and which typed error a rejected message produces. Nothing here reads internal
//! storage — the module keeps its secrets private on purpose.
//!
//! The AEAD boundary belongs to the packet codec (T7), which owns the
//! `"CN4:ad" ‖ header ‖ user_aad` associated data. Where a test needs to prove that a tampered
//! header stops authenticating, it seals and opens with the header itself as AAD: enough to
//! show that a different header selects a different key, without claiming to implement T7's
//! construction.
#![cfg(feature = "pq")]

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use cripto_endevs_comunity::pq::{
    HEADER_BYTES, HEADER_FLAG_USER_AAD, Header, IDENTITY_SEED_BYTES, Identity, MAX_SKIP,
    MAX_SKIPPED_KEYS, MessageKeys, PreKeyBundle, RatchetError, SessionSecrets, SessionState,
    SignedPreKey, WIRE_VERSION_V4, X25519_KEY_BYTES, X25519SecretKey, accept_initial,
    initial_message,
};

const SPK_ID: u32 = 9;

/// A §5 handshake that can be replayed to build fresh ratchet states for the same session.
///
/// `SessionSecrets` has no public constructor, so the state of §7 is always reached the way a
/// real application reaches it: through the handshake of §5.3.
struct Session {
    a: SessionState,
    b: SessionState,
    responder_secrets: SessionSecrets,
    spk_secret: X25519SecretKey,
}

impl Session {
    fn new() -> Self {
        let responder = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);
        let initiator = Identity::from_seed(&[3u8; IDENTITY_SEED_BYTES]);
        let spk_secret = X25519SecretKey::from([0x20u8; X25519_KEY_BYTES]);
        let spk = SignedPreKey::sign(&responder, SPK_ID, spk_secret.public_bytes());
        let bundle = PreKeyBundle::new(&responder, &spk, None).expect("a signed bundle is valid");
        let ephemeral = X25519SecretKey::from([0x11u8; X25519_KEY_BYTES]);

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

        let a = SessionState::for_initiator(&initiator_secrets).expect("initiator state");
        let b =
            SessionState::for_responder(&responder_secrets, &spk_secret).expect("responder state");

        Self {
            a,
            b,
            responder_secrets,
            spk_secret,
        }
    }

    /// A brand-new responder state for the same handshake, so a scenario can be replayed.
    fn fresh_responder(&self) -> SessionState {
        SessionState::for_responder(&self.responder_secrets, &self.spk_secret)
            .expect("responder state")
    }
}

/// Seals a payload under one message key, with the header as test-local AAD.
fn seal(keys: &MessageKeys, header: &Header, plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(keys.key()).expect("a 32-byte AES-256 key");
    cipher
        .encrypt(
            Nonce::from_slice(keys.nonce()),
            Payload {
                msg: plaintext,
                aad: &header.to_bytes(),
            },
        )
        .expect("sealing under a fresh per-message key cannot fail")
}

/// Opens a sealed payload, returning `None` when the key, the nonce or the header is wrong.
fn open(keys: &MessageKeys, header: &Header, ciphertext: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(keys.key()).expect("a 32-byte AES-256 key");
    cipher
        .decrypt(
            Nonce::from_slice(keys.nonce()),
            Payload {
                msg: ciphertext,
                aad: &header.to_bytes(),
            },
        )
        .ok()
}

/// Every ordering of a small index set.
fn permutations(items: &[usize]) -> Vec<Vec<usize>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for (position, item) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        rest.remove(position);
        for mut ordering in permutations(&rest) {
            ordering.insert(0, *item);
            out.push(ordering);
        }
    }
    out
}

/// Test 1: a full duplex conversation, sealed and opened for real.
#[test]
fn two_sessions_exchange_messages_in_both_directions() {
    let mut session = Session::new();

    for round in 0..3u8 {
        // A → B, two messages.
        for step in 0..2u8 {
            let (header, keys) = session.a.next_message().expect("A can send");
            let plaintext = [round, step, 1];
            let ciphertext = seal(&keys, &header, &plaintext);

            let pending = session.b.receive(&header).expect("B accepts A's message");
            assert_eq!(
                open(pending.keys(), &header, &ciphertext).as_deref(),
                Some(plaintext.as_slice()),
                "round {round} step {step}: B decrypts what A sealed"
            );
            session.b.commit(pending).expect("commit");
        }

        // B → A, two messages.
        for step in 0..2u8 {
            let (header, keys) = session.b.next_message().expect("B can send");
            let plaintext = [round, step, 2];
            let ciphertext = seal(&keys, &header, &plaintext);

            let pending = session.a.receive(&header).expect("A accepts B's message");
            assert_eq!(
                open(pending.keys(), &header, &ciphertext).as_deref(),
                Some(plaintext.as_slice()),
                "round {round} step {step}: A decrypts what B sealed"
            );
            session.a.commit(pending).expect("commit");
        }
    }

    // Each direction ratcheted three times, so the chains have moved and `pn` reports it.
    assert_eq!(session.a.previous_chain_length(), 2);
    assert_eq!(session.b.previous_chain_length(), 2);
    assert_eq!(
        session.a.skipped_key_count(),
        0,
        "in-order delivery skips nothing"
    );
    assert_eq!(
        session.b.skipped_key_count(),
        0,
        "in-order delivery skips nothing"
    );
}

/// Test 2: every permutation of four messages within one chain.
#[test]
fn out_of_order_delivery_within_a_chain_succeeds_for_every_permutation() {
    let mut session = Session::new();
    let sent: Vec<(Header, MessageKeys)> = (0..4)
        .map(|_| session.a.next_message().expect("A can send"))
        .collect();

    let orderings = permutations(&[0, 1, 2, 3]);
    assert_eq!(orderings.len(), 24, "4! permutations");

    for ordering in orderings {
        let mut b = session.fresh_responder();
        for index in &ordering {
            let (header, expected) = &sent[*index];
            let pending = b
                .receive(header)
                .unwrap_or_else(|error| panic!("{ordering:?}: message {index} rejected: {error}"));
            assert_eq!(
                pending.keys().key(),
                expected.key(),
                "{ordering:?}: message {index} selected a different key"
            );
            assert_eq!(
                pending.keys().nonce(),
                expected.nonce(),
                "{ordering:?}: message {index} selected a different nonce"
            );

            // The message really opens under the key the ratchet selected.
            let plaintext = [*index as u8];
            let ciphertext = seal(expected, header, &plaintext);
            assert_eq!(
                open(pending.keys(), header, &ciphertext).as_deref(),
                Some(plaintext.as_slice()),
                "{ordering:?}: message {index} did not open"
            );
            b.commit(pending).expect("commit");
        }
    }
}

/// Test 3: the skipped-key cache of §6.3 carries messages across a ratchet step.
#[test]
fn out_of_order_delivery_across_a_ratchet_step_uses_the_skipped_key_cache() {
    let mut session = Session::new();

    // A sends three messages on its first chain; B receives only the first.
    let first: Vec<(Header, MessageKeys)> = (0..3)
        .map(|_| session.a.next_message().expect("A can send"))
        .collect();
    let pending = session
        .b
        .receive(&first[0].0)
        .expect("the first message arrives");
    assert_eq!(pending.keys().key(), first[0].1.key());
    session.b.commit(pending).expect("commit");

    // B answers, which ratchets A, and A sends on its second chain.
    let (b_header, _b_keys) = session
        .b
        .next_message()
        .expect("B can send after receiving");
    let pending = session.a.receive(&b_header).expect("A accepts B's answer");
    session.a.commit(pending).expect("commit");
    let (later, later_keys) = session.a.next_message().expect("A can send");
    assert_eq!(
        later.pn(),
        3,
        "A reports the length of the chain it replaced (§4 pn)"
    );

    // B sees the new chain first. The step must cache the two messages of the previous chain
    // that were never delivered, because the chain key that produced them is about to go away.
    let pending = session.b.receive(&later).expect("B accepts the new chain");
    assert_eq!(pending.keys().key(), later_keys.key());
    session.b.commit(pending).expect("commit");
    assert_eq!(
        session.b.skipped_key_count(),
        2,
        "both undelivered messages of the previous chain were cached"
    );

    // Those older messages still open, from the cache.
    for (header, expected) in [&first[1], &first[2]] {
        let pending = session
            .b
            .receive(header)
            .expect("a skipped message from the previous chain");
        assert_eq!(pending.keys().key(), expected.key());
        session.b.commit(pending).expect("commit");
    }
    assert_eq!(session.b.skipped_key_count(), 0, "the cache drained");

    // And the new chain keeps working in order.
    let (next, next_keys) = session.a.next_message().expect("A can send");
    let pending = session
        .b
        .receive(&next)
        .expect("B accepts the next message");
    assert_eq!(pending.keys().key(), next_keys.key());
    session.b.commit(pending).expect("commit");
}

/// Test 4: a message whose key was consumed is a replay, whether it was in order or cached.
#[test]
fn a_replayed_message_is_rejected() {
    let mut session = Session::new();

    let (header, _keys) = session.a.next_message().expect("A can send");
    let pending = session.b.receive(&header).expect("first delivery");
    session.b.commit(pending).expect("commit");
    assert_eq!(
        session.b.receive(&header).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: 1
        },
        "the same message twice is a replay"
    );

    // A cached (skipped) key is single-use as well.
    let (skipped, _keys) = session.a.next_message().expect("A can send");
    let (consumed, _keys) = session.a.next_message().expect("A can send");
    let pending = session.b.receive(&consumed).expect("out-of-order delivery");
    session.b.commit(pending).expect("commit");
    let pending = session
        .b
        .receive(&skipped)
        .expect("the skipped message opens once");
    session.b.commit(pending).expect("commit");
    assert_eq!(
        session.b.receive(&skipped).unwrap_err(),
        RatchetError::Replay {
            n: 1,
            chain_length: 3
        },
        "the cached key was consumed once and is gone"
    );
}

/// Test 5: exceeding `MAX_SKIP` is a typed error, not a panic and not a silent drop.
#[test]
fn max_skip_exhaustion_is_a_typed_error() {
    let mut session = Session::new();
    let (first, _keys) = session.a.next_message().expect("A can send");
    let pending = session.b.receive(&first).expect("first delivery");
    session.b.commit(pending).expect("commit");

    let dh_pub = *first.dh_pub();
    let pn = first.pn();

    // Exactly MAX_SKIP keys may be skipped.
    let at_bound = Header::new(dh_pub, pn, 1 + MAX_SKIP, false);
    let pending = session
        .b
        .receive(&at_bound)
        .expect("skipping exactly MAX_SKIP keys is allowed");
    drop(pending); // deliberately not committed, so the state below is unchanged

    // One more is a protocol error (§6.3), and nothing moves.
    let over_bound = Header::new(dh_pub, pn, 2 + MAX_SKIP, false);
    assert_eq!(
        session.b.receive(&over_bound).unwrap_err(),
        RatchetError::TooManySkippedMessages {
            requested: MAX_SKIP + 1,
            max: MAX_SKIP
        }
    );
    assert_eq!(
        session.b.receiving_chain_length(),
        1,
        "a rejected header does not advance the receiving chain"
    );
    assert_eq!(
        session.b.skipped_key_count(),
        0,
        "a rejected header caches nothing"
    );
}

/// Test 6: a tampered header field selects different keys, so it cannot authenticate.
///
/// The AEAD of a real packet is T7's; what this pins is the part that belongs here: `n` and
/// `dh_pub` are inputs to the key schedule, so a modified header can never open the original
/// ciphertext.
#[test]
fn a_tampered_header_field_cannot_authenticate_the_message() {
    let mut session = Session::new();
    let (header, keys) = session.a.next_message().expect("A can send");
    let plaintext = b"header is authenticated";

    // Control: the untampered header opens.
    let ciphertext = seal(&keys, &header, plaintext);
    let pending = session.b.receive(&header).expect("first delivery");
    assert_eq!(
        open(pending.keys(), &header, &ciphertext).as_deref(),
        Some(&plaintext[..])
    );
    drop(pending);

    // Everything below is derived against this state and then abandoned, so it must still hold
    // at the end: B's local ratchet key is the signed prekey it started with.
    let local_ratchet_before = *session.b.sending_public_key();

    // `n` is authenticated by ++: it selects the chain-key iteration.
    let mut tampered = header.to_bytes();
    tampered[41] ^= 0x01;
    let tampered = Header::from_bytes(&tampered).expect("a changed counter still parses");
    assert_ne!(tampered.n(), header.n());
    let pending = session
        .b
        .receive(&tampered)
        .expect("a future counter is derivable");
    assert_eq!(
        open(pending.keys(), &tampered, &ciphertext),
        None,
        "the tampered header derived a key that does not open the ciphertext"
    );
    drop(pending);

    // `dh_pub` is authenticated through the root-key ratchet.
    let mut tampered = header.to_bytes();
    tampered[2] ^= 0x01;
    let tampered = Header::from_bytes(&tampered).expect("a changed key still parses");
    assert_ne!(tampered.dh_pub(), header.dh_pub());
    let pending = session
        .b
        .receive(&tampered)
        .expect("an unknown ratchet key starts a step");
    assert_eq!(
        open(pending.keys(), &tampered, &ciphertext),
        None,
        "a substituted dh_pub ratchets to a different key and opens nothing"
    );

    // §7.1: a plan that is abandoned leaves the state exactly where it was — no counter
    // moved, no chain replaced, nothing cached, so a forged `dh_pub` cannot desynchronise the
    // session even though deriving for it succeeded and generated a fresh keypair.
    drop(pending);
    assert_eq!(
        session.b.receiving_chain_length(),
        0,
        "no receiving counter moved"
    );
    assert_eq!(
        session.b.previous_chain_length(),
        0,
        "no sending chain was closed"
    );
    assert_eq!(
        session.b.skipped_key_count(),
        0,
        "an abandoned ratchet step caches no skipped key"
    );
    assert_eq!(
        session.b.sending_public_key(),
        &local_ratchet_before,
        "the local ratchet key is untouched"
    );

    // The state never moved, so the honest message still opens afterwards.
    let pending = session.b.receive(&header).expect("the honest message");
    assert_eq!(
        open(pending.keys(), &header, &ciphertext).as_deref(),
        Some(&plaintext[..])
    );
}

/// Test 7: the cache is bounded at 2000 entries, evicting the oldest, and an evicted key is
/// gone — its message cannot be opened any more even though the ciphertext is intact.
#[test]
fn skipped_keys_are_evicted_at_the_bound_and_the_evicted_key_no_longer_opens() {
    let mut session = Session::new();

    // 3001 messages on A's first chain; only three of them are delivered, each after 1000
    // undelivered ones, so the cache is asked for more keys than it may hold.
    let sent: Vec<(Header, MessageKeys)> = (0..=3000u32)
        .map(|_| session.a.next_message().expect("A can send"))
        .collect();

    for n in [1000usize, 2000, 3000] {
        let (header, keys) = &sent[n];
        let pending = session
            .b
            .receive(header)
            .unwrap_or_else(|error| panic!("message {n} rejected: {error}"));
        assert_eq!(pending.keys().key(), keys.key(), "in sync at message {n}");
        session.b.commit(pending).expect("commit");
    }
    assert_eq!(
        session.b.skipped_key_count(),
        MAX_SKIPPED_KEYS,
        "the cache is bounded at 2000 entries"
    );

    // The evicted message: its ciphertext is valid under its own key, but the ratchet no
    // longer holds that key, so the message cannot be produced any more.
    let (header, keys) = &sent[0];
    let plaintext = b"the oldest skipped message";
    let ciphertext = seal(keys, header, plaintext);
    assert_eq!(
        open(keys, header, &ciphertext).as_deref(),
        Some(&plaintext[..]),
        "the ciphertext is intact under its original key"
    );
    assert_eq!(
        session.b.receive(header).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: 3001
        },
        "the evicted key is gone"
    );

    // A survivor still opens its own message, from the cache.
    let (header, keys) = &sent[998];
    let pending = session
        .b
        .receive(header)
        .expect("a cached key survives eviction");
    assert_eq!(pending.keys().key(), keys.key());
    let plaintext = b"a survivor";
    let ciphertext = seal(keys, header, plaintext);
    assert_eq!(
        open(pending.keys(), header, &ciphertext).as_deref(),
        Some(&plaintext[..])
    );
    session.b.commit(pending).expect("commit");
}

/// Test 8: truncation and mutation sweeps over the 42-byte header — no panic at any length, and
/// no accepted header whose `flags` set a bit other than bit 1.
#[test]
fn the_header_codec_is_total_and_rejects_every_other_flag_bit() {
    let valid_header = Header::new([7u8; X25519_KEY_BYTES], 0x0102_0304, 0x0506_0708, false);
    let valid = valid_header.to_bytes();
    assert_eq!(HEADER_BYTES, 42);
    assert_eq!(valid[0], WIRE_VERSION_V4);
    assert_eq!(valid[1], 0);
    assert_eq!(
        Header::from_bytes(&valid).expect("round trip"),
        valid_header
    );

    // Every truncation is a typed error, never a panic.
    for length in 0..HEADER_BYTES {
        assert_eq!(
            Header::from_bytes(&valid[..length]).unwrap_err(),
            RatchetError::HeaderTooShort { actual: length },
            "length {length}"
        );
    }

    // Single-byte mutation sweep: every position, every value.
    for position in 0..HEADER_BYTES {
        for value in 0..=u8::MAX {
            let mut mutated = valid;
            mutated[position] = value;
            match Header::from_bytes(&mutated) {
                Ok(header) => {
                    assert_eq!(
                        mutated[0], WIRE_VERSION_V4,
                        "position {position} value {value}: accepted a bad version"
                    );
                    assert_eq!(
                        header.flags() & !HEADER_FLAG_USER_AAD,
                        0,
                        "position {position} value {value}: accepted flag bits other than bit 1"
                    );
                    assert_eq!(header.to_bytes(), mutated, "accepted header must re-encode");
                }
                Err(error) => match error {
                    RatchetError::UnsupportedVersion(version) => {
                        assert_eq!(position, 0);
                        assert_ne!(version, WIRE_VERSION_V4);
                    }
                    RatchetError::UnsupportedFlags(flags) => {
                        assert_eq!(position, 1);
                        assert_ne!(flags & !HEADER_FLAG_USER_AAD, 0);
                    }
                    other => panic!("position {position} value {value}: unexpected {other:?}"),
                },
            }
        }
    }

    // Trailing bytes are not the header's business, and a longer buffer never panics either.
    for extra in 0..8usize {
        let mut longer = valid.to_vec();
        longer.extend(std::iter::repeat_n(0xAAu8, extra));
        assert_eq!(
            Header::from_bytes(&longer).expect("the header is the first 42 bytes"),
            valid_header
        );
    }

    // A deterministic multi-byte sweep over whole buffers, shorter and longer than a header.
    let mut state = 0x1234_5678u64;
    for _ in 0..2000 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let length = (state >> 33) as usize % 60;
        let mut bytes = vec![0u8; length];
        for byte in bytes.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 40) as u8;
        }
        match Header::from_bytes(&bytes) {
            Ok(header) => {
                assert_eq!(bytes[0], WIRE_VERSION_V4);
                assert_eq!(header.flags() & !HEADER_FLAG_USER_AAD, 0);
                assert_eq!(&header.to_bytes()[..], &bytes[..HEADER_BYTES]);
            }
            Err(error) => {
                if length < HEADER_BYTES {
                    assert_eq!(error, RatchetError::HeaderTooShort { actual: length });
                } else {
                    assert!(matches!(
                        error,
                        RatchetError::UnsupportedVersion(_) | RatchetError::UnsupportedFlags(_)
                    ));
                }
            }
        }
    }
}

/// Test 10: one plan commits once. Two plans derived from the same state — including two plans
/// for the *same* cached skipped key, which changes neither `nr` nor `dh_r` — commit exactly
/// once between them, in either order (§7.1).
///
/// This is the reachable defect: comparing only `(nr, dh_r)` let both cached-key plans commit,
/// handed the same message key out twice and made the second cache removal a silent no-op.
#[test]
fn two_plans_against_one_state_commit_exactly_once_in_either_order() {
    for order in [[0usize, 1], [1, 0]] {
        let base = Session::new();
        let mut session = base;

        // A sends three messages on its first chain; B consumes only the last, so the keys of
        // messages 0 and 1 are cached and B is at `nr = 3`.
        let first = session.a.next_message().expect("A can send");
        let second = session.a.next_message().expect("A can send");
        let third = session.a.next_message().expect("A can send");
        let pending = session.b.receive(&third.0).expect("out-of-order delivery");
        session.b.commit(pending).expect("commit");
        assert_eq!(session.b.skipped_key_count(), 2);

        let cached = [&first.0, &second.0];
        let plans = [
            session
                .b
                .receive(cached[order[0]])
                .expect("a cached key is derivable"),
            session
                .b
                .receive(cached[order[1]])
                .expect("the same state derives the second plan"),
        ];
        let mut plans = plans.into_iter();
        let first_plan = plans.next().expect("two plans");
        let second_plan = plans.next().expect("two plans");

        session
            .b
            .commit(first_plan)
            .unwrap_or_else(|error| panic!("order {order:?}: the first commit failed: {error}"));
        assert_eq!(
            session.b.commit(second_plan).unwrap_err(),
            RatchetError::StaleReceive,
            "order {order:?}: the second plan derived from the same state must be rejected"
        );

        // The key each plan selected is consumed once, and one cached key is left behind.
        assert_eq!(session.b.skipped_key_count(), 1, "order {order:?}");
    }
}

/// Test 11: the same rule for two plans of an ordinary receiving chain and of a ratchet step,
/// so the generation counter is not only exercised on the cached-key path.
#[test]
fn the_same_plan_rule_holds_for_a_chain_advance_and_a_ratchet_step() {
    let mut session = Session::new();
    let first = session.a.next_message().expect("A can send");
    let second = session.a.next_message().expect("A can send");
    let pending = session.b.receive(&first.0).expect("first delivery");
    session.b.commit(pending).expect("commit");

    // Two plans for the same receiving chain.
    let one = session.b.receive(&second.0).expect("derivable");
    let two = session.b.receive(&second.0).expect("derivable again");
    session.b.commit(one).expect("the first commit is accepted");
    assert_eq!(
        session.b.commit(two).unwrap_err(),
        RatchetError::StaleReceive
    );

    // Two ratchet steps derived from one state: only one may land.
    let stranger_a = X25519SecretKey::from([0x31u8; X25519_KEY_BYTES]);
    let stranger_b = X25519SecretKey::from([0x32u8; X25519_KEY_BYTES]);
    let step_a = Header::new(stranger_a.public_bytes(), 0, 0, false);
    let step_b = Header::new(stranger_b.public_bytes(), 0, 0, false);
    let one = session.b.receive(&step_a).expect("a step is derivable");
    let two = session
        .b
        .receive(&step_b)
        .expect("a second step is derivable");
    session.b.commit(one).expect("the first step commits");
    assert_eq!(
        session.b.commit(two).unwrap_err(),
        RatchetError::StaleReceive
    );
}

/// Test 12: at the counter bound the sending side fails with its own typed error instead of
/// taking a unilateral step, and the receiving side refuses `n = u32::MAX` as out of range.
///
/// The bound itself needs 2^32 messages, so only the receiving half is reachable from here; the
/// sending half is pinned by the in-crate `ratchet_verify` module.
#[test]
fn the_counter_bound_is_a_typed_refusal_and_not_a_replay_on_the_receiving_side() {
    let mut session = Session::new();
    let (header, _keys) = session.a.next_message().expect("A can send");
    let pending = session.b.receive(&header).expect("first delivery");
    session.b.commit(pending).expect("commit");

    let at_the_bound = Header::new(*header.dh_pub(), header.pn(), u32::MAX, false);
    assert_eq!(
        session.b.receive(&at_the_bound).unwrap_err(),
        RatchetError::MessageNumberOutOfRange,
        "§4: n = u32::MAX is not a message number, so it is not a replay either"
    );
    assert_eq!(session.b.receiving_chain_length(), 1, "nothing moved");
}

///
/// Determinism is asserted by deriving the same chain key twice and comparing the resulting
/// message keys; the "gone after use" half is asserted by behaviour — the second receive of the
/// same header is a replay — because the module's memory is not the test's business.
#[test]
fn deriving_the_same_chain_key_twice_yields_the_same_message_key_and_using_it_consumes_it() {
    let mut session = Session::new();
    let (header, keys) = session.a.next_message().expect("A can send");

    let mut responder = session.fresh_responder();
    let first = responder.receive(&header).expect("first derivation");
    let second = responder.receive(&header).expect("second derivation");
    assert_eq!(first.keys().key(), keys.key(), "A and B agree on the key");
    assert_eq!(
        first.keys().key(),
        second.keys().key(),
        "the same chain key yields the same message key"
    );
    assert_eq!(first.keys().nonce(), second.keys().nonce());

    responder.commit(first).expect("commit");
    assert_eq!(
        responder.receive(&header).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: 1
        },
        "the key was consumed with the message"
    );

    // A second commit of the same plan cannot consume a second message.
    let third = responder
        .receive(&session.a.next_message().expect("A can send").0)
        .expect("the next message derives");
    assert_eq!(
        responder.commit(second).unwrap_err(),
        RatchetError::StaleReceive
    );
    responder.commit(third).expect("the fresh plan commits");
}
