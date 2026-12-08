//! T12 — sealed ratchet-state persistence (`docs/PROTOCOL.md` §7; specs S1 and S7).
//!
//! The module under test is gated behind the default-on `pq` cargo feature, so this file is
//! gated too: `cargo test --no-default-features` must still build.
//!
//! Every test drives the module through its public interface and asserts on observable
//! behaviour: whether a restored session still opens the peer's messages, which cached key a
//! restored session hands out, and which typed error a rejected blob produces. Nothing here
//! reads internal storage — the state keeps its secrets private on purpose.
//!
//! The AEAD boundary of an individual message belongs to the packet codec (T7). Where a test
//! needs to prove that a restored session selected the right message key, it seals and opens
//! with the header itself as AAD, exactly as `pr10_pq_ratchet.rs` does.
#![cfg(feature = "pq")]

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use cripto_endevs_comunity::pq::{
    Header, IDENTITY_SEED_BYTES, Identity, MAX_SEALED_STATE_BYTES, MAX_SKIPPED_KEYS,
    MIN_SEALED_STATE_BYTES, MessageKeys, PreKeyBundle, RatchetError, SessionSecrets, SessionState,
    SignedPreKey, StateError, X25519_KEY_BYTES, X25519SecretKey, accept_initial, initial_message,
};

const SPK_ID: u32 = 9;

/// The application's storage secret. §7 makes it the caller's: the state never stores it and
/// never derives it, so a test may use a constant.
const WRAP: [u8; 32] = [0x5a; 32];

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

    /// A brand-new responder state for the same handshake.
    #[allow(dead_code)]
    fn fresh_responder(&self) -> SessionState {
        SessionState::for_responder(&self.responder_secrets, &self.spk_secret)
            .expect("responder state")
    }
}

/// One message as it exists on the wire for this test: its header plus a sealed payload.
type Message = (Header, Vec<u8>);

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

/// Produces the next outgoing message of `state` and seals `plaintext` under its key.
fn send(state: &mut SessionState, plaintext: &[u8]) -> Message {
    let (header, keys) = state.next_message().expect("a live sending chain");
    let ciphertext = seal(&keys, &header, plaintext);
    (header, ciphertext)
}

/// Derives, authenticates and commits one message, returning its plaintext.
///
/// This is the two phase discipline of §7.1 as a caller uses it: derive, authenticate, commit.
fn deliver(state: &mut SessionState, message: &Message) -> Vec<u8> {
    let pending = state.receive(&message.0).expect("the header selects a key");
    let plaintext = open(pending.keys(), &message.0, &message.1)
        .expect("the derived key authenticates the message");
    state
        .commit(pending)
        .expect("the plan was derived from this state");
    plaintext
}

/// Whether `state` currently holds the key for `message`, derived without committing (§7.1).
///
/// A message whose key was never cached, or was evicted, still yields a plan — the header simply
/// selects a different key — so the observable question is whether the key it selects opens the
/// ciphertext.
fn opens(state: &SessionState, message: &Message) -> bool {
    match state.receive(&message.0) {
        Ok(pending) => open(pending.keys(), &message.0, &message.1).is_some(),
        Err(_) => false,
    }
}

fn import(blob: &[u8], wrap_key: &[u8; 32], floor: u64) -> Result<(SessionState, u64), StateError> {
    SessionState::import_sealed(blob, wrap_key, floor)
}

fn export(state: &SessionState, epoch: u64) -> Vec<u8> {
    state
        .export_sealed(&WRAP, epoch)
        .expect("a live session state is always serializable")
}

// ============================================================================
// 1. Round trip: the restored session continues to interoperate
// ============================================================================

#[test]
fn a_restored_session_still_interoperates_in_both_directions() {
    let mut session = Session::new();

    // Give the session a non-trivial state: both chains used, one cached skipped key, non-zero
    // counters and a completed ratchet step in each direction.
    let first = send(&mut session.a, b"a0");
    let second = send(&mut session.a, b"a1");
    assert_eq!(deliver(&mut session.b, &second), b"a1");
    assert_eq!(
        session.b.skipped_key_count(),
        1,
        "a0 was skipped and cached"
    );
    let reply = send(&mut session.b, b"b0");
    assert_eq!(deliver(&mut session.a, &reply), b"b0");
    let third = send(&mut session.a, b"a2");
    assert_eq!(deliver(&mut session.b, &third), b"a2");

    let (mut a, epoch_a) = import(&export(&session.a, 11), &WRAP, 0).expect("import A");
    let (mut b, epoch_b) = import(&export(&session.b, 12), &WRAP, 0).expect("import B");
    assert_eq!((epoch_a, epoch_b), (11, 12));

    // §7's counters survive: the restored halves are at the same place in both chains.
    assert_eq!(
        a.sending_chain_length(),
        session.a.sending_chain_length(),
        "ns"
    );
    assert_eq!(
        a.receiving_chain_length(),
        session.a.receiving_chain_length(),
        "nr"
    );
    assert_eq!(
        a.previous_chain_length(),
        session.a.previous_chain_length(),
        "pn"
    );
    assert_eq!(a.sending_public_key(), session.a.sending_public_key());
    assert_eq!(a.remote_public_key(), session.a.remote_public_key());
    assert_eq!(b.skipped_key_count(), session.b.skipped_key_count());

    // The cached skipped key still opens its message after the restart.
    assert_eq!(deliver(&mut b, &first), b"a0");

    // And the session keeps ratcheting in both directions across the restart.
    let after_restart = send(&mut a, b"a3");
    assert_eq!(deliver(&mut b, &after_restart), b"a3");
    let answer = send(&mut b, b"b1");
    assert_eq!(deliver(&mut a, &answer), b"b1");

    // A further ratchet step still works, which needs `rk` and the local ratchet secret.
    let step = send(&mut a, b"a4");
    assert_eq!(deliver(&mut b, &step), b"a4");
    let back = send(&mut b, b"b2");
    assert_eq!(deliver(&mut a, &back), b"b2");
}

// ============================================================================
// 2. The skipped-key cache survives with its insertion order
// ============================================================================

#[test]
fn the_skipped_key_cache_round_trips_with_its_insertion_order() {
    let mut session = Session::new();

    // Phase 1: A fills its first chain. Only n = 1000 is delivered, so 0..=999 are skipped and
    // cached in that order — the maximum a single step may skip (§6.3).
    let mut chain_one = Vec::new();
    for _ in 0..=1000 {
        chain_one.push(send(&mut session.a, b"chain one"));
    }
    assert_eq!(deliver(&mut session.b, &chain_one[1000]), b"chain one");
    assert_eq!(session.b.skipped_key_count(), 1000);

    // Phase 2: B answers once, which makes A take its own ratchet step and open a fresh chain.
    let reply = send(&mut session.b, b"reply");
    assert_eq!(deliver(&mut session.a, &reply), b"reply");

    // Phase 3: A sends on the new chain. Only n = 999 is delivered, so 0..=998 join the cache
    // *after* every entry of chain one: 1999 entries, one short of the bound.
    let mut chain_two = Vec::new();
    for _ in 0..1004 {
        chain_two.push(send(&mut session.a, b"chain two"));
    }
    assert_eq!(deliver(&mut session.b, &chain_two[999]), b"chain two");
    assert_eq!(session.b.skipped_key_count(), 1999);

    // Checkpoint: the in-memory B stays as the control, and a restored copy must behave the same.
    let (mut restored, _) = import(&export(&session.b, 7), &WRAP, 0).expect("import");

    let probes = [
        &chain_one[0],
        &chain_one[2],
        &chain_one[999],
        &chain_two[0],
        &chain_two[998],
    ];
    for probe in probes {
        assert!(
            opens(&session.b, probe),
            "the control session holds this cached key"
        );
        assert_eq!(
            opens(&restored, probe),
            opens(&session.b, probe),
            "a restore that changed the cache is observable here"
        );
    }

    // The eviction wave: n = 1003 skips three keys, pushing 2002 entries through a 2000-entry
    // cache. Two entries are evicted, and which two is exactly "the oldest inserted" (§6.3).
    deliver(&mut session.b, &chain_two[1003]);
    deliver(&mut restored, &chain_two[1003]);
    assert_eq!(session.b.skipped_key_count(), MAX_SKIPPED_KEYS);
    assert_eq!(restored.skipped_key_count(), MAX_SKIPPED_KEYS);

    // The two oldest entries of chain one are gone from both sessions…
    for oldest in [&chain_one[0], &chain_one[1]] {
        assert!(!opens(&session.b, oldest), "the control evicted these");
        assert!(
            !opens(&restored, oldest),
            "so the restored session must too"
        );
    }

    // …while the third entry of chain one survives, and so does the head of chain two, which was
    // inserted *after* every chain-one entry. A serializer that sorted the cache — by `dh_pub`
    // bytes, or by `n` across chains — would discard one whole group instead of the two oldest
    // keys and fail one of these assertions.
    for survivor in [
        &chain_one[2],
        &chain_one[999],
        &chain_two[0],
        &chain_two[998],
    ] {
        assert!(opens(&session.b, survivor), "the control kept this key");
        assert!(
            opens(&restored, survivor),
            "the restored session must keep the same keys"
        );
    }

    // Every probe still agrees between the control and the restore, after the eviction wave.
    for probe in probes {
        assert_eq!(
            opens(&restored, probe),
            opens(&session.b, probe),
            "restore and control diverged after eviction"
        );
    }
}

// ============================================================================
// 3. Rollback is rejected
// ============================================================================

#[test]
fn an_epoch_that_is_not_strictly_greater_is_rejected() {
    let session = Session::new();
    let older = export(&session.a, 4);
    let newer = export(&session.a, 5);

    let (_, accepted) = import(&newer, &WRAP, 0).expect("a fresh state is accepted");
    assert_eq!(accepted, 5, "the caller learns the epoch it may use next");

    assert_eq!(
        import(&newer, &WRAP, 5).expect_err("replaying the same blob is a rollback"),
        StateError::StaleEpoch {
            state_epoch: 5,
            min_state_epoch: 5
        }
    );

    assert_eq!(
        import(&older, &WRAP, 5).expect_err("an older blob is a rollback"),
        StateError::StaleEpoch {
            state_epoch: 4,
            min_state_epoch: 5
        }
    );

    assert_eq!(
        import(&newer, &WRAP, 6).expect_err("the floor is a lower bound, not a hint"),
        StateError::StaleEpoch {
            state_epoch: 5,
            min_state_epoch: 6
        }
    );

    // Anything strictly above the floor is still fine, which is what makes the rule monotonic
    // rather than "accept exactly one value".
    assert!(import(&newer, &WRAP, 4).is_ok());
}

// ============================================================================
// 4. Tampering
// ============================================================================

#[test]
fn a_flipped_bit_in_any_field_is_rejected() {
    let session = Session::new();
    let blob = export(&session.a, 3);
    assert!(
        import(&blob, &WRAP, 0).is_ok(),
        "the pristine blob is valid"
    );

    let len = blob.len();
    let cases: [(&str, usize, StateError); 7] = [
        ("magic", 0, StateError::BadMagic),
        ("version", 4, StateError::UnsupportedVersion(0)),
        // The epoch and `dh_s_pub` are inside the AAD, so a change to either is an
        // authentication failure rather than a silently different state.
        ("state_epoch", 5, StateError::Authentication),
        ("dh_s_pub", 13, StateError::Authentication),
        ("nonce", 45, StateError::Authentication),
        ("ciphertext", 57, StateError::Authentication),
        ("tag", len - 1, StateError::Authentication),
    ];

    for (field, index, expected) in cases {
        let mut tampered = blob.clone();
        tampered[index] ^= 0x01;
        assert_eq!(
            import(&tampered, &WRAP, 0).expect_err(field),
            expected,
            "a flipped bit in {field} must not produce a state"
        );
    }
}

// ============================================================================
// 5. Truncation sweep
// ============================================================================

#[test]
fn every_truncation_is_a_typed_error_and_no_length_panics() {
    let session = Session::new();
    let blob = export(&session.a, 1);

    assert!(
        blob.len() >= MIN_SEALED_STATE_BYTES && blob.len() <= MAX_SEALED_STATE_BYTES,
        "the encoded state is inside the documented bounds"
    );

    for len in 0..blob.len() {
        assert!(
            import(&blob[..len], &WRAP, 0).is_err(),
            "{len} of {} bytes must not import",
            blob.len()
        );
    }

    assert!(
        import(&blob, &WRAP, 0).is_ok(),
        "the full blob still imports"
    );

    // Appending bytes moves the AEAD tag, so an over-long blob is an authentication failure.
    let mut over_long = blob.clone();
    over_long.push(0x00);
    assert_eq!(
        import(&over_long, &WRAP, 0).expect_err("trailing bytes"),
        StateError::Authentication
    );

    // A length beyond the documented maximum is refused before any allocation.
    let mut huge = vec![0u8; MAX_SEALED_STATE_BYTES + 1];
    huge[..4].copy_from_slice(b"CNPS");
    assert_eq!(
        import(&huge, &WRAP, 0).expect_err("too long"),
        StateError::TooLong {
            actual: MAX_SEALED_STATE_BYTES + 1,
            max: MAX_SEALED_STATE_BYTES
        }
    );
}

// ============================================================================
// 6. Wrong wrap key
// ============================================================================

#[test]
fn a_wrong_wrap_key_is_rejected() {
    let session = Session::new();
    let blob = export(&session.a, 2);

    assert_eq!(
        import(&blob, &[0x5b; 32], 0).expect_err("a different wrap key"),
        StateError::Authentication
    );

    // The right key still works, so the failure was the key and not the blob.
    assert!(import(&blob, &WRAP, 0).is_ok());
}

// ============================================================================
// 7. A restored session's receive generation starts fresh (§7, amended)
// ============================================================================

#[test]
fn a_restored_session_commits_fresh_plans_and_still_rejects_stale_ones() {
    let mut session = Session::new();
    let first = send(&mut session.a, b"before the restart");
    assert_eq!(deliver(&mut session.b, &first), b"before the restart");

    let (mut restored, _) = import(&export(&session.b, 8), &WRAP, 0).expect("import");

    // §7: the generation is not persisted, so the restored session derives and commits plans
    // normally — a plan made against the restored state is not stale.
    let next = send(&mut session.a, b"after the restart");
    let plan = restored.receive(&next.0).expect("derive");
    let plaintext = open(plan.keys(), &next.0, &next.1).expect("authenticates");
    assert_eq!(plaintext, b"after the restart");
    restored.commit(plan).expect("a fresh plan commits");

    // §7.1 is unchanged by the restart: two plans cannot both commit, so the generation is
    // genuinely live again rather than pinned at whatever it held before the export.
    let following = send(&mut session.a, b"replayed plan");
    let first_plan = restored.receive(&following.0).expect("derive");
    let second_plan = restored.receive(&following.0).expect("derive");
    restored.commit(first_plan).expect("the first plan commits");
    assert_eq!(
        restored
            .commit(second_plan)
            .expect_err("the second plan is stale"),
        RatchetError::StaleReceive
    );

    // And the session is still coherent: the message that plan consumed cannot be opened twice,
    // but the next one arrives normally.
    let onwards = send(&mut session.a, b"onwards");
    assert_eq!(deliver(&mut restored, &onwards), b"onwards");
}

// ============================================================================
// 8. Sealing is randomized but behaviourally identical
// ============================================================================

#[test]
fn sealing_the_same_state_twice_produces_different_bytes_and_the_same_session() {
    let mut session = Session::new();
    let first = send(&mut session.a, b"warm up");
    assert_eq!(deliver(&mut session.b, &first), b"warm up");

    let one = export(&session.b, 9);
    let two = export(&session.b, 9);
    assert_ne!(
        one, two,
        "the AEAD nonce is random, so equal states never seal to equal bytes"
    );
    assert_eq!(one.len(), two.len());

    let (mut restored_one, _) = import(&one, &WRAP, 0).expect("import one");
    let (mut restored_two, _) = import(&two, &WRAP, 0).expect("import two");

    // Same state in, same next message out: the sending chain is byte-identical, so the
    // difference above is the nonce and nothing else.
    let (header_one, keys_one) = restored_one.next_message().expect("sending chain");
    let (header_two, keys_two) = restored_two.next_message().expect("sending chain");
    assert_eq!(header_one.to_bytes(), header_two.to_bytes());
    assert_eq!(keys_one.key(), keys_two.key());
    assert_eq!(keys_one.nonce(), keys_two.nonce());

    // Both restored copies are live sessions the peer accepts.
    let message = (header_one, seal(&keys_one, &header_one, b"identical"));
    assert_eq!(deliver(&mut session.a, &message), b"identical");
}
