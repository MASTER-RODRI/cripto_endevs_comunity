//! In-crate verification of the Double Ratchet core that the public API cannot reach.
//!
//! A child module of [`super`] on purpose: the checks below need the private state fields of
//! [`SessionState`] — a byte-for-byte snapshot, a captured-state copy, the skipped-key cache —
//! and §7.1's "the state MUST NOT change" is a statement about those fields, not about the
//! accessors. `tests/pr10_pq_ratchet.rs` covers the public behaviour.
//!
//! What is covered here, and why each one needs the inside:
//!
//! 1. abandoning a plan leaves every field and the cache identical, for all three plan kinds
//!    (§7.1) — the accessors cannot prove "nothing moved";
//! 2. the plan-interlacing matrix, including the cached-key case that used to commit twice;
//! 3. one forged packet cannot desynchronise the session, with the state byte-identical;
//! 4. the measured post-compromise tuple of §8 and the forward-secrecy limit next to it;
//! 5. the root-ratchet ordering, recomputed from the specification with X25519 and HKDF
//!    written out here, so a wrong order shared by both ratchet paths still fails;
//! 6. cache eviction by insertion age and the exact `MAX_SKIP` boundary on both receiving
//!    paths;
//! 7. header-parser totality and encoder injectivity over all 0..=42 truncations and every
//!    single-byte mutation;
//! 8. `ChainExhausted` at the counter bound, and its naming against replay and out-of-range;
//! 9. HMAC against RFC 4231, with the expected bytes produced outside this crate.
//!
//! The reference primitives in section 5 are deliberately *not* the module's own functions:
//! they are written from §6.1 and §6.2 with `x25519-dalek`, `hkdf` and `sha2` directly, so an
//! implementation that swapped the two `KDF_RK` calls for each other cannot pass by being
//! self-consistent — and the test-local HMAC is pinned to RFC 4231 in test 9 so the chain of
//! trust behind those reference values is checked too.

use super::*;
use crate::pq::handshake::{accept_initial, initial_message};
use crate::pq::{IDENTITY_SEED_BYTES, Identity, PreKeyBundle, SignedPreKey};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

const SPK_ID: u32 = 9;

/// A §5 handshake plus both resulting ratchet states, and the material to rebuild them.
///
/// `SessionSecrets` has no test constructor, so every state below is reached the way an
/// application reaches it: through the handshake of §5.3.
struct Pair {
    a: SessionState,
    b: SessionState,
    initiator_secrets: SessionSecrets,
    responder_secrets: SessionSecrets,
    spk_secret: X25519SecretKey,
}

impl Pair {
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

        let a = SessionState::for_initiator(&initiator_secrets).expect("initiator state");
        let b =
            SessionState::for_responder(&responder_secrets, &spk_secret).expect("responder state");

        Self {
            a,
            b,
            initiator_secrets,
            responder_secrets,
            spk_secret,
        }
    }

    /// A brand-new responder state for the same handshake, so a scenario can be replayed.
    fn fresh_responder(&self) -> SessionState {
        SessionState::for_responder(&self.responder_secrets, &self.spk_secret)
            .expect("responder state")
    }

    /// A brand-new initiator state for the same handshake.
    fn fresh_initiator(&self) -> SessionState {
        SessionState::for_initiator(&self.initiator_secrets).expect("initiator state")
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

/// Every field of §7, copied.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    rk: [u8; X25519_KEY_BYTES],
    cks: Option<[u8; X25519_KEY_BYTES]>,
    ckr: Option<[u8; X25519_KEY_BYTES]>,
    dh_s_sk: [u8; X25519_KEY_BYTES],
    dh_s_pub: [u8; X25519_KEY_BYTES],
    dh_r: Option<[u8; X25519_KEY_BYTES]>,
    ns: u32,
    nr: u32,
    pn: u32,
    generation: u64,
    skipped: Vec<([u8; X25519_KEY_BYTES], u32, [u8; X25519_KEY_BYTES])>,
}

/// §7.1's "the session state MUST NOT change", made observable: every field, both counters,
/// the generation and the whole skipped-key cache in its age order.
fn snapshot(state: &SessionState) -> Snapshot {
    Snapshot {
        rk: state.rk,
        cks: state.cks,
        ckr: state.ckr,
        dh_s_sk: state.dh_s_sk.to_bytes(),
        dh_s_pub: state.dh_s_pub,
        dh_r: state.dh_r,
        ns: state.ns,
        nr: state.nr,
        pn: state.pn,
        generation: state.generation,
        skipped: state
            .skipped
            .order
            .iter()
            .map(|id| {
                let key = state
                    .skipped
                    .entries
                    .get(id)
                    .expect("`order` and `entries` stay in lockstep");
                (id.0, id.1, **key)
            })
            .collect(),
    }
}

/// A copy of the state, built from its own fields: what an attacker with a memory dump holds.
///
/// `SessionState` is deliberately not `Clone` and its secret is not `Clone` either, so the copy
/// goes through the exported bytes. The cache is rebuilt in age order, not in byte order, so
/// the copy is faithful in the one property §7 specifies.
fn capture(state: &SessionState) -> SessionState {
    let mut skipped = SkippedKeys::new();
    for id in state.skipped.order.iter() {
        let key = state
            .skipped
            .entries
            .get(id)
            .expect("`order` and `entries` stay in lockstep");
        skipped.insert(*id, Zeroizing::new(**key));
    }

    SessionState {
        rk: state.rk,
        cks: state.cks,
        ckr: state.ckr,
        dh_s_sk: X25519SecretKey::from(state.dh_s_sk.to_bytes()),
        dh_s_pub: state.dh_s_pub,
        dh_r: state.dh_r,
        ns: state.ns,
        nr: state.nr,
        pn: state.pn,
        skipped,
        generation: state.generation,
    }
}

/// Runs both commit orders of two plans derived from the same state and asserts that exactly
/// one is accepted and the other is [`RatchetError::StaleReceive`].
///
/// This is §7.1's "committing a plan against a state that has moved since MUST be rejected" in
/// its operational form: two plans, one commit between them, in either order.
fn exactly_one_of_two_plans_commits(base: &SessionState, headers: [&Header; 2], label: &str) {
    for order in [[0usize, 1], [1, 0]] {
        let mut state = capture(base);

        // Both plans are derived from the same, unchanged state.
        let first = state
            .receive(headers[order[0]])
            .unwrap_or_else(|error| panic!("{label}: plan {} not derivable: {error}", order[0]));
        let second = state
            .receive(headers[order[1]])
            .unwrap_or_else(|error| panic!("{label}: plan {} not derivable: {error}", order[1]));
        assert_eq!(
            snapshot(&state),
            snapshot(base),
            "{label}: deriving a plan changed the state"
        );

        state.commit(first).unwrap_or_else(|error| {
            panic!("{label}: first commit (order {order:?}) failed: {error}")
        });
        assert_eq!(
            state.commit(second).unwrap_err(),
            RatchetError::StaleReceive,
            "{label}: the second plan (order {order:?}) committed against a state that moved"
        );
    }
}

// ---------------------------------------------------------------------------------------
// 1. Receiving does not mutate the state (§7.1)
// ---------------------------------------------------------------------------------------

#[test]
fn abandoning_a_plan_leaves_every_field_and_the_cache_byte_identical() {
    let mut pair = Pair::new();

    // A's chain carries messages 0, 1 and 2; B commits only message 2, so B is at `nr = 3`
    // and holds the keys of 0 and 1 in the cache. That single set-up exercises all three
    // transitions.
    let chain: Vec<(Header, MessageKeys)> = (0..3)
        .map(|_| pair.a.next_message().expect("A can send"))
        .collect();
    let pending = pair.b.receive(&chain[2].0).expect("out-of-order delivery");
    pair.b.commit(pending).expect("commit");
    assert_eq!(pair.b.receiving_chain_length(), 3);
    assert_eq!(pair.b.skipped_key_count(), 2);

    // (a) `AdvanceChain`: the next honest message of the current receiving chain.
    let (next, next_keys) = pair.a.next_message().expect("A can send");
    let before = snapshot(&pair.b);
    let pending = pair.b.receive(&next).expect("derivable");
    drop(pending);
    assert_eq!(
        snapshot(&pair.b),
        before,
        "§7.1: abandoning an AdvanceChain plan changed the state"
    );

    // (b) `ConsumeSkipped`: one of the two cached keys.
    let before = snapshot(&pair.b);
    let pending = pair.b.receive(&chain[0].0).expect("a cached key");
    drop(pending);
    assert_eq!(
        snapshot(&pair.b),
        before,
        "§7.1: abandoning a ConsumeSkipped plan changed the state"
    );

    // (c) `Ratchet`: a header carrying a ratchet key the state has never seen. This is the
    // dangerous one — deriving it generates a fresh ratchet keypair and derives two chains.
    let stranger = X25519SecretKey::from([0x99u8; X25519_KEY_BYTES]);
    let forged = Header::new(stranger.public_bytes(), 0, 0, false);
    let before = snapshot(&pair.b);
    let pending = pair
        .b
        .receive(&forged)
        .expect("an unknown key starts a step");
    drop(pending);
    assert_eq!(
        snapshot(&pair.b),
        before,
        "§7.1: abandoning a Ratchet plan changed the state"
    );

    // Nothing moved, so the abandoned plans are still derivable and the honest message still
    // opens. A forged header that was never committed costs nothing.
    let ciphertext = seal(&next_keys, &next, b"honest");
    let pending = pair.b.receive(&next).expect("still derivable");
    assert_eq!(
        open(pending.keys(), &next, &ciphertext).as_deref(),
        Some(&b"honest"[..]),
        "the honest message still opens after three abandoned plans"
    );
    pair.b.commit(pending).expect("commit");

    // Both cached keys survived the abandoned `ConsumeSkipped` plan.
    assert_eq!(
        pair.b.skipped_key_count(),
        2,
        "messages 0 and 1 are both still cached after an abandoned ConsumeSkipped plan"
    );
}

// ---------------------------------------------------------------------------------------
// 2. The plan-interlacing matrix (Fix 1)
// ---------------------------------------------------------------------------------------

#[test]
fn two_plans_before_either_commit_commit_exactly_once_in_either_order() {
    let mut pair = Pair::new();

    // One chain covers the in-chain cases; the messages are numbered 0..=3.
    let chain: Vec<(Header, MessageKeys)> = (0..4)
        .map(|_| pair.a.next_message().expect("A can send"))
        .collect();

    // (1) In-chain: two adjacent messages of the chain the receiver is already on.
    let mut base = pair.fresh_responder();
    let pending = base.receive(&chain[0].0).expect("first message");
    base.commit(pending).expect("commit");
    exactly_one_of_two_plans_commits(&base, [&chain[1].0, &chain[2].0], "in-chain");

    // (2) In-chain with a skip: the second plan would cache a key.
    exactly_one_of_two_plans_commits(&base, [&chain[1].0, &chain[3].0], "in-chain-with-skip");

    // (3) Ratchet step: two different new ratchet keys, either of which starts a step.
    let first_key = X25519SecretKey::from([0x71u8; X25519_KEY_BYTES]);
    let second_key = X25519SecretKey::from([0x72u8; X25519_KEY_BYTES]);
    let step_one = Header::new(first_key.public_bytes(), 0, 0, false);
    let step_two = Header::new(second_key.public_bytes(), 0, 0, false);
    exactly_one_of_two_plans_commits(&pair.fresh_responder(), [&step_one, &step_two], "step");

    // (4) Cached key: the defect this matrix exists for. A `ConsumeSkipped` plan changes
    // neither `nr` nor `dh_r`, so comparing only those let both plans commit, handed the same
    // message key out twice, and made the second `remove` a silent no-op returning `Ok(())`.
    let mut cached = pair.fresh_responder();
    let pending = cached.receive(&chain[2].0).expect("out-of-order delivery");
    cached.commit(pending).expect("commit");
    assert_eq!(cached.skipped_key_count(), 2, "messages 0 and 1 are cached");

    exactly_one_of_two_plans_commits(&cached, [&chain[0].0, &chain[0].0], "cached-key-same");
    exactly_one_of_two_plans_commits(&cached, [&chain[0].0, &chain[1].0], "cached-key-two");

    // The same, through the exact shape of the bug: derive two plans for one cached key, commit
    // one, and prove the second is refused *and* that the key is not handed out again.
    let mut state = capture(&cached);
    let first = state.receive(&chain[0].0).expect("cached key");
    let second = state.receive(&chain[0].0).expect("same cached key");
    let first_keys = *first.keys().key();
    assert_eq!(
        first_keys,
        *second.keys().key(),
        "before any commit both plans select the same message key — that is why the counter is \
         needed"
    );
    state
        .commit(first)
        .expect("the first commit consumes the key");
    assert_eq!(
        state.commit(second).unwrap_err(),
        RatchetError::StaleReceive,
        "the second plan must not consume the same key again"
    );
    assert_eq!(
        state.receive(&chain[0].0).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: 3
        },
        "the cached key is gone once, not twice"
    );
}

// ---------------------------------------------------------------------------------------
// 3. One forged packet cannot desynchronise the session
// ---------------------------------------------------------------------------------------

#[test]
fn forged_headers_are_rejected_with_an_identical_state_and_the_session_survives() {
    let mut pair = Pair::new();

    // B receives A's first message, so it has a receiving chain and a known remote key.
    let (first, _first_keys) = pair.a.next_message().expect("A can send");
    let pending = pair.b.receive(&first).expect("first message");
    pair.b.commit(pending).expect("commit");

    let (honest, honest_keys) = pair.a.next_message().expect("A can send");
    let honest_ciphertext = seal(&honest_keys, &honest, b"honest traffic");
    let remote = *honest.dh_pub();

    // (1) A forged `dh_pub`: the derivation succeeds (the receiver cannot tell a random 32-byte
    // string from a real key), the ciphertext does not authenticate, and nothing moves.
    let mut bytes = honest.to_bytes();
    bytes[DH_PUB_OFFSET] ^= 0x01;
    let forged = Header::from_bytes(&bytes).expect("a changed key still parses");
    assert_ne!(forged.dh_pub(), honest.dh_pub());
    let before = snapshot(&pair.b);
    let pending = pair
        .b
        .receive(&forged)
        .expect("an unknown ratchet key is derivable");
    assert_eq!(
        open(pending.keys(), &forged, &honest_ciphertext),
        None,
        "a substituted dh_pub derives a key that does not open the message"
    );
    drop(pending);
    assert_eq!(
        snapshot(&pair.b),
        before,
        "an unauthenticated ratchet step changed the state"
    );

    // (2) `pn = u32::MAX` on a step: a hostile claim about the length of the chain being closed.
    let hostile_pn = Header::new(*forged.dh_pub(), u32::MAX, 0, false);
    let before = snapshot(&pair.b);
    assert_eq!(
        pair.b.receive(&hostile_pn).unwrap_err(),
        RatchetError::TooManySkippedMessages {
            requested: u32::MAX - 1,
            max: MAX_SKIP
        }
    );
    assert_eq!(snapshot(&pair.b), before, "a rejected pn changed the state");

    // (3) `n` far ahead of the chain.
    let far_ahead = Header::new(remote, honest.pn(), 1 + MAX_SKIP + 1, false);
    let before = snapshot(&pair.b);
    assert_eq!(
        pair.b.receive(&far_ahead).unwrap_err(),
        RatchetError::TooManySkippedMessages {
            requested: MAX_SKIP + 1,
            max: MAX_SKIP
        }
    );
    assert_eq!(snapshot(&pair.b), before, "a rejected n changed the state");

    // (4) `n` behind the window: the key is gone, so it is a replay.
    let behind = Header::new(remote, honest.pn(), 0, false);
    let before = snapshot(&pair.b);
    assert_eq!(
        pair.b.receive(&behind).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: 1
        }
    );
    assert_eq!(snapshot(&pair.b), before, "a replayed n changed the state");

    // (5) A low-order `dh_pub`: X25519 produces the all-zero secret, which contributes nothing.
    let low_order = Header::new([0u8; X25519_KEY_BYTES], 0, 0, false);
    let before = snapshot(&pair.b);
    assert_eq!(
        pair.b.receive(&low_order).unwrap_err(),
        RatchetError::NonContributoryKeyAgreement
    );
    assert_eq!(
        snapshot(&pair.b),
        before,
        "a low-order key changed the state"
    );

    // The session is intact: the honest message still opens and the ratchet still advances.
    let pending = pair.b.receive(&honest).expect("the honest message");
    assert_eq!(
        open(pending.keys(), &honest, &honest_ciphertext).as_deref(),
        Some(&b"honest traffic"[..]),
        "five forged headers did not cost the session one honest message"
    );
    pair.b.commit(pending).expect("commit");
}

// ---------------------------------------------------------------------------------------
// 4. The measured post-compromise and forward-secrecy tuple (§8, §9)
// ---------------------------------------------------------------------------------------

#[test]
fn post_compromise_healing_takes_one_full_round_trip_not_one_step() {
    let mut pair = Pair::new();

    // A → B: B takes its first receiving step.
    let (h1, k1) = pair.a.next_message().expect("A sends");
    let ciphertext = seal(&k1, &h1, b"m1");
    let pending = pair.b.receive(&h1).expect("B derives");
    assert_eq!(
        open(pending.keys(), &h1, &ciphertext).as_deref(),
        Some(&b"m1"[..])
    );
    pair.b.commit(pending).expect("commit");

    // B → A: A takes its first step, so A has a receiving chain at `nr = 1`.
    let (h2, k2) = pair.b.next_message().expect("B sends");
    let ciphertext = seal(&k2, &h2, b"m2");
    let pending = pair.a.receive(&h2).expect("A derives");
    assert_eq!(
        open(pending.keys(), &h2, &ciphertext).as_deref(),
        Some(&b"m2"[..])
    );
    pair.a.commit(pending).expect("commit");
    assert_eq!(pair.a.receiving_chain_length(), 1);

    // A → B on its post-step chain: A reaches `ns = 1`. This is the capture point.
    let (h3, _k3) = pair.a.next_message().expect("A sends");
    assert_ne!(
        h3.dh_pub(),
        h1.dh_pub(),
        "A is sending on a chain derived from its post-step ratchet key"
    );
    let captured = capture(&pair.a);
    assert_eq!(
        (captured.nr, captured.ns),
        (1, 1),
        "the captured state is at nr = 1, ns = 1"
    );
    assert_eq!(
        snapshot(&pair.a),
        snapshot(&captured),
        "the capture is the state, not a reconstruction"
    );

    // B receives it with A's new ratchet key, so B takes a step and gets a new `dh_pub`.
    let pending = pair.b.receive(&h3).expect("B derives");
    pair.b.commit(pending).expect("commit");
    let (h4, k4) = pair.b.next_message().expect("B answers");
    assert_ne!(
        h4.dh_pub(),
        h2.dh_pub(),
        "B stepped, so this header carries a new ratchet key"
    );
    let ciphertext = seal(&k4, &h4, b"peer to victim, first message of the step");

    // (1) Documented `true` in §8: the captured state **can** derive and open the
    // peer-to-victim message received immediately after the next completed ratchet step. The
    // derivation needs only the captured `rk`, the captured `dh_s_sk` and the public header.
    let spy = capture(&captured);
    let stolen = spy
        .receive(&h4)
        .expect("the captured state derives the step");
    assert_eq!(
        open(stolen.keys(), &h4, &ciphertext).as_deref(),
        Some(&b"peer to victim, first message of the step"[..]),
        "§8: healing is not simultaneous — a state captured before the step still reads this \
         direction, and the document says so"
    );
    drop(stolen);
    // The capture is a complete, working session state — which is exactly why it can derive
    // the step above. Checked on a separate copy so `spy` below stays as captured.
    let mut functional = capture(&captured);
    assert!(
        functional.next_message().is_ok(),
        "the captured state is a working session state, not a read-only derivation"
    );

    // The honest receiver reads the same message, so this is a genuine second reader and not a
    // derivation that only the attacker can perform.
    let pending = pair.a.receive(&h4).expect("A derives");
    assert_eq!(
        open(pending.keys(), &h4, &ciphertext).as_deref(),
        Some(&b"peer to victim, first message of the step"[..])
    );
    pair.a.commit(pending).expect("commit");

    // (2) It cannot read what the victim sends in that same step: that chain comes from a fresh
    // local ratchet secret generated after the capture.
    let (h5, k5) = pair.a.next_message().expect("A sends");
    let ciphertext = seal(&k5, &h5, b"victim to peer, same step");
    let stolen = spy.receive(&h5).expect("a header is always derivable");
    assert_eq!(
        open(stolen.keys(), &h5, &ciphertext),
        None,
        "§8: the captured state reads nothing the victim sends in that step"
    );
    drop(stolen);
    let pending = pair.b.receive(&h5).expect("B derives");
    assert_eq!(
        open(pending.keys(), &h5, &ciphertext).as_deref(),
        Some(&b"victim to peer, same step"[..]),
        "the real peer does read it, so the message was genuine"
    );
    pair.b.commit(pending).expect("commit");

    // (3) After a second completed step it opens neither direction.
    let (h6, k6) = pair.b.next_message().expect("B answers on its new chain");
    assert_ne!(h6.dh_pub(), h4.dh_pub());
    let ciphertext6 = seal(&k6, &h6, b"second step, peer to victim");
    let pending = pair.a.receive(&h6).expect("A derives");
    assert_eq!(
        open(pending.keys(), &h6, &ciphertext6).as_deref(),
        Some(&b"second step, peer to victim"[..])
    );
    pair.a.commit(pending).expect("commit");

    let (h7, k7) = pair.a.next_message().expect("A answers");
    let ciphertext7 = seal(&k7, &h7, b"second step, victim to peer");
    let pending = pair.b.receive(&h7).expect("B derives");
    assert_eq!(
        open(pending.keys(), &h7, &ciphertext7).as_deref(),
        Some(&b"second step, victim to peer"[..])
    );
    pair.b.commit(pending).expect("commit");

    let stolen = spy.receive(&h6).expect("derivable");
    assert_eq!(
        open(stolen.keys(), &h6, &ciphertext6),
        None,
        "§8: after a second step the captured state opens neither direction (peer to victim)"
    );
    drop(stolen);
    let stolen = spy.receive(&h7).expect("derivable");
    assert_eq!(
        open(stolen.keys(), &h7, &ciphertext7),
        None,
        "§8: after a second step the captured state opens neither direction (victim to peer)"
    );
    drop(stolen);

    // (4) Forward secrecy against the captured state: it cannot reopen a message that was
    // already consumed before the capture.
    assert_eq!(
        spy.receive(&h2).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: 1
        },
        "§8: an already-consumed message key cannot be recomputed from the captured chain key"
    );
}

// ---------------------------------------------------------------------------------------
// 5. The root-ratchet ordering, computed independently
// ---------------------------------------------------------------------------------------

/// X25519 written out from RFC 7748 through the curve crate, not through [`super`].
fn reference_dh(
    secret: &[u8; X25519_KEY_BYTES],
    public: &RatchetPublicKey,
) -> [u8; X25519_KEY_BYTES] {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    let public = x25519_dalek::PublicKey::from(*public);
    secret.diffie_hellman(&public).to_bytes()
}

/// §6.1's `KDF_RK` written out from the document: HKDF-SHA-256, previous root key as the salt,
/// DH output as the IKM, `"CN4:ratchet:root"` as the info, 64 bytes split 32/32.
fn reference_kdf_rk(
    root_key: &[u8; X25519_KEY_BYTES],
    dh_output: &[u8; X25519_KEY_BYTES],
) -> ([u8; X25519_KEY_BYTES], [u8; X25519_KEY_BYTES]) {
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(root_key), dh_output);
    let mut okm = [0u8; 2 * X25519_KEY_BYTES];
    hkdf.expand(labels::RATCHET_ROOT, &mut okm)
        .expect("64 bytes is a valid HKDF-SHA-256 output length");

    let mut root = [0u8; X25519_KEY_BYTES];
    root.copy_from_slice(&okm[..X25519_KEY_BYTES]);
    let mut chain = [0u8; X25519_KEY_BYTES];
    chain.copy_from_slice(&okm[X25519_KEY_BYTES..]);
    okm.fill(0);
    (root, chain)
}

/// §6.2's `(key ‖ nonce)` expansion, written out from the document.
fn reference_message_keys(
    message_key: &[u8; X25519_KEY_BYTES],
) -> ([u8; MESSAGE_KEY_BYTES], [u8; MESSAGE_NONCE_BYTES]) {
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(None, message_key);
    let mut okm = [0u8; MESSAGE_KEY_AND_NONCE_BYTES];
    hkdf.expand(labels::RATCHET_MSGKEY, &mut okm)
        .expect("44 bytes is a valid HKDF-SHA-256 output length");

    let mut key = [0u8; MESSAGE_KEY_BYTES];
    key.copy_from_slice(&okm[..MESSAGE_KEY_BYTES]);
    let mut nonce = [0u8; MESSAGE_NONCE_BYTES];
    nonce.copy_from_slice(&okm[MESSAGE_KEY_BYTES..]);
    okm.fill(0);
    (key, nonce)
}

/// HMAC-SHA-256 built here from RFC 2104 and `sha2`, so the reference values of this section do
/// not depend on the module's own `hmac_sha256` (pinned separately to RFC 4231 in test 9).
fn reference_hmac(key: &[u8], message: &[u8]) -> [u8; SHA256_BYTES] {
    use sha2::{Digest, Sha256};

    const BLOCK_BYTES: usize = 64;
    let mut block_key = [0u8; BLOCK_BYTES];
    if key.len() > BLOCK_BYTES {
        block_key[..SHA256_BYTES].copy_from_slice(&Sha256::digest(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK_BYTES];
    let mut outer_pad = [0x5cu8; BLOCK_BYTES];
    for index in 0..BLOCK_BYTES {
        inner_pad[index] ^= block_key[index];
        outer_pad[index] ^= block_key[index];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner);
    let mut out = [0u8; SHA256_BYTES];
    out.copy_from_slice(&outer.finalize());

    block_key.fill(0);
    inner_pad.fill(0);
    outer_pad.fill(0);
    out
}

#[test]
fn the_root_ratchet_order_is_the_one_the_document_states() {
    let pair = Pair::new();
    let mut responder = pair.fresh_responder();

    // §5.3: `SK` is the initial root key and the signed prekey is the local ratchet key.
    let initial_rk = *pair.responder_secrets.root_key();
    assert_eq!(responder.rk, initial_rk, "§5.3: rk starts as SK");
    let local_ratchet_sk = pair.spk_secret.to_bytes();
    assert_eq!(responder.dh_s_pub, pair.spk_secret.public_bytes());

    let remote_secret = X25519SecretKey::from([0x77u8; X25519_KEY_BYTES]);
    let remote_pub = remote_secret.public_bytes();
    let header = Header::new(remote_pub, 0, 0, false);

    let pending = responder.receive(&header).expect("a receiving step");
    let derived_key = *pending.keys().key();
    let derived_nonce = *pending.keys().nonce();
    responder.commit(pending).expect("commit");

    // §6.1, first half: receiving chain from the replaced local key and the new peer key.
    let dh_recv = reference_dh(&local_ratchet_sk, &remote_pub);
    let (rk_after_receiving, head_of_receiving_chain) = reference_kdf_rk(&initial_rk, &dh_recv);

    // §6.2 for message 0 of that chain, then the message-key expansion.
    let message_key = reference_hmac(&head_of_receiving_chain, &[0x01]);
    let next_receiving_chain = reference_hmac(&head_of_receiving_chain, &[0x02]);
    let (expected_key, expected_nonce) = reference_message_keys(&message_key);
    assert_eq!(derived_key, expected_key, "the message key of §6.2");
    assert_eq!(derived_nonce, expected_nonce, "the nonce of §6.2");
    assert_eq!(
        responder.ckr,
        Some(next_receiving_chain),
        "the receiving chain advanced by exactly one KDF_CK"
    );

    // §6.1, second half: sending chain from the fresh local key and the same peer key.
    let dh_send = reference_dh(&responder.dh_s_sk.to_bytes(), &remote_pub);
    let (expected_rk, expected_sending_chain) = reference_kdf_rk(&rk_after_receiving, &dh_send);
    assert_eq!(
        responder.rk, expected_rk,
        "rk after a step is the second KDF_RK, not the first"
    );
    assert_eq!(responder.cks, Some(expected_sending_chain));

    // The order a shared bug would produce: sending chain first, receiving chain second. Every
    // resulting value differs, so an implementation that swapped the two halves in both paths
    // cannot pass by agreeing with itself.
    let (wrong_rk_1, wrong_sending_chain) = reference_kdf_rk(&initial_rk, &dh_send);
    let (wrong_rk, wrong_receiving_chain) = reference_kdf_rk(&wrong_rk_1, &dh_recv);
    assert_ne!(
        responder.rk, wrong_rk,
        "the wrong order gives a different rk"
    );
    assert_ne!(
        responder.cks,
        Some(wrong_sending_chain),
        "the wrong order gives a different sending chain"
    );
    assert_ne!(
        responder.ckr,
        Some(reference_hmac(&wrong_receiving_chain, &[0x02])),
        "the wrong order gives a different receiving chain"
    );

    // The handshake's own derivation of `rk` is involved too: a step keyed on a different root
    // than §5.3 produces must not match.
    let (other_rk, _) = reference_kdf_rk(&[0x00u8; X25519_KEY_BYTES], &dh_recv);
    assert_ne!(responder.rk, other_rk, "the previous root key is the salt");
}

// ---------------------------------------------------------------------------------------
// 6. Cache age and the exact MAX_SKIP boundary
// ---------------------------------------------------------------------------------------

#[test]
fn the_cache_evicts_by_insertion_age_even_when_the_oldest_key_sorts_last() {
    let mut cache = SkippedKeys::new();
    let oldest_but_largest = [0xffu8; X25519_KEY_BYTES];
    let younger = [0x00u8; X25519_KEY_BYTES];

    // The oldest entry has the largest possible `dh_pub`, so a `BTreeMap` used on its own
    // would evict one of the youngest entries instead.
    cache.insert((oldest_but_largest, 0), Zeroizing::new([0x11u8; 32]));
    for n in 1..=MAX_SKIPPED_KEYS as u32 {
        cache.insert((younger, n), Zeroizing::new([0x22u8; 32]));
    }

    assert_eq!(cache.len(), MAX_SKIPPED_KEYS, "§6.3: the total bound holds");
    assert_eq!(
        cache.order.len(),
        cache.entries.len(),
        "the age queue and the lookup map stay in lockstep"
    );
    assert!(
        cache.get(&(oldest_but_largest, 0)).is_none(),
        "the oldest entry was evicted even though its dh_pub sorts last"
    );
    assert!(
        cache.get(&(younger, 1)).is_some(),
        "the entry a byte-ordered map would have discarded survives"
    );
    assert!(
        cache.get(&(younger, MAX_SKIPPED_KEYS as u32)).is_some(),
        "the newest entry stays"
    );

    // Every id in the queue names a live entry, and every entry is named by the queue.
    for id in cache.order.iter() {
        assert!(
            cache.entries.contains_key(id),
            "the queue names a dead entry"
        );
    }
    for id in cache.entries.keys() {
        assert!(
            cache.order.contains(id),
            "an entry is missing from the queue"
        );
    }

    // A stale position cannot be left behind: removing and re-inserting the same id makes it
    // the youngest entry, not a duplicate.
    let removed = cache.remove(&(younger, 10));
    assert!(removed.is_some(), "the entry was live");
    cache.insert((younger, 10), Zeroizing::new([0x33u8; 32]));
    assert_eq!(cache.len(), MAX_SKIPPED_KEYS);
    assert_eq!(cache.order.len(), cache.entries.len());
    assert_eq!(
        cache
            .order
            .iter()
            .filter(|id| **id == (younger, 10))
            .count(),
        1,
        "the re-inserted id appears once in the age queue"
    );
}

#[test]
fn max_skip_is_inclusive_on_the_in_chain_path_and_on_both_sides_of_a_ratchet_step() {
    let mut pair = Pair::new();
    let chain: Vec<(Header, MessageKeys)> = (0..(MAX_SKIP + 3))
        .map(|_| pair.a.next_message().expect("A can send"))
        .collect();

    // A receiver on the chain, at `nr = 1`.
    let mut base = pair.fresh_responder();
    let pending = base.receive(&chain[0].0).expect("first message");
    base.commit(pending).expect("commit");
    assert_eq!(base.receiving_chain_length(), 1);

    // In-chain: exactly MAX_SKIP keys may be skipped, MAX_SKIP + 1 is a typed error.
    let at_bound = Header::new(*chain[1].0.dh_pub(), chain[1].0.pn(), 1 + MAX_SKIP, false);
    let pending = base.receive(&at_bound).expect("skipping MAX_SKIP keys");
    assert_eq!(
        pending.added.len(),
        MAX_SKIP as usize,
        "exactly MAX_SKIP keys"
    );
    let mut bounded = capture(&base);
    bounded.commit(pending).expect("commit");
    assert_eq!(bounded.skipped_key_count(), MAX_SKIP as usize);

    let before = snapshot(&base);
    let over_bound = Header::new(*chain[1].0.dh_pub(), chain[1].0.pn(), 2 + MAX_SKIP, false);
    assert_eq!(
        base.receive(&over_bound).unwrap_err(),
        RatchetError::TooManySkippedMessages {
            requested: MAX_SKIP + 1,
            max: MAX_SKIP
        },
        "§6.3: the bound is inclusive"
    );
    assert_eq!(snapshot(&base), before, "a rejected skip changed the state");

    // Ratchet step: two chains are skipped at once and each is bounded separately, so one step
    // can add exactly 2 × MAX_SKIP = MAX_SKIPPED_KEYS entries.
    let remote = X25519SecretKey::from([0x5au8; X25519_KEY_BYTES]).public_bytes();
    let both_at_bound = Header::new(remote, 1 + MAX_SKIP, MAX_SKIP, false);
    let pending = base
        .receive(&both_at_bound)
        .expect("both sides at the bound");
    assert_eq!(
        pending.added.len(),
        2 * MAX_SKIP as usize,
        "MAX_SKIP on the chain being closed plus MAX_SKIP on the chain being opened"
    );
    let mut stepped = capture(&base);
    stepped.commit(pending).expect("commit");
    assert_eq!(
        stepped.skipped_key_count(),
        MAX_SKIPPED_KEYS,
        "2 × MAX_SKIP is exactly the cache bound"
    );

    // The chain being closed is bounded on its own.
    let other_remote = X25519SecretKey::from([0x5bu8; X25519_KEY_BYTES]).public_bytes();
    let before = snapshot(&base);
    assert_eq!(
        base.receive(&Header::new(other_remote, 2 + MAX_SKIP, 0, false))
            .unwrap_err(),
        RatchetError::TooManySkippedMessages {
            requested: MAX_SKIP + 1,
            max: MAX_SKIP
        },
        "the pn side of the step is bounded"
    );
    assert_eq!(snapshot(&base), before);

    // The chain being opened is bounded on its own.
    let third_remote = X25519SecretKey::from([0x5cu8; X25519_KEY_BYTES]).public_bytes();
    assert_eq!(
        base.receive(&Header::new(third_remote, 0, 1 + MAX_SKIP, false))
            .unwrap_err(),
        RatchetError::TooManySkippedMessages {
            requested: MAX_SKIP + 1,
            max: MAX_SKIP
        },
        "the n side of the step is bounded"
    );
    assert_eq!(snapshot(&base), before);
}

// ---------------------------------------------------------------------------------------
// 7. Header parser totality and encoder injectivity
// ---------------------------------------------------------------------------------------

#[test]
fn the_header_parser_is_total_at_every_truncation_and_mutation() {
    let valid_header = Header::new([0x07u8; X25519_KEY_BYTES], 0x0102_0304, 0x0506_0708, false);
    let valid = valid_header.to_bytes();

    // Every prefix, 0..=42: 42 parses and is the header, every shorter one is a typed error.
    for length in 0..=HEADER_BYTES {
        if length == HEADER_BYTES {
            assert_eq!(
                Header::from_bytes(&valid[..length])
                    .expect("exactly 42 bytes parses")
                    .to_bytes(),
                valid
            );
        } else {
            assert_eq!(
                Header::from_bytes(&valid[..length]).unwrap_err(),
                RatchetError::HeaderTooShort { actual: length },
                "length {length}"
            );
        }
    }

    // Every single-byte mutation at every position: accepted or a typed error, and an accepted
    // header always re-encodes to exactly its input.
    let mut accepted = std::collections::BTreeSet::new();
    for position in 0..HEADER_BYTES {
        for value in 0..=u8::MAX {
            let mut mutated = valid;
            mutated[position] = value;
            match Header::from_bytes(&mutated) {
                Ok(header) => {
                    assert_eq!(
                        mutated[VERSION_OFFSET], WIRE_VERSION_V4,
                        "position {position} value {value}: accepted a bad version"
                    );
                    assert_eq!(
                        header.flags() & !HEADER_FLAG_USER_AAD,
                        0,
                        "position {position} value {value}: accepted a flag bit other than bit 1"
                    );
                    assert_eq!(
                        header.to_bytes(),
                        mutated,
                        "position {position} value {value}: an accepted header must re-encode"
                    );
                    accepted.insert(mutated);
                }
                Err(error) => match error {
                    RatchetError::UnsupportedVersion(version) => {
                        assert_eq!(position, VERSION_OFFSET);
                        assert_ne!(version, WIRE_VERSION_V4);
                    }
                    RatchetError::UnsupportedFlags(flags) => {
                        assert_eq!(position, FLAGS_OFFSET);
                        assert_ne!(flags & !HEADER_FLAG_USER_AAD, 0);
                    }
                    other => panic!("position {position} value {value}: unexpected {other:?}"),
                },
            }
        }
    }
    assert!(
        !accepted.is_empty(),
        "the sweep accepted nothing, which would make it vacuous"
    );

    // Encoding is injective: no two distinct headers share a byte string, and every header
    // round-trips through both directions.
    let mut seen: std::collections::BTreeMap<[u8; HEADER_BYTES], Header> =
        std::collections::BTreeMap::new();
    for pn in [0u32, 1, MAX_SKIP, u32::MAX] {
        for n in [0u32, 1, MAX_SKIP, u32::MAX - 1] {
            for has_user_aad in [false, true] {
                for fill in [0x00u8, 0x01, 0xff] {
                    let header = Header::new([fill; X25519_KEY_BYTES], pn, n, has_user_aad);
                    let bytes = header.to_bytes();
                    if let Some(existing) = seen.insert(bytes, header) {
                        panic!("two distinct headers share one encoding: {existing:?}");
                    }
                    assert_eq!(
                        Header::from_bytes(&bytes).expect("an encoded header parses"),
                        header,
                        "round trip"
                    );
                }
            }
        }
    }

    // Only flag bit 1 is meaningful, so a header built with `has_user_aad` sets exactly it.
    assert_eq!(Header::new([0u8; X25519_KEY_BYTES], 0, 0, false).flags(), 0);
    assert_eq!(
        Header::new([0u8; X25519_KEY_BYTES], 0, 0, true).flags(),
        HEADER_FLAG_USER_AAD
    );
    assert_eq!(HEADER_FLAG_USER_AAD, 0x02, "bit 1, per §4");
}

// ---------------------------------------------------------------------------------------
// 8. ChainExhausted at the counter bound
// ---------------------------------------------------------------------------------------

#[test]
fn a_full_sending_chain_reports_chain_exhausted_and_takes_no_step() {
    let pair = Pair::new();

    // The public API cannot reach the bound — it needs 2^32 - 1 messages — so the counter is
    // set from inside the module. Everything else happens through the public methods.
    let mut initiator = pair.fresh_initiator();
    initiator.ns = u32::MAX - 1;
    let before = snapshot(&initiator);

    let (last, _keys) = initiator
        .next_message()
        .expect("the last message of the chain");
    assert_eq!(
        last.n(),
        u32::MAX - 1,
        "the highest number a sender ever emits (§4)"
    );
    assert_eq!(initiator.sending_chain_length(), u32::MAX);
    let after = snapshot(&initiator);
    assert_eq!(
        after.rk, before.rk,
        "the last message did not advance the root key"
    );
    assert_eq!(
        after.dh_s_pub, before.dh_s_pub,
        "the last message did not replace the ratchet key"
    );
    assert_eq!(after.pn, before.pn, "no chain was closed");
    assert_eq!(after.ns, u32::MAX);

    // The bound itself: a typed error, and nothing moves.
    let exhausted = snapshot(&initiator);
    assert_eq!(
        initiator.next_message().unwrap_err(),
        RatchetError::ChainExhausted,
        "§6.1: a full sending chain is a typed error, not a unilateral step"
    );
    assert_eq!(
        snapshot(&initiator),
        exhausted,
        "a refused send changed the state"
    );
    assert_eq!(
        initiator.sending_chain_length(),
        u32::MAX,
        "the counter did not wrap"
    );

    // A responder with a sending chain reports exactly the same thing: the error no longer
    // depends on whether a remote ratchet key is known, because there is no step to take.
    let mut responder = pair.fresh_responder();
    let (first, _keys) = pair.fresh_initiator().next_message().expect("a message");
    let pending = responder.receive(&first).expect("a receiving step");
    responder.commit(pending).expect("commit");
    assert!(responder.cks.is_some(), "the responder can send now");
    responder.ns = u32::MAX;
    assert_eq!(
        responder.next_message().unwrap_err(),
        RatchetError::ChainExhausted
    );

    // The three refusals are distinguishable by name and by message: a local chain that is
    // exhausted, a header number no sender may emit, and a replayed message.
    let replay = RatchetError::Replay {
        n: 0,
        chain_length: 1,
    };
    assert_ne!(
        RatchetError::ChainExhausted,
        RatchetError::MessageNumberOutOfRange
    );
    assert_ne!(RatchetError::ChainExhausted, replay);
    let exhaustion = RatchetError::ChainExhausted.to_string();
    let out_of_range = RatchetError::MessageNumberOutOfRange.to_string();
    let replayed = replay.to_string();
    assert_ne!(exhaustion, out_of_range);
    assert_ne!(exhaustion, replayed);
    assert!(
        exhaustion.contains("sending chain"),
        "the message names the local sending chain: {exhaustion}"
    );
    assert!(
        out_of_range.contains("message number"),
        "the message names the header number: {out_of_range}"
    );
    assert!(
        !replayed.contains("sending chain"),
        "a replay is not described as an exhausted chain: {replayed}"
    );
}

#[test]
fn the_receiving_side_refuses_the_counter_bound_instead_of_wrapping() {
    let mut pair = Pair::new();
    let (first, _keys) = pair.a.next_message().expect("A can send");
    let pending = pair.b.receive(&first).expect("first message");
    pair.b.commit(pending).expect("commit");

    // `n = u32::MAX` is not a message number any sender may emit (§4), on either path.
    let before = snapshot(&pair.b);
    let on_the_chain = Header::new(*first.dh_pub(), first.pn(), u32::MAX, false);
    assert_eq!(
        pair.b.receive(&on_the_chain).unwrap_err(),
        RatchetError::MessageNumberOutOfRange,
        "a header number no sender can emit is neither a replay nor an over-eager skip"
    );
    let stranger = X25519SecretKey::from([0x5eu8; X25519_KEY_BYTES]).public_bytes();
    let on_a_step = Header::new(stranger, 0, u32::MAX, false);
    assert_eq!(
        pair.b.receive(&on_a_step).unwrap_err(),
        RatchetError::MessageNumberOutOfRange,
        "the same on the ratchet-step path"
    );
    assert_eq!(
        snapshot(&pair.b),
        before,
        "a refused header changed the state"
    );

    // An exhausted receiving chain refuses everything on it as a replay and never wraps.
    pair.b.nr = u32::MAX;
    let before = snapshot(&pair.b);
    assert_eq!(
        pair.b.receive(&first).unwrap_err(),
        RatchetError::Replay {
            n: 0,
            chain_length: u32::MAX
        },
        "an exhausted chain has no further message numbers"
    );
    assert_eq!(
        snapshot(&pair.b),
        before,
        "the receiving counter did not wrap"
    );
    assert_eq!(pair.b.receiving_chain_length(), u32::MAX);
}

// ---------------------------------------------------------------------------------------
// 9. HMAC against RFC 4231
// ---------------------------------------------------------------------------------------

#[test]
fn hmac_matches_rfc4231_vectors_computed_outside_this_crate() {
    // Expected bytes produced with OpenSSL's HMAC-SHA-256 (RFC 4231 §4.2–§4.8), not with this
    // crate. Both the module's `hmac_sha256` and the test-local reference are pinned to them,
    // so the reference used by the root-ratchet test above is itself checked.
    let case_3_data = [0xddu8; 50];
    let case_4_key: [u8; 25] = core::array::from_fn(|index| index as u8 + 1);
    let case_4_data = [0xcdu8; 50];
    let long_key = [0xaau8; 131];

    let cases: [(&[u8], &[u8], [u8; SHA256_BYTES]); 6] = [
        (
            &[0x0bu8; 20],
            b"Hi There",
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
                0x2e, 0x32, 0xcf, 0xf7,
            ],
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43,
            ],
        ),
        (
            &[0xaau8; 20],
            &case_3_data,
            [
                0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46, 0x85, 0x4d, 0xb8, 0xeb, 0xd0, 0x91,
                0x81, 0xa7, 0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22, 0xd9, 0x63, 0x55, 0x14,
                0xce, 0xd5, 0x65, 0xfe,
            ],
        ),
        (
            &case_4_key,
            &case_4_data,
            [
                0x82, 0x55, 0x8a, 0x38, 0x9a, 0x44, 0x3c, 0x0e, 0xa4, 0xcc, 0x81, 0x98, 0x99, 0xf2,
                0x08, 0x3a, 0x85, 0xf0, 0xfa, 0xa3, 0xe5, 0x78, 0xf8, 0x07, 0x7a, 0x2e, 0x3f, 0xf4,
                0x67, 0x29, 0x66, 0x5b,
            ],
        ),
        (
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            [
                0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
                0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
                0x0e, 0xe3, 0x7f, 0x54,
            ],
        ),
        (
            &long_key,
            b"This is a test using a larger than block-size key and a larger than block-size data. \
              The key needs to be hashed before being used by the HMAC algorithm.",
            [
                0x9b, 0x09, 0xff, 0xa7, 0x1b, 0x94, 0x2f, 0xcb, 0x27, 0x63, 0x5f, 0xbc, 0xd5, 0xb0,
                0xe9, 0x44, 0xbf, 0xdc, 0x63, 0x64, 0x4f, 0x07, 0x13, 0x93, 0x8a, 0x7f, 0x51, 0x53,
                0x5c, 0x3a, 0x35, 0xe2,
            ],
        ),
    ];

    for (index, (key, message, expected)) in cases.iter().enumerate() {
        assert_eq!(
            hmac_sha256(key, message).expect("any key length is accepted"),
            *expected,
            "RFC 4231 case {} through the module",
            index + 1
        );
        assert_eq!(
            reference_hmac(key, message),
            *expected,
            "RFC 4231 case {} through the test-local reference",
            index + 1
        );
    }
}
