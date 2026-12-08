//! Minimal, runnable `pq` session: PQXDH handshake, Double Ratchet, wire v4.
//!
//! ```text
//! cargo run --example pq_quickstart
//! ```
//!
//! The steps below are the ones an application performs, in the order it performs them: publish
//! a signed prekey bundle as bytes, parse those bytes back on the other side, run the §5 PQXDH
//! handshake, build the two §7 sessions, then seal and open one message in each direction.
//! `docs/PROTOCOL.md` is the normative reference; this file is the smallest code that exercises
//! it end to end, and every step is public API only.
//!
//! The identities come from fixed seeds so the example is reproducible. A real application uses
//! `Identity::generate()`, which draws from the operating system.
//!
//! The body is gated behind the `pq` feature (on by default), because
//! `--no-default-features` builds a crate in which this module does not exist.

#[cfg(feature = "pq")]
use cripto_endevs_comunity::pq::{
    HEADER_BYTES, Header, IDENTITY_SEED_BYTES, Identity, PreKeyBundle, SessionState, SignedPreKey,
    X25519_KEY_BYTES, X25519SecretKey, accept_initial, initial_message, open, seal,
};

#[cfg(feature = "pq")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Two long-term identities: each is an X25519 key, an ML-KEM-768 key and an Ed25519
    //    signing key (§3). The fingerprint is what a human compares out of band.
    let alice_identity = Identity::from_seed(&[0x11; IDENTITY_SEED_BYTES]);
    let bob_identity = Identity::from_seed(&[0x22; IDENTITY_SEED_BYTES]);
    println!("alice fingerprint {}", hex(&alice_identity.fingerprint()));
    println!("bob   fingerprint {}", hex(&bob_identity.fingerprint()));

    // 2. Bob publishes a signed prekey: his X25519 prekey, signed by his identity key over
    //    `spk_id ‖ spk_dh` (§3.1), wrapped in the bundle a server would serve.
    const SIGNED_PREKEY_ID: u32 = 1;
    let bob_signed_prekey = X25519SecretKey::generate()?;
    let signed_prekey = SignedPreKey::sign(
        &bob_identity,
        SIGNED_PREKEY_ID,
        bob_signed_prekey.public_bytes(),
    );
    let bundle = PreKeyBundle::new(&bob_identity, &signed_prekey, None)?;

    // 3. The bundle travels to Alice as bytes, and Alice parses them back — the real wire path.
    //    Parsing verifies `spk_sig`, which proves the prekey belongs to whoever controls
    //    `ik_sig`; it does *not* authenticate that identity (§3.4). Only the fingerprint does,
    //    and only when someone actually compares it.
    let published = bundle.to_bytes();
    let parsed = PreKeyBundle::from_bytes(&published)?;
    println!(
        "prekey bundle {} bytes, parsed back by alice",
        published.len()
    );

    // 4. The §5 PQXDH handshake. The ephemeral key must be fresh for this handshake and never
    //    reused; `initial_message` mixes three X25519 outputs (four with a one-time prekey) and
    //    an ML-KEM-768 encapsulation into one hybrid session key.
    let alice_ephemeral = X25519SecretKey::generate()?;
    let (message, alice_secrets) = initial_message(&alice_identity, &parsed, &alice_ephemeral)?;
    let message_bytes = message.to_bytes();
    let accepted = accept_initial(
        &bob_identity,
        SIGNED_PREKEY_ID,
        &bob_signed_prekey,
        None,
        &message_bytes,
    )?;
    let bob_secrets = accepted.into_session();
    println!("initial message {} bytes, accepted", message_bytes.len());

    // §5.3: both sides must land on the same session key, or nothing below can work. This
    // cannot fail for the two states built here; it is the handshake's core invariant.
    assert_eq!(alice_secrets.root_key(), bob_secrets.root_key());

    // 5. The two §7 sessions. `for_responder` takes Bob's *local signed-prekey secret* — the
    //    secret half of the prekey the handshake was addressed to — not the peer's ratchet key.
    //    The session secrets carry Bob's own `spk_dh` as the initial ratchet key, so a peer key
    //    here is rejected rather than silently desynchronising the session (§5.3).
    let mut alice = SessionState::for_initiator(&alice_secrets)?;
    let mut bob = SessionState::for_responder(&bob_secrets, &bob_signed_prekey)?;

    // 6. Alice -> Bob. `seal` takes the next message key from the sending chain (§6.2) and
    //    frames the fixed 42-byte header followed by ciphertext and tag (§4).
    let packet = seal(&mut alice, b"hello bob, this is post-quantum", b"")?;
    let header = Header::from_bytes(
        packet
            .get(..HEADER_BYTES)
            .ok_or("a sealed packet is always at least a header long")?,
    )?;
    println!(
        "alice -> bob {} bytes: dh_pub {} pn {} n {}",
        packet.len(),
        hex(header.dh_pub()),
        header.pn(),
        header.n()
    );
    let opened = open(&mut bob, &packet, b"")?;
    println!("bob opened: {}", String::from_utf8(opened)?);

    // 7. Bob -> Alice. Bob had no sending chain until he received a message (§5.3), so this is
    //    his first message, and it carries a fresh ratchet key of his own. Opening it moves
    //    Alice's ratchet one full step: receiving chain, new local key, new sending chain.
    let packet = seal(&mut bob, b"hello alice, the handshake completed", b"")?;
    let opened = open(&mut alice, &packet, b"")?;
    println!("alice opened: {}", String::from_utf8(opened)?);
    println!(
        "alice after receipt: nr={} ns={} skipped={}",
        alice.receiving_chain_length(),
        alice.sending_chain_length(),
        alice.skipped_key_count()
    );

    // 8. Receiving is two phase (§7.1), and this is what that buys. `open` derives the message
    //    key, authenticates, and only then commits, so a packet the attacker chose must be
    //    refused *and leave every counter where it was*. Send a third message, damage a copy,
    //    and watch the session stay put.
    let packet = seal(&mut alice, b"a third message, to prove the point", b"")?;
    let before = (
        bob.sending_chain_length(),
        bob.receiving_chain_length(),
        bob.skipped_key_count(),
    );
    let mut damaged = packet.clone();
    if let Some(byte) = damaged.last_mut() {
        // `seal` always emits header plus tag, so the buffer is never empty.
        *byte ^= 0x01;
    }
    match open(&mut bob, &damaged, b"") {
        Ok(_) => return Err("a damaged packet must not authenticate".into()),
        Err(error) => println!("damaged packet refused: {error}"),
    }
    let after = (
        bob.sending_chain_length(),
        bob.receiving_chain_length(),
        bob.skipped_key_count(),
    );
    // Nothing moved: no counter, no chain key, no skipped key. The forged header of §7.1 is
    // harmless for exactly this reason. The genuine packet still opens.
    assert_eq!(before, after, "a rejected packet must not move the session");
    let opened = open(&mut bob, &packet, b"")?;
    println!("bob opened: {}", String::from_utf8(opened)?);

    // 9. §7: a session survives a restart as sealed state. The wrap key comes from the
    //    application's own storage and this module derives nothing; `state_epoch` is the
    //    caller's monotonic counter, not a session field, and an import at or below the
    //    caller's floor is rejected so an old blob cannot be replayed.
    let wrap_key = [0x42u8; X25519_KEY_BYTES];
    let sealed = bob.export_sealed(&wrap_key, 1)?;
    let (restored, epoch) = SessionState::import_sealed(&sealed, &wrap_key, 0)?;
    assert_eq!(epoch, 1);
    assert_eq!(restored.sending_chain_length(), bob.sending_chain_length());
    println!(
        "bob session sealed into {} bytes at epoch {epoch}",
        sealed.len()
    );

    println!("pq quickstart: two directions, one ratchet step each, all authenticated");
    Ok(())
}

/// Prints bytes as lowercase hex.
#[cfg(feature = "pq")]
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a `String` cannot fail; the `Result` is the trait's, not a real outcome.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Without the `pq` feature there is no module to demonstrate.
#[cfg(not(feature = "pq"))]
fn main() {
    println!(
        "This example is empty because it was built with --no-default-features: the `pq` \
         module does not exist in this configuration, so there is no post-quantum session to \
         show. Re-run `cargo run --example pq_quickstart` with the default features, where `pq` \
         is enabled."
    );
}
