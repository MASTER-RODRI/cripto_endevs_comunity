//! PR4 — ReplayWindowChannel.

use cripto_endevs_comunity::{CryptoNugget, Error, MasterSeed, Mode, ReplayWindowChannel, Role};

fn pareja(window: u64) -> (ReplayWindowChannel, ReplayWindowChannel) {
    let seed = MasterSeed::generate();
    let alice = ReplayWindowChannel::new(&seed, Role::Initiator, window).unwrap();
    let bob = ReplayWindowChannel::new(&seed, Role::Responder, window).unwrap();
    (alice, bob)
}

#[test]
fn replay_window_accepts_out_of_order_within_window() {
    let (mut alice, mut bob) = pareja(64);
    let p0 = alice.seal(b"zero", b"").unwrap();
    let p1 = alice.seal(b"one", b"").unwrap();
    let p2 = alice.seal(b"two", b"").unwrap();

    assert_eq!(bob.open(&p2, b"").unwrap(), b"two");
    assert_eq!(bob.open(&p0, b"").unwrap(), b"zero");
    assert_eq!(bob.open(&p1, b"").unwrap(), b"one");
}

#[test]
fn replay_window_rejects_repeated_packet() {
    let (mut alice, mut bob) = pareja(64);
    let packet = alice.seal(b"once", b"").unwrap();

    assert_eq!(bob.open(&packet, b"").unwrap(), b"once");
    assert!(matches!(bob.open(&packet, b""), Err(Error::Repetido)));
}

#[test]
fn replay_window_rejects_below_window() {
    let (mut alice, mut bob) = pareja(4);
    let packets: Vec<_> = (0..6)
        .map(|i| alice.seal(format!("msg-{i}").as_bytes(), b"").unwrap())
        .collect();

    assert_eq!(bob.open(&packets[5], b"").unwrap(), b"msg-5");
    assert!(matches!(
        bob.open(&packets[0], b""),
        Err(Error::FueraDeOrden)
    ));
}

#[test]
fn replay_window_aad_mismatch_does_not_mark_seen() {
    let (mut alice, mut bob) = pareja(64);
    let packet = alice.seal(b"secret", b"tenant:A").unwrap();

    assert!(matches!(
        bob.open(&packet, b"tenant:B"),
        Err(Error::Autenticacion)
    ));
    assert_eq!(bob.open(&packet, b"tenant:A").unwrap(), b"secret");
}

#[test]
fn replay_window_context_isolation() {
    let seed = MasterSeed::generate();
    let mut alice =
        ReplayWindowChannel::new_with_context(&seed, Role::Initiator, b"a/v1", 64).unwrap();
    let mut bob =
        ReplayWindowChannel::new_with_context(&seed, Role::Responder, b"b/v1", 64).unwrap();

    let packet = alice.seal(b"secret", b"").unwrap();
    assert!(matches!(bob.open(&packet, b""), Err(Error::Autenticacion)));
}

#[test]
fn replay_window_rejects_invalid_window_sizes() {
    let seed = MasterSeed::generate();
    assert!(matches!(
        ReplayWindowChannel::new(&seed, Role::Initiator, 0),
        Err(Error::ModoInvalido)
    ));
    assert!(matches!(
        ReplayWindowChannel::new(&seed, Role::Initiator, 129),
        Err(Error::ModoInvalido)
    ));
}

#[test]
fn builder_can_construct_replay_window_channel() {
    let seed = MasterSeed::generate();
    let mut alice = CryptoNugget::builder(&seed, Role::Initiator)
        .mode(Mode::ReplayWindowChannel { window: 64 })
        .build_replay_window()
        .unwrap();
    let mut bob = CryptoNugget::builder(&seed, Role::Responder)
        .mode(Mode::ReplayWindowChannel { window: 64 })
        .build_replay_window()
        .unwrap();

    let packet = alice.seal(b"builder", b"").unwrap();
    assert_eq!(bob.open(&packet, b"").unwrap(), b"builder");
}

#[test]
fn replay_window_tampered_nonce_fails_authentication() {
    let (mut alice, mut bob) = pareja(64);
    let mut packet = alice.seal(b"secret", b"").unwrap();
    packet.nonce[0] ^= 0x42;
    assert!(matches!(bob.open(&packet, b""), Err(Error::Autenticacion)));
}

#[test]
fn replay_window_debug_redacts_keys() {
    let seed = MasterSeed::generate();
    let channel = ReplayWindowChannel::new(&seed, Role::Initiator, 64).unwrap();
    let debug = format!("{channel:?}");
    assert!(debug.contains("redacted"));
    assert!(!debug.contains(seed.export_transfer_token().as_str()));
}

// ---------------------------------------------------------------------------------------------
// Per-key message ceiling (security-hardening-0.4 / T6, spec S4).
//
// The real ceiling is `MAX_MESSAGES_PER_KEY` = 2^30, unreachable from a test: 2^30 real `seal`
// calls do not fit in bounded time. The `#[doc(hidden)]` `new_with_message_limit` seam pins the
// ceiling to a small value instead, so these tests exercise the actual cut-off rather than a
// simulation of it.
// ---------------------------------------------------------------------------------------------

#[test]
fn replay_window_send_stops_at_message_ceiling() {
    let seed = MasterSeed::generate();
    let mut alice =
        ReplayWindowChannel::new_with_message_limit(&seed, Role::Initiator, 64, 3).unwrap();

    let sequences: Vec<u64> = (0..3)
        .map(|i| {
            alice
                .seal(format!("msg-{i}").as_bytes(), b"")
                .unwrap()
                .sequence
        })
        .collect();
    assert_eq!(sequences, vec![0, 1, 2], "sends below the ceiling succeed");

    // The send at the ceiling fails with the new error and the channel state does not advance: the
    // sequence and the message counter stay put, so the rejection neither consumes budget nor
    // leaves a gap the sender could send past.
    let before = format!("{alice:?}");
    assert!(matches!(
        alice.seal(b"over-the-ceiling", b""),
        Err(Error::LimiteMensajesPorClave)
    ));
    assert_eq!(
        format!("{alice:?}"),
        before,
        "the rejection does not advance the state"
    );

    // And the channel stays closed: the ceiling is a hard stop, not a recoverable hiccup.
    assert!(matches!(
        alice.seal(b"still-over", b""),
        Err(Error::LimiteMensajesPorClave)
    ));
}

#[test]
fn replay_window_receive_stops_at_message_ceiling() {
    let seed = MasterSeed::generate();
    // Each direction carries its own counter: the sender has room to spare and the receiver runs
    // out after two authenticated packets.
    let mut alice =
        ReplayWindowChannel::new_with_message_limit(&seed, Role::Initiator, 64, 16).unwrap();
    let mut bob =
        ReplayWindowChannel::new_with_message_limit(&seed, Role::Responder, 64, 2).unwrap();

    let p0 = alice.seal(b"zero", b"").unwrap();
    let p1 = alice.seal(b"one", b"").unwrap();
    let p2 = alice.seal(b"two", b"").unwrap();

    assert_eq!(bob.open(&p0, b"").unwrap(), b"zero");

    // A tampered packet fails authentication and consumes no budget: if it did, an attacker could
    // burn the receiver's ceiling by injecting garbage.
    let mut forged = p1.clone();
    forged.nonce[0] ^= 0x01;
    assert!(matches!(bob.open(&forged, b""), Err(Error::Autenticacion)));

    assert_eq!(bob.open(&p1, b"").unwrap(), b"one");

    // At the ceiling the receiver refuses to decrypt the next packet and its state does not change:
    // the packet is neither marked seen nor counted as a message.
    let before = format!("{bob:?}");
    assert!(matches!(
        bob.open(&p2, b""),
        Err(Error::LimiteMensajesPorClave)
    ));
    assert_eq!(
        format!("{bob:?}"),
        before,
        "the rejection does not advance the state"
    );
}

#[test]
fn replay_window_ordinary_volume_still_behaves() {
    let (mut alice, mut bob) = pareja(64);

    // The default constructor carries the documented 2^30 ceiling: the new counter does not move
    // the default.
    assert!(
        format!("{alice:?}").contains("max_messages: 1073741824"),
        "the default ceiling is 2^30"
    );

    let packets: Vec<_> = (0..4)
        .map(|i| alice.seal(format!("msg-{i}").as_bytes(), b"").unwrap())
        .collect();
    assert_eq!(
        packets.iter().map(|p| p.sequence).collect::<Vec<_>>(),
        vec![0, 1, 2, 3],
        "the sequence is still contiguous from zero"
    );

    // Out-of-order delivery inside the window.
    assert_eq!(bob.open(&packets[3], b"").unwrap(), b"msg-3");
    assert_eq!(bob.open(&packets[0], b"").unwrap(), b"msg-0");
    assert_eq!(bob.open(&packets[2], b"").unwrap(), b"msg-2");
    assert_eq!(bob.missing_in_window_count(), 1);
    assert_eq!(bob.open(&packets[1], b"").unwrap(), b"msg-1");
    assert_eq!(bob.missing_in_window_count(), 0);

    // A repeat is still rejected by the anti-replay window, not by the ceiling.
    assert!(matches!(bob.open(&packets[3], b""), Err(Error::Repetido)));

    // And the channel still sends after all of the above: the counter has no off-by-one that cuts
    // ordinary volume short.
    let extra = alice.seal(b"extra", b"").unwrap();
    assert_eq!(extra.sequence, 4);
    assert_eq!(bob.open(&extra, b"").unwrap(), b"extra");
}
