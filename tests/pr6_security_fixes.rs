//! Regression tests for the Fase 0 security fixes.
//!
//! Each test here fails against the pre-fix code and passes after it:
//! - `replay_window_*`  -> nonce reuse from a deterministic counter nonce with a static key
//! - `snapshot_import_*` -> epoch semantics / snapshot rollback
//! - `dual_slot_*`       -> unauthenticated generation header forcing a fallback to an old slot
//! - `chrono_*`          -> self-reflection because TX and RX derivation were identical

use std::collections::HashSet;

use cripto_endevs_comunity::{
    ChronoMeshNode, CryptoNugget, DualSlotContainer, Error, MasterSeed, ReplayWindowChannel, Role,
};

fn wrap_key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

// ---------------------------------------------------------------------------
// Nonce handling in ReplayWindowChannel
// ---------------------------------------------------------------------------

#[test]
fn replay_window_nonce_differs_across_instances_with_same_seed() {
    let seed = MasterSeed::generate();
    let mut first = ReplayWindowChannel::new(&seed, Role::Initiator, 64).unwrap();
    let mut second = ReplayWindowChannel::new(&seed, Role::Initiator, 64).unwrap();

    let a = first.seal(b"mensaje", b"").unwrap();
    let b = second.seal(b"mensaje", b"").unwrap();

    // Same static key, both start at sequence 0: the nonces MUST still differ, otherwise the
    // (key, nonce) pair repeats and AES-GCM reuses its keystream.
    assert_eq!(a.sequence, b.sequence);
    assert_ne!(
        a.nonce, b.nonce,
        "nonce reused across two instances of the same channel => GCM keystream reuse"
    );
}

#[test]
fn replay_window_never_repeats_a_nonce_within_one_channel() {
    let seed = MasterSeed::generate();
    let mut channel = ReplayWindowChannel::new(&seed, Role::Initiator, 64).unwrap();

    let mut seen: HashSet<[u8; 12]> = HashSet::new();
    for _ in 0..128 {
        let packet = channel.seal(b"x", b"").unwrap();
        assert!(
            seen.insert(packet.nonce),
            "duplicate nonce inside one channel"
        );
    }
}

// ---------------------------------------------------------------------------
// Snapshot epoch semantics
// ---------------------------------------------------------------------------

#[test]
fn snapshot_export_does_not_desynchronize_the_peer() {
    let seed = MasterSeed::generate();
    let wrap = wrap_key(0x11);
    let mut alice = CryptoNugget::new_with_context(&seed, Role::Initiator, b"pr6/epoch");
    let mut bob = CryptoNugget::new_with_context(&seed, Role::Responder, b"pr6/epoch");

    // Exporting is observing state, not advancing it. Two exports with no receive in between
    // must leave the peer able to decrypt the next message.
    let _ = alice.export_state(&wrap).unwrap();
    let _ = alice.export_state(&wrap).unwrap();

    let packet = alice.cifrar("hola").unwrap();
    assert_eq!(bob.descifrar(&packet).unwrap(), "hola");
}

#[test]
fn snapshot_import_still_works_with_default_floor() {
    let seed = MasterSeed::generate();
    let wrap = wrap_key(0x22);
    let mut alice = CryptoNugget::new_with_context(&seed, Role::Initiator, b"pr6/import");
    let snapshot = alice.export_state(&wrap).unwrap();

    assert!(CryptoNugget::import_state(&snapshot, &wrap, b"pr6/import").is_ok());
}

#[test]
fn snapshot_import_monotonic_blocks_replay_of_an_old_snapshot() {
    let seed = MasterSeed::generate();
    let wrap = wrap_key(0x33);
    let mut alice = CryptoNugget::new_with_context(&seed, Role::Initiator, b"pr6/rollback");
    let snapshot = alice.export_state(&wrap).unwrap();

    // A floor at or above the resumed epoch means this snapshot is a rollback: reject it.
    assert!(matches!(
        CryptoNugget::import_state_monotonic(&snapshot, &wrap, b"pr6/rollback", u64::MAX),
        Err(Error::Autenticacion)
    ));
}

// ---------------------------------------------------------------------------
// Dual slot generation authentication
// ---------------------------------------------------------------------------

#[test]
fn dual_slot_ignores_tampered_header_generation() {
    let wrap = wrap_key(0x44);
    let mut container = DualSlotContainer::new();

    let first_gen = container.commit_state(b"old-state", &wrap).unwrap();
    let second_gen = container.commit_state(b"new-state", &wrap).unwrap();
    assert_eq!((first_gen, second_gen), (1, 2));

    let mut bytes = container.to_bytes().unwrap();
    let len_a = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let generation_b_offset = 16 + len_a;

    // Attacker inflates the unauthenticated header counter of slot B so a naive implementation
    // distrusts slot B and falls back to the older slot A.
    bytes[generation_b_offset..generation_b_offset + 8].copy_from_slice(&999u64.to_be_bytes());

    let tampered = DualSlotContainer::from_bytes(&bytes).unwrap();
    let (generation, data) = tampered.recover_latest_valid(&wrap).unwrap();

    assert_eq!(generation, 2, "must recover the newest authenticated slot");
    assert_eq!(data, b"new-state");
}

// ---------------------------------------------------------------------------
// ChronoMesh self-reflection
// ---------------------------------------------------------------------------

#[test]
fn chrono_rejects_a_packet_reflected_to_its_own_sender() {
    let seed = MasterSeed::generate();
    let node = ChronoMeshNode::new(&seed, b"pr6/mesh", 7, 1, 5_000);

    let packet = node.seal_realtime(b"hola", b"", 10_000).unwrap();

    // Same node_id, therefore identical key and nonce derivation: without an origin check this
    // packet would authenticate against its own sender.
    assert!(matches!(
        node.open_realtime(&packet, b"", 10_000),
        Err(Error::Autenticacion)
    ));
}

#[test]
fn chrono_still_delivers_between_distinct_nodes() {
    let seed = MasterSeed::generate();
    let alice = ChronoMeshNode::new(&seed, b"pr6/mesh", 7, 1, 5_000);
    let bob = ChronoMeshNode::new(&seed, b"pr6/mesh", 9, 1, 5_000);

    let packet = alice.seal_realtime(b"hola", b"", 10_000).unwrap();
    assert_eq!(bob.open_realtime(&packet, b"", 10_000).unwrap(), b"hola");
}
