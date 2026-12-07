//! Regression tests for the crash-recovery path and for the live/take-offline split.
//!
//! Context: rejecting `packet.node_id == self.node_id` in `open_persisted_record` was a
//! regression. That entry point exists precisely so a node can re-read what it wrote before a
//! crash, and a node that restarts keeps its own `node_id`. The self-origin rejection belongs
//! only on the live receive path, where the packet really does come from the network.

use std::panic::catch_unwind;

use cripto_endevs_comunity::{
    ChronoMeshNode, ChronoWalJournal, CryptoNugget, Error, MasterSeed, Role,
};

#[test]
fn restarting_node_reads_its_own_persisted_record() {
    let seed = MasterSeed::generate();
    let node = ChronoMeshNode::new(&seed, b"pr7/mesh", 7, 1, 5_000);
    let packet = node.seal_realtime(b"hola", b"", 10_000).unwrap();

    // Same seed, same node_id, later clock: this is a process that crash-restarted.
    let rebooted = ChronoMeshNode::new(&seed, b"pr7/mesh", 7, 1, 30_000);
    assert_eq!(
        rebooted.open_persisted_record(&packet, b"").unwrap(),
        b"hola"
    );
}

#[test]
fn restarting_node_decrypts_its_own_wal() {
    let seed = MasterSeed::generate();
    let node = ChronoMeshNode::new(&seed, b"pr7/wal", 3, 1, 5_000);
    let packet = node.seal_realtime(b"registro", b"", 10_000).unwrap();

    let mut journal = ChronoWalJournal::new();
    let frame = journal.encode_append_frame(&packet).unwrap();
    let report = ChronoWalJournal::recover_from_bytes(&frame).unwrap();

    let rebooted = ChronoMeshNode::new(&seed, b"pr7/wal", 3, 1, 30_000);
    let recovered = ChronoWalJournal::decrypt_recovered_wal(&rebooted, &report, b"").unwrap();
    assert_eq!(recovered.len(), 1);
}

#[test]
fn live_receive_still_rejects_self_origin() {
    let seed = MasterSeed::generate();
    let node = ChronoMeshNode::new(&seed, b"pr7/live", 7, 1, 5_000);
    let packet = node.seal_realtime(b"hola", b"", 10_000).unwrap();

    // The live path must keep refusing its own traffic: this is the self-reflection fix.
    assert!(matches!(
        node.open_realtime(&packet, b"", 10_000),
        Err(Error::Autenticacion)
    ));
}

#[test]
fn a_peer_still_receives_on_the_live_path() {
    let seed = MasterSeed::generate();
    let alice = ChronoMeshNode::new(&seed, b"pr7/live", 7, 1, 5_000);
    let bob = ChronoMeshNode::new(&seed, b"pr7/live", 9, 1, 5_000);

    let packet = alice.seal_realtime(b"hola", b"", 10_000).unwrap();
    assert_eq!(bob.open_realtime(&packet, b"", 10_000).unwrap(), b"hola");
}

#[test]
fn snapshot_import_never_panics_on_any_truncation() {
    let seed = MasterSeed::generate();
    let wrap = [0x77u8; 32];
    let mut node = CryptoNugget::new_with_context(&seed, Role::Initiator, b"pr7/fuzz");
    let snapshot = node.export_state(&wrap).unwrap();

    for cut in 0..snapshot.len() {
        let prefix = snapshot[..cut].to_vec();
        let outcome = catch_unwind(move || {
            let _ = CryptoNugget::import_state(&prefix, &wrap, b"pr7/fuzz");
        });
        assert!(outcome.is_ok(), "import_state panicked at length {cut}");
    }
}

#[test]
fn snapshot_export_writes_v3_and_resume_advances_once() {
    let seed = MasterSeed::generate();
    let wrap = [0x88u8; 32];
    let mut node = CryptoNugget::new_with_context(&seed, Role::Initiator, b"pr7/v3");
    let snapshot = node.export_state(&wrap).unwrap();

    assert_eq!(snapshot[4], 3, "export_state must write snapshot v3");

    // Floor 0 accepts; a floor at the resumed epoch rejects the same bytes as a rollback.
    assert!(CryptoNugget::import_state_monotonic(&snapshot, &wrap, b"pr7/v3", 0).is_ok());
    assert!(CryptoNugget::import_state_monotonic(&snapshot, &wrap, b"pr7/v3", 1).is_err());
}
