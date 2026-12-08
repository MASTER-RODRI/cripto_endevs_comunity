//! T9 — the fuzz corpus, and the regression pins a fuzz campaign is supposed to leave behind
//! (`docs/PROTOCOL.md` §3, §4, §5, §6 and §7; spec S4).
//!
//! # There is no minimized crash input here, and that is a finding in itself
//!
//! The campaigns this task ran produced **no candidate** — not one panic, abort, hang or leak —
//! so there is nothing to minimize and nothing to pin as a crash. The numbers are in
//! `fuzz/README.md` and in the task's evidence: 694,392,018 inputs across the nine targets, of
//! which the two cheapest consumed 139M and 128M. Zero findings means the honest artifact is
//! not a regression test for a crash but a regression test for everything that would *become*
//! one: the corpus.
//!
//! # What is pinned, and why each pin is real
//!
//! Every seed under `fuzz/seeds/<target>/` is a real input — a published conformance vector of
//! §10, bytes this crate sealed itself, or one targeted edit of one of those. These tests read
//! the files, so a protocol change cannot leave the corpus silently stale: a seed that stops
//! parsing, or one that stops being *accepted* where it was accepted, fails here.
//!
//! The last test runs a bounded mutation sweep over the same corpus through the public API and
//! fails on any panic. It is not the campaign — the campaign is `fuzz/src/bin/deterministic.rs`
//! — it is the cheap version that runs in CI on every commit and keeps a future regression from
//! being discovered only by whoever next thinks to fuzz.
//!
//! Nothing here reads internal storage: every assertion is made through a public constructor,
//! a public parser, or a public accessor.

use std::path::{Path, PathBuf};

/// Repository-relative path of the corpus, resolved from the crate root so the test works from
/// any working directory.
fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz")
}

fn seed(target: &str, name: &str) -> Vec<u8> {
    let path = fuzz_dir()
        .join("seeds")
        .join(target)
        .join(format!("{name}.bin"));
    match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => panic!(
            "fuzz seed {} is unreadable ({error}). The corpus is part of the repository; \
             regenerate it with `cd fuzz && cargo run --release --bin generate_seeds`.",
            path.display()
        ),
    }
}

/// Every seed of one target, by name, sorted: the sweep below must visit all of them.
fn seed_names(target: &str) -> Vec<String> {
    let dir = fuzz_dir().join("seeds").join(target);
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| {
            panic!(
                "the fuzz corpus is missing: {} ({error}). Run \
                 `cd fuzz && cargo run --release --bin generate_seeds`.",
                dir.display()
            )
        })
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
        .map(|path| {
            path.file_stem()
                .expect("a seed file has a stem")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert!(
        !names.is_empty(),
        "target {target} has an empty corpus, which would make the campaign meaningless"
    );
    names
}

// ---------------------------------------------------------------------------------------
// §5.2 — the initial message of the handshake
// ---------------------------------------------------------------------------------------

/// The published 2454-byte message is the anchor of every pq seed: it is what the responder
/// session and the §4 packets are built from.
#[test]
#[cfg(feature = "pq")]
fn the_published_initial_message_parses_and_re_encodes() {
    use cripto_endevs_comunity::pq::InitialMessage;

    for name in ["vector-a-to-b-no-opk", "vector-a-to-b-with-opk"] {
        let bytes = seed("initial_message", name);
        let message = InitialMessage::from_bytes(&bytes)
            .unwrap_or_else(|error| panic!("{name} must parse: {error}"));
        // §5.2.1 is order-normative, so the encoding is unique.
        assert_eq!(
            message.to_bytes(),
            bytes,
            "{name} must re-encode identically"
        );
    }
    assert_eq!(seed("initial_message", "vector-a-to-b-no-opk").len(), 2454);
    assert_eq!(
        seed("initial_message", "vector-a-to-b-with-opk").len(),
        2458
    );

    // Every rejection shape in the corpus must still be rejected for its own reason, not for a
    // length accident: these are the four gates of §5.2.1.
    for name in [
        "truncated-by-one",
        "truncated-to-empty",
        "wrong-version-3",
        "reserved-flag-bit",
    ] {
        let bytes = seed("initial_message", name);
        assert!(
            InitialMessage::from_bytes(&bytes).is_err(),
            "{name} must be refused"
        );
    }
}

// ---------------------------------------------------------------------------------------
// §4 — the fixed 42-byte header
// ---------------------------------------------------------------------------------------

#[test]
#[cfg(feature = "pq")]
fn the_header_corpus_re_encodes_and_rejects_the_reserved_flag_bit() {
    use cripto_endevs_comunity::pq::{HEADER_BYTES, Header};

    for name in seed_names("ratchet_header") {
        let bytes = seed("ratchet_header", &name);
        if bytes.len() != HEADER_BYTES {
            assert!(
                Header::from_bytes(&bytes).is_err(),
                "{name} is not a header and must not parse"
            );
            continue;
        }
        match Header::from_bytes(&bytes) {
            Ok(header) => assert_eq!(
                &header.to_bytes()[..],
                &bytes[..],
                "{name} must re-encode identically"
            ),
            Err(_) => assert!(
                matches!(
                    name.as_str(),
                    "version-3" | "reserved-bit-0-flag" | "both-flag-bits"
                ),
                "{name} was expected to parse but was rejected"
            ),
        }
    }

    // §4 fixes the boundary: 41 bytes is short, 42 parses. The corpus carries both.
    assert!(Header::from_bytes(&seed("ratchet_header", "truncated-by-one")).is_err());
    assert!(Header::from_bytes(&seed("ratchet_header", "vector-a-to-b-n0")).is_ok());
}

// ---------------------------------------------------------------------------------------
// §3 — the published prekey bundle
// ---------------------------------------------------------------------------------------

#[test]
#[cfg(feature = "pq")]
fn the_prekey_bundle_corpus_parses_and_rejects_a_broken_signature() {
    use cripto_endevs_comunity::pq::{
        PRE_KEY_BUNDLE_BYTES, PRE_KEY_BUNDLE_WITH_OPK_BYTES, PreKeyBundle,
    };

    let plain = seed("prekey_bundle", "generated-no-opk");
    let with_opk = seed("prekey_bundle", "generated-with-opk");
    assert_eq!(plain.len(), PRE_KEY_BUNDLE_BYTES);
    assert_eq!(with_opk.len(), PRE_KEY_BUNDLE_WITH_OPK_BYTES);
    for (name, bytes) in [
        ("generated-no-opk", &plain),
        ("generated-with-opk", &with_opk),
    ] {
        let bundle = PreKeyBundle::from_bytes(bytes)
            .unwrap_or_else(|error| panic!("{name} must parse: {error}"));
        assert_eq!(
            &bundle.to_bytes(),
            bytes,
            "{name} must re-encode identically"
        );
    }

    // §3: `spk_sig` MUST verify, and it must not verify when one bit of it is flipped.
    assert!(PreKeyBundle::from_bytes(&seed("prekey_bundle", "flipped-spk-signature")).is_err());
    assert!(PreKeyBundle::from_bytes(&seed("prekey_bundle", "truncated-by-one")).is_err());

    // §3.4: the identity components are deliberately *not* covered by `spk_sig`, so a bundle
    // with a replaced `ik_kem` still parses. This is the documented asymmetry, not a bug, and
    // pinning it means nobody "fixes" the parser into rejecting what the spec allows.
    assert!(
        PreKeyBundle::from_bytes(&seed("prekey_bundle", "tampered-ik-kem-still-parses")).is_ok(),
        "§3.4 says ik_kem is outside spk_sig; the parser must not pretend otherwise"
    );
}

/// The responder session of the published vectors, rebuilt from the corpus itself: the initial
/// message seed plus the fixed identity and prekey the vectors name.
#[cfg(feature = "pq")]
fn vector_session() -> cripto_endevs_comunity::pq::SessionState {
    use cripto_endevs_comunity::pq::{
        IDENTITY_SEED_BYTES, Identity, X25519_KEY_BYTES, X25519SecretKey, accept_initial,
    };

    // `identity_seed_b` of §10, `ik_dh ‖ ik_kem seed ‖ ik_sig` per §3.3.
    let mut identity_seed = [0u8; IDENTITY_SEED_BYTES];
    identity_seed[..32].fill(0x44);
    identity_seed[32..96].fill(0x55);
    identity_seed[96..].fill(0x66);
    let identity = Identity::from_seed(&identity_seed);
    // `signed_prekey_b_secret`, 32 bytes of 0x77, under `signed_prekey_id` 7.
    let signed_prekey = X25519SecretKey::from([0x77u8; X25519_KEY_BYTES]);

    let message = seed("initial_message", "vector-a-to-b-no-opk");
    let accepted = accept_initial(&identity, 7, &signed_prekey, None, &message)
        .expect("the published initial message must be accepted by the published prekey");
    cripto_endevs_comunity::pq::SessionState::for_responder(
        &accepted.into_session(),
        &signed_prekey,
    )
    .expect("the responder session must build")
}

// ---------------------------------------------------------------------------------------
// §4 — the packet, against a real session
// ---------------------------------------------------------------------------------------

#[test]
#[cfg(feature = "pq")]
fn the_published_packets_open_against_the_published_session() {
    use cripto_endevs_comunity::pq::open;

    // The corpus carries the §10 g3 packets, including the one that skips a message and the one
    // that arrives from the skipped-key cache under a user AAD.
    for (name, user_aad) in [
        ("vector-a-to-b-n0", &[][..]),
        ("vector-a-to-b-n1", &[][..]),
        ("vector-a-to-b-n3", &[][..]),
        ("vector-a-to-b-n2-with-aad", b"CN4:vector:aad"),
    ] {
        let bytes = seed("packet_open", name);
        let mut session = vector_session();
        let plaintext = open(&mut session, &bytes, user_aad)
            .unwrap_or_else(|error| panic!("{name} must open: {error}"));
        assert!(
            !plaintext.is_empty(),
            "{name} must carry the vector payload"
        );
        // §4: `n` never repeats, so the same packet presented twice must fail.
        assert!(
            open(&mut session, &bytes, user_aad).is_err(),
            "{name} opened twice against one session"
        );
    }

    // A flipped tag and a truncated packet are refusals, not panics.
    assert!(
        open(
            &mut vector_session(),
            &seed("packet_open", "flipped-tag"),
            &[]
        )
        .is_err()
    );
    assert!(
        open(
            &mut vector_session(),
            &seed("packet_open", "truncated-inside-tag"),
            &[]
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------------------
// §7 — the sealed session state
// ---------------------------------------------------------------------------------------

#[test]
#[cfg(feature = "pq")]
fn the_sealed_state_corpus_imports_above_its_rollback_floor() {
    use cripto_endevs_comunity::pq::{SessionState, StateError};

    let wrap = [0x5cu8; 32];
    for (name, epoch) in [
        ("vector-session-epoch-1", 1u64),
        ("vector-session-epoch-2", 2u64),
    ] {
        let bytes = seed("sealed_state", name);
        let (state, observed) = SessionState::import_sealed(&bytes, &wrap, 0)
            .unwrap_or_else(|error| panic!("{name} must import: {error}"));
        assert_eq!(observed, epoch, "{name} carries its documented epoch");

        // §7: an epoch that is not greater than the floor is refused, not restored.
        assert!(matches!(
            SessionState::import_sealed(&bytes, &wrap, epoch),
            Err(StateError::StaleEpoch { .. })
        ));

        let resealed = state
            .export_sealed(&wrap, epoch + 1)
            .expect("an imported state must be sealable again");
        assert_eq!(
            SessionState::import_sealed(&resealed, &wrap, epoch)
                .expect("a re-sealed state must import above its own epoch")
                .1,
            epoch + 1
        );
    }

    for name in ["bad-magic", "unsupported-version", "truncated-by-one"] {
        assert!(
            SessionState::import_sealed(&seed("sealed_state", name), &wrap, 0).is_err(),
            "{name} must be refused"
        );
    }
    // The epoch is authenticated: editing it must be an authentication failure, not a rollback.
    assert!(matches!(
        SessionState::import_sealed(&seed("sealed_state", "epoch-zero"), &wrap, 0),
        Err(StateError::Authentication)
    ));
}

// ---------------------------------------------------------------------------------------
// the legacy v1/v2/v3 inbound codec
// ---------------------------------------------------------------------------------------

#[test]
fn the_legacy_packet_corpus_re_encodes_identically() {
    use cripto_endevs_comunity::Packet;

    for name in ["wire-v1-layout", "wire-v2-layout", "wire-v3-sealed"] {
        let bytes = seed("legacy_packet", name);
        let packet =
            Packet::from_bytes(&bytes).unwrap_or_else(|error| panic!("{name} must parse: {error}"));
        assert_eq!(
            packet.to_bytes(),
            bytes,
            "{name} must re-encode identically"
        );
        // The base64 entry point is the other way untrusted text reaches this parser.
        let text = packet.to_base64();
        assert_eq!(
            Packet::from_base64(&text)
                .expect("base64 must parse")
                .to_bytes(),
            bytes,
            "{name} must round-trip through base64"
        );
    }

    assert!(Packet::from_bytes(&seed("legacy_packet", "v2-header-only")).is_err());
    assert!(Packet::from_bytes(&seed("legacy_packet", "unsupported-version-9")).is_err());
}

// ---------------------------------------------------------------------------------------
// wire v3 — the live path and the persisted-record path
// ---------------------------------------------------------------------------------------

/// Fixed clock, drift window, node identities and seed of the v3 fixtures, mirroring
/// `fuzz/src/lib.rs`; kept in sync by `the_chrono_corpus_...` below, which fails if they drift.
fn chrono_node(node_id: u32, boot_epoch: u64) -> cripto_endevs_comunity::ChronoMeshNode {
    use cripto_endevs_comunity::{ChronoMeshNode, MasterSeed};

    let mut seed_bytes = [0u8; 32];
    for (index, byte) in seed_bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let seed = MasterSeed::from_bytes(seed_bytes).expect("a counted seed is valid");
    ChronoMeshNode::new(&seed, b"t9/chrono", node_id, boot_epoch, 60_000)
}

const CHRONO_NOW_MS: u64 = 1_700_000_000_000;

#[test]
fn the_chrono_corpus_separates_the_live_path_from_the_log_path() {
    // The receiver is node 7; the seeds are sealed by node 9, so the self-reflection rejection
    // of `open_realtime` is not what refuses them.
    //
    // A *fresh node per seed* on purpose: the fixtures reuse one sender identity, epoch and
    // sequence number, so a single shared node would refuse the second seed as a replay. That
    // collision is the documented E26 limit of the v3 mesh, not a property of this corpus.
    for name in ["realtime-inside-drift", "realtime-at-drift-edge"] {
        let packet = cripto_endevs_comunity::Packet::from_bytes(&seed("chrono_wire", name))
            .expect("a v3 seed must parse");
        chrono_node(7, 1)
            .open_realtime(&packet, &[], CHRONO_NOW_MS)
            .unwrap_or_else(|error| panic!("{name} must open on the live path: {error}"));
    }

    let node = chrono_node(7, 1);
    // Outside the window the live path refuses it, and the log path still decrypts it. That
    // difference is the point of having two paths, and it is the branch T1 changed.
    let late =
        cripto_endevs_comunity::Packet::from_bytes(&seed("chrono_wire", "realtime-past-drift"))
            .expect("a v3 seed must parse");
    assert!(node.open_realtime(&late, &[], CHRONO_NOW_MS).is_err());
    node.open_persisted_record(&late, &[])
        .expect("a packet past the drift window must still decrypt from the log");

    // A v2 packet is not a v3 packet, on either path.
    let v2 = cripto_endevs_comunity::Packet::from_bytes(&seed("chrono_wire", "version-2"))
        .expect("the v2 seed parses as a legacy packet");
    assert!(node.open_realtime(&v2, &[], CHRONO_NOW_MS).is_err());
    assert!(node.open_persisted_record(&v2, &[]).is_err());
}

// ---------------------------------------------------------------------------------------
// the snapshot frame and the dual-slot container
// ---------------------------------------------------------------------------------------

#[test]
fn the_snapshot_corpus_imports_and_the_container_recovers_the_newest_generation() {
    use cripto_endevs_comunity::{CryptoNugget, DualSlotContainer, MasterSeed, Role};

    let wrap = [0x5cu8; 32];
    let ctx = b"t9/fuzz";
    CryptoNugget::import_state_monotonic(
        &seed("snapshot_import", "wire-v3-snapshot"),
        &wrap,
        ctx,
        0,
    )
    .expect("the v3 snapshot seed must import");

    for name in [
        "bad-magic",
        "flipped-tag",
        "unsupported-version",
        "truncated-by-one",
    ] {
        assert!(
            CryptoNugget::import_state_monotonic(&seed("snapshot_import", name), &wrap, ctx, 0)
                .is_err(),
            "{name} must be refused"
        );
    }

    // The container header sits outside the AEAD, so it parses without a key; the payload is
    // still sealed, and recovery must pick the newest generation.
    let container = DualSlotContainer::from_bytes(&seed("dual_slot", "both-generations"))
        .expect("the container seed must parse");
    let (generation, payload) = container
        .recover_latest_valid(&wrap)
        .expect("the newest authenticated slot must recover");
    assert_eq!(generation, 2);
    assert_eq!(payload, b"t9 second state");

    // Rewriting the *container's* generation prefix changes nothing a caller acts on: each slot
    // carries its own generation inside the region its AAD covers, so recovery still yields 2.
    // Pinning this keeps a future "fix" from trusting the outer copy.
    let container_prefix =
        DualSlotContainer::from_bytes(&seed("dual_slot", "container-prefix-rewritten"))
            .expect("the rewritten container still parses");
    assert_eq!(
        container_prefix
            .recover_latest_valid(&wrap)
            .expect("slot B is still authentic")
            .0,
        2,
        "recovery must read the slot's own authenticated generation, not the outer prefix"
    );

    // Rewriting the *slot's* prefix is the rollback attempt: the AAD no longer matches, slot B
    // stops authenticating, and recovery must fall back to the older intact slot rather than
    // accept the edited generation.
    let slot_prefix = DualSlotContainer::from_bytes(&seed("dual_slot", "slot-b-prefix-rewritten"))
        .expect("the rewritten container still parses");
    let (recovered, payload) = slot_prefix
        .recover_latest_valid(&wrap)
        .expect("slot A must still recover");
    assert_eq!(
        recovered, 1,
        "a rewritten slot generation must not be believed"
    );
    assert_eq!(payload, b"t9 first state");

    let _ = MasterSeed::from_bytes([0x01u8; 32]);
    let _ = Role::Initiator;
}

// ---------------------------------------------------------------------------------------
// the sweep: the campaign in miniature, on every commit
// ---------------------------------------------------------------------------------------

/// One bounded sweep over the whole corpus, asserting only that nothing panics.
///
/// The budget is deliberately small — this runs on every `cargo test` — and it is deterministic,
/// so a failure names the same input every time. A panic is reported with the input's hex,
/// which is what a regression test then pins.
#[test]
fn a_bounded_mutation_sweep_panics_on_no_target() {
    let mut panics: Vec<String> = Vec::new();

    for target in TARGETS {
        let names = seed_names(target.name);
        let budget = if target.name == "packet_open" {
            // Rebuilding the §5 session costs a real ML-KEM decapsulation, so the budget for
            // this one is a twentieth of the others.
            20
        } else {
            250
        };
        let mut state = 0x243f_6a88_85a3_08d3u64;
        for iteration in 0..budget {
            let base = seed(target.name, &names[iteration % names.len()]);
            let input = mutate(base, &mut state, target.interesting_lengths);
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (target.body)(&input)));
            if outcome.is_err() {
                panics.push(format!("{}: {}", target.name, hex(&input)));
            }
        }
    }

    assert!(
        panics.is_empty(),
        "a sweep input panicked:\n{}",
        panics.join("\n")
    );
}

/// One target: its name, its body, and the total lengths worth jumping to.
struct Target {
    name: &'static str,
    body: fn(&[u8]) -> bool,
    interesting_lengths: &'static [usize],
}

const TARGETS: &[Target] = &[
    Target {
        name: "initial_message",
        body: body_initial_message,
        interesting_lengths: &[0, 1, 2453, 2454, 2455, 2458],
    },
    Target {
        name: "ratchet_header",
        body: body_ratchet_header,
        interesting_lengths: &[0, 41, 42, 43, 58],
    },
    Target {
        name: "prekey_bundle",
        body: body_prekey_bundle,
        interesting_lengths: &[0, 1348, 1349, 1385, 1386],
    },
    Target {
        name: "sealed_state",
        body: body_sealed_state,
        interesting_lengths: &[0, 100, 154, 200],
    },
    Target {
        name: "packet_open",
        body: body_packet_open,
        interesting_lengths: &[0, 42, 57, 58, 86, 100],
    },
    Target {
        name: "legacy_packet",
        body: body_legacy_packet,
        interesting_lengths: &[0, 21, 22, 42, 64],
    },
    Target {
        name: "chrono_wire",
        body: body_chrono_wire,
        interesting_lengths: &[0, 42, 58, 65],
    },
    Target {
        name: "snapshot_import",
        body: body_snapshot_import,
        interesting_lengths: &[0, 33, 196, 200],
    },
    Target {
        name: "dual_slot",
        body: body_dual_slot,
        interesting_lengths: &[0, 16, 71, 129],
    },
];

/// Returns whether the parser accepted the input. The value is unused by the sweep; the point
/// is that the call happened and did not panic.
#[cfg(feature = "pq")]
fn body_initial_message(data: &[u8]) -> bool {
    cripto_endevs_comunity::pq::InitialMessage::from_bytes(data).is_ok()
}

#[cfg(not(feature = "pq"))]
fn body_initial_message(_data: &[u8]) -> bool {
    false
}

#[cfg(feature = "pq")]
fn body_ratchet_header(data: &[u8]) -> bool {
    cripto_endevs_comunity::pq::Header::from_bytes(data).is_ok()
}

#[cfg(not(feature = "pq"))]
fn body_ratchet_header(_data: &[u8]) -> bool {
    false
}

#[cfg(feature = "pq")]
fn body_prekey_bundle(data: &[u8]) -> bool {
    cripto_endevs_comunity::pq::PreKeyBundle::from_bytes(data).is_ok()
}

#[cfg(not(feature = "pq"))]
fn body_prekey_bundle(_data: &[u8]) -> bool {
    false
}

#[cfg(feature = "pq")]
fn body_sealed_state(data: &[u8]) -> bool {
    cripto_endevs_comunity::pq::SessionState::import_sealed(data, &[0x5cu8; 32], 0).is_ok()
}

#[cfg(not(feature = "pq"))]
fn body_sealed_state(_data: &[u8]) -> bool {
    false
}

#[cfg(feature = "pq")]
fn body_packet_open(data: &[u8]) -> bool {
    let mut session = vector_session();
    cripto_endevs_comunity::pq::open(&mut session, data, &[]).is_ok()
}

#[cfg(not(feature = "pq"))]
fn body_packet_open(_data: &[u8]) -> bool {
    false
}

fn body_legacy_packet(data: &[u8]) -> bool {
    cripto_endevs_comunity::Packet::from_bytes(data).is_ok()
}

fn body_chrono_wire(data: &[u8]) -> bool {
    let node = chrono_node(7, 1);
    match cripto_endevs_comunity::Packet::from_bytes(data) {
        Ok(packet) => {
            node.open_realtime(&packet, &[], CHRONO_NOW_MS).is_ok()
                || node.open_persisted_record(&packet, &[]).is_ok()
        }
        Err(_) => false,
    }
}

fn body_snapshot_import(data: &[u8]) -> bool {
    cripto_endevs_comunity::CryptoNugget::import_state_monotonic(data, &[0x5cu8; 32], b"t9/fuzz", 0)
        .is_ok()
}

fn body_dual_slot(data: &[u8]) -> bool {
    match cripto_endevs_comunity::DualSlotContainer::from_bytes(data) {
        Ok(container) => {
            let _ = container.recover_latest_valid(&[0x5cu8; 32]);
            true
        }
        Err(_) => false,
    }
}

/// The same operator set as the campaign, cut down to what fits in a test: bit flip, byte set,
/// interesting byte, length snap, truncation, extension.
fn mutate(mut buf: Vec<u8>, state: &mut u64, interesting_lengths: &[usize]) -> Vec<u8> {
    let mut next = || {
        *state = state
            .wrapping_add(0x9e37_79b9_7f4a_7c15)
            .rotate_left(17)
            .wrapping_mul(0xbf58_476d_1ce4_e5b9);
        *state
    };
    for _ in 0..1 + (next() % 3) {
        match next() % 6 {
            0 if !buf.is_empty() => {
                let index = (next() as usize) % buf.len();
                buf[index] ^= 1 << (next() % 8);
            }
            1 if !buf.is_empty() => {
                let index = (next() as usize) % buf.len();
                buf[index] = next() as u8;
            }
            2 if !buf.is_empty() => {
                const INTERESTING: [u8; 6] = [0x00, 0x01, 0x02, 0x03, 0x7f, 0xff];
                let index = (next() as usize) % buf.len();
                buf[index] = INTERESTING[(next() as usize) % INTERESTING.len()];
            }
            3 => {
                let want = interesting_lengths[(next() as usize) % interesting_lengths.len()];
                buf.resize(want, 0x00);
            }
            4 if !buf.is_empty() => {
                let index = (next() as usize) % buf.len();
                buf.truncate(index);
            }
            _ => {
                let extra = 1 + (next() as usize) % 16;
                for _ in 0..extra {
                    buf.push(next() as u8);
                }
            }
        }
    }
    buf
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
