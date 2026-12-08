//! Writes the committed seed corpus under `fuzz/seeds/<target>/`.
//!
//! A parser that only ever sees random noise finds nothing interesting: random bytes do not
//! reach the field checks behind a length gate. Every seed below is therefore a *real* input
//! produced by this crate, by the published conformance vectors of `docs/PROTOCOL.md` §10, or by
//! one targeted edit of such an input that moves it one step sideways (truncate by one, flip a
//! version byte, set a reserved flag bit).
//!
//! Provenance of each group is recorded in `fuzz/README.md`; the constants in
//! `pq_fuzz_support` carry the vector ids they were copied from.
//!
//! Run from `fuzz/`:
//!
//! ```text
//! cargo +nightly run --bin generate_seeds
//! ```
//!
//! It rewrites `seeds/` in place and is deterministic: running it twice produces identical
//! files.

use std::fs;
use std::path::Path;

use cripto_endevs_comunity::pq::{
    HEADER_BYTES, Identity, InitialMessage, OneTimePreKeyStore, PRE_KEY_BUNDLE_BYTES,
    PRE_KEY_BUNDLE_WITH_OPK_BYTES, PreKeyBundle, SignedPreKey, X25519_KEY_BYTES, X25519SecretKey,
};
use cripto_endevs_comunity::{CryptoNugget, DualSlotContainer, MasterSeed, Packet, Role};
use pq_fuzz_support::{
    CHRONO_CONTEXT, CHRONO_NOW_MS, CHRONO_SEED, MIN_STATE_EPOCH, SIGNED_PREKEY_ID,
    SNAPSHOT_CONTEXT, VECTOR_INITIAL_MESSAGE_HEX, VECTOR_PACKET_A2B_0_HEX, VECTOR_PACKET_A2B_1_HEX,
    VECTOR_PACKET_A2B_2_CACHED_HEX, VECTOR_PACKET_A2B_3_HEX, WRAP_KEY, hex_to_bytes,
    responder_signed_prekey, vector_session,
};

fn main() {
    write("initial_message", &initial_message_seeds());
    write("ratchet_header", &ratchet_header_seeds());
    write("prekey_bundle", &prekey_bundle_seeds());
    write("sealed_state", &sealed_state_seeds());
    write("packet_open", &packet_open_seeds());
    write("legacy_packet", &legacy_packet_seeds());
    write("chrono_wire", &chrono_wire_seeds());
    write("snapshot_import", &snapshot_import_seeds());
    write("dual_slot", &dual_slot_seeds());
}

/// Writes one target's seeds, replacing the directory's contents.
fn write(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let dir = Path::new("seeds").join(target);
    fs::create_dir_all(&dir).expect("the seeds directory must be writable");
    for entry in fs::read_dir(&dir).expect("the seeds directory must be readable") {
        let path = entry.expect("a readable directory entry").path();
        if path.is_file() {
            fs::remove_file(&path).expect("a stale seed must be removable");
        }
    }
    let mut total = 0usize;
    let mut non_empty = 0usize;
    for (name, bytes) in seeds {
        if !bytes.is_empty() {
            non_empty += 1;
        }
        fs::write(dir.join(format!("{name}.bin")), bytes).expect("a seed must be writable");
        total += bytes.len();
        println!("{target}/{name}.bin: {} bytes", bytes.len());
    }
    // An empty seed is meaningful (it is the shortest input every parser must reject) but a
    // corpus made only of empty inputs would exercise nothing.
    assert!(non_empty > 0, "target {target} has no non-empty seed");
    println!(
        "{target}: {} seeds ({non_empty} non-empty), {total} bytes",
        seeds.len()
    );
}

fn initial_message_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let vector = hex_to_bytes(VECTOR_INITIAL_MESSAGE_HEX);
    let mut with_opk = vector.clone();
    // §5.2.1: the one-time-prekey shape is exactly four bytes longer, with `opk_id` inserted
    // between `spk_id` and `kem_ct`. Setting flag bit 0 and inserting the field produces a
    // message that passes the length gate and the flag check.
    let opk_offset = 2 + X25519_KEY_BYTES * 2 + 1184 + 4;
    with_opk.splice(opk_offset..opk_offset, [0u8; 4]);
    with_opk[1] = 1;

    let mut wrong_version = vector.clone();
    wrong_version[0] = 3;
    let mut reserved_flag = vector.clone();
    reserved_flag[1] = 0x02;
    let mut flipped_kem_ct = vector.clone();
    let kem_ct_offset = opk_offset;
    flipped_kem_ct[kem_ct_offset] ^= 0x01;
    let mut flipped_tag = vector.clone();
    let last = flipped_tag.len() - 1;
    flipped_tag[last] ^= 0x80;

    assert_eq!(vector.len(), 2454);
    assert_eq!(with_opk.len(), 2458);
    // The two shapes must actually parse, otherwise the corpus is dead weight. `from_bytes`
    // validates framing only, which is exactly what a seed needs.
    InitialMessage::from_bytes(&vector).expect("the published vector must parse");
    InitialMessage::from_bytes(&with_opk).expect("the with-opk shape must parse");

    vec![
        ("vector-a-to-b-no-opk", vector.clone()),
        ("vector-a-to-b-with-opk", with_opk),
        ("truncated-by-one", vector[..vector.len() - 1].to_vec()),
        ("truncated-to-empty", Vec::new()),
        ("wrong-version-3", wrong_version),
        ("reserved-flag-bit", reserved_flag),
        ("flipped-kem-ciphertext", flipped_kem_ct),
        ("flipped-confirmation-tag", flipped_tag),
    ]
}

fn ratchet_header_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let packets = [
        ("vector-a-to-b-n0", VECTOR_PACKET_A2B_0_HEX),
        ("vector-a-to-b-n1", VECTOR_PACKET_A2B_1_HEX),
        ("vector-a-to-b-n3", VECTOR_PACKET_A2B_3_HEX),
        ("vector-a-to-b-n2-with-aad", VECTOR_PACKET_A2B_2_CACHED_HEX),
    ];
    let mut seeds = Vec::new();
    for (name, hex) in packets {
        let bytes = hex_to_bytes(hex);
        seeds.push((name, bytes[..HEADER_BYTES].to_vec()));
    }
    let header = hex_to_bytes(VECTOR_PACKET_A2B_0_HEX)[..HEADER_BYTES].to_vec();

    let mut version_3 = header.clone();
    version_3[0] = 3;
    // §4: bit 1 (0x02) is the only defined flag bit, "the message carries user AAD".
    let mut flags_user_aad = header.clone();
    flags_user_aad[1] = 0x02;
    // Bit 0 is reserved and MUST be 0, so a parser has to reject it rather than mask it.
    let mut flags_reserved = header.clone();
    flags_reserved[1] = 0x01;
    let mut flags_both = header.clone();
    flags_both[1] = 0x03;
    let mut n_max = header.clone();
    n_max[38..42].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut pn_max = header.clone();
    pn_max[34..38].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut all_zero_pub = header.clone();
    all_zero_pub[2..34].fill(0);
    let mut truncated = header.clone();
    truncated.truncate(HEADER_BYTES - 1);

    seeds.extend([
        ("version-3", version_3),
        ("user-aad-flag", flags_user_aad),
        ("reserved-bit-0-flag", flags_reserved),
        ("both-flag-bits", flags_both),
        ("n-is-u32-max", n_max),
        ("pn-is-u32-max", pn_max),
        ("zero-dh-public", all_zero_pub),
        ("truncated-by-one", truncated),
    ]);
    seeds
}

fn prekey_bundle_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let identity = Identity::from_seed(&pq_fuzz_support::RESPONDER_IDENTITY_SEED);
    let signed_prekey = responder_signed_prekey();
    let spk = SignedPreKey::sign(&identity, SIGNED_PREKEY_ID, signed_prekey.public_bytes());

    let plain = PreKeyBundle::new(&identity, &spk, None).expect("a signed bundle is valid");
    let opk_secret = X25519SecretKey::from([0x88u8; X25519_KEY_BYTES]);
    let opk = Some((opk_secret.public_bytes(), 11));
    let with_opk = PreKeyBundle::new(&identity, &spk, opk).expect("a signed bundle is valid");

    let plain = plain.to_bytes();
    let with_opk = with_opk.to_bytes();
    assert_eq!(plain.len(), PRE_KEY_BUNDLE_BYTES);
    assert_eq!(with_opk.len(), PRE_KEY_BUNDLE_WITH_OPK_BYTES);
    PreKeyBundle::from_bytes(&plain).expect("the generated bundle must parse back");
    PreKeyBundle::from_bytes(&with_opk).expect("the generated bundle must parse back");

    let mut flipped_signature = plain.clone();
    let spk_sig_offset = X25519_KEY_BYTES + 1184 + 32 + X25519_KEY_BYTES + 4;
    flipped_signature[spk_sig_offset] ^= 0x01;
    let mut tampered_ik_kem = plain.clone();
    // §3.4: `spk_sig` deliberately does not cover `ik_dh`/`ik_kem`, so a bundle whose identity
    // KEM key was replaced still parses and still verifies. This seed pins that documented
    // asymmetry — a parsed bundle is not an authenticated bundle — rather than pretending the
    // parser rejects it. Only the out-of-band fingerprint catches it.
    tampered_ik_kem[X25519_KEY_BYTES + 1184 - 1] = 0xff;

    vec![
        ("generated-no-opk", plain.clone()),
        ("generated-with-opk", with_opk),
        ("truncated-by-one", plain[..plain.len() - 1].to_vec()),
        ("flipped-spk-signature", flipped_signature),
        ("tampered-ik-kem-still-parses", tampered_ik_kem),
    ]
}

fn sealed_state_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let session = vector_session();
    let epoch_1 = session
        .export_sealed(&WRAP_KEY, 1)
        .expect("sealing a fresh session must not fail");
    let epoch_2 = session
        .export_sealed(&WRAP_KEY, 2)
        .expect("sealing a fresh session must not fail");
    // Anything the fuzz target will accept must also be accepted here, otherwise the seed is
    // not a seed.
    cripto_endevs_comunity::pq::SessionState::import_sealed(&epoch_1, &WRAP_KEY, MIN_STATE_EPOCH)
        .expect("the generated sealed state must import");

    let mut bad_magic = epoch_1.clone();
    bad_magic[0] ^= 0xff;
    let mut bad_version = epoch_1.clone();
    bad_version[4] = 2;
    let mut stale_epoch = epoch_1.clone();
    stale_epoch[5..13].copy_from_slice(&0u64.to_be_bytes());
    let mut flipped_nonce = epoch_1.clone();
    flipped_nonce[45] ^= 0x01;

    vec![
        ("vector-session-epoch-1", epoch_1.clone()),
        ("vector-session-epoch-2", epoch_2),
        ("bad-magic", bad_magic),
        ("unsupported-version", bad_version),
        ("epoch-zero", stale_epoch),
        ("flipped-nonce", flipped_nonce),
        ("truncated-by-one", epoch_1[..epoch_1.len() - 1].to_vec()),
    ]
}

fn packet_open_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let first = hex_to_bytes(VECTOR_PACKET_A2B_0_HEX);
    let mut truncated = first.clone();
    truncated.truncate(HEADER_BYTES + 15);
    let mut version_3 = first.clone();
    version_3[0] = 3;
    // A perfectly framed packet whose tag is wrong: the authentication failure of §4, reached
    // without a length or version gate in the way.
    let mut flipped_tag = first.clone();
    let last = flipped_tag.len() - 1;
    flipped_tag[last] ^= 0x01;

    vec![
        ("vector-a-to-b-n0", first),
        ("vector-a-to-b-n1", hex_to_bytes(VECTOR_PACKET_A2B_1_HEX)),
        ("vector-a-to-b-n3", hex_to_bytes(VECTOR_PACKET_A2B_3_HEX)),
        (
            "vector-a-to-b-n2-with-aad",
            hex_to_bytes(VECTOR_PACKET_A2B_2_CACHED_HEX),
        ),
        ("truncated-inside-tag", truncated),
        ("version-3", version_3),
        ("flipped-tag", flipped_tag),
        ("empty", Vec::new()),
    ]
}

fn legacy_packet_seeds() -> Vec<(&'static str, Vec<u8>)> {
    // v3: a real packet produced by the mesh node.
    let seed = MasterSeed::from_bytes(CHRONO_SEED).expect("a fixed seed is valid");
    let node = cripto_endevs_comunity::ChronoMeshNode::new(&seed, CHRONO_CONTEXT, 9, 1, 60_000);
    let v3 = node
        .seal_realtime(b"seeded", b"", CHRONO_NOW_MS)
        .expect("sealing must succeed")
        .to_bytes();

    // v2 and v1 are still accepted inbound; nothing in this crate emits v2, so the seed is
    // built from the documented layout rather than from a writer.
    let v2 = Packet {
        version: 2,
        flags: 0,
        node_id: 0,
        epoch: 0,
        sequence: 7,
        timestamp_ms: 0,
        nonce: [0x11; 12],
        ciphertext: vec![0x22; 32],
    };
    let v2 = v2.to_bytes();
    let mut v1 = v2.clone();
    v1[0] = 1;

    let mut header_only = v2.clone();
    header_only.truncate(21);
    let mut unknown_version = v2.clone();
    unknown_version[0] = 9;

    vec![
        ("wire-v3-sealed", v3),
        ("wire-v2-layout", v2),
        ("wire-v1-layout", v1),
        ("v2-header-only", header_only),
        ("unsupported-version-9", unknown_version),
        ("empty", Vec::new()),
    ]
}

fn chrono_wire_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut seeds = Vec::new();
    // Inside the drift window, exactly at its edge, and past it: the drift branch is only
    // reached by a timestamp the live path rejects for that reason alone.
    seeds.push((
        "realtime-inside-drift",
        pq_fuzz_support::chrono_seed_packet(b"t9 seed", CHRONO_NOW_MS, 1),
    ));
    seeds.push((
        "realtime-at-drift-edge",
        pq_fuzz_support::chrono_seed_packet(b"t9 seed", CHRONO_NOW_MS + 60_000, 1),
    ));
    seeds.push((
        "realtime-past-drift",
        pq_fuzz_support::chrono_seed_packet(b"t9 seed", CHRONO_NOW_MS + 60_001, 1),
    ));
    // A packet from an older epoch: the live path accepts `{E, E+1}`, and the persisted path
    // accepts anything that authenticates.
    seeds.push((
        "persisted-older-epoch",
        pq_fuzz_support::chrono_seed_packet(b"t9 seed", CHRONO_NOW_MS, 0),
    ));

    let mut truncated = seeds[0].1.clone();
    truncated.truncate(42);
    seeds.push(("header-only", truncated));
    let mut version_2 = seeds[0].1.clone();
    version_2[0] = 2;
    seeds.push(("version-2", version_2));
    seeds.push(("empty", Vec::new()));
    seeds
}

fn snapshot_import_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let seed = MasterSeed::from_bytes(CHRONO_SEED).expect("a fixed seed is valid");
    let mut nugget = CryptoNugget::new_with_context(&seed, Role::Initiator, SNAPSHOT_CONTEXT);
    let v3 = nugget
        .export_state(&WRAP_KEY)
        .expect("exporting must succeed");
    CryptoNugget::import_state_monotonic(&v3, &WRAP_KEY, SNAPSHOT_CONTEXT, 0)
        .expect("the exported snapshot must import");

    let mut bad_magic = v3.clone();
    bad_magic[0] ^= 0xff;
    let mut bad_version = v3.clone();
    bad_version[4] = 9;
    let mut flipped_tag = v3.clone();
    let last = flipped_tag.len() - 1;
    flipped_tag[last] ^= 0x01;

    vec![
        ("wire-v3-snapshot", v3.clone()),
        ("bad-magic", bad_magic),
        ("unsupported-version", bad_version),
        ("flipped-tag", flipped_tag),
        ("truncated-by-one", v3[..v3.len() - 1].to_vec()),
        ("empty", Vec::new()),
    ]
}

fn dual_slot_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut container = DualSlotContainer::new();
    container
        .commit_state(b"t9 first state", &WRAP_KEY)
        .expect("committing to a fresh container must succeed");
    container
        .commit_state(b"t9 second state", &WRAP_KEY)
        .expect("committing a second generation must succeed");
    let both_slots = container
        .to_bytes()
        .expect("an in-memory container encodes");

    let len_a = u32::from_be_bytes(both_slots[12..16].try_into().unwrap()) as usize;
    let container_generation_b = 16 + len_a;
    let slot_b_internal = container_generation_b + 8 + 4;

    // Two different rewrites, because they have different consequences and only one of them is
    // a rollback attempt worth a seed:
    //
    // 1. the container's own 8-byte prefix, which `recover_latest_valid` does not trust — each
    //    slot carries its *own* generation inside the AEAD-protected region, so rewriting the
    //    container copy changes nothing a caller acts on;
    // 2. the slot's internal prefix, which *is* the value the slot's AAD binds, so the slot
    //    stops authenticating and recovery must fall back to the older, intact slot.
    let mut container_prefix_rewritten = both_slots.clone();
    container_prefix_rewritten[container_generation_b..container_generation_b + 8]
        .copy_from_slice(&0u64.to_be_bytes());

    let mut slot_b_prefix_rewritten = both_slots.clone();
    slot_b_prefix_rewritten[slot_b_internal..slot_b_internal + 8]
        .copy_from_slice(&0u64.to_be_bytes());

    let mut half_written = both_slots.clone();
    let keep = container_generation_b + 5;
    half_written.truncate(keep);

    let mut bad_magic = both_slots.clone();
    bad_magic[0] = b'X';

    vec![
        ("both-generations", both_slots.clone()),
        ("container-prefix-rewritten", container_prefix_rewritten),
        ("slot-b-prefix-rewritten", slot_b_prefix_rewritten),
        ("slot-b-half-written", half_written),
        ("bad-magic", bad_magic),
        ("empty", Vec::new()),
    ]
}

/// `OneTimePreKeyStore` is the documented single-use path for the OPK a bundle publishes; the
/// generator only needs its existence to keep the import list honest. Referenced so a rename
/// breaks this file rather than silently removing a target's premise.
fn _opk_store_is_reachable() {
    let _ = OneTimePreKeyStore::new();
}
