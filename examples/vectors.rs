//! Generator for `tests/vectors/ratchet_v4.json` — task T8, `docs/PROTOCOL.md` §10.
//!
//! The file this writes is the published, machine-readable conformance vector set for wire v4.
//! A second implementation reads it and the document, and checks its own bytes; the crate's own
//! conformance suite is `tests/pq_vectors.rs`.
//!
//! # Deterministic by construction
//!
//! Every input below is a fixed hex constant. Nothing here draws randomness: not `getrandom`,
//! not an RNG seeded from the clock, not a counter. Regenerating on any machine, at any time,
//! with any toolchain that produces the same cryptographic primitives, must produce a
//! byte-identical file — which is what lets the file be diffed in review.
//!
//! Producing the *sending* half at all needs the three deterministic twins that decision D8 put
//! behind the `test-vectors` cargo feature: `initial_message_with_encapsulation_seed`,
//! `SessionState::for_initiator_with_ratchet_key` and `SessionState::receive_with_ratchet_key`.
//! Without them the crate fills the ML-KEM encapsulation seed and both ratchet keypairs from
//! `getrandom`, and no byte of the sending side is reproducible. That is why this example
//! requires the feature and is not built by a normal `cargo build` / `cargo test`.
//!
//! ```text
//! cargo run --features test-vectors --example vectors              # rewrite the file
//! cargo run --features test-vectors --example vectors -- --check    # verify it is current
//! ```
//!
//! # What the generator checks about itself
//!
//! Every published value is also derived from the document's own equations here — §5.1 `SK`,
//! §5.2 `K_conf`/`N_conf`, §6.1 `KDF_RK`, §6.2 `KDF_CK` and the `CN4:ratchet:msgkey`
//! expansion, §4's associated data — and compared against what the crate produced. A
//! disagreement aborts generation instead of baking a wrong file, so the file cannot silently
//! record an implementation that has drifted from `docs/PROTOCOL.md`.
//!
//! `expect_error` values are the one thing only the implementation can supply: a variant name is
//! not a protocol-level fact. They are recorded by running the operation, and the conformance
//! suite re-asserts them.

use std::fmt::Write as _;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use cripto_endevs_comunity::pq::handshake::{
    INITIAL_MESSAGE_BYTES, INITIAL_MESSAGE_WITH_OPK_BYTES, InitialMessage,
    initial_message_with_encapsulation_seed,
};
use cripto_endevs_comunity::pq::packet::{PacketError, open};
use cripto_endevs_comunity::pq::prekey::{PRE_KEY_BUNDLE_BYTES, PreKeyBundle, SignedPreKey};
use cripto_endevs_comunity::pq::ratchet::{HEADER_BYTES, Header, SessionState};
use cripto_endevs_comunity::pq::{HandshakeError, Identity, X25519SecretKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

// ---------------------------------------------------------------------------------------
// A JSON writer, small enough that the file has no dependency beyond what the crate already
// declares. Objects keep insertion order, which is what makes the output diffable.
// ---------------------------------------------------------------------------------------

/// One JSON value.
enum J {
    /// A string.
    Str(String),
    /// An integer.
    Num(u64),
    /// `null`.
    Null,
    /// An array.
    Arr(Vec<J>),
    /// An object with fixed field order.
    Obj(Vec<(&'static str, J)>),
}

fn push_json(value: &J, out: &mut String, indent: usize) {
    match value {
        J::Str(text) => {
            out.push('"');
            for character in text.chars() {
                match character {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    other => out.push(other),
                }
            }
            out.push('"');
        }
        J::Num(number) => {
            let _ = write!(out, "{number}");
        }
        J::Null => out.push_str("null"),
        J::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (index, item) in items.iter().enumerate() {
                out.push_str(&"  ".repeat(indent + 1));
                push_json(item, out, indent + 1);
                if index + 1 != items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push(']');
        }
        J::Obj(fields) => {
            if fields.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (index, (name, field)) in fields.iter().enumerate() {
                out.push_str(&"  ".repeat(indent + 1));
                let _ = write!(out, "\"{name}\": ");
                push_json(field, out, indent + 1);
                if index + 1 != fields.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push('}');
        }
    }
}

fn render(value: &J) -> String {
    let mut out = String::new();
    push_json(value, &mut out, 0);
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------------------
// Field and vector helpers. Every value is hex or a decimal integer, so a reader never has to
// guess an encoding.
// ---------------------------------------------------------------------------------------

/// A hex field.
fn hx(name: &'static str, bytes: &[u8]) -> J {
    J::Obj(vec![
        ("name", J::Str(name.to_owned())),
        ("hex", J::Str(hex_encode(bytes))),
    ])
}

/// A decimal field, for counters and lengths.
fn dc(name: &'static str, value: u64) -> J {
    J::Obj(vec![
        ("name", J::Str(name.to_owned())),
        ("dec", J::Num(value)),
    ])
}

/// A reference to a named fixture, so a fixed input appears exactly once in the file.
fn fx(name: &'static str, fixture: &'static str) -> J {
    J::Obj(vec![
        ("name", J::Str(name.to_owned())),
        ("fixture", J::Str(fixture.to_owned())),
    ])
}

/// One vector.
fn vector(
    id: &'static str,
    spec: &'static str,
    description: &'static str,
    inputs: Vec<(&'static str, J)>,
    outputs: Vec<(&'static str, J)>,
) -> J {
    J::Obj(vec![
        ("id", J::Str(id.to_owned())),
        ("spec", J::Str(spec.to_owned())),
        ("description", J::Str(description.to_owned())),
        (
            "inputs",
            J::Arr(inputs.into_iter().map(|(_, field)| field).collect()),
        ),
        (
            "outputs",
            J::Arr(outputs.into_iter().map(|(_, field)| field).collect()),
        ),
    ])
}

/// One vector that pins a refusal instead of a value.
fn rejection(
    id: &'static str,
    spec: &'static str,
    description: &'static str,
    inputs: Vec<(&'static str, J)>,
    expect_error: &str,
) -> J {
    J::Obj(vec![
        ("id", J::Str(id.to_owned())),
        ("spec", J::Str(spec.to_owned())),
        ("description", J::Str(description.to_owned())),
        (
            "inputs",
            J::Arr(inputs.into_iter().map(|(_, field)| field).collect()),
        ),
        ("outputs", J::Arr(Vec::new())),
        ("expect_error", J::Str(expect_error.to_owned())),
    ])
}

/// One group. `requires_feature` is `None` for the deterministic half of the protocol and
/// `Some("test-vectors")` for the sending half.
fn group(
    id: &'static str,
    spec: &'static str,
    description: &'static str,
    requires_feature: Option<&'static str>,
    vectors: Vec<J>,
) -> J {
    J::Obj(vec![
        ("id", J::Str(id.to_owned())),
        ("spec", J::Str(spec.to_owned())),
        ("description", J::Str(description.to_owned())),
        (
            "requires_feature",
            match requires_feature {
                Some(feature) => J::Str(feature.to_owned()),
                None => J::Null,
            },
        ),
        ("vectors", J::Arr(vectors)),
    ])
}

// ---------------------------------------------------------------------------------------
// Hex and the document's own constructions.
// ---------------------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn hkdf_expand(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let hkdf = Hkdf::<Sha256>::new(salt, ikm);
    hkdf.expand(info, out)
        .expect("every expansion here is far below 255 * HashLen bytes");
}

fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_expand(salt, ikm, info, &mut out);
    out
}

/// §3 fingerprint, derived from the document rather than read from the crate:
///
/// ```text
/// fingerprint = HKDF-SHA256(
///     salt = 32 × 0x00, ikm = ik_dh ‖ ik_kem ‖ ik_sig, info = "CN4:fingerprint", len = 32)
/// ```
///
/// The generator recomputes it and asserts agreement, so the published value is checked against
/// §3 instead of pinning whatever the crate returns.
fn fingerprint(ik_dh: &[u8; 32], ik_kem: &[u8; 1184], ik_sig: &[u8; 32]) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(32 + 1184 + 32);
    ikm.extend_from_slice(ik_dh);
    ikm.extend_from_slice(ik_kem);
    ikm.extend_from_slice(ik_sig);
    hkdf32(None, &ikm, b"CN4:fingerprint")
}

/// §6.1 `KDF_RK`.
fn kdf_rk(root_key: &[u8; 32], dh_output: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut okm = [0u8; 64];
    hkdf_expand(Some(root_key), dh_output, b"CN4:ratchet:root", &mut okm);
    let mut root = [0u8; 32];
    root.copy_from_slice(&okm[..32]);
    let mut chain = [0u8; 32];
    chain.copy_from_slice(&okm[32..]);
    (root, chain)
}

/// §6.2 `KDF_CK`.
fn kdf_ck(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(chain_key).expect("HMAC takes any key length");
    mac.update(&[0x01]);
    let mut message_key = [0u8; 32];
    message_key.copy_from_slice(&mac.finalize().into_bytes());

    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(chain_key).expect("HMAC takes any key length");
    mac.update(&[0x02]);
    let mut next_chain_key = [0u8; 32];
    next_chain_key.copy_from_slice(&mac.finalize().into_bytes());

    (message_key, next_chain_key)
}

/// §6.2 `(key ‖ nonce) = HKDF(msg_key, "CN4:ratchet:msgkey", 44)`.
fn message_material(message_key: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let mut okm = [0u8; 44];
    hkdf_expand(None, message_key, b"CN4:ratchet:msgkey", &mut okm);
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm[..32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

/// §4 associated data: `"CN4:ad" ‖ header ‖ user_aad`.
fn associated_data(header: &[u8], user_aad: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(6 + header.len() + user_aad.len());
    aad.extend_from_slice(b"CN4:ad");
    aad.extend_from_slice(header);
    aad.extend_from_slice(user_aad);
    aad
}

/// §4 packet construction: `header ‖ ciphertext ‖ tag`.
fn seal_message(
    key: &[u8; 32],
    nonce: &[u8; 12],
    header: &[u8],
    plaintext: &[u8],
    user_aad: &[u8],
) -> Vec<u8> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &associated_data(header, user_aad),
            },
        )
        .expect("sealing a vector payload cannot fail");
    let mut packet = header.to_vec();
    packet.extend_from_slice(&sealed);
    packet
}

/// Stable variant names for the refusals this file records.
fn packet_error_token(error: &PacketError) -> &'static str {
    match error {
        PacketError::HeaderTooShort { .. } => "HeaderTooShort",
        PacketError::PacketTooShort { .. } => "PacketTooShort",
        PacketError::UnsupportedVersion(_) => "UnsupportedVersion",
        PacketError::UnsupportedFlags(_) => "UnsupportedFlags",
        PacketError::AuthenticationFailed => "AuthenticationFailed",
        PacketError::Replay { .. } => "Replay",
        PacketError::Ratchet(_) => "Ratchet",
        PacketError::SealingFailed => "SealingFailed",
    }
}

fn handshake_error_token(error: &HandshakeError) -> &'static str {
    match error {
        HandshakeError::InvalidMessageLength { .. } => "InvalidMessageLength",
        HandshakeError::UnsupportedVersion(_) => "UnsupportedVersion",
        HandshakeError::UnsupportedFlags(_) => "UnsupportedFlags",
        HandshakeError::InvalidEncapsulationKey => "InvalidEncapsulationKey",
        HandshakeError::InvalidPlaintextLength { .. } => "InvalidPlaintextLength",
        HandshakeError::UnknownSignedPreKey { .. } => "UnknownSignedPreKey",
        HandshakeError::UnknownOneTimePreKey { .. } => "UnknownOneTimePreKey",
        HandshakeError::UnexpectedOneTimePreKey { .. } => "UnexpectedOneTimePreKey",
        HandshakeError::InvalidConfirmation => "InvalidConfirmation",
        HandshakeError::InvalidTranscriptSignature => "InvalidTranscriptSignature",
        HandshakeError::NonContributoryKeyAgreement => "NonContributoryKeyAgreement",
        HandshakeError::EntropyUnavailable => "EntropyUnavailable",
        HandshakeError::KeyDerivationFailed => "KeyDerivationFailed",
    }
}

// ---------------------------------------------------------------------------------------
// The fixed inputs. Nothing below is random, and nothing is derived from the environment.
// ---------------------------------------------------------------------------------------

/// §3.3 identity seed: `ik_dh_sk (32) ‖ ik_kem_seed (64) ‖ ik_sig_sk (32)`.
fn identity_seed(dh: u8, kem: u8, sig: u8) -> [u8; 128] {
    let mut seed = [0u8; 128];
    seed[..32].fill(dh);
    seed[32..96].fill(kem);
    seed[96..].fill(sig);
    seed
}

const SIGNED_PREKEY_ID: u32 = 7;
const ONE_TIME_PREKEY_ID: u32 = 11;

fn signed_prekey_secret() -> [u8; 32] {
    [0x77u8; 32]
}

fn one_time_prekey_secret() -> [u8; 32] {
    [0x88u8; 32]
}

fn ephemeral_secret() -> [u8; 32] {
    [0x99u8; 32]
}

fn kem_seed() -> [u8; 32] {
    [0x5au8; 32]
}

fn a_ratchet_1() -> [u8; 32] {
    [0xc1u8; 32]
}

fn a_ratchet_2() -> [u8; 32] {
    [0xc2u8; 32]
}

fn b_ratchet_1() -> [u8; 32] {
    [0xd1u8; 32]
}

fn b_ratchet_2() -> [u8; 32] {
    [0xd2u8; 32]
}

fn a_identity() -> Identity {
    Identity::from_seed(&identity_seed(0x11, 0x22, 0x33))
}

fn b_identity() -> Identity {
    Identity::from_seed(&identity_seed(0x44, 0x55, 0x66))
}

fn main() {
    let document = build_document();
    let text = render(&document);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join("ratchet_v4.json");

    if std::env::args().any(|argument| argument == "--check") {
        let existing = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            eprintln!("cannot read {}: {error}", path.display());
            eprintln!("regenerate it with: cargo run --features test-vectors --example vectors");
            std::process::exit(1);
        });
        if existing == text {
            println!("{} is current ({} bytes)", path.display(), text.len());
        } else {
            eprintln!(
                "{} is stale: the implementation no longer produces the published vectors.\n\
                 Review the difference and regenerate with:\n  \
                 cargo run --features test-vectors --example vectors\n{}",
                path.display(),
                first_difference(&existing, &text)
            );
            std::process::exit(1);
        }
        return;
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create tests/vectors");
    }
    std::fs::write(&path, &text).expect("write the vector file");
    println!("wrote {} ({} bytes)", path.display(), text.len());
}

fn first_difference(existing: &str, generated: &str) -> String {
    let existing_lines: Vec<&str> = existing.lines().collect();
    let generated_lines: Vec<&str> = generated.lines().collect();
    for (index, (old, new)) in existing_lines.iter().zip(&generated_lines).enumerate() {
        if old != new {
            return format!(
                "first difference at line {}:\n  on disk:   {old}\n  generated: {new}",
                index + 1
            );
        }
    }
    format!(
        "line count differs: on disk {}, generated {}",
        existing_lines.len(),
        generated_lines.len()
    )
}

// ---------------------------------------------------------------------------------------
// The document.
// ---------------------------------------------------------------------------------------

fn build_document() -> J {
    let initiator = a_identity();
    let responder = b_identity();
    let spk_secret = X25519SecretKey::from(signed_prekey_secret());
    let opk_secret = X25519SecretKey::from(one_time_prekey_secret());
    let ephemeral = X25519SecretKey::from(ephemeral_secret());

    let signed_prekey = SignedPreKey::sign(&responder, SIGNED_PREKEY_ID, spk_secret.public_bytes());
    let bundle = PreKeyBundle::new(&responder, &signed_prekey, None).expect("bundle");
    let bundle_with_opk = PreKeyBundle::new(
        &responder,
        &signed_prekey,
        Some((opk_secret.public_bytes(), ONE_TIME_PREKEY_ID)),
    )
    .expect("bundle");

    // §5.1/§5.2 through the deterministic twin of decision D8.
    let (message, secrets) =
        initial_message_with_encapsulation_seed(&initiator, &bundle, &ephemeral, &kem_seed())
            .expect("deterministic handshake");
    let (message_with_opk, secrets_with_opk) = initial_message_with_encapsulation_seed(
        &initiator,
        &bundle_with_opk,
        &ephemeral,
        &kem_seed(),
    )
    .expect("deterministic handshake");

    let mut groups = Vec::new();
    groups.push(identity_group(&initiator, &responder, &signed_prekey));
    groups.push(handshake_group(
        &initiator,
        &responder,
        &spk_secret,
        &ephemeral,
        &bundle,
        &message,
        &secrets,
        &bundle_with_opk,
        &message_with_opk,
        &secrets_with_opk,
    ));

    let conversation = Conversation::run(&secrets);
    groups.push(conversation.receiving_group());
    groups.push(conversation.sending_group(&secrets, &spk_secret));
    groups.push(rejection_group(
        &initiator,
        &responder,
        &spk_secret,
        &bundle,
        &message,
    ));

    J::Obj(vec![
        (
            "format",
            J::Str("cryptonugget-double-ratchet-v4-test-vectors".to_owned()),
        ),
        ("format_version", J::Num(1)),
        ("protocol_document", J::Str("docs/PROTOCOL.md".to_owned())),
        (
            "protocol_status",
            J::Str("wire v4, draft targeting 0.3.0".to_owned()),
        ),
        ("wire_version", J::Num(4)),
        (
            "generator",
            J::Str("cargo run --features test-vectors --example vectors".to_owned()),
        ),
        (
            "check_command",
            J::Str("cargo run --features test-vectors --example vectors -- --check".to_owned()),
        ),
        (
            "conformance_commands",
            J::Obj(vec![
                (
                    "deterministic_groups",
                    J::Str("cargo test --test pq_vectors".to_owned()),
                ),
                (
                    "all_groups",
                    J::Str("cargo test --features test-vectors --test pq_vectors".to_owned()),
                ),
            ]),
        ),
        (
            "encoding_notes",
            J::Arr(vec![
                J::Str(
                    "Every value is either `hex` (lowercase, no prefix) or `dec` (a decimal \
                     integer). Integers that appear on the wire are given in the same big-endian \
                     byte order the wire uses, as hex, in the message and packet vectors."
                        .to_owned(),
                ),
                J::Str(
                    "A field of `{\"name\": ..., \"fixture\": ...}` refers to the `fixtures` list, \
                     which holds each fixed input exactly once."
                        .to_owned(),
                ),
                J::Str(
                    "`requires_feature: \"test-vectors\"` marks the groups that pin the sending \
                     half: the crate cannot produce those bytes without the deterministic seam of \
                     decision D8."
                        .to_owned(),
                ),
                J::Str(
                    "`expect_error` records this implementation's typed refusal for a rejected \
                     input. Any implementation must refuse the same input; the variant name is \
                     this crate's vocabulary, not a protocol requirement."
                        .to_owned(),
                ),
            ]),
        ),
        (
            "fixtures",
            J::Arr(vec![
                hx("identity_seed_a", &identity_seed(0x11, 0x22, 0x33)),
                hx("identity_seed_b", &identity_seed(0x44, 0x55, 0x66)),
                hx("signed_prekey_b_secret", &signed_prekey_secret()),
                dc("signed_prekey_id", SIGNED_PREKEY_ID as u64),
                hx("one_time_prekey_b_secret", &one_time_prekey_secret()),
                dc("one_time_prekey_id", ONE_TIME_PREKEY_ID as u64),
                hx("a_ephemeral_secret", &ephemeral_secret()),
                hx("handshake_kem_seed", &kem_seed()),
                hx("a_ratchet_secret_1", &a_ratchet_1()),
                hx("a_ratchet_secret_2", &a_ratchet_2()),
                hx("b_ratchet_secret_1", &b_ratchet_1()),
                hx("b_ratchet_secret_2", &b_ratchet_2()),
                hx("handshake_initial_message", &message.to_bytes()),
                hx("handshake_session_root_key", secrets.root_key()),
            ]),
        ),
        ("groups", J::Arr(groups)),
    ])
}

// ---------------------------------------------------------------------------------------
// g1 — identity and prekeys (§3, §3.1, §3.3).
// ---------------------------------------------------------------------------------------

fn identity_group(initiator: &Identity, responder: &Identity, signed_prekey: &SignedPreKey) -> J {
    let mut vectors = Vec::new();
    for (id, field, identity, fixture) in [
        (
            "identity-a-from-seed",
            "identity_seed",
            initiator,
            "identity_seed_a",
        ),
        (
            "identity-b-from-seed",
            "identity_seed",
            responder,
            "identity_seed_b",
        ),
    ] {
        // §3: the fingerprint is an HKDF output over the three public components, and the crate
        // must agree with the document's derivation byte for byte.
        let derived_fingerprint = fingerprint(
            &identity.dh_public(),
            identity.kem_encapsulation_key(),
            &identity.signing_public(),
        );
        assert_eq!(
            derived_fingerprint,
            identity.fingerprint(),
            "§3: the crate and the document disagree on the identity fingerprint"
        );
        vectors.push(vector(
            id,
            "§3.3",
            "A 128-byte identity seed reproduces every public component and the §3 fingerprint, \
             and re-exporting the seed is byte-identical.",
            vec![(field, fx(field, fixture))],
            vec![
                (
                    "identity_seed",
                    hx("identity_seed", identity.secret_seed().as_bytes()),
                ),
                ("ik_dh_public", hx("ik_dh_public", &identity.dh_public())),
                (
                    "ik_kem_encapsulation_key",
                    hx("ik_kem_encapsulation_key", identity.kem_encapsulation_key()),
                ),
                (
                    "ik_sig_public",
                    hx("ik_sig_public", &identity.signing_public()),
                ),
                ("fingerprint", hx("fingerprint", &derived_fingerprint)),
            ],
        ));
    }

    let mut signing_input = SIGNED_PREKEY_ID.to_be_bytes().to_vec();
    signing_input.extend_from_slice(signed_prekey.dh());
    assert_eq!(
        signing_input.len(),
        36,
        "§3.1 fixes the signing input at 36 bytes"
    );
    vectors.push(vector(
        "signed-prekey-for-b",
        "§3",
        "spk_sig is Ed25519 over `spk_id ‖ spk_dh`, `spk_id` big-endian, and covers nothing else.",
        vec![
            ("identity_seed_b", fx("identity_seed_b", "identity_seed_b")),
            (
                "signed_prekey_id",
                fx("signed_prekey_id", "signed_prekey_id"),
            ),
            (
                "signed_prekey_b_secret",
                fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
            ),
        ],
        vec![
            (
                "signed_prekey_public",
                hx("signed_prekey_public", signed_prekey.dh()),
            ),
            (
                "signed_prekey_signing_input",
                hx("signed_prekey_signing_input", &signing_input),
            ),
            (
                "signed_prekey_signature",
                hx("signed_prekey_signature", signed_prekey.signature()),
            ),
        ],
    ));

    let no_opk = PreKeyBundle::new(responder, signed_prekey, None).expect("bundle");
    let with_opk = PreKeyBundle::new(
        responder,
        signed_prekey,
        Some((
            X25519SecretKey::from(one_time_prekey_secret()).public_bytes(),
            ONE_TIME_PREKEY_ID,
        )),
    )
    .expect("bundle");

    // §3: both bundles publish the same fingerprint as the identity, re-derived here.
    let bundle_fingerprint = fingerprint(no_opk.ik_dh(), no_opk.ik_kem(), no_opk.ik_sig());
    assert_eq!(
        bundle_fingerprint,
        no_opk.fingerprint(),
        "§3: the crate and the document disagree on the bundle fingerprint"
    );
    assert_eq!(
        fingerprint(with_opk.ik_dh(), with_opk.ik_kem(), with_opk.ik_sig()),
        with_opk.fingerprint(),
        "§3: the crate and the document disagree on the bundle fingerprint"
    );

    vectors.push(vector(
        "prekey-bundle-for-b",
        "§3.1",
        "The published bundle without a one-time prekey: 1349 bytes, §3.1 field order, spk_id \
         big-endian.",
        vec![
            ("identity_seed_b", fx("identity_seed_b", "identity_seed_b")),
            (
                "signed_prekey_id",
                fx("signed_prekey_id", "signed_prekey_id"),
            ),
            (
                "signed_prekey_b_secret",
                fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
            ),
        ],
        vec![
            ("prekey_bundle", hx("prekey_bundle", &no_opk.to_bytes())),
            (
                "total_length",
                J::Obj(vec![
                    ("name", J::Str("total_length".to_owned())),
                    ("dec", J::Num(no_opk.to_bytes().len() as u64)),
                ]),
            ),
            ("fingerprint", hx("fingerprint", &bundle_fingerprint)),
        ],
    ));
    assert_eq!(no_opk.to_bytes().len(), PRE_KEY_BUNDLE_BYTES);

    vectors.push(vector(
        "prekey-bundle-for-b-with-one-time-prekey",
        "§3.1",
        "The same bundle with a one-time prekey: opk_flag = 1 followed by `opk_dh ‖ opk_id`, \
         1385 bytes total.",
        vec![
            ("identity_seed_b", fx("identity_seed_b", "identity_seed_b")),
            (
                "signed_prekey_id",
                fx("signed_prekey_id", "signed_prekey_id"),
            ),
            (
                "signed_prekey_b_secret",
                fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
            ),
            (
                "one_time_prekey_b_secret",
                fx("one_time_prekey_b_secret", "one_time_prekey_b_secret"),
            ),
            (
                "one_time_prekey_id",
                fx("one_time_prekey_id", "one_time_prekey_id"),
            ),
        ],
        vec![
            ("prekey_bundle", hx("prekey_bundle", &with_opk.to_bytes())),
            (
                "one_time_prekey_public",
                hx(
                    "one_time_prekey_public",
                    &X25519SecretKey::from(one_time_prekey_secret()).public_bytes(),
                ),
            ),
            (
                "total_length",
                J::Obj(vec![
                    ("name", J::Str("total_length".to_owned())),
                    ("dec", J::Num(with_opk.to_bytes().len() as u64)),
                ]),
            ),
            ("fingerprint", hx("fingerprint", &with_opk.fingerprint())),
        ],
    ));

    group(
        "g1-identity-and-prekeys",
        "§3, §3.1, §3.3",
        "Identity seeds, the published fingerprint, the signed prekey and both prekey bundle \
         encodings. Every value here is deterministic without any seam.",
        None,
        vectors,
    )
}

// ---------------------------------------------------------------------------------------
// g2 — the PQXDH handshake (§5.1, §5.2, §5.2.1).
// ---------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn handshake_group(
    initiator: &Identity,
    responder: &Identity,
    spk_secret: &X25519SecretKey,
    ephemeral: &X25519SecretKey,
    bundle: &PreKeyBundle,
    message: &InitialMessage,
    secrets: &cripto_endevs_comunity::pq::SessionSecrets,
    bundle_with_opk: &PreKeyBundle,
    message_with_opk: &InitialMessage,
    secrets_with_opk: &cripto_endevs_comunity::pq::SessionSecrets,
) -> J {
    let mut vectors = Vec::new();

    for (id, bundle, message, secrets, with_opk) in [
        (
            "pqxdh-without-one-time-prekey",
            bundle,
            message,
            secrets,
            false,
        ),
        (
            "pqxdh-with-one-time-prekey",
            bundle_with_opk,
            message_with_opk,
            secrets_with_opk,
            true,
        ),
    ] {
        // §5.1 Diffie-Hellman outputs, from the crate's public X25519 API.
        let dh1 = initiator.dh_secret().diffie_hellman(bundle.spk_dh());
        let dh2 = ephemeral.diffie_hellman(bundle.ik_dh());
        let dh3 = ephemeral.diffie_hellman(bundle.spk_dh());
        let mut dh_outputs = vec![dh1, dh2, dh3];
        let dh4 = if with_opk {
            let (opk_public, _) = bundle.opk().expect("the bundle carries an one-time prekey");
            let dh4 = ephemeral.diffie_hellman(&opk_public);
            dh_outputs.push(dh4);
            Some(dh4)
        } else {
            None
        };

        // §5.1 `ss_kem`: decapsulated from the published ciphertext, which is deterministic even
        // though encapsulation is not.
        let ss_kem = decapsulate(responder, message.kem_ct());

        let sk = hkdf32(
            Some(&[0u8; 32]),
            &ikm(&dh_outputs, &ss_kem),
            b"CN4:handshake:sk",
        );
        assert_eq!(
            &sk,
            secrets.root_key(),
            "§5.1: the crate and the document disagree on SK"
        );

        // §5.2 `K_conf`, the derived nonce, and the sealed confirmation.
        let k_conf = hkdf32(None, &sk, b"CN4:handshake:confirm");
        let mut n_conf = [0u8; 12];
        hkdf_expand(None, &k_conf, b"CN4:handshake:nonce", &mut n_conf);

        let mut ad = Vec::new();
        ad.extend_from_slice(&initiator.dh_public());
        ad.extend_from_slice(&responder.dh_public());
        ad.extend_from_slice(responder.kem_encapsulation_key());

        // Decrypting the crate's ciphertext with the derived nonce is the check that the crate
        // derives it: a fixed or different nonce would not open here.
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_conf));
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&n_conf),
                Payload {
                    msg: message.ciphertext(),
                    aad: &ad,
                },
            )
            .expect(
                "§5.2: the crate's confirmation must open under the derived key and nonce — if \
                 this fails, the confirmation nonce is not the derived one",
            );
        let signature: [u8; 64] = plaintext[32..].try_into().expect("64-byte signature");
        initiator
            .verify(&transcript(message, &ad), &signature)
            .expect("§5.2.1: the transcript signature the crate produced must verify");

        let mut inputs = vec![
            ("identity_seed_a", fx("identity_seed_a", "identity_seed_a")),
            ("identity_seed_b", fx("identity_seed_b", "identity_seed_b")),
            (
                "signed_prekey_b_secret",
                fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
            ),
            (
                "signed_prekey_id",
                fx("signed_prekey_id", "signed_prekey_id"),
            ),
            (
                "a_ephemeral_secret",
                fx("a_ephemeral_secret", "a_ephemeral_secret"),
            ),
            (
                "handshake_kem_seed",
                fx("handshake_kem_seed", "handshake_kem_seed"),
            ),
        ];
        if with_opk {
            inputs.push((
                "one_time_prekey_b_secret",
                fx("one_time_prekey_b_secret", "one_time_prekey_b_secret"),
            ));
            inputs.push((
                "one_time_prekey_id",
                fx("one_time_prekey_id", "one_time_prekey_id"),
            ));
        }

        let mut outputs = vec![
            ("dh1", hx("dh1", &dh1)),
            ("dh2", hx("dh2", &dh2)),
            ("dh3", hx("dh3", &dh3)),
        ];
        if let Some(dh4) = dh4 {
            outputs.push(("dh4", hx("dh4", &dh4)));
        }
        outputs.extend([
            ("ss_kem", hx("ss_kem", &ss_kem)),
            ("session_root_key", hx("session_root_key", &sk)),
            ("confirmation_key", hx("confirmation_key", &k_conf)),
            ("confirmation_nonce", hx("confirmation_nonce", &n_conf)),
            ("associated_data", hx("associated_data", &ad)),
            (
                "confirmation_plaintext",
                hx("confirmation_plaintext", &plaintext),
            ),
            (
                "confirmation_ciphertext",
                hx("confirmation_ciphertext", message.ciphertext()),
            ),
            ("a_ik_dh", hx("a_ik_dh", &initiator.dh_public())),
            ("a_ek", hx("a_ek", &ephemeral.public_bytes())),
            (
                "a_ik_kem",
                hx("a_ik_kem", initiator.kem_encapsulation_key()),
            ),
            ("a_ik_sig", hx("a_ik_sig", &initiator.signing_public())),
            ("kem_ct", hx("kem_ct", message.kem_ct())),
            ("spk_dh", hx("spk_dh", &spk_secret.public_bytes())),
            ("spk_id", dc("spk_id", bundle.spk_id() as u64)),
            (
                "initial_message",
                hx("initial_message", &message.to_bytes()),
            ),
            (
                "total_length",
                dc("total_length", message.to_bytes().len() as u64),
            ),
        ]);
        if let Some(opk_id) = message.opk_id() {
            outputs.push((
                "one_time_prekey_id",
                dc("one_time_prekey_id", opk_id as u64),
            ));
        }

        let expected_length = if with_opk {
            INITIAL_MESSAGE_WITH_OPK_BYTES
        } else {
            INITIAL_MESSAGE_BYTES
        };
        assert_eq!(message.to_bytes().len(), expected_length);

        vectors.push(vector(
            id,
            if with_opk {
                "§5.1, §5.2, §5.2.1"
            } else {
                "§5.1, §5.2"
            },
            if with_opk {
                "The initial message with a one-time prekey: four DH outputs, 2458 bytes total, \
                 and the confirmation AEAD under the derived nonce."
            } else {
                "The initial message without a one-time prekey: three DH outputs, 2454 bytes \
                 total, and the confirmation AEAD under the derived nonce."
            },
            inputs,
            outputs,
        ));
    }

    group(
        "g2-pqxdh-handshake",
        "§5.1, §5.2, §5.2.1",
        "The PQXDH handshake in both shapes. The crate produces these bytes deterministically \
         only with the `test-vectors` seam, but they are verified without it: decapsulation is \
         deterministic, so `accept_initial` reproduces `SK`, the confirmation key, the derived \
         nonce and the transcript signature from the published message alone.",
        None,
        vectors,
    )
}

fn ikm(dh_outputs: &[[u8; 32]], ss_kem: &[u8; 32]) -> Vec<u8> {
    let mut ikm = Vec::with_capacity(dh_outputs.len() * 32 + 32);
    for output in dh_outputs {
        ikm.extend_from_slice(output);
    }
    ikm.extend_from_slice(ss_kem);
    ikm
}

fn decapsulate(responder: &Identity, ciphertext: &[u8; 1088]) -> [u8; 32] {
    use ml_kem::kem::Decapsulate;

    let ciphertext: ml_kem::Ciphertext<ml_kem::MlKem768> = (*ciphertext).into();
    let shared = responder.kem_decapsulation_key().decapsulate(&ciphertext);
    let mut ss_kem = [0u8; 32];
    ss_kem.copy_from_slice(shared.as_slice());
    ss_kem
}

/// §5.2.1 transcript: the bytes before the ciphertext, then the associated data.
fn transcript(message: &InitialMessage, ad: &[u8]) -> Vec<u8> {
    let bytes = message.to_bytes();
    let header = &bytes[..bytes.len() - message.ciphertext().len()];
    let mut transcript = header.to_vec();
    transcript.extend_from_slice(ad);
    transcript
}

// ---------------------------------------------------------------------------------------
// The conversation: two parties, four messages each way, two ratchet steps per direction.
// ---------------------------------------------------------------------------------------

/// One message as the session produced it, with the state it was produced from.
struct MessageRecord {
    header: Header,
    header_bytes: Vec<u8>,
    message_key: [u8; 32],
    aead_key: [u8; 32],
    nonce: [u8; 12],
    packet: Vec<u8>,
    plaintext: &'static str,
    user_aad: &'static str,
    root_key_before: [u8; 32],
    chain_key_before: [u8; 32],
    chain_key_after: [u8; 32],
}

/// One ratchet step as the session performed it.
struct StepRecord {
    header_bytes: Vec<u8>,
    dh_receiving: [u8; 32],
    root_key_before: [u8; 32],
    root_key_intermediate: [u8; 32],
    receiving_chain_key: [u8; 32],
    dh_sending: [u8; 32],
    root_key_after: [u8; 32],
    sending_chain_key: [u8; 32],
    message_key: [u8; 32],
    aead_key: [u8; 32],
    nonce: [u8; 12],
    ratchet_public_key: [u8; 32],
    nr_after: u32,
    pn_after: u32,
    ns_after: u32,
    skipped_after: usize,
}

struct Conversation {
    a_messages: Vec<MessageRecord>,
    b_messages: Vec<MessageRecord>,
    a_step_one: StepRecord,
    b_step_one: StepRecord,
    b_step_two: StepRecord,
    ignore_key_aead_key: [u8; 32],
    ignore_key_nonce: [u8; 12],
    /// Per-message receiving results, in delivery order, as the responder saw them.
    receiving: Vec<ReceivingRecord>,
}

struct ReceivingRecord {
    index: usize,
    /// §6.2 msg_key: the HMAC output the chain key selects.
    message_key: [u8; 32],
    /// The AEAD key: the first 32 bytes of the CN4:ratchet:msgkey expansion of msg_key.
    aead_key: [u8; 32],
    nonce: [u8; 12],
    nr_after: u32,
    skipped_after: usize,
    pn_after: u32,
    ns_after: u32,
    remote: [u8; 32],
}

impl Conversation {
    fn run(secrets: &cripto_endevs_comunity::pq::SessionSecrets) -> Self {
        let a_1 = X25519SecretKey::from(a_ratchet_1());
        let a_2 = X25519SecretKey::from(a_ratchet_2());
        let b_1 = X25519SecretKey::from(b_ratchet_1());
        let b_2 = X25519SecretKey::from(b_ratchet_2());

        // ---- A's first chain: §5.3 then §6.1's sending half ------------------------------
        let mut a_state =
            SessionState::for_initiator_with_ratchet_key(secrets, &a_1).expect("initiator state");
        let dh_init = a_1.diffie_hellman(secrets.initial_ratchet_public());
        let (root_after_init, chain_after_init) = kdf_rk(secrets.root_key(), &dh_init);
        assert_eq!(
            a_state.sending_public_key(),
            &a_1.public_bytes(),
            "§6.1: the initiator's first ratchet key is the one handed in"
        );

        let plaintexts = [
            "pq-ratchet-v4 A->B message 0",
            "pq-ratchet-v4 A->B message 1",
            "pq-ratchet-v4 A->B message 2 with user AAD",
            "pq-ratchet-v4 A->B message 3",
        ];
        let user_aads = ["", "", "CN4:vector:aad", ""];

        let mut a_messages: Vec<MessageRecord> = Vec::new();
        let mut a_headers = Vec::new();
        for index in 0..4 {
            let sent = send(
                &mut a_state,
                plaintexts[index],
                user_aads[index],
                root_after_init,
                if index == 0 {
                    chain_after_init
                } else {
                    a_messages[index - 1].chain_key_after
                },
            );
            a_headers.push(sent.header_bytes.clone());
            a_messages.push(MessageRecord { ..sent });
        }
        assert_eq!(
            a_state.sending_chain_length(),
            4,
            "§6.2: four messages advance the sending chain four times"
        );

        // ---- B's receiving chain and first ratchet step (§6.1) ---------------------------
        let mut b_state =
            SessionState::for_responder(secrets, &X25519SecretKey::from(signed_prekey_secret()))
                .expect("responder state");
        let header_zero = a_messages[0].header;

        let dh_receiving =
            X25519SecretKey::from(signed_prekey_secret()).diffie_hellman(header_zero.dh_pub());
        let (root_intermediate, receiving_chain) = kdf_rk(secrets.root_key(), &dh_receiving);
        let dh_sending = b_1.diffie_hellman(header_zero.dh_pub());
        let (b_root, b_chain) = kdf_rk(&root_intermediate, &dh_sending);
        assert_eq!(
            &root_intermediate, &root_after_init,
            "§6.1: both sides compute the same intermediate root"
        );
        assert_eq!(
            &receiving_chain, &chain_after_init,
            "§6.1: B's receiving chain is A's sending chain"
        );

        let pending = b_state
            .receive_with_ratchet_key(&header_zero, &b_1)
            .expect("B's first ratchet step");
        let b_message_zero_key = *pending.keys().key();
        let b_message_zero_nonce = *pending.keys().nonce();
        let (b_message_zero_message_key, _) = kdf_ck(&receiving_chain);
        let (expected_key, expected_nonce) = message_material(&b_message_zero_message_key);
        assert_eq!(b_message_zero_key, expected_key, "§6.2 agreement");
        assert_eq!(b_message_zero_nonce, expected_nonce, "§6.2 nonce agreement");
        b_state.commit(pending).expect("commit");
        assert_eq!(b_state.sending_public_key(), &b_1.public_bytes());
        assert_eq!(b_state.previous_chain_length(), 0);
        assert_eq!(b_state.receiving_chain_length(), 1);
        assert_eq!(b_state.sending_chain_length(), 0);

        let b_step_one = StepRecord {
            header_bytes: a_messages[0].header_bytes.clone(),
            dh_receiving,
            root_key_before: *secrets.root_key(),
            root_key_intermediate: root_intermediate,
            receiving_chain_key: receiving_chain,
            dh_sending,
            root_key_after: b_root,
            sending_chain_key: b_chain,
            message_key: b_message_zero_message_key,
            aead_key: b_message_zero_key,
            nonce: b_message_zero_nonce,
            ratchet_public_key: b_1.public_bytes(),
            nr_after: b_state.receiving_chain_length(),
            pn_after: b_state.previous_chain_length(),
            ns_after: b_state.sending_chain_length(),
            skipped_after: b_state.skipped_key_count(),
        };

        // B delivers the four round-one messages in order 0, 1, 3, 2: the out-of-order case of
        // §6.3, on the way to B's own first chain. Message 0 was consumed by the step above, so
        // its record is taken from that commit and the loop continues with 1, 3, 2.
        let mut receiving = vec![ReceivingRecord {
            index: 0,
            message_key: b_message_zero_message_key,
            aead_key: b_message_zero_key,
            nonce: b_message_zero_nonce,
            nr_after: b_step_one.nr_after,
            skipped_after: b_step_one.skipped_after,
            pn_after: b_step_one.pn_after,
            ns_after: b_step_one.ns_after,
            remote: a_messages[0].header.dh_pub().to_owned(),
        }];
        for index in [1usize, 3, 2] {
            let header = a_messages[index].header;
            let pending = b_state
                .receive_with_ratchet_key(&header, &b_1)
                .expect("in-chain message or skipped key");
            let aead_key = *pending.keys().key();
            let nonce = *pending.keys().nonce();
            // §6.3: a key consumed from the cache is the key that chain position selects.
            let (message_key, _) = kdf_ck(&a_messages[index].chain_key_before);
            let (expected, expected_nonce) = message_material(&message_key);
            assert_eq!(aead_key, expected, "§6.2/§6.3 delivery {index}");
            assert_eq!(nonce, expected_nonce, "§6.2/§6.3 delivery {index}");
            b_state.commit(pending).expect("commit");
            receiving.push(ReceivingRecord {
                index,
                message_key,
                aead_key,
                nonce,
                nr_after: b_state.receiving_chain_length(),
                skipped_after: b_state.skipped_key_count(),
                pn_after: b_state.previous_chain_length(),
                ns_after: b_state.sending_chain_length(),
                remote: *b_state.remote_public_key().expect("a step has happened"),
            });
        }

        // ---- B's first sending chain (§6.2) ----------------------------------------------
        let b_plaintexts = [
            "pq-ratchet-v4 B->A message 0",
            "pq-ratchet-v4 B->A message 1",
        ];
        let mut b_messages: Vec<MessageRecord> = Vec::new();
        for (index, plaintext) in b_plaintexts.iter().enumerate() {
            let chain_before = if index == 0 {
                b_step_one.sending_chain_key
            } else {
                b_messages[index - 1].chain_key_after
            };
            let sent = send(
                &mut b_state,
                plaintext,
                "",
                b_step_one.root_key_after,
                chain_before,
            );
            b_messages.push(MessageRecord { ..sent });
        }
        assert_eq!(b_state.sending_chain_length(), 2);

        // ---- A's first ratchet step (§6.1) -----------------------------------------------
        let header_b0 = b_messages[0].header;
        let a_dh_receiving = a_1.diffie_hellman(header_b0.dh_pub());
        let (a_root_intermediate, a_receiving_chain) = kdf_rk(&root_after_init, &a_dh_receiving);
        assert_eq!(
            &a_root_intermediate, &b_step_one.root_key_after,
            "§6.1: A's intermediate root is B's settled root"
        );
        assert_eq!(
            &a_receiving_chain, &b_step_one.sending_chain_key,
            "§6.1: A's receiving chain is B's sending chain"
        );
        let a_dh_sending = a_2.diffie_hellman(header_b0.dh_pub());
        let (a_root_two, a_chain_two) = kdf_rk(&a_root_intermediate, &a_dh_sending);

        let pending = a_state
            .receive_with_ratchet_key(&header_b0, &a_2)
            .expect("A's first ratchet step");
        let a_message_zero_key = *pending.keys().key();
        let a_message_zero_nonce = *pending.keys().nonce();
        let (a_message_zero_message_key, _) = kdf_ck(&a_receiving_chain);
        let (expected, expected_nonce) = message_material(&a_message_zero_message_key);
        assert_eq!(a_message_zero_key, expected, "§6.2 agreement on B's chain");
        assert_eq!(a_message_zero_nonce, expected_nonce);
        a_state.commit(pending).expect("commit");
        assert_eq!(a_state.sending_public_key(), &a_2.public_bytes());
        assert_eq!(
            a_state.previous_chain_length(),
            4,
            "§4: pn is the length of the chain that was replaced"
        );

        let a_step_one = StepRecord {
            header_bytes: b_messages[0].header_bytes.clone(),
            dh_receiving: a_dh_receiving,
            root_key_before: root_after_init,
            root_key_intermediate: a_root_intermediate,
            receiving_chain_key: a_receiving_chain,
            dh_sending: a_dh_sending,
            root_key_after: a_root_two,
            sending_chain_key: a_chain_two,
            message_key: a_message_zero_message_key,
            aead_key: a_message_zero_key,
            nonce: a_message_zero_nonce,
            ratchet_public_key: a_2.public_bytes(),
            nr_after: a_state.receiving_chain_length(),
            pn_after: a_state.previous_chain_length(),
            ns_after: a_state.sending_chain_length(),
            skipped_after: a_state.skipped_key_count(),
        };

        // B's second message arrives in the chain A just opened.
        let pending = a_state
            .receive(&b_messages[1].header)
            .expect("in-chain message");
        a_state.commit(pending).expect("commit");

        // ---- A's second chain (§6.2), with pn = 4 ----------------------------------------
        let round_two_plaintexts = [
            "pq-ratchet-v4 A->B round 2 message 0",
            "pq-ratchet-v4 A->B round 2 message 1",
        ];
        for (index, plaintext) in round_two_plaintexts.iter().enumerate() {
            let chain_before = if index == 0 {
                a_chain_two
            } else {
                a_messages[3 + index].chain_key_after
            };
            let sent = send(&mut a_state, plaintext, "", a_root_two, chain_before);
            a_headers.push(sent.header_bytes.clone());
            a_messages.push(MessageRecord { ..sent });
        }
        assert_eq!(a_messages[4].header.pn(), 4);

        // ---- B's second ratchet step (§6.1) ---------------------------------------------
        let header_a4 = a_messages[4].header;
        let b_dh_receiving = b_1.diffie_hellman(header_a4.dh_pub());
        let (b_root_intermediate, b_receiving_chain) =
            kdf_rk(&b_step_one.root_key_after, &b_dh_receiving);
        assert_eq!(
            &b_root_intermediate, &a_step_one.root_key_after,
            "§6.1: B's second intermediate root is A's root after its step"
        );
        assert_eq!(
            &b_receiving_chain, &a_step_one.sending_chain_key,
            "§6.1: B's new receiving chain is A's round-two chain"
        );
        let b_dh_sending = b_2.diffie_hellman(header_a4.dh_pub());
        let (b_root_two, b_chain_two) = kdf_rk(&b_root_intermediate, &b_dh_sending);

        let pending = b_state
            .receive_with_ratchet_key(&header_a4, &b_2)
            .expect("B's second ratchet step");
        let b_round_two_key = *pending.keys().key();
        let b_round_two_nonce = *pending.keys().nonce();
        let (b_round_two_message_key, _) = kdf_ck(&b_receiving_chain);
        let (expected, expected_nonce) = message_material(&b_round_two_message_key);
        assert_eq!(
            b_round_two_key, expected,
            "§6.2 agreement on A's round-two chain"
        );
        assert_eq!(b_round_two_nonce, expected_nonce);
        b_state.commit(pending).expect("commit");
        assert_eq!(b_state.sending_public_key(), &b_2.public_bytes());
        assert_eq!(b_state.previous_chain_length(), 2);

        let b_step_two = StepRecord {
            header_bytes: a_messages[4].header_bytes.clone(),
            dh_receiving: b_dh_receiving,
            root_key_before: b_step_one.root_key_after,
            root_key_intermediate: b_root_intermediate,
            receiving_chain_key: b_receiving_chain,
            dh_sending: b_dh_sending,
            root_key_after: b_root_two,
            sending_chain_key: b_chain_two,
            message_key: b_round_two_message_key,
            aead_key: b_round_two_key,
            nonce: b_round_two_nonce,
            ratchet_public_key: b_2.public_bytes(),
            nr_after: b_state.receiving_chain_length(),
            pn_after: b_state.previous_chain_length(),
            ns_after: b_state.sending_chain_length(),
            skipped_after: b_state.skipped_key_count(),
        };

        // ---- D8 constraint 3: an in-chain header must ignore the supplied key -------------
        let in_chain = a_messages[5].header;
        let default_path = b_state.receive(&in_chain).expect("in-chain message");
        let dummy_one = X25519SecretKey::from(a_ratchet_1());
        let dummy_two = X25519SecretKey::from(b_ratchet_1());
        let with_one = b_state
            .receive_with_ratchet_key(&in_chain, &dummy_one)
            .expect("in-chain message");
        let with_two = b_state
            .receive_with_ratchet_key(&in_chain, &dummy_two)
            .expect("in-chain message");
        assert_eq!(
            default_path.keys().key(),
            with_one.keys().key(),
            "§6.1: the supplied key must be ignored when the header triggers no step"
        );
        assert_eq!(
            default_path.keys().key(),
            with_two.keys().key(),
            "§6.1: the supplied key must be ignored when the header triggers no step"
        );
        let ignore_key_aead_key = *default_path.keys().key();
        let ignore_key_nonce = *default_path.keys().nonce();

        Conversation {
            a_messages,
            b_messages,
            a_step_one,
            b_step_one,
            b_step_two,
            ignore_key_aead_key,
            ignore_key_nonce,
            receiving,
        }
    }

    /// Group g3: everything a receiver can check without the seam.
    fn receiving_group(&self) -> J {
        let mut vectors = Vec::new();
        let descriptions = [
            "The first message of the initiator's chain. Its `dh_pub` is new, so this is the §6.1 \
             ratchet step: the receiving chain is derived from the receiver's local ratchet key \
             being replaced and the key just received, then the message key of `n = 0` is taken \
             from it.",
            "The second message of the same chain: §6.2 advances the receiving chain by one and \
             no root key moves.",
            "Message `n = 3` after `n = 1`: §6.3 skips `n = 2` and caches its key, so one key is \
             held and the receiving counter jumps to 4.",
            "The skipped message `n = 2` arrives late and is opened from the §6.3 cache. The \
             receiving counter does not move and the cached key is consumed exactly once.",
            "Replaying `n = 0` after its key was consumed is §6.3's replay rejection, and the \
             session must not move.",
        ];

        for record in &self.receiving {
            let message = &self.a_messages[record.index];
            let id = match record.index {
                0 => "b-receives-message-0",
                1 => "b-receives-message-1",
                3 => "b-receives-message-3-skips-one",
                _ => "b-receives-message-2-from-cache",
            };
            let spec = match record.index {
                0 => "§6.1",
                1 => "§6.2",
                3 => "§6.3",
                _ => "§6.3",
            };
            let description = match record.index {
                0 => descriptions[0],
                1 => descriptions[1],
                3 => descriptions[2],
                _ => descriptions[3],
            };
            vectors.push(vector(
                id,
                spec,
                description,
                vec![
                    (
                        "initial_message",
                        fx("initial_message", "handshake_initial_message"),
                    ),
                    (
                        "signed_prekey_b_secret",
                        fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
                    ),
                    ("header", hx("header", &message.header_bytes)),
                    ("packet", hx("packet", &message.packet)),
                    ("user_aad", hx("user_aad", message.user_aad.as_bytes())),
                    ("plaintext", hx("plaintext", message.plaintext.as_bytes())),
                ],
                vec![
                    ("message_key", hx("message_key", &record.message_key)),
                    (
                        "message_key_aead_key",
                        hx("message_key_aead_key", &record.aead_key),
                    ),
                    ("nonce", hx("nonce", &record.nonce)),
                    ("dh_pub", hx("dh_pub", message.header.dh_pub())),
                    ("n", dc("n", message.header.n() as u64)),
                    ("pn", dc("pn", message.header.pn() as u64)),
                    (
                        "packet_length",
                        dc("packet_length", message.packet.len() as u64),
                    ),
                    (
                        "receiving_chain_length_after",
                        dc("receiving_chain_length_after", record.nr_after as u64),
                    ),
                    (
                        "skipped_key_count_after",
                        dc("skipped_key_count_after", record.skipped_after as u64),
                    ),
                    (
                        "previous_chain_length_after",
                        dc("previous_chain_length_after", record.pn_after as u64),
                    ),
                    (
                        "sending_chain_length_after",
                        dc("sending_chain_length_after", record.ns_after as u64),
                    ),
                    (
                        "remote_ratchet_key",
                        hx("remote_ratchet_key", &record.remote),
                    ),
                ],
            ));
        }

        let replay = &self.a_messages[0];
        vectors.push(rejection(
            "b-rejects-a-replayed-message-0",
            "§6.3",
            "Replaying `n = 0` after its key was consumed is refused as a replay, and no counter \
             moves.",
            vec![
                (
                    "initial_message",
                    fx("initial_message", "handshake_initial_message"),
                ),
                (
                    "signed_prekey_b_secret",
                    fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
                ),
                ("header", hx("header", &replay.header_bytes)),
                ("packet", hx("packet", &replay.packet)),
                ("user_aad", hx("user_aad", replay.user_aad.as_bytes())),
                ("plaintext", hx("plaintext", replay.plaintext.as_bytes())),
            ],
            "Replay",
        ));

        group(
            "g3-ratchet-receiving-a-to-b",
            "§4, §6.1, §6.2, §6.3",
            "The receiving half of the Double Ratchet, delivered in order: the ratchet step, an \
             in-chain advance, one skipped key, a message recovered from the skipped-key cache, \
             and a replay. The vectors apply in document order to one session.",
            None,
            vectors,
        )
    }

    /// Group g4: the sending half, byte-pinned. Requires the `test-vectors` seam.
    fn sending_group(
        &self,
        secrets: &cripto_endevs_comunity::pq::SessionSecrets,
        spk_secret: &X25519SecretKey,
    ) -> J {
        let mut vectors = Vec::new();

        let dh_init =
            X25519SecretKey::from(a_ratchet_1()).diffie_hellman(secrets.initial_ratchet_public());
        let (root_after_init, chain_after_init) = kdf_rk(secrets.root_key(), &dh_init);

        vectors.push(vector(
            "a-initiator-initial-state",
            "§5.3, §6.1",
            "The initiator's state after §5.3: `SK` is the root key, the first ratchet keypair is \
             generated, and the first sending chain is `KDF_RK(SK, X25519(first_ratchet_sk, \
             B.spk_dh))`. `n`, `pn` and the receiving counter are zero.",
            vec![
                (
                    "initial_message",
                    fx("initial_message", "handshake_initial_message"),
                ),
                (
                    "session_root_key",
                    fx("session_root_key", "handshake_session_root_key"),
                ),
                (
                    "a_ratchet_secret_1",
                    fx("a_ratchet_secret_1", "a_ratchet_secret_1"),
                ),
                ("spk_dh", hx("spk_dh", &spk_secret.public_bytes())),
            ],
            vec![
                ("dh_output", hx("dh_output", &dh_init)),
                ("root_key", hx("root_key", &root_after_init)),
                (
                    "sending_chain_key",
                    hx("sending_chain_key", &chain_after_init),
                ),
                (
                    "ratchet_public_key",
                    hx(
                        "ratchet_public_key",
                        &X25519SecretKey::from(a_ratchet_1()).public_bytes(),
                    ),
                ),
                (
                    "remote_ratchet_key",
                    hx("remote_ratchet_key", secrets.initial_ratchet_public()),
                ),
                ("sending_chain_length", dc("sending_chain_length", 0)),
                ("receiving_chain_length", dc("receiving_chain_length", 0)),
                ("previous_chain_length", dc("previous_chain_length", 0)),
            ],
        ));

        for (index, message) in self.a_messages.iter().enumerate() {
            if index > 3 {
                break;
            }
            let id = MESSAGE_IDS[index];
            vectors.push(vector(
                id,
                "§4, §6.2",
                "One message of the initiator's first chain: §6.2 derives the message key and its \
                 nonce from the chain key, §4 frames the 42-byte header and seals the plaintext.",
                vec![
                    (
                        "initial_message",
                        fx("initial_message", "handshake_initial_message"),
                    ),
                    (
                        "a_ratchet_secret_1",
                        fx("a_ratchet_secret_1", "a_ratchet_secret_1"),
                    ),
                    ("plaintext", hx("plaintext", message.plaintext.as_bytes())),
                    ("user_aad", hx("user_aad", message.user_aad.as_bytes())),
                ],
                vec![
                    ("root_key", hx("root_key", &message.root_key_before)),
                    (
                        "sending_chain_key",
                        hx("sending_chain_key", &message.chain_key_before),
                    ),
                    ("message_key", hx("message_key", &message.message_key)),
                    (
                        "message_key_aead_key",
                        hx("message_key_aead_key", &message.aead_key),
                    ),
                    ("nonce", hx("nonce", &message.nonce)),
                    ("dh_pub", hx("dh_pub", message.header.dh_pub())),
                    (
                        "ratchet_public_key",
                        hx("ratchet_public_key", message.header.dh_pub()),
                    ),
                    ("pn", dc("pn", message.header.pn() as u64)),
                    ("n", dc("n", message.header.n() as u64)),
                    ("header", hx("header", &message.header_bytes)),
                    ("packet", hx("packet", &message.packet)),
                    (
                        "packet_length",
                        dc("packet_length", message.packet.len() as u64),
                    ),
                    (
                        "sending_chain_key_after",
                        hx("sending_chain_key_after", &message.chain_key_after),
                    ),
                    (
                        "sending_chain_length_after",
                        dc("sending_chain_length_after", index as u64 + 1),
                    ),
                ],
            ));
        }

        vectors.push(self.step_vector(
            "b-ratchet-step-1",
            &self.b_step_one,
            "The responder takes its first ratchet step on the initiator's first header: the \
             receiving chain comes from the signed prekey being replaced, the sending chain from \
             the fresh local keypair, both against the same received `dh_pub`.",
        ));

        for (index, message) in self.b_messages.iter().enumerate() {
            vectors.push(vector(
                if index == 0 {
                    "b-to-a-message-0"
                } else {
                    "b-to-a-message-1"
                },
                "§4, §6.2",
                "The responder's first sending chain, which exists only after its ratchet step. \
                 `pn` is 0 because no chain was replaced yet.",
                vec![
                    (
                        "initial_message",
                        fx("initial_message", "handshake_initial_message"),
                    ),
                    (
                        "signed_prekey_b_secret",
                        fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
                    ),
                    (
                        "b_ratchet_secret_1",
                        fx("b_ratchet_secret_1", "b_ratchet_secret_1"),
                    ),
                    ("plaintext", hx("plaintext", message.plaintext.as_bytes())),
                    ("user_aad", hx("user_aad", message.user_aad.as_bytes())),
                ],
                vec![
                    ("root_key", hx("root_key", &message.root_key_before)),
                    (
                        "sending_chain_key",
                        hx("sending_chain_key", &message.chain_key_before),
                    ),
                    ("message_key", hx("message_key", &message.message_key)),
                    (
                        "message_key_aead_key",
                        hx("message_key_aead_key", &message.aead_key),
                    ),
                    ("nonce", hx("nonce", &message.nonce)),
                    ("dh_pub", hx("dh_pub", message.header.dh_pub())),
                    (
                        "ratchet_public_key",
                        hx("ratchet_public_key", message.header.dh_pub()),
                    ),
                    ("pn", dc("pn", message.header.pn() as u64)),
                    ("n", dc("n", message.header.n() as u64)),
                    ("header", hx("header", &message.header_bytes)),
                    ("packet", hx("packet", &message.packet)),
                    (
                        "packet_length",
                        dc("packet_length", message.packet.len() as u64),
                    ),
                    (
                        "sending_chain_key_after",
                        hx("sending_chain_key_after", &message.chain_key_after),
                    ),
                ],
            ));
        }

        vectors.push(self.step_vector(
            "a-ratchet-step-1",
            &self.a_step_one,
            "The initiator takes its first ratchet step on the responder's first header. `pn` \
             afterwards is 4, the length of the chain that step replaced.",
        ));

        for (index, message) in self.a_messages.iter().enumerate().skip(4).take(2) {
            vectors.push(vector(
                if index == 4 {
                    "a-to-b-message-0-round-2"
                } else {
                    "a-to-b-message-1-round-2"
                },
                "§4, §6.2",
                "The initiator's second chain, opened by the second half of its ratchet step. \
                 `pn = 4` tells the peer how long the previous chain was.",
                vec![
                    (
                        "initial_message",
                        fx("initial_message", "handshake_initial_message"),
                    ),
                    (
                        "a_ratchet_secret_1",
                        fx("a_ratchet_secret_1", "a_ratchet_secret_1"),
                    ),
                    (
                        "a_ratchet_secret_2",
                        fx("a_ratchet_secret_2", "a_ratchet_secret_2"),
                    ),
                    ("plaintext", hx("plaintext", message.plaintext.as_bytes())),
                    ("user_aad", hx("user_aad", message.user_aad.as_bytes())),
                ],
                vec![
                    ("root_key", hx("root_key", &message.root_key_before)),
                    (
                        "sending_chain_key",
                        hx("sending_chain_key", &message.chain_key_before),
                    ),
                    ("message_key", hx("message_key", &message.message_key)),
                    (
                        "message_key_aead_key",
                        hx("message_key_aead_key", &message.aead_key),
                    ),
                    ("nonce", hx("nonce", &message.nonce)),
                    ("dh_pub", hx("dh_pub", message.header.dh_pub())),
                    (
                        "ratchet_public_key",
                        hx("ratchet_public_key", message.header.dh_pub()),
                    ),
                    ("pn", dc("pn", message.header.pn() as u64)),
                    ("n", dc("n", message.header.n() as u64)),
                    ("header", hx("header", &message.header_bytes)),
                    ("packet", hx("packet", &message.packet)),
                    (
                        "packet_length",
                        dc("packet_length", message.packet.len() as u64),
                    ),
                    (
                        "sending_chain_key_after",
                        hx("sending_chain_key_after", &message.chain_key_after),
                    ),
                ],
            ));
        }

        vectors.push(self.step_vector(
            "b-ratchet-step-2",
            &self.b_step_two,
            "The responder's second ratchet step, on the initiator's round-two chain. `pn` \
             afterwards is 2, the length of the chain it replaced, so late messages of that chain \
             remain readable.",
        ));

        vectors.push(vector(
            "receive-with-ratchet-key-ignores-the-key-without-a-step",
            "§6.1",
            "A header whose `dh_pub` is already the remote ratchet key triggers no step, so the \
             fresh key supplied with it must be ignored: the one-argument `receive` and two \
             different supplied keys must all select the same message key.",
            vec![
                (
                    "initial_message",
                    fx("initial_message", "handshake_initial_message"),
                ),
                (
                    "signed_prekey_b_secret",
                    fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
                ),
                (
                    "b_ratchet_secret_1",
                    fx("b_ratchet_secret_1", "b_ratchet_secret_1"),
                ),
                (
                    "b_ratchet_secret_2",
                    fx("b_ratchet_secret_2", "b_ratchet_secret_2"),
                ),
                ("header", hx("header", &self.a_messages[5].header_bytes)),
                ("fresh_key_one", fx("fresh_key_one", "a_ratchet_secret_1")),
                ("fresh_key_two", fx("fresh_key_two", "b_ratchet_secret_1")),
            ],
            vec![
                (
                    "message_key_aead_key",
                    hx("message_key_aead_key", &self.ignore_key_aead_key),
                ),
                ("nonce", hx("nonce", &self.ignore_key_nonce)),
            ],
        ));

        group(
            "g4-ratchet-sending-a-to-b-and-b-to-a",
            "§4, §5.3, §6.1, §6.2",
            "The sending half of the Double Ratchet in both directions: the initiator's first \
             chain, the responder's ratchet step and chain, the initiator's step and second \
             chain, and the responder's second step. This group requires the `test-vectors` \
             feature, because the crate draws these keypairs from `getrandom` otherwise (D8).",
            Some("test-vectors"),
            vectors,
        )
    }

    fn step_vector(&self, id: &'static str, step: &StepRecord, description: &'static str) -> J {
        vector(
            id,
            "§6.1",
            description,
            vec![
                (
                    "initial_message",
                    fx("initial_message", "handshake_initial_message"),
                ),
                (
                    "signed_prekey_b_secret",
                    fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
                ),
                ("header", hx("header", &step.header_bytes)),
                (
                    "a_ratchet_secret_1",
                    fx("a_ratchet_secret_1", "a_ratchet_secret_1"),
                ),
                (
                    "a_ratchet_secret_2",
                    fx("a_ratchet_secret_2", "a_ratchet_secret_2"),
                ),
                (
                    "b_ratchet_secret_1",
                    fx("b_ratchet_secret_1", "b_ratchet_secret_1"),
                ),
                (
                    "b_ratchet_secret_2",
                    fx("b_ratchet_secret_2", "b_ratchet_secret_2"),
                ),
            ],
            vec![
                ("root_key", hx("root_key", &step.root_key_before)),
                ("dh_receiving", hx("dh_receiving", &step.dh_receiving)),
                (
                    "root_key_intermediate",
                    hx("root_key_intermediate", &step.root_key_intermediate),
                ),
                (
                    "receiving_chain_key",
                    hx("receiving_chain_key", &step.receiving_chain_key),
                ),
                ("dh_sending", hx("dh_sending", &step.dh_sending)),
                ("root_key_after", hx("root_key_after", &step.root_key_after)),
                (
                    "sending_chain_key",
                    hx("sending_chain_key", &step.sending_chain_key),
                ),
                ("message_key", hx("message_key", &step.message_key)),
                (
                    "message_key_aead_key",
                    hx("message_key_aead_key", &step.aead_key),
                ),
                ("nonce", hx("nonce", &step.nonce)),
                (
                    "ratchet_public_key",
                    hx("ratchet_public_key", &step.ratchet_public_key),
                ),
                (
                    "remote_ratchet_key",
                    hx("remote_ratchet_key", step.header_dh_pub()),
                ),
                (
                    "receiving_chain_length_after",
                    dc("receiving_chain_length_after", step.nr_after as u64),
                ),
                (
                    "previous_chain_length_after",
                    dc("previous_chain_length_after", step.pn_after as u64),
                ),
                (
                    "sending_chain_length_after",
                    dc("sending_chain_length_after", step.ns_after as u64),
                ),
                (
                    "skipped_key_count_after",
                    dc("skipped_key_count_after", step.skipped_after as u64),
                ),
            ],
        )
    }
}

impl StepRecord {
    /// The `dh_pub` carried by the header that triggered the step.
    fn header_dh_pub(&self) -> &[u8] {
        &self.header_bytes[2..34]
    }
}

const MESSAGE_IDS: [&str; 4] = [
    "a-to-b-message-0",
    "a-to-b-message-1",
    "a-to-b-message-2",
    "a-to-b-message-3",
];

/// Derives one outgoing message from a live session, checking every intermediate against the
/// document's own equations.
fn send(
    session: &mut SessionState,
    plaintext: &'static str,
    user_aad: &'static str,
    root_key_before: [u8; 32],
    chain_key_before: [u8; 32],
) -> MessageRecord {
    let (header, keys) = session.next_message().expect("sending chain");

    let (message_key, chain_key_after) = kdf_ck(&chain_key_before);
    let (derived_aead_key, derived_nonce) = message_material(&message_key);
    assert_eq!(
        *keys.key(),
        derived_aead_key,
        "§6.2: the AEAD key is the first 32 bytes of the msg_key expansion"
    );
    assert_eq!(
        *keys.nonce(),
        derived_nonce,
        "§6.2: the nonce is the last 12 bytes of that expansion"
    );

    let header_bytes = Header::new(
        *header.dh_pub(),
        header.pn(),
        header.n(),
        !user_aad.is_empty(),
    )
    .to_bytes();
    let packet = seal_message(
        keys.key(),
        keys.nonce(),
        &header_bytes,
        plaintext.as_bytes(),
        user_aad.as_bytes(),
    );

    MessageRecord {
        header,
        header_bytes: header_bytes.to_vec(),
        message_key,
        aead_key: *keys.key(),
        nonce: *keys.nonce(),
        packet,
        plaintext,
        user_aad,
        root_key_before,
        chain_key_before,
        chain_key_after,
    }
}

// ---------------------------------------------------------------------------------------
// g5 — rejections (§3.1, §4, §5.1, §5.2, §5.2.1).
// ---------------------------------------------------------------------------------------

fn rejection_group(
    initiator: &Identity,
    responder: &Identity,
    spk_secret: &X25519SecretKey,
    bundle: &PreKeyBundle,
    message: &InitialMessage,
) -> J {
    // A well-formed packet to mutate, produced from the published conversation.
    let conversation = Conversation::run(&crate::deterministic_secrets(
        initiator, responder, spk_secret, bundle,
    ));
    let good_packet = conversation.a_messages[0].packet.clone();

    let mut truncated_header = good_packet.clone();
    truncated_header.truncate(41);
    let mut truncated_tag = good_packet.clone();
    truncated_tag.truncate(57);
    // §4: the header is the first 42 bytes, so the first ciphertext byte sits at offset 42.
    // Flipping it leaves the header and the tag where they were, which is what makes this an
    // authenticated-ciphertext case rather than a parsing one.
    let mut flipped_ciphertext = good_packet.clone();
    flipped_ciphertext[HEADER_BYTES] ^= 0x01;
    let mut flipped_version = good_packet.clone();
    flipped_version[0] = 5;
    let mut reserved_flag = good_packet.clone();
    reserved_flag[1] = 0x01;

    let mut vectors = Vec::new();
    let mut session = SessionState::for_responder(
        &crate::deterministic_secrets(initiator, responder, spk_secret, bundle),
        spk_secret,
    )
    .expect("responder state");

    for (id, spec, description, packet) in [
        (
            "packet-truncated-before-the-header",
            "§4",
            "One byte short of the 42-byte header: the parser must refuse before any slice.",
            &truncated_header,
        ),
        (
            "packet-truncated-inside-the-tag",
            "§4",
            "A whole header and one byte less than a tag: no ciphertext can be there.",
            &truncated_tag,
        ),
        (
            "packet-flipped-ciphertext-byte",
            "§4",
            "The first ciphertext byte, at packet offset 42, flipped. The header and the tag are \
             untouched, so the packet is well formed everywhere and only the AEAD can refuse it.",
            &flipped_ciphertext,
        ),
        (
            "packet-flipped-version-byte",
            "§4",
            "`version = 5` is not v4 and is refused by the header parser.",
            &flipped_version,
        ),
        (
            "packet-reserved-flag-bit",
            "§4",
            "`flags` bit 0 is reserved and MUST be 0, so a packet that sets it is refused \
             instead of being parsed with the bit ignored.",
            &reserved_flag,
        ),
    ] {
        let error = open(&mut session, packet, b"").expect_err("the packet must be refused");
        vectors.push(rejection(
            id,
            spec,
            description,
            vec![
                (
                    "initial_message",
                    fx("initial_message", "handshake_initial_message"),
                ),
                (
                    "signed_prekey_b_secret",
                    fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
                ),
                ("packet", hx("packet", packet)),
                ("user_aad", hx("user_aad", b"")),
            ],
            packet_error_token(&error),
        ));
    }

    // The truncated lengths of §5.2.1 and §3.1.
    let mut short_message = message.to_bytes();
    short_message.truncate(INITIAL_MESSAGE_BYTES - 1);
    let error = InitialMessage::from_bytes(&short_message).expect_err("truncated message");
    vectors.push(rejection(
        "initial-message-truncated-by-one-byte",
        "§5.2.1",
        "2453 bytes is neither of the two legal total sizes of §5.2.1.",
        vec![("initial_message", hx("initial_message", &short_message))],
        handshake_error_token(&error),
    ));

    let mut wrong_version = message.to_bytes();
    wrong_version[0] = 3;
    let error = InitialMessage::from_bytes(&wrong_version).expect_err("wrong version");
    vectors.push(rejection(
        "initial-message-wrong-version",
        "§5.2",
        "`version` must be 4; v3 belongs to the ChronoMesh wire format, not to this protocol.",
        vec![("initial_message", hx("initial_message", &wrong_version))],
        handshake_error_token(&error),
    ));

    let mut flipped_kem = message.to_bytes();
    let kem_offset = message.to_bytes().len() - message.ciphertext().len() - 1088;
    flipped_kem[kem_offset] ^= 0x01;
    let error = cripto_endevs_comunity::pq::handshake::accept_initial(
        responder,
        message.spk_id(),
        spk_secret,
        None,
        &flipped_kem,
    )
    .expect_err("a flipped KEM ciphertext must not complete a handshake");
    vectors.push(rejection(
        "initial-message-flipped-kem-ciphertext",
        "§5.1, §5.2",
        "One byte of `kem_ct` flipped: decapsulation yields an unrelated `ss_kem`, so the derived \
         `SK` is wrong and the confirmation AEAD refuses the message. FIPS 203 decapsulation \
         does not fail on an unrelated ciphertext, and this vector pins that the rejection \
         therefore comes from the confirmation, not from a separate KEM check.",
        vec![
            ("initial_message", hx("initial_message", &flipped_kem)),
            ("identity_seed_b", fx("identity_seed_b", "identity_seed_b")),
            (
                "signed_prekey_b_secret",
                fx("signed_prekey_b_secret", "signed_prekey_b_secret"),
            ),
            (
                "signed_prekey_id",
                fx("signed_prekey_id", "signed_prekey_id"),
            ),
        ],
        handshake_error_token(&error),
    ));

    let mut short_bundle = bundle.to_bytes();
    short_bundle.truncate(PRE_KEY_BUNDLE_BYTES - 1);
    let error = PreKeyBundle::from_bytes(&short_bundle).expect_err("truncated bundle");
    vectors.push(rejection(
        "prekey-bundle-truncated-by-one-byte",
        "§3.1",
        "1348 bytes is neither 1349 nor 1385, so the bundle length check refuses it before any \
         field is read.",
        vec![("prekey_bundle", hx("prekey_bundle", &short_bundle))],
        prekey_error_token(&error),
    ));

    group(
        "g5-rejections",
        "§3.1, §4, §5.1, §5.2, §5.2.1",
        "Inputs that a conforming implementation must refuse, with the refusal this \
         implementation produces. Each records only the input and the expected error, because \
         the point is what must not be accepted.",
        None,
        vectors,
    )
}

fn prekey_error_token(error: &cripto_endevs_comunity::pq::Error) -> &'static str {
    use cripto_endevs_comunity::pq::Error;

    match error {
        Error::InvalidBundleLength { .. } => "InvalidBundleLength",
        Error::InvalidOneTimePreKeyTag(_) => "InvalidOneTimePreKeyTag",
        Error::InvalidEncapsulationKey => "InvalidEncapsulationKey",
        Error::InvalidSignature => "InvalidSignature",
        Error::InvalidSigningKey => "InvalidSigningKey",
        Error::InvalidLength { .. } => "InvalidLength",
        other => panic!("unexpected prekey error variant: {other:?}"),
    }
}

/// The `SessionSecrets` of the published handshake, rebuilt through the deterministic twin.
fn deterministic_secrets(
    initiator: &Identity,
    _responder: &Identity,
    _spk_secret: &X25519SecretKey,
    bundle: &PreKeyBundle,
) -> cripto_endevs_comunity::pq::SessionSecrets {
    let ephemeral = X25519SecretKey::from(ephemeral_secret());
    let (_message, secrets) =
        initial_message_with_encapsulation_seed(initiator, bundle, &ephemeral, &kem_seed())
            .expect("deterministic handshake");
    secrets
}

// The `open` call in `rejection_group` and the `Sent` struct are used above; keep the compiler
// honest about the constants the vectors promise.
const _: () = assert!(INITIAL_MESSAGE_BYTES == 2454);
const _: () = assert!(INITIAL_MESSAGE_WITH_OPK_BYTES == 2458);
const _: () = assert!(PRE_KEY_BUNDLE_BYTES == 1349);
