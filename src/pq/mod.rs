//! Post-quantum hybrid identity and prekey layer for the v4 Double Ratchet.
//!
//! Normative reference: `docs/PROTOCOL.md` §1 (primitives), §2 (domain separation labels),
//! §3 (identity and prekeys), §4 (wire format v4) and §5 (the PQXDH initial handshake).
//! This module implements §3 — long-term identities, the published fingerprint,
//! Ed25519-signed prekeys and a single-use one-time-prekey store — and §5, the initial
//! handshake that turns a prekey bundle into a session root key, in [`handshake`]. The Double
//! Ratchet of §6, the [`SessionState`] of §7 and the fixed 42-byte v4 header of §4 live in
//! [`ratchet`], and §7's sealed persistence of that state — AES-256-GCM under the application's
//! storage key, with the `state_epoch` rollback rule bound into the AAD — lives in [`state`]. The wire codec of §4 lives in [`packet`]: [`seal`] frames a message key into a
//! packet (`header ‖ ciphertext ‖ tag`) under the `"CN4:ad" ‖ header ‖ user_aad` associated
//! data of §4, and [`open`] parses, derives, authenticates and only then commits, so receiving
//! is two phase end to end as §7.1 requires.
//!
//! Post-quantum protection covers session establishment only: §5.1 mixes an ML-KEM-768
//! encapsulation into the initial shared secret, while §6's ratchet is X25519-only (§9 says
//! what that does and does not buy).
//!
//! Everything here is gated behind the `pq` cargo feature, which is enabled by default;
//! `--no-default-features` removes this module and the PQ dependencies entirely.
//!
//! # The `test-vectors` feature is conformance-only
//!
//! A second, non-default cargo feature, `test-vectors`, compiles three `#[doc(hidden)]`
//! deterministic twins of functions that otherwise draw from `getrandom`:
//! `handshake::initial_message_with_encapsulation_seed`,
//! `ratchet::SessionState::for_initiator_with_ratchet_key` and
//! `ratchet::SessionState::receive_with_ratchet_key`. They exist so that
//! `tests/vectors/ratchet_v4.json` — the published test vectors of `docs/PROTOCOL.md` §10 — can
//! pin the *sending* half of the protocol, which is otherwise unreproducible by construction.
//!
//! **It must never be enabled in a release build, a published artifact, or an application.**
//! They are not `#[doc(hidden)]` conveniences but a real hazard: a caller that passes a fixed
//! ML-KEM encapsulation seed breaks the post-quantum half of §5.1 outright, and a fixed or
//! reused DH ratchet key is the same class of break as the static-key nonce reuse this crate
//! already fixed. Deterministic twins are reachable only from the crate's own examples and tests.
//!
//! Each public RNG path is a literal delegation to its twin — fill the bytes, then call — so
//! conformance exercises the same construction an application runs, not a second copy of it.
//! The twins accept key material and return none: no secret getter is added by them, and the
//! `pub(crate)` persistence seam of §7 stays `pub(crate)` (decision E23).
//!
//! ```text
//! cargo test --test pq_vectors                          # deterministic half (default)
//! cargo test --features test-vectors --test pq_vectors  # every group, sending half included
//! cargo run --features test-vectors --example vectors   # regenerate the published vectors
//! ```
//!
//! Rules that hold for every type in this module:
//!
//! - no `unsafe`, and no panic reachable from caller or network input: every length is
//!   checked before slicing and every parse failure is a typed [`Error`];
//! - all secret material is zeroized on drop and redacted from `Debug`;
//! - entropy comes from `getrandom` only (no `rand_core` coupling);
//! - HKDF `info` strings are exactly the `CN4:` labels of [`labels`], never reused.

// Decision D8 states that `test-vectors` must never reach a release build, and a comment is not
// an enforcement mechanism. This turns that rule into a compile error: any non-debug profile that
// enables the feature is refused outright, so a deterministic seam cannot be linked into a
// published artifact or an application by accident.
#[cfg(all(feature = "test-vectors", not(debug_assertions)))]
compile_error!(
    "the `test-vectors` feature is conformance-only (decision D8) and cannot be enabled in a \
     release profile: it compiles deterministic twins that accept caller-supplied ML-KEM \
     encapsulation randomness and ratchet keypairs, which breaks the post-quantum half of \
     docs/PROTOCOL.md §5.1 outright and destroys the ratchet's forward secrecy. Conformance runs \
     are debug-only — use `cargo test --features test-vectors`, never `--release`."
);

mod error;
pub mod handshake;
pub mod identity;
pub mod packet;
pub mod prekey;
pub mod ratchet;
pub mod state;

pub use error::Error;
pub use handshake::{
    AcceptedInitial, HandshakeError, INITIAL_MESSAGE_BYTES, INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY,
    INITIAL_MESSAGE_VERSION, INITIAL_MESSAGE_WITH_OPK_BYTES, InitialMessage, InitialPlaintext,
    SessionSecrets, accept_initial, initial_message,
};
pub use identity::{IDENTITY_SEED_BYTES, Identity, IdentityPublic, IdentitySeed, X25519SecretKey};
pub use packet::{
    AAD_PREFIX, MIN_PACKET_BYTES, PacketError, PacketErrorKind, TAG_BYTES, open, seal,
};
pub use prekey::{
    OneTimePreKeyStore, PRE_KEY_BUNDLE_BYTES, PRE_KEY_BUNDLE_WITH_OPK_BYTES, PreKeyBundle,
    SIGNED_PREKEY_SIGNING_INPUT_BYTES, SignedPreKey,
};
pub use ratchet::{
    HEADER_BYTES, HEADER_FLAG_USER_AAD, Header, MAX_SKIP, MAX_SKIPPED_KEYS, MESSAGE_KEY_BYTES,
    MESSAGE_NONCE_BYTES, MessageKeys, PendingReceive, RatchetError, SessionState, WIRE_VERSION_V4,
};
pub use state::{
    MAX_SEALED_STATE_BYTES, MIN_SEALED_STATE_BYTES, SEALED_STATE_NONCE_BYTES, STATE_MAGIC,
    STATE_VERSION_V1, StateError,
};

/// X25519 key size (RFC 7748): identical for the secret and the public key.
pub const X25519_KEY_BYTES: usize = 32;

/// Ed25519 key size (RFC 8032): identical for the secret and the public key.
pub const ED25519_KEY_BYTES: usize = 32;

/// Ed25519 signature size (RFC 8032).
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// ML-KEM-768 decapsulation-key seed size (FIPS 203): the only serialization this
/// module stores and exports for the identity KEM secret.
pub const ML_KEM_768_SEED_BYTES: usize = 64;

/// ML-KEM-768 encapsulation-key size (FIPS 203, `384k + 32` with `k = 3`).
pub const ML_KEM_768_ENCAPSULATION_KEY_BYTES: usize = 1184;

/// ML-KEM-768 ciphertext size (FIPS 203, `32·(du·k + dv)` = 1088).
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;

/// Output size of the identity fingerprint, §3.
pub const FINGERPRINT_BYTES: usize = 32;

/// `CN4:` domain separation labels (§2).
///
/// Two labels are never reused for different purposes. The handshake and ratchet labels are
/// declared here so that the whole label table of the protocol lives in one place; this
/// module only produces [`labels::FINGERPRINT`], and [`ratchet`] reads
/// [`labels::RATCHET_ROOT`] and [`labels::RATCHET_MSGKEY`].
pub mod labels {
    /// 32-byte initial shared secret, §5.1.
    pub const HANDSHAKE_SK: &[u8] = b"CN4:handshake:sk";
    /// 32-byte initial-message AEAD key, §5.2.
    pub const HANDSHAKE_CONFIRM: &[u8] = b"CN4:handshake:confirm";
    /// 12-byte initial-message AEAD nonce, §5.2.
    pub const HANDSHAKE_NONCE: &[u8] = b"CN4:handshake:nonce";
    /// 64-byte root + chain key pair, §6.1.
    pub const RATCHET_ROOT: &[u8] = b"CN4:ratchet:root";
    /// 44-byte message key ‖ nonce, §6.2.
    pub const RATCHET_MSGKEY: &[u8] = b"CN4:ratchet:msgkey";
    /// 32-byte header transcript hash, §4.
    pub const HEADER_DIGEST: &[u8] = b"CN4:header:digest";
    /// 32-byte human-verifiable identity fingerprint, §3.
    pub const FINGERPRINT: &[u8] = b"CN4:fingerprint";
}

/// Copies a byte slice into a fixed-size array, checking the length first.
///
/// This is the single conversion used by every parser in this module, so a wrong length is
/// always a typed [`Error::InvalidLength`] instead of a panic.
pub(crate) fn copy_bytes<const N: usize>(
    source: &[u8],
    field: &'static str,
) -> Result<[u8; N], Error> {
    if source.len() != N {
        return Err(Error::InvalidLength {
            field,
            expected: N,
            actual: source.len(),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(source);
    Ok(out)
}

// The sizes above are part of the wire format, so pin them to the types actually used
// instead of assuming the library agrees.
const _: () = assert!(
    core::mem::size_of::<ml_kem::Key<ml_kem::EncapsulationKey<ml_kem::MlKem768>>>()
        == ML_KEM_768_ENCAPSULATION_KEY_BYTES
);
const _: () = assert!(
    core::mem::size_of::<ml_kem::Ciphertext<ml_kem::MlKem768>>() == ML_KEM_768_CIPHERTEXT_BYTES
);
const _: () =
    assert!(core::mem::size_of::<ml_kem::kem::Seed<ml_kem::MlKem768>>() == ML_KEM_768_SEED_BYTES);
