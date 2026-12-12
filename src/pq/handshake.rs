//! PQXDH initial handshake (`docs/PROTOCOL.md` §5).
//!
//! This module implements §5 exactly once per session:
//!
//! - [`initial_message`] is the initiator side: it turns the initiator [`Identity`], a
//!   verified [`PreKeyBundle`] and an ephemeral X25519 keypair into the [`InitialMessage`]
//!   of §5.2 plus the [`SessionSecrets`] of §5.3;
//! - [`accept_initial`] is the responder side: it decapsulates, recomputes the same `SK`,
//!   opens the confirmation ciphertext and verifies the transcript signature before
//!   handing out any secret;
//! - [`InitialMessage`] carries the full §5.2 encode/decode, total on any input.
//!
//! The Double Ratchet itself (§6) and the v4 packet codec (§4) are **not** here.
//!
//! # What §5 does not pin, and what this module decided
//!
//! The normative text leaves four details open. Each decision below is written down so a
//! second implementation can interoperate, and none of them changes the cryptographic
//! construction §5 describes.
//!
//! 1. **Initial-message byte layout.** §5.2 lists the fields but not their order or the
//!    `flags` bit assignment. The layout is [`InitialMessage::to_bytes`]: `version ‖ flags ‖
//!    a_ik_dh ‖ a_ek ‖ a_ik_kem ‖ spk_id ‖ [opk_id] ‖ kem_ct ‖ ciphertext`, all integers
//!    big-endian, with `flags` bit 0 meaning "one-time prekey present" and every other bit
//!    reserved and rejected. [`INITIAL_MESSAGE_BYTES`] and
//!    [`INITIAL_MESSAGE_WITH_OPK_BYTES`] are therefore fixed.
//! 2. **The confirmation plaintext.** §5.2 says only that it "contains `A.ik_sig.public` and
//!    a signature over the transcript". [`InitialPlaintext`] is exactly
//!    `a_ik_sig ‖ signature`, 96 bytes, no length prefix.
//! 3. **What the transcript signature covers.** It covers the initial-message header bytes
//!    (everything before the ciphertext) followed by the AEAD associated data
//!    `a_ik_dh ‖ B.ik_dh ‖ B.ik_kem`. The header covers every handshake field, including the
//!    KEM ciphertext, so altering any of them invalidates the signature as well as the AEAD;
//!    the associated data binds the signature to the intended responder (§5.2).
//! 4. **The AEAD nonce.** §5.2 derives `K_conf` (32 bytes) and, from it, the confirmation
//!    nonce: the first 12 bytes of
//!    `HKDF-SHA256(ikm = K_conf, info = "CN4:handshake:nonce", len = 12)`, with the same
//!    RFC 5869 default salt used everywhere else in §5. Deriving it removes the fragility of
//!    a fixed all-zero nonce, which is only safe while `K_conf` is unique; a derivation keeps
//!    the AEAD safe even if some caller reuses ephemeral material.
//!
//! # Rules
//!
//! - No `unsafe`, no panic reachable from caller or network input: every parse step is
//!   length-checked and every failure is a typed [`HandshakeError`].
//! - Every secret — each DH output, the ML-KEM shared secret, the HKDF input, `SK`, `K_conf`
//!   and the ephemeral secrets handed in — is zeroized. Intermediate material lives in
//!   [`HandshakeMaterial`], which zeroizes on drop, so an early `?` cannot leave a copy
//!   behind.
//! - ML-KEM encapsulation keys in the *message* are decoded canonically before use; a
//!   bundle's `ik_kem` is re-checked here as well, because
//!   [`PreKeyBundle::new`] is deliberately permissive on the producer side (§3.2, E13).
//! - The transcript signature is verified **before** any secret is returned, and a failure
//!   yields [`HandshakeError::InvalidTranscriptSignature`] with no distinguishing detail.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use hkdf::Hkdf;
use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulationKey, Key as KemKey, MlKem768};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::identity::{IdentityPublic, X25519SecretKey, verify_ed25519};
use super::{
    ED25519_KEY_BYTES, ED25519_SIGNATURE_BYTES, Identity, ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_ENCAPSULATION_KEY_BYTES, PreKeyBundle, X25519_KEY_BYTES, labels,
};

/// Wire version byte of the initial handshake message (§5.2, `version = 4`).
pub const INITIAL_MESSAGE_VERSION: u8 = 4;

/// `flags` bit 0: the initial message carries a one-time prekey id.
///
/// Every other bit is reserved; a parser rejects the message instead of ignoring them.
pub const INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY: u8 = 0x01;

/// ML-KEM-768 shared-secret size (FIPS 203): `ss_kem` of §5.1.
pub const KEM_SHARED_KEY_BYTES: usize = 32;

/// AEAD tag size of AES-256-GCM (§1).
const TAG_BYTES: usize = 16;

/// Size of the confirmation plaintext: `a_ik_sig ‖ signature` (§5.2).
pub const INITIAL_PLAINTEXT_BYTES: usize = ED25519_KEY_BYTES + ED25519_SIGNATURE_BYTES;

/// Size of the confirmation ciphertext: plaintext plus the AES-256-GCM tag.
pub const INITIAL_MESSAGE_CIPHERTEXT_BYTES: usize = INITIAL_PLAINTEXT_BYTES + TAG_BYTES;

/// Fixed prefix of §5.2: `version ‖ flags ‖ a_ik_dh ‖ a_ek ‖ a_ik_kem ‖ spk_id`.
const INITIAL_HEADER_PREFIX_BYTES: usize =
    1 + 1 + X25519_KEY_BYTES + X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES + 4;

/// Size of the bytes before the ciphertext (the transcript the signature covers first).
const INITIAL_HEADER_BYTES: usize = INITIAL_HEADER_PREFIX_BYTES + ML_KEM_768_CIPHERTEXT_BYTES;

/// Serialized size of an [`InitialMessage`] without a one-time prekey.
pub const INITIAL_MESSAGE_BYTES: usize = INITIAL_HEADER_BYTES + INITIAL_MESSAGE_CIPHERTEXT_BYTES;

/// Serialized size of an [`InitialMessage`] carrying a one-time prekey id.
pub const INITIAL_MESSAGE_WITH_OPK_BYTES: usize = INITIAL_MESSAGE_BYTES + 4;

/// Longest HKDF input of §5.1: `DH1 ‖ DH2 ‖ DH3 ‖ DH4 ‖ ss_kem`.
const MAX_KEY_SCHEDULE_INPUT_BYTES: usize = 4 * X25519_KEY_BYTES + KEM_SHARED_KEY_BYTES;

/// RFC 5869 default salt, written explicitly (§3.1, §5.1).
const ZERO_SALT: [u8; 32] = [0u8; 32];

/// Size of the confirmation AEAD nonce: 96 bits (§1, §5.2).
const CONFIRMATION_NONCE_BYTES: usize = 12;

/// Failure of an initial handshake operation.
///
/// Deliberately separate from [`super::Error`]: the handshake adds wire-format and
/// confirmation failures that the identity/prekey layer does not have, and keeping them in
/// this module leaves the shared error type untouched.
///
/// Every variant is reachable from untrusted input, and none of them reports a detail that
/// would let an attacker tell "wrong key" from "tampered message" beyond what the protocol
/// already reveals: a decapsulation mismatch and a modified ciphertext both surface as
/// [`HandshakeError::InvalidConfirmation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// The message was not exactly [`INITIAL_MESSAGE_BYTES`] or
    /// [`INITIAL_MESSAGE_WITH_OPK_BYTES`] bytes, or a field ran past the end of the input.
    InvalidMessageLength {
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// The version byte was not [`INITIAL_MESSAGE_VERSION`].
    UnsupportedVersion(u8),
    /// The `flags` byte set an undefined bit, or disagreed with the message length.
    UnsupportedFlags(u8),
    /// An ML-KEM-768 encapsulation key in the message did not decode as a canonical key.
    InvalidEncapsulationKey,
    /// The confirmation plaintext was not exactly [`INITIAL_PLAINTEXT_BYTES`] bytes.
    InvalidPlaintextLength {
        /// Number of bytes the AEAD actually decrypted.
        actual: usize,
    },
    /// The message names a signed prekey id the responder is not using.
    UnknownSignedPreKey {
        /// Id carried by the message.
        id: u32,
    },
    /// The message names a one-time prekey id the responder could not supply.
    UnknownOneTimePreKey {
        /// Id carried by the message.
        id: u32,
    },
    /// A one-time prekey was supplied for a message that did not use one.
    UnexpectedOneTimePreKey {
        /// Id of the key the caller supplied.
        id: u32,
    },
    /// The confirmation AEAD failed: the message was tampered with, or it was addressed to
    /// different responder prekey material.
    InvalidConfirmation,
    /// The transcript signature did not verify under `a_ik_sig`.
    InvalidTranscriptSignature,
    /// An X25519 Diffie-Hellman produced the all-zero output, i.e. the peer's public key was
    /// a low-order point. §5.1 has no valid session in that case.
    NonContributoryKeyAgreement,
    /// The operating-system entropy source failed (ML-KEM encapsulation).
    EntropyUnavailable,
    /// HKDF-SHA-256 expansion failed. Unreachable for the fixed output lengths of §5, but
    /// reported instead of leaving a zero-filled key behind.
    KeyDerivationFailed,
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HandshakeError::InvalidMessageLength { actual } => write!(
                f,
                "initial message must be {INITIAL_MESSAGE_BYTES} bytes without a one-time prekey or {INITIAL_MESSAGE_WITH_OPK_BYTES} with one, got {actual}"
            ),
            HandshakeError::UnsupportedVersion(version) => write!(
                f,
                "initial message version must be {INITIAL_MESSAGE_VERSION}, got {version}"
            ),
            HandshakeError::UnsupportedFlags(flags) => {
                write!(f, "initial message flags are unsupported: 0x{flags:02x}")
            }
            HandshakeError::InvalidEncapsulationKey => {
                write!(f, "ML-KEM-768 encapsulation key is not canonical")
            }
            HandshakeError::InvalidPlaintextLength { actual } => write!(
                f,
                "initial message plaintext must be exactly {INITIAL_PLAINTEXT_BYTES} bytes, got {actual}"
            ),
            HandshakeError::UnknownSignedPreKey { id } => {
                write!(f, "signed prekey {id} is not the one in use")
            }
            HandshakeError::UnknownOneTimePreKey { id } => {
                write!(f, "one-time prekey {id} is not available")
            }
            HandshakeError::UnexpectedOneTimePreKey { id } => {
                write!(
                    f,
                    "one-time prekey {id} was supplied for a message that has none"
                )
            }
            HandshakeError::InvalidConfirmation => {
                write!(f, "initial message confirmation failed")
            }
            HandshakeError::InvalidTranscriptSignature => {
                write!(f, "initial message transcript signature did not verify")
            }
            HandshakeError::NonContributoryKeyAgreement => {
                write!(f, "X25519 key agreement produced an all-zero shared secret")
            }
            HandshakeError::EntropyUnavailable => {
                write!(f, "the operating-system entropy source failed")
            }
            HandshakeError::KeyDerivationFailed => write!(f, "HKDF-SHA-256 expansion failed"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// The plaintext of the confirmation ciphertext (§5.2): the initiator's signing key and its
/// signature over the transcript.
///
/// Both fields are public data. The signature is not a proof of identity: `a_ik_sig` is
/// self-asserted, exactly as `spk_sig` is in a [`PreKeyBundle`] (§3.4). Only the §3
/// fingerprint, compared out of band, says who that key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialPlaintext {
    a_ik_sig: [u8; ED25519_KEY_BYTES],
    signature: [u8; ED25519_SIGNATURE_BYTES],
}

impl InitialPlaintext {
    /// Builds the plaintext from an Ed25519 public key and a signature over the transcript.
    pub fn new(
        a_ik_sig: [u8; ED25519_KEY_BYTES],
        signature: [u8; ED25519_SIGNATURE_BYTES],
    ) -> Self {
        Self {
            a_ik_sig,
            signature,
        }
    }

    /// Parses the plaintext from exactly [`INITIAL_PLAINTEXT_BYTES`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HandshakeError> {
        let mut plaintext = Self {
            a_ik_sig: [0u8; ED25519_KEY_BYTES],
            signature: [0u8; ED25519_SIGNATURE_BYTES],
        };
        let mut reader = Reader::new(bytes);
        plaintext.a_ik_sig = reader.take::<ED25519_KEY_BYTES>()?;
        plaintext.signature = reader.take::<ED25519_SIGNATURE_BYTES>()?;
        if reader.remaining() != 0 {
            // Reachable only for an over-long plaintext; exact length is checked first.
            return Err(HandshakeError::InvalidPlaintextLength {
                actual: bytes.len(),
            });
        }
        Ok(plaintext)
    }

    /// Serializes to exactly [`INITIAL_PLAINTEXT_BYTES`] bytes: `a_ik_sig ‖ signature`.
    pub fn to_bytes(&self) -> [u8; INITIAL_PLAINTEXT_BYTES] {
        let mut out = [0u8; INITIAL_PLAINTEXT_BYTES];
        out[..ED25519_KEY_BYTES].copy_from_slice(&self.a_ik_sig);
        out[ED25519_KEY_BYTES..].copy_from_slice(&self.signature);
        out
    }

    /// The initiator's Ed25519 signing public key.
    pub fn signing_key(&self) -> &[u8; ED25519_KEY_BYTES] {
        &self.a_ik_sig
    }

    /// The Ed25519 signature over the handshake transcript.
    pub fn signature(&self) -> &[u8; ED25519_SIGNATURE_BYTES] {
        &self.signature
    }
}

/// The initiator's first message: the §5.2 handshake plus its confirmation ciphertext.
///
/// Fields are private and the type has exactly two constructors, [`initial_message`] (which
/// produces a signed and sealed message) and [`InitialMessage::from_bytes`] (which parses and
/// canonical-checks one). Every field is public data, so nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialMessage {
    a_ik_dh: [u8; X25519_KEY_BYTES],
    a_ek: [u8; X25519_KEY_BYTES],
    a_ik_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    spk_id: u32,
    opk_id: Option<u32>,
    kem_ct: [u8; ML_KEM_768_CIPHERTEXT_BYTES],
    ciphertext: [u8; INITIAL_MESSAGE_CIPHERTEXT_BYTES],
}

impl InitialMessage {
    fn new(
        a_ik_dh: [u8; X25519_KEY_BYTES],
        a_ek: [u8; X25519_KEY_BYTES],
        a_ik_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
        spk_id: u32,
        opk_id: Option<u32>,
        kem_ct: [u8; ML_KEM_768_CIPHERTEXT_BYTES],
        ciphertext: [u8; INITIAL_MESSAGE_CIPHERTEXT_BYTES],
    ) -> Self {
        Self {
            a_ik_dh,
            a_ek,
            a_ik_kem,
            spk_id,
            opk_id,
            kem_ct,
            ciphertext,
        }
    }

    /// The `flags` byte this message carries; it is fully determined by [`Self::opk_id`].
    pub fn flags(&self) -> u8 {
        match self.opk_id {
            Some(_) => INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY,
            None => 0,
        }
    }

    /// Initiator X25519 identity public key (§5.2 `a_ik_dh`).
    pub fn a_ik_dh(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.a_ik_dh
    }

    /// Initiator ephemeral X25519 public key (§5.2 `a_ek`).
    pub fn a_ek(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.a_ek
    }

    /// Initiator ML-KEM-768 identity encapsulation key (§5.2 `a_ik_kem`), canonical bytes.
    pub fn a_ik_kem(&self) -> &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES] {
        &self.a_ik_kem
    }

    /// Identifier of the responder signed prekey this message is addressed to.
    pub fn spk_id(&self) -> u32 {
        self.spk_id
    }

    /// Identifier of the one-time prekey used, if any.
    pub fn opk_id(&self) -> Option<u32> {
        self.opk_id
    }

    /// ML-KEM-768 ciphertext of §5.1 (`ct_kem`).
    pub fn kem_ct(&self) -> &[u8; ML_KEM_768_CIPHERTEXT_BYTES] {
        &self.kem_ct
    }

    /// The confirmation ciphertext sealed under `K_conf` (§5.2).
    pub fn ciphertext(&self) -> &[u8; INITIAL_MESSAGE_CIPHERTEXT_BYTES] {
        &self.ciphertext
    }

    /// The bytes the transcript signature covers before the associated data: everything up to
    /// (but excluding) the ciphertext.
    fn header_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INITIAL_HEADER_BYTES + 4);
        out.push(INITIAL_MESSAGE_VERSION);
        out.push(self.flags());
        out.extend_from_slice(&self.a_ik_dh);
        out.extend_from_slice(&self.a_ek);
        out.extend_from_slice(&self.a_ik_kem);
        out.extend_from_slice(&self.spk_id.to_be_bytes());
        if let Some(opk_id) = self.opk_id {
            out.extend_from_slice(&opk_id.to_be_bytes());
        }
        out.extend_from_slice(&self.kem_ct);
        out
    }

    /// Serializes the message: exactly [`INITIAL_MESSAGE_BYTES`] bytes without a one-time
    /// prekey, or [`INITIAL_MESSAGE_WITH_OPK_BYTES`] with one.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header_bytes();
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parses an [`InitialMessage`], rejecting anything the §5.2 layout does not allow.
    ///
    /// Rejects, with a typed error and without panicking on any input: a total length other
    /// than [`INITIAL_MESSAGE_BYTES`] or [`INITIAL_MESSAGE_WITH_OPK_BYTES`] (so trailing
    /// bytes and every truncation), a version other than [`INITIAL_MESSAGE_VERSION`], an
    /// undefined `flags` bit, a `flags`/length disagreement, and an `a_ik_kem` that is not a
    /// canonical ML-KEM-768 encapsulation key.
    ///
    /// Parsing proves framing only. [`accept_initial`] is what verifies the handshake.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HandshakeError> {
        match bytes.len() {
            INITIAL_MESSAGE_BYTES | INITIAL_MESSAGE_WITH_OPK_BYTES => {}
            actual => return Err(HandshakeError::InvalidMessageLength { actual }),
        }

        let mut reader = Reader::new(bytes);
        let version = reader.byte()?;
        if version != INITIAL_MESSAGE_VERSION {
            return Err(HandshakeError::UnsupportedVersion(version));
        }
        let flags = reader.byte()?;
        if flags & !INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY != 0 {
            return Err(HandshakeError::UnsupportedFlags(flags));
        }
        let has_opk = flags & INITIAL_MESSAGE_FLAG_ONE_TIME_PREKEY != 0;
        if has_opk != (bytes.len() == INITIAL_MESSAGE_WITH_OPK_BYTES) {
            return Err(HandshakeError::UnsupportedFlags(flags));
        }

        let a_ik_dh = reader.take::<X25519_KEY_BYTES>()?;
        let a_ek = reader.take::<X25519_KEY_BYTES>()?;
        let a_ik_kem = reader.take::<ML_KEM_768_ENCAPSULATION_KEY_BYTES>()?;
        let spk_id = reader.u32()?;
        let opk_id = match has_opk {
            true => Some(reader.u32()?),
            false => None,
        };
        let kem_ct = reader.take::<ML_KEM_768_CIPHERTEXT_BYTES>()?;
        let ciphertext = reader.take::<INITIAL_MESSAGE_CIPHERTEXT_BYTES>()?;
        if reader.remaining() != 0 {
            // Unreachable with the exact lengths accepted above, but never slice past the end.
            return Err(HandshakeError::InvalidMessageLength {
                actual: bytes.len(),
            });
        }

        // §3.2/§5.2: a consumer must not accept a non-canonical ML-KEM key, even though
        // `PreKeyBundle::new` would publish one (E13).
        validate_encapsulation_key(&a_ik_kem)?;

        Ok(Self::new(
            a_ik_dh, a_ek, a_ik_kem, spk_id, opk_id, kem_ct, ciphertext,
        ))
    }
}

/// What §5.3 hands to the Double Ratchet.
///
/// `SK` becomes the initial root key, and the ratchet's first remote key is `B.spk_dh`. Both
/// values are byte-identical on the two sides of a successful handshake; the responder holds
/// the secret behind [`SessionSecrets::initial_ratchet_public`].
///
/// §5.3 hands over exactly these two values. The ratchet of §6 is X25519 only, so no KEM key
/// is part of the ratchet state: the ML-KEM encapsulation of §5.1 is used once, to establish
/// `RK`, and is not needed again.
///
/// The root key is zeroized on drop and never printed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionSecrets {
    root_key: [u8; 32],
    initial_ratchet_public: [u8; X25519_KEY_BYTES],
}

impl SessionSecrets {
    /// The initial root key `RK` of §5.3 (`SK` of §5.1).
    pub fn root_key(&self) -> &[u8; 32] {
        &self.root_key
    }

    /// The X25519 public key that anchors the first ratchet step: `B.spk_dh` (§5.3).
    pub fn initial_ratchet_public(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.initial_ratchet_public
    }
}

impl core::fmt::Debug for SessionSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionSecrets")
            .field("root_key", &"<redacted>")
            .field("initial_ratchet_public", &self.initial_ratchet_public)
            .finish()
    }
}

/// The result of [`accept_initial`] on the responder side.
pub struct AcceptedInitial {
    session: SessionSecrets,
    initiator: IdentityPublic,
    /// El `opk_id` del prekey de un solo uso que el mensaje inicial consumió, si traía uno.
    one_time_prekey_id: Option<u32>,
}

impl AcceptedInitial {
    /// Identificador del prekey de un solo uso que este mensaje consumió, si usó uno.
    ///
    /// Existe porque el llamador necesita borrar **exactamente ese** prekey de su almacén, y solo
    /// después de que esta función devolvió `Ok`. Antes de esta variante el único camino era volver
    /// a parsear el mensaje inicial para leer el `opk_id`, lo que empujaba al integrador a borrar el
    /// prekey *antes* de verificar el handshake — y un mensaje forjado entonces quemaba un prekey
    /// real por intento, que es el agotamiento de OPKs que `docs/PROTOCOL.md` §9 advierte.
    ///
    /// Regla de uso: si esto devuelve `Some(id)`, borrá `id` ahora. Si devuelve `None`, el mensaje
    /// usó la última signed prekey y no hay nada que borrar. Nunca borres antes del `Ok`.
    pub fn one_time_prekey_id(&self) -> Option<u32> {
        self.one_time_prekey_id
    }

    /// Session secrets of §5.3, equal to the initiator's.
    pub fn session(&self) -> &SessionSecrets {
        &self.session
    }

    /// The initiator's advertised identity components: `a_ik_dh`, `a_ik_kem` and `a_ik_sig`.
    ///
    /// These are self-asserted. Nothing inside the message proves the initiator holds the
    /// corresponding secrets beyond possession of `a_ik_sig`; use the §3 fingerprint out of
    /// band to decide who that is (§3.4).
    pub fn initiator(&self) -> &IdentityPublic {
        &self.initiator
    }

    /// Session secrets of §5.3, consuming the result.
    pub fn into_session(self) -> SessionSecrets {
        self.session
    }
}

impl core::fmt::Debug for AcceptedInitial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AcceptedInitial")
            .field("session", &self.session)
            .field("initiator", &self.initiator)
            .finish()
    }
}

/// Size of the ML-KEM-768 encapsulation randomness (§5.1): the FIPS 203 message `m`.
const KEM_ENCAPSULATION_SEED_BYTES: usize = 32;

/// Builds the initial message and the session secrets as the initiator (§5.1–§5.3).
///
/// `ephemeral` MUST be freshly generated for this handshake and never reused. It is borrowed,
/// so its zeroization stays the caller's responsibility (see [`X25519SecretKey`]).
///
/// The bundle is used as published. `PreKeyBundle` can only be built by signing or by a
/// verified parse, so a caller cannot hand over an unchecked one; the canonical re-check of
/// `ik_kem` below is defence in depth, because this function must not encapsulate to a key a
/// permissive producer could have published (§3.2).
///
/// The ML-KEM encapsulation seed of §5.1 comes from the operating-system entropy source, exactly
/// as §1 requires. This is the only non-deterministic step of the handshake; the deterministic
/// twin below takes that seed from its caller and exists only for the published test vectors.
pub fn initial_message(
    initiator: &Identity,
    bundle: &PreKeyBundle,
    ephemeral: &X25519SecretKey,
) -> Result<(InitialMessage, SessionSecrets), HandshakeError> {
    let mut kem_seed = [0u8; KEM_ENCAPSULATION_SEED_BYTES];
    getrandom::fill(&mut kem_seed).map_err(|_| HandshakeError::EntropyUnavailable)?;
    let result = initial_message_inner(initiator, bundle, ephemeral, &kem_seed);
    kem_seed.zeroize();
    result
}

/// [`initial_message`] with the ML-KEM encapsulation seed supplied by the caller.
///
/// **Conformance only.** Deterministic encapsulation is a total break of the post-quantum half
/// of §5.1: a caller that passes a fixed seed, or `[0u8; 32]`, produces a session whose KEM
/// contribution is the same every time. The function therefore exists only behind the
/// non-default `test-vectors` cargo feature, which no release build enables, and is deliberately
/// not part of the documented API. `docs/PROTOCOL.md` §10 and decision D8 record why it exists.
///
/// It accepts key material and returns none: no secret getter is added by it.
#[cfg(feature = "test-vectors")]
#[doc(hidden)]
pub fn initial_message_with_encapsulation_seed(
    initiator: &Identity,
    bundle: &PreKeyBundle,
    ephemeral: &X25519SecretKey,
    kem_seed: &[u8; KEM_ENCAPSULATION_SEED_BYTES],
) -> Result<(InitialMessage, SessionSecrets), HandshakeError> {
    initial_message_inner(initiator, bundle, ephemeral, kem_seed)
}

/// The one implementation of §5.1–§5.3 on the initiator side.
///
/// Both [`initial_message`] and its `test-vectors` twin call this, so conformance exercises the
/// same construction the application does rather than a second copy of it (decision D8).
fn initial_message_inner(
    initiator: &Identity,
    bundle: &PreKeyBundle,
    ephemeral: &X25519SecretKey,
    kem_seed: &[u8; KEM_ENCAPSULATION_SEED_BYTES],
) -> Result<(InitialMessage, SessionSecrets), HandshakeError> {
    validate_encapsulation_key(bundle.ik_kem())?;

    let a_ik_dh = initiator.dh_public();
    let a_ek = ephemeral.public_bytes();
    let a_ik_kem = *initiator.kem_encapsulation_key();
    let responder_dh = *bundle.ik_dh();
    let responder_kem = *bundle.ik_kem();

    let mut material = Zeroizing::new(HandshakeMaterial::new());
    material.dh1 = diffie_hellman(initiator.dh_secret(), bundle.spk_dh())?;
    material.dh2 = diffie_hellman(ephemeral, bundle.ik_dh())?;
    material.dh3 = diffie_hellman(ephemeral, bundle.spk_dh())?;
    let opk = bundle.opk();
    let with_opk = match opk {
        Some((opk_public, _)) => {
            material.dh4 = diffie_hellman(ephemeral, &opk_public)?;
            true
        }
        None => false,
    };

    let (kem_ct, ss_kem) = encapsulate(&responder_kem, kem_seed)?;
    material.ss_kem = ss_kem;

    let sk = Zeroizing::new(key_schedule(&mut material, with_opk)?);
    let k_conf = Zeroizing::new(hkdf_32(labels::HANDSHAKE_CONFIRM, &sk[..])?);
    let nonce = confirmation_nonce(&k_conf)?;

    let associated_data = associated_data(&a_ik_dh, &responder_dh, &responder_kem);
    let mut message = InitialMessage::new(
        a_ik_dh,
        a_ek,
        a_ik_kem,
        bundle.spk_id(),
        opk.map(|(_, id)| id),
        kem_ct,
        [0u8; INITIAL_MESSAGE_CIPHERTEXT_BYTES],
    );

    // The signature covers the whole header plus the associated data, so it binds every
    // handshake field and the intended responder.
    let mut transcript = message.header_bytes();
    transcript.extend_from_slice(&associated_data);
    let signature = initiator.sign(&transcript);
    let plaintext = InitialPlaintext::new(initiator.signing_public(), signature).to_bytes();

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_conf[..]));
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &associated_data,
            },
        )
        .map_err(|_| HandshakeError::InvalidConfirmation)?;
    message.ciphertext = fixed_array(&sealed).ok_or(HandshakeError::InvalidConfirmation)?;

    let session = SessionSecrets {
        root_key: *sk,
        initial_ratchet_public: *bundle.spk_dh(),
    };
    Ok((message, session))
}

/// Accepts an initial message as the responder (§5.1–§5.3).
///
/// `signed_prekey_id` and `signed_prekey_dh` are the secret half of the prekey the responder
/// published for this session. `one_time_prekey` is `(id, secret)` for the key the message
/// asks for, looked up by the caller — usually from
/// [`OneTimePreKeyStore::take`](super::OneTimePreKeyStore::take), which enforces the
/// consume-once rule of §3.
///
/// The order is fixed and monotone: framing, canonical keys, id agreement, the key schedule,
/// the confirmation AEAD, then the transcript signature. No secret is returned unless every
/// step succeeded, and a failure at any step maps to a typed [`HandshakeError`].
pub fn accept_initial(
    responder: &Identity,
    signed_prekey_id: u32,
    signed_prekey_dh: &X25519SecretKey,
    one_time_prekey: Option<(u32, &X25519SecretKey)>,
    message_bytes: &[u8],
) -> Result<AcceptedInitial, HandshakeError> {
    let message = InitialMessage::from_bytes(message_bytes)?;

    if message.spk_id != signed_prekey_id {
        return Err(HandshakeError::UnknownSignedPreKey { id: message.spk_id });
    }
    let opk_secret = match (message.opk_id, one_time_prekey) {
        (None, None) => None,
        (Some(id), Some((supplied_id, secret))) if supplied_id == id => Some(secret),
        (Some(id), _) => return Err(HandshakeError::UnknownOneTimePreKey { id }),
        (None, Some((id, _))) => return Err(HandshakeError::UnexpectedOneTimePreKey { id }),
    };

    let responder_dh = responder.dh_public();
    let responder_kem = *responder.kem_encapsulation_key();

    let mut material = Zeroizing::new(HandshakeMaterial::new());
    material.dh1 = diffie_hellman(signed_prekey_dh, &message.a_ik_dh)?;
    material.dh2 = diffie_hellman(responder.dh_secret(), &message.a_ek)?;
    material.dh3 = diffie_hellman(signed_prekey_dh, &message.a_ek)?;
    let with_opk = match opk_secret {
        Some(secret) => {
            material.dh4 = diffie_hellman(secret, &message.a_ek)?;
            true
        }
        None => false,
    };

    // FIPS 203 decapsulation does not fail: an unrelated ciphertext yields an unrelated key,
    // and the confirmation AEAD below is what rejects it. That is deliberate — mapping a
    // KEM failure separately from an AEAD failure would tell an attacker which check broke.
    let kem_ciphertext: ml_kem::Ciphertext<MlKem768> = message.kem_ct.into();
    let ss_kem = responder
        .kem_decapsulation_key()
        .decapsulate(&kem_ciphertext);
    material.ss_kem.copy_from_slice(ss_kem.as_slice());

    let sk = Zeroizing::new(key_schedule(&mut material, with_opk)?);
    let k_conf = Zeroizing::new(hkdf_32(labels::HANDSHAKE_CONFIRM, &sk[..])?);
    let nonce = confirmation_nonce(&k_conf)?;

    let associated_data = associated_data(&message.a_ik_dh, &responder_dh, &responder_kem);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_conf[..]));
    let plaintext_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &message.ciphertext,
                aad: &associated_data,
            },
        )
        .map_err(|_| HandshakeError::InvalidConfirmation)?;
    let plaintext = InitialPlaintext::from_bytes(&plaintext_bytes)?;

    // §5.2: verify the transcript signature before the handshake is accepted. `sk` is still a
    // `Zeroizing` guard here, so a rejection leaves no usable secret behind.
    let mut transcript = message.header_bytes();
    transcript.extend_from_slice(&associated_data);
    verify_ed25519(plaintext.signing_key(), &transcript, plaintext.signature())
        .map_err(|_| HandshakeError::InvalidTranscriptSignature)?;

    Ok(AcceptedInitial {
        session: SessionSecrets {
            root_key: *sk,
            initial_ratchet_public: signed_prekey_dh.public_bytes(),
        },
        one_time_prekey_id: message.opk_id,
        initiator: IdentityPublic {
            dh: message.a_ik_dh,
            kem: message.a_ik_kem,
            sig: *plaintext.signing_key(),
        },
    })
}

/// Every intermediate secret of one handshake, zeroized on drop.
///
/// Keeping them in one type is what makes the `?` operators above safe: an early return on a
/// bad key, a failed DH or a KDF error drops this value, and nothing is left in a bare `Vec`
/// or a local array behind it.
#[derive(Zeroize)]
struct HandshakeMaterial {
    dh1: [u8; X25519_KEY_BYTES],
    dh2: [u8; X25519_KEY_BYTES],
    dh3: [u8; X25519_KEY_BYTES],
    dh4: [u8; X25519_KEY_BYTES],
    ss_kem: [u8; KEM_SHARED_KEY_BYTES],
    ikm: [u8; MAX_KEY_SCHEDULE_INPUT_BYTES],
}

impl HandshakeMaterial {
    fn new() -> Self {
        Self {
            dh1: [0u8; X25519_KEY_BYTES],
            dh2: [0u8; X25519_KEY_BYTES],
            dh3: [0u8; X25519_KEY_BYTES],
            dh4: [0u8; X25519_KEY_BYTES],
            ss_kem: [0u8; KEM_SHARED_KEY_BYTES],
            ikm: [0u8; MAX_KEY_SCHEDULE_INPUT_BYTES],
        }
    }
}

/// §5.1: `SK = HKDF-SHA256(salt = 32×0x00, ikm = DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ ss_kem,
/// info = "CN4:handshake:sk", len = 32)`.
///
/// `material.ikm` is reused as the concatenation buffer so the whole §5.1 input has exactly
/// one home, and it is zeroized with the rest of `material`.
fn key_schedule(
    material: &mut HandshakeMaterial,
    with_opk: bool,
) -> Result<[u8; 32], HandshakeError> {
    material.ikm[..X25519_KEY_BYTES].copy_from_slice(&material.dh1);
    material.ikm[X25519_KEY_BYTES..2 * X25519_KEY_BYTES].copy_from_slice(&material.dh2);
    material.ikm[2 * X25519_KEY_BYTES..3 * X25519_KEY_BYTES].copy_from_slice(&material.dh3);
    let mut len = 3 * X25519_KEY_BYTES;
    if with_opk {
        material.ikm[len..len + X25519_KEY_BYTES].copy_from_slice(&material.dh4);
        len += X25519_KEY_BYTES;
    }
    material.ikm[len..len + KEM_SHARED_KEY_BYTES].copy_from_slice(&material.ss_kem);
    len += KEM_SHARED_KEY_BYTES;

    hkdf_32(labels::HANDSHAKE_SK, &material.ikm[..len])
}

/// HKDF-SHA-256 with the RFC 5869 default salt and the given `CN4:` label (§2, §5).
///
/// `Some(&ZERO_SALT)` and the RFC default `None` are the same function for a 32-byte-zero
/// salt; the explicit form is used because §3.1 and §5.1 spell the salt out.
fn hkdf_32(info: &[u8], ikm: &[u8]) -> Result<[u8; 32], HandshakeError> {
    let hkdf = Hkdf::<Sha256>::new(Some(&ZERO_SALT), ikm);
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .map_err(|_| HandshakeError::KeyDerivationFailed)?;
    Ok(out)
}

/// §5.2 associated data for the confirmation AEAD: `a_ik_dh ‖ B.ik_dh ‖ B.ik_kem`.
fn associated_data(
    a_ik_dh: &[u8; X25519_KEY_BYTES],
    responder_dh: &[u8; X25519_KEY_BYTES],
    responder_kem: &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        X25519_KEY_BYTES + X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES,
    );
    out.extend_from_slice(a_ik_dh);
    out.extend_from_slice(responder_dh);
    out.extend_from_slice(responder_kem);
    out
}

/// One X25519 Diffie-Hellman of §5.1, rejecting a non-contributory peer key.
///
/// X25519 returns an all-zero output for a low-order input point, and a peer that forces
/// that would contribute nothing to `SK`; the standard rule is to abort (§5.1).
fn diffie_hellman(
    secret: &X25519SecretKey,
    their_public: &[u8; X25519_KEY_BYTES],
) -> Result<[u8; X25519_KEY_BYTES], HandshakeError> {
    let shared = secret.diffie_hellman(their_public);
    // Constant-time: the all-zero test is the low-order-point rejection, and a `==` on the array
    // exits at the first non-zero byte, so the compare itself would reveal how many leading bytes
    // of the shared secret are zero.
    if bool::from(shared.ct_eq(&[0u8; X25519_KEY_BYTES])) {
        return Err(HandshakeError::NonContributoryKeyAgreement);
    }
    Ok(shared)
}

/// §5.2 confirmation AEAD nonce: the first 12 bytes of
/// `HKDF-SHA256(ikm = K_conf, info = "CN4:handshake:nonce", len = 12)`.
///
/// The nonce is not secret — it is an HKDF output, not key material — but it is never sent on
/// the wire: both sides derive it from `K_conf`.
fn confirmation_nonce(k_conf: &[u8; 32]) -> Result<[u8; CONFIRMATION_NONCE_BYTES], HandshakeError> {
    let hkdf = Hkdf::<Sha256>::new(Some(&ZERO_SALT), k_conf);
    let mut nonce = [0u8; CONFIRMATION_NONCE_BYTES];
    hkdf.expand(labels::HANDSHAKE_NONCE, &mut nonce)
        .map_err(|_| HandshakeError::KeyDerivationFailed)?;
    Ok(nonce)
}

/// §5.1 `(ct_kem, ss_kem) = ML-KEM-768.encapsulate(B.ik_kem)`.
///
/// `encapsulate_deterministic` with 32 uniformly random bytes is exactly what
/// `Encapsulate::encapsulate` does internally, except that it wraps the system RNG in
/// `UnwrapErr` and panics when entropy fails. Taking the seed as a parameter therefore buys two
/// things at once: a failed entropy source is a typed error instead of a panic, and the
/// published test vectors can pin the resulting bytes (decision D8). §5.1's security rests on
/// the seed being unpredictable, which [`initial_message`] guarantees.
fn encapsulate(
    encapsulation_key: &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    seed: &[u8; KEM_ENCAPSULATION_SEED_BYTES],
) -> Result<
    (
        [u8; ML_KEM_768_CIPHERTEXT_BYTES],
        [u8; KEM_SHARED_KEY_BYTES],
    ),
    HandshakeError,
> {
    let encoded: KemKey<EncapsulationKey<MlKem768>> = (*encapsulation_key).into();
    let ek = EncapsulationKey::<MlKem768>::new(&encoded)
        .map_err(|_| HandshakeError::InvalidEncapsulationKey)?;

    // A copy is taken because `encapsulate_deterministic` consumes the message and it must be
    // zeroized here; the caller's seed stays theirs.
    let mut message: ml_kem::B32 = (*seed).into();
    let (ciphertext, mut shared) = ek.encapsulate_deterministic(&message);
    message.zeroize();
    let ciphertext: [u8; ML_KEM_768_CIPHERTEXT_BYTES] = ciphertext.into();
    let mut shared_key = [0u8; KEM_SHARED_KEY_BYTES];
    shared_key.copy_from_slice(shared.as_slice());
    shared.zeroize();
    Ok((ciphertext, shared_key))
}

/// Checks that `bytes` decodes as a canonical ML-KEM-768 encapsulation key (§3.2, §5.2).
///
/// A consumer must never encapsulate to, or record, a key that does not decode canonically,
/// so both the bundle parser and the message path check it.
fn validate_encapsulation_key(
    bytes: &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
) -> Result<(), HandshakeError> {
    let encoded: KemKey<EncapsulationKey<MlKem768>> = (*bytes).into();
    EncapsulationKey::<MlKem768>::new(&encoded)
        .map(|_| ())
        .map_err(|_| HandshakeError::InvalidEncapsulationKey)
}

/// Copies a slice into an array, returning `None` when the length does not match.
fn fixed_array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Some(out)
}

/// Bounds-checked reader over the initial message, in the style of the prekey parser.
///
/// Every `take` checks the end offset against the input length *before* slicing, so no input
/// can make it panic.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], HandshakeError> {
        let actual = self.bytes.len();
        let end = self
            .pos
            .checked_add(N)
            .ok_or(HandshakeError::InvalidMessageLength { actual })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(HandshakeError::InvalidMessageLength { actual })?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        self.pos = end;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, HandshakeError> {
        Ok(self.take::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, HandshakeError> {
        Ok(u32::from_be_bytes(self.take::<4>()?))
    }
}

// The wire sizes above are part of §5.2, so pin them to the library types instead of
// trusting the constants.
const _: () = assert!(
    core::mem::size_of::<ml_kem::SharedKey>() == KEM_SHARED_KEY_BYTES,
    "ss_kem must be 32 bytes"
);
const _: () = assert!(
    core::mem::size_of::<ml_kem::Ciphertext<MlKem768>>() == ML_KEM_768_CIPHERTEXT_BYTES,
    "ML-KEM-768 ciphertext must be 1088 bytes"
);
const _: () = assert!(
    core::mem::size_of::<ml_kem::Key<ml_kem::EncapsulationKey<MlKem768>>>()
        == ML_KEM_768_ENCAPSULATION_KEY_BYTES,
    "ML-KEM-768 encapsulation key must be 1184 bytes"
);

/// Tests that need the confirmation key, which only this module can derive.
///
/// The happy path and every wire-format check live in `tests/pr9_pq_handshake.rs`. What is
/// here is the one case an outside caller cannot construct: a message whose confirmation
/// ciphertext is *valid* but whose transcript signature is not. Only a party holding `SK`
/// can produce that, so simulating it requires the internal `K_conf` derivation.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::IDENTITY_SEED_BYTES;
    use crate::pq::prekey::SignedPreKey;

    const SPK_ID: u32 = 9;
    /// `spk_id` starts after `version ‖ flags ‖ a_ik_dh ‖ a_ek ‖ a_ik_kem`.
    const SPK_ID_OFFSET: usize = 2 + 2 * X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES;

    struct Fixture {
        initiator: Identity,
        responder: Identity,
        spk_secret: X25519SecretKey,
        bundle: PreKeyBundle,
        ephemeral: X25519SecretKey,
    }

    fn fixture() -> Fixture {
        let initiator = Identity::from_seed(&[3u8; IDENTITY_SEED_BYTES]);
        let responder = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);
        let spk_secret = X25519SecretKey::from([0x20u8; X25519_KEY_BYTES]);
        let spk = SignedPreKey::sign(&responder, SPK_ID, spk_secret.public_bytes());
        let bundle = PreKeyBundle::new(&responder, &spk, None).expect("bundle");
        let ephemeral = X25519SecretKey::from([0x11u8; X25519_KEY_BYTES]);
        Fixture {
            initiator,
            responder,
            spk_secret,
            bundle,
            ephemeral,
        }
    }

    impl Fixture {
        /// Re-seals `message` with `plaintext` under the real `SK`, keeping header and AAD.
        fn reseal(
            &self,
            message: &InitialMessage,
            sk: &[u8; 32],
            plaintext: &InitialPlaintext,
        ) -> InitialMessage {
            let associated_data = associated_data(
                &message.a_ik_dh,
                &self.responder.dh_public(),
                self.responder.kem_encapsulation_key(),
            );
            let k_conf = hkdf_32(labels::HANDSHAKE_CONFIRM, sk).expect("K_conf");
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_conf));
            let sealed = cipher
                .encrypt(
                    Nonce::from_slice(&confirmation_nonce(&k_conf).expect("nonce")),
                    Payload {
                        msg: &plaintext.to_bytes(),
                        aad: &associated_data,
                    },
                )
                .expect("sealing under a real K_conf cannot fail");
            let mut resealed = message.clone();
            resealed.ciphertext = fixed_array(&sealed).expect("fixed-size ciphertext");
            resealed
        }

        /// Re-seals `message` under the real `SK` with a caller-chosen nonce.
        ///
        /// Used to prove that the module derives the nonce of §5.2 instead of hard-coding
        /// one: a ciphertext sealed under a nonce the module would not choose must not open.
        fn reseal_with_nonce(
            &self,
            message: &InitialMessage,
            sk: &[u8; 32],
            plaintext: &InitialPlaintext,
            nonce: &[u8; 12],
        ) -> InitialMessage {
            let associated_data = associated_data(
                &message.a_ik_dh,
                &self.responder.dh_public(),
                self.responder.kem_encapsulation_key(),
            );
            let k_conf = hkdf_32(labels::HANDSHAKE_CONFIRM, sk).expect("K_conf");
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_conf));
            let sealed = cipher
                .encrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: &plaintext.to_bytes(),
                        aad: &associated_data,
                    },
                )
                .expect("sealing under a real K_conf cannot fail");
            let mut resealed = message.clone();
            resealed.ciphertext = fixed_array(&sealed).expect("fixed-size ciphertext");
            resealed
        }

        fn transcript(&self, message: &InitialMessage) -> Vec<u8> {
            let mut transcript = message.header_bytes();
            transcript.extend_from_slice(&associated_data(
                &message.a_ik_dh,
                &self.responder.dh_public(),
                self.responder.kem_encapsulation_key(),
            ));
            transcript
        }

        fn accept(&self, message: &InitialMessage) -> Result<AcceptedInitial, HandshakeError> {
            accept_initial(
                &self.responder,
                SPK_ID,
                &self.spk_secret,
                None,
                &message.to_bytes(),
            )
        }
    }

    #[test]
    fn a_sealed_message_with_a_wrong_transcript_signature_is_rejected() {
        let fixture = fixture();
        let (message, session) =
            initial_message(&fixture.initiator, &fixture.bundle, &fixture.ephemeral)
                .expect("handshake");
        let sk = *session.root_key();

        // Positive control: re-sealing the correctly signed plaintext still completes the
        // handshake, so the rejection below is about the signature and not the sealing.
        let transcript = fixture.transcript(&message);
        let good = InitialPlaintext::new(
            fixture.initiator.signing_public(),
            fixture.initiator.sign(&transcript),
        );
        let resealed = fixture.reseal(&message, &sk, &good);
        assert_eq!(
            fixture
                .accept(&resealed)
                .expect("valid reseal")
                .session()
                .root_key(),
            &sk
        );

        // A signature over a *different* transcript: the ciphertext is valid under `K_conf`,
        // so only the transcript signature check can catch it.
        let mut other_transcript = transcript.clone();
        other_transcript[SPK_ID_OFFSET] ^= 0x01;
        let forged = InitialPlaintext::new(
            fixture.initiator.signing_public(),
            fixture.initiator.sign(&other_transcript),
        );
        let resealed = fixture.reseal(&message, &sk, &forged);
        assert_eq!(
            fixture.accept(&resealed).unwrap_err(),
            HandshakeError::InvalidTranscriptSignature
        );
    }

    #[test]
    fn the_confirmation_nonce_is_derived_from_the_confirmation_key() {
        // §5.2: the confirmation nonce is the first 12 bytes of
        // HKDF-SHA-256(ikm = K_conf, info = "CN4:handshake:nonce", len = 12), not a fixed
        // all-zero nonce. A confirmation sealed under the same `K_conf` with an all-zero
        // nonce must therefore fail to open, and the module's own sealing must open.
        let fixture = fixture();
        let (message, session) =
            initial_message(&fixture.initiator, &fixture.bundle, &fixture.ephemeral)
                .expect("handshake");
        let sk = *session.root_key();

        assert!(
            fixture.accept(&message).is_ok(),
            "the message the module produced must be accepted"
        );

        let transcript = fixture.transcript(&message);
        let plaintext = InitialPlaintext::new(
            fixture.initiator.signing_public(),
            fixture.initiator.sign(&transcript),
        );
        let zero_nonce = fixture.reseal_with_nonce(&message, &sk, &plaintext, &[0u8; 12]);
        assert_eq!(
            fixture.accept(&zero_nonce).unwrap_err(),
            HandshakeError::InvalidConfirmation,
            "a confirmation sealed under an all-zero nonce must not open"
        );
    }

    #[test]
    fn a_non_canonical_encapsulation_key_is_rejected() {
        assert_eq!(
            validate_encapsulation_key(&[0xFFu8; ML_KEM_768_ENCAPSULATION_KEY_BYTES]),
            Err(HandshakeError::InvalidEncapsulationKey)
        );
        let identity = Identity::from_seed(&[5u8; IDENTITY_SEED_BYTES]);
        assert_eq!(
            validate_encapsulation_key(identity.kem_encapsulation_key()),
            Ok(())
        );
    }

    #[test]
    fn every_ml_kem_value_of_the_handshake_zeroizes_on_drop() {
        // `ml-kem` is built with its `zeroize` feature (see `Cargo.toml`), which turns on
        // `hybrid-array/zeroize`: the shared secret, the encapsulation seed and the encoded
        // keys therefore wipe themselves. Pinned here so a feature change cannot silently
        // drop a zeroization the module claims to rely on.
        fn assert_zeroize<T: Zeroize>() {}
        assert_zeroize::<ml_kem::SharedKey>();
        assert_zeroize::<ml_kem::B32>();
        assert_zeroize::<ml_kem::Ciphertext<MlKem768>>();
        assert_zeroize::<ml_kem::Key<EncapsulationKey<MlKem768>>>();
        assert_zeroize::<HandshakeMaterial>();
    }

    #[test]
    fn the_key_schedule_changes_with_and_without_a_one_time_prekey() {
        // §5.1 drops DH4 when no one-time prekey is supplied; a schedule that ignored the flag
        // would produce the same `SK` in both cases, which the two sides would then disagree
        // about only by accident of the AEAD.
        let mut material = Zeroizing::new(HandshakeMaterial::new());
        material.dh1 = [1u8; X25519_KEY_BYTES];
        material.dh2 = [2u8; X25519_KEY_BYTES];
        material.dh3 = [3u8; X25519_KEY_BYTES];
        material.dh4 = [4u8; X25519_KEY_BYTES];
        material.ss_kem = [5u8; KEM_SHARED_KEY_BYTES];

        let without = key_schedule(&mut material, false).expect("schedule");
        let with = key_schedule(&mut material, true).expect("schedule");
        assert_ne!(without, with);
    }
}
