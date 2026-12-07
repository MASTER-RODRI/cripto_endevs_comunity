//! Typed errors for the post-quantum identity and prekey layer.
//!
//! Every fallible operation of the module returns one of these variants. No operation panics
//! on caller or network input: length problems, malformed keys, bad signatures and replayed
//! one-time prekeys all surface here.

use core::fmt;

use super::{PRE_KEY_BUNDLE_BYTES, PRE_KEY_BUNDLE_WITH_OPK_BYTES};

/// Failure of an identity, prekey or fingerprint operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A byte slice had the wrong length for the fixed-size field it was being parsed into.
    InvalidLength {
        /// Name of the field that was being parsed.
        field: &'static str,
        /// Exact number of bytes the field requires.
        expected: usize,
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// A prekey bundle was not exactly [`crate::pq::PRE_KEY_BUNDLE_BYTES`] or
    /// [`crate::pq::PRE_KEY_BUNDLE_WITH_OPK_BYTES`] bytes.
    InvalidBundleLength {
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// The one-time-prekey presence flag of a bundle was neither `0` nor `1`.
    InvalidOneTimePreKeyTag(u8),
    /// The ML-KEM-768 encapsulation key did not decode as a canonical key (§3).
    InvalidEncapsulationKey,
    /// The Ed25519 signing key embedded in a bundle is not a valid public key.
    InvalidSigningKey,
    /// The Ed25519 signature over `spk_id ‖ spk_dh ‖ spk_kem` did not verify (§3).
    InvalidSignature,
    /// A one-time prekey id is unknown to the store: it was never inserted.
    OneTimePreKeyNotFound(u32),
    /// A one-time prekey id was already consumed; reuse is a protocol violation (§3).
    OneTimePreKeyAlreadyUsed(u32),
    /// A one-time prekey id is already held by the store and cannot be overwritten.
    DuplicateOneTimePreKeyId(u32),
    /// The operating-system entropy source failed.
    EntropyUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidLength {
                field,
                expected,
                actual,
            } => write!(f, "{field} must be exactly {expected} bytes, got {actual}"),
            Error::InvalidBundleLength { actual } => write!(
                f,
                "prekey bundle must be {PRE_KEY_BUNDLE_BYTES} bytes without a one-time prekey or {PRE_KEY_BUNDLE_WITH_OPK_BYTES} with one, got {actual}"
            ),
            Error::InvalidOneTimePreKeyTag(tag) => {
                write!(f, "one-time prekey flag must be 0 or 1, got {tag}")
            }
            Error::InvalidEncapsulationKey => {
                write!(f, "ML-KEM-768 encapsulation key is not canonical")
            }
            Error::InvalidSigningKey => write!(f, "Ed25519 signing key is not a valid public key"),
            Error::InvalidSignature => {
                write!(
                    f,
                    "Ed25519 signature over spk_id || spk_dh || spk_kem did not verify"
                )
            }
            Error::OneTimePreKeyNotFound(id) => {
                write!(f, "one-time prekey {id} is not in the store")
            }
            Error::OneTimePreKeyAlreadyUsed(id) => {
                write!(f, "one-time prekey {id} was already consumed")
            }
            Error::DuplicateOneTimePreKeyId(id) => {
                write!(f, "one-time prekey {id} is already in the store")
            }
            Error::EntropyUnavailable => write!(f, "the operating-system entropy source failed"),
        }
    }
}

impl std::error::Error for Error {}
