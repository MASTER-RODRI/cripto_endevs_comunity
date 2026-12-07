//! Wire v4 packet codec: the §4 framing, the `"CN4:ad" ‖ header ‖ user_aad` associated data,
//! and the [`seal`]/[`open`] API that puts ratchet messages on a wire.
//!
//! Normative reference: `docs/PROTOCOL.md` §4 (wire format v4 and associated data), §6.2 (the
//! per-message key and its deterministic nonce) and §7.1 (receiving is two phase). The key
//! schedule is not here and is not duplicated here: [`SessionState`] of [`super::ratchet`]
//! derives the message key and the nonce, and this module only frames what the ratchet hands
//! out.
//!
//! # The packet of §4
//!
//! ```text
//! offset  size   field
//! 0       1      version = 4
//! 1       1      flags            bit 1 = has user AAD, every other bit MUST be 0
//! 2       32     dh_pub           ratchet public key
//! 34      4      pn               previous chain length, big endian
//! 38      4      n                message number in chain, big endian
//! 42      rest   ciphertext       AES-256-GCM output, payload ‖ 16-byte tag
//! ```
//!
//! The header is fixed at [`HEADER_BYTES`], so the packet is `header ‖ ciphertext` and the only
//! variable part is the ciphertext. [`seal`] appends the tag the AEAD produces; [`open`] treats
//! the last [`TAG_BYTES`] bytes as that tag, exactly as AES-GCM requires.
//!
//! The associated data is
//!
//! ```text
//! AAD = "CN4:ad" ‖ header_bytes(0..42) ‖ user_aad
//! ```
//!
//! so every header field — `version`, `flags`, `dh_pub`, `pn` and `n` — and the caller's
//! `user_aad` are authenticated, and nothing else is. A modified header is an authentication
//! failure, never a confusing success.
//!
//! # Receiving is two phase, end to end (§7.1)
//!
//! [`open`] parses, derives, authenticates and only then commits, in that order:
//!
//! 1. the framing and the header are parsed, with every length checked before any slice;
//! 2. [`SessionState::receive`] derives the message key the header selects and the transition
//!    it implies, touching nothing;
//! 3. the ciphertext is authenticated under that key and that AAD;
//! 4. [`SessionState::commit`] applies the transition, and only then.
//!
//! A packet that fails at any step before 4 leaves the session exactly as it was, byte for
//! byte: no counter moved, no chain key replaced, no skipped key cached, no cached key
//! consumed. This is why a single forged header cannot desynchronise a session, and why a
//! replayed packet is harmless rather than merely useless.
//!
//! The `PendingReceive` plan never leaves this module, so no secret is copied to express the
//! two-phase boundary: the keys stay in the ratchet's own zeroizing [`MessageKeys`], and
//! abandoning the plan on a failed authentication drops them.
//!
//! # Rules
//!
//! - No `unsafe`, and no panic reachable from caller or network input: the parser is total over
//!   every input length, every slice is preceded by a length check, and every rejection is a
//!   typed [`PacketError`].
//! - The nonce is the one the ratchet derived (§6.2). It is **not** random and must not be made
//!   random: `msg_key` is unique per message because the chain key advances after every use, so
//!   `(key, nonce)` is never reused. Drawing a fresh nonce here would change the wire format and
//!   buy nothing.
//! - Errors never carry key material. [`PacketError`] holds counters, lengths and the offending
//!   version or flag byte, all of which are on the wire anyway.
//! - The plaintext is returned to the caller and is theirs to zeroize; every intermediate secret
//!   of the ratchet is owned and zeroized by [`super::ratchet`].
//!
//! One zeroization caveat, the same one the handshake of §5.2 already accepts: `Aes256Gcm`
//! copies the key into its own state and the `aes-gcm` crate implements no `ZeroizeOnDrop`, so
//! that one copy is released unwiped. Avoiding it would mean writing AES-GCM by hand, which is
//! the wrong trade.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};

use super::ratchet::{
    HEADER_BYTES, Header, MESSAGE_KEY_BYTES, MESSAGE_NONCE_BYTES, MessageKeys, RatchetError,
    SessionState,
};

/// Prefix of the associated data of §4, followed by the 42 header bytes and the user AAD.
///
/// This is the `"CN4:ad"` domain separation string of §4. It is not an HKDF `info` label, so it
/// deliberately does not live in [`super::labels`], whose table is §2's.
pub const AAD_PREFIX: &[u8] = b"CN4:ad";

/// Size of the AES-256-GCM tag appended to the ciphertext (§1, §4).
pub const TAG_BYTES: usize = 16;

/// Smallest possible packet: the fixed header plus a tag over an empty plaintext (§4).
pub const MIN_PACKET_BYTES: usize = HEADER_BYTES + TAG_BYTES;

/// Failure of a wire-packet operation, split so a caller can tell the three cases apart.
///
/// The categories are deliberate: "the network mangled this", "someone is forging a message"
/// and "someone replayed a message we already accepted" call for different responses, and
/// [`PacketError::kind`] groups the variants that way.
///
/// Every variant is reachable from network input. None of them carries key material: the
/// payloads are lengths, counters and the offending version or flag byte, all of which appear
/// on the wire in plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// The packet is shorter than the fixed 42-byte header of §4.
    HeaderTooShort {
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// The packet holds a header but not even a whole AEAD tag after it, so no ciphertext can
    /// be there (§4).
    PacketTooShort {
        /// Number of bytes actually supplied.
        actual: usize,
        /// The smallest valid packet, [`MIN_PACKET_BYTES`].
        minimum: usize,
    },
    /// The version byte was not [`WIRE_VERSION_V4`](super::ratchet::WIRE_VERSION_V4).
    ///
    /// Produced by the header parser, never by a second copy of the rule.
    UnsupportedVersion(u8),
    /// The `flags` byte set a bit other than "has user AAD" (§4).
    ///
    /// Produced by the header parser, never by a second copy of the rule.
    UnsupportedFlags(u8),
    /// The AEAD rejected the message: a wrong key, a wrong nonce, a modified header, a modified
    /// `user_aad`, a modified ciphertext or a modified tag. The single case where the packet is
    /// well-formed, in time and from the wrong place — which is exactly what a forger produces.
    AuthenticationFailed,
    /// The packet is authentic-looking but its message number was already accepted, or it was
    /// skipped and its key is gone (§6.3). A replay, not a forgery and not a mangled packet.
    Replay {
        /// Message number carried by the header.
        n: u32,
        /// Length of the receiving chain already consumed.
        chain_length: u32,
    },
    /// Any other ratchet refusal: no sending chain yet, too many skipped keys, an exhausted
    /// chain, an out-of-range message number, a non-contributory ratchet key, a stale plan, an
    /// entropy or KDF failure. Carried through rather than flattened, because the ratchet's
    /// errors are the ones a caller acts on.
    Ratchet(RatchetError),
    /// The AEAD refused to seal. Unreachable through [`seal`] for any plaintext that fits in
    /// memory, since it only rejects messages longer than AES-GCM's `2^36 - 31` byte limit;
    /// reported instead of panicking on an impossible length.
    SealingFailed,
}

/// The categories a caller must be able to tell apart.
///
/// Derived from [`PacketError`] so that the grouping is one definition rather than a match arm
/// repeated at every call site. The first three are the three ways a packet can be refused, and
/// no two of them may be conflated: "the network mangled this", "this is not authentic" and
/// "this is a replay" call for different responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketErrorKind {
    /// A malformed packet: framing or header parsing refused it. The session never saw it.
    Malformed,
    /// The AEAD refused the message. It may be a forgery, a mismatched AAD or a wrong session.
    AuthenticationFailed,
    /// A message number that was already accepted, or whose key has been discarded (§6.3).
    Replay,
    /// The ratchet itself refused the operation, e.g. [`RatchetError::TooManySkippedMessages`].
    Ratchet,
    /// The local AEAD refused to seal a plaintext. Not an outcome of any received packet, so
    /// it is deliberately not filed under [`PacketErrorKind::AuthenticationFailed`].
    Sealing,
}

impl PacketError {
    /// Which category this failure belongs to.
    pub fn kind(&self) -> PacketErrorKind {
        match self {
            PacketError::HeaderTooShort { .. }
            | PacketError::PacketTooShort { .. }
            | PacketError::UnsupportedVersion(_)
            | PacketError::UnsupportedFlags(_) => PacketErrorKind::Malformed,
            PacketError::AuthenticationFailed => PacketErrorKind::AuthenticationFailed,
            PacketError::Replay { .. } => PacketErrorKind::Replay,
            PacketError::Ratchet(_) => PacketErrorKind::Ratchet,
            PacketError::SealingFailed => PacketErrorKind::Sealing,
        }
    }
}

impl From<RatchetError> for PacketError {
    /// Lifts a ratchet refusal into the packet vocabulary.
    ///
    /// The three categories a caller routes on are kept flat: a header parse error stays a
    /// malformed packet, and [`RatchetError::Replay`] stays a replay, because "replayed" and
    /// "mangled" are not the same answer. Everything else is carried through intact under
    /// [`PacketError::Ratchet`].
    fn from(error: RatchetError) -> Self {
        match error {
            RatchetError::HeaderTooShort { actual } => PacketError::HeaderTooShort { actual },
            RatchetError::UnsupportedVersion(version) => PacketError::UnsupportedVersion(version),
            RatchetError::UnsupportedFlags(flags) => PacketError::UnsupportedFlags(flags),
            RatchetError::Replay { n, chain_length } => PacketError::Replay { n, chain_length },
            other => PacketError::Ratchet(other),
        }
    }
}

impl core::fmt::Display for PacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PacketError::HeaderTooShort { actual } => write!(
                f,
                "packet must be at least {HEADER_BYTES} bytes for the v4 header, got {actual}"
            ),
            PacketError::PacketTooShort { actual, minimum } => write!(
                f,
                "packet must be at least {minimum} bytes (header plus a {TAG_BYTES}-byte tag), got {actual}"
            ),
            PacketError::UnsupportedVersion(version) => write!(
                f,
                "packet version must be {}, got {version}",
                super::ratchet::WIRE_VERSION_V4
            ),
            PacketError::UnsupportedFlags(flags) => {
                write!(f, "packet flags are unsupported: 0x{flags:02x}")
            }
            PacketError::AuthenticationFailed => {
                write!(f, "packet failed AEAD authentication")
            }
            PacketError::Replay { n, chain_length } => write!(
                f,
                "message {n} was already accepted: the chain is at {chain_length}"
            ),
            PacketError::Ratchet(error) => write!(f, "ratchet refused the operation: {error}"),
            PacketError::SealingFailed => {
                write!(f, "the AEAD refused to seal the plaintext")
            }
        }
    }
}

impl std::error::Error for PacketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PacketError::Ratchet(error) => Some(error),
            _ => None,
        }
    }
}

/// Seals `plaintext` into one §4 packet under the session's next message key.
///
/// The returned bytes are `header ‖ ciphertext ‖ tag`: the 42-byte header of §4, then the
/// AES-256-GCM output over `plaintext` with the [`TAG_BYTES`]-byte tag appended by the AEAD.
///
/// The message key and its nonce come from [`SessionState::next_message`] and are the ones the
/// ratchet derived (§6.2). They cannot be derived any other way — obtaining them advances the
/// sending chain — so a caller that seals a message has spent its key whether or not the bytes
/// reach the wire. That is the sending half of §7.1's asymmetry: only receiving has to be two
/// phase, because only receiving can be driven by an attacker.
///
/// `user_aad` is authenticated but not transmitted. §4's `flags` bit 1 is set when it is
/// non-empty, so the receiver can tell at a glance that a packet binds one; the value itself
/// both sides must already agree on.
pub fn seal(
    session: &mut SessionState,
    plaintext: &[u8],
    user_aad: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let (header, keys) = session.next_message()?;

    // §4 flags bit 1: the ratchet knows nothing about user AAD, so its header is completed with
    // the flag that describes this message. Every field here is public wire data.
    let header = Header::new(
        *header.dh_pub(),
        header.pn(),
        header.n(),
        !user_aad.is_empty(),
    );
    let header_bytes = header.to_bytes();
    let associated_data = associated_data(&header_bytes, user_aad);

    let ciphertext = encrypt(&keys, &associated_data, plaintext)?;

    let mut packet = Vec::with_capacity(HEADER_BYTES + ciphertext.len());
    packet.extend_from_slice(&header_bytes);
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

/// Opens one §4 packet, committing the ratchet transition only after authentication.
///
/// Total over every input: a packet shorter than the header, shorter than header plus tag, with
/// any version other than v4, with an unsupported flag bit, with a replayed message number or
/// with a ciphertext that does not authenticate is a typed [`PacketError`], never a panic.
///
/// The order is the protocol requirement of §7.1: parse, derive, authenticate, and only then
/// commit. A rejected packet leaves the session byte-identical — no counter moved, no chain key
/// replaced, no skipped key cached, no cached key consumed — so a forgery costs the receiver
/// nothing but the work. In particular a forged `dh_pub` cannot force a ratchet step onto a key
/// the honest sender does not hold.
///
/// Trailing bytes after the tag are rejected too, but the packet of §4 has no length field, so
/// the ciphertext is simply "the rest": appended bytes move the tag and the AEAD refuses the
/// message. The observable outcome is [`PacketError::AuthenticationFailed`], not a separate
/// framing error, because without a declared length the codec cannot tell an appended byte from
/// a longer plaintext.
pub fn open(
    session: &mut SessionState,
    packet: &[u8],
    user_aad: &[u8],
) -> Result<Vec<u8>, PacketError> {
    // Every length is checked before a slice is taken (§4: parsing must be total).
    let header_bytes = packet
        .get(..HEADER_BYTES)
        .ok_or(PacketError::HeaderTooShort {
            actual: packet.len(),
        })?;
    let ciphertext = packet
        .get(HEADER_BYTES..)
        .ok_or(PacketError::HeaderTooShort {
            actual: packet.len(),
        })?;
    if ciphertext.len() < TAG_BYTES {
        return Err(PacketError::PacketTooShort {
            actual: packet.len(),
            minimum: MIN_PACKET_BYTES,
        });
    }

    // Version and flags are the header parser's rules; this module only translates its error.
    let header = Header::from_bytes(header_bytes)?;

    // §7.1 step 1: derive the message key and the transition. Nothing moves yet, which is what
    // makes a forged header harmless.
    let pending = session.receive(&header)?;

    let associated_data = associated_data(header_bytes, user_aad);
    let plaintext = decrypt(pending.keys(), &associated_data, ciphertext)?;

    // §7.1 step 2: authenticated, so now the state may advance. Dropping `pending` instead
    // (every `?` above does) leaves the session exactly as it was. The only way this commit can
    // fail is [`RatchetError::StaleReceive`], and that needs another commit between the derive
    // and here — impossible within this call on `&mut SessionState`. It is carried through as a
    // typed error rather than asserted away.
    session.commit(pending)?;
    Ok(plaintext)
}

/// §4's associated data: `"CN4:ad" ‖ header_bytes ‖ user_aad`, nothing more and nothing less.
///
/// The AAD is authenticated but never transmitted, and it holds no secret: the header is public
/// wire data and `user_aad` is the caller's own context. It is therefore not zeroized.
fn associated_data(header_bytes: &[u8], user_aad: &[u8]) -> Vec<u8> {
    let mut associated_data =
        Vec::with_capacity(AAD_PREFIX.len() + header_bytes.len() + user_aad.len());
    associated_data.extend_from_slice(AAD_PREFIX);
    associated_data.extend_from_slice(header_bytes);
    associated_data.extend_from_slice(user_aad);
    associated_data
}

/// AES-256-GCM under one message key, with the nonce §6.2 derived alongside it.
///
/// `Key::from_slice` and `Nonce::from_slice` panic on a wrong length, so both are pinned to the
/// types by the compile-time assertions at the bottom of this file: the key and the nonce come
/// from [`MessageKeys`], which is exactly those sizes by construction.
fn encrypt(
    keys: &MessageKeys,
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(keys.key()));
    cipher
        .encrypt(
            Nonce::from_slice(keys.nonce()),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| PacketError::SealingFailed)
}

/// The inverse of [`encrypt`]. The only failure is the AEAD's, and it says nothing beyond "this
/// packet is not authentic" — never why, and never with what.
fn decrypt(
    keys: &MessageKeys,
    associated_data: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, PacketError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(keys.key()));
    cipher
        .decrypt(
            Nonce::from_slice(keys.nonce()),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| PacketError::AuthenticationFailed)
}

// The sizes of §1 and §4 are normative, so pin them to the AEAD's own parameters instead of
// trusting that they stay in step with the `from_slice` calls above.
const _: () = assert!(MESSAGE_KEY_BYTES == 32);
const _: () = assert!(MESSAGE_NONCE_BYTES == 12);
const _: () = assert!(TAG_BYTES == 16);
const _: () = assert!(MIN_PACKET_BYTES == HEADER_BYTES + TAG_BYTES);

/// Unit tests for the framing arithmetic and the AAD layout, which the integration tests of
/// `tests/pr11_pq_packet.rs` can only observe from outside.
#[cfg(test)]
mod tests {
    use super::*;

    /// §4's AAD is exactly the prefix, the whole 42-byte header and the caller's AAD, in that
    /// order: no separator, no length prefix, nothing omitted and nothing added.
    #[test]
    fn the_associated_data_is_the_prefix_then_every_header_byte_then_the_user_aad() {
        let header_bytes = [0xa5u8; HEADER_BYTES];

        assert_eq!(
            associated_data(&header_bytes, b""),
            [b"CN4:ad".as_slice(), &header_bytes].concat(),
            "an empty user AAD leaves the prefix and the header"
        );

        let with_user_aad = associated_data(&header_bytes, b"context");
        assert_eq!(
            with_user_aad,
            [b"CN4:ad".as_slice(), &header_bytes, b"context"].concat()
        );
        assert_eq!(with_user_aad.len(), AAD_PREFIX.len() + HEADER_BYTES + 7);
        assert!(with_user_aad.starts_with(AAD_PREFIX));
        assert!(with_user_aad.ends_with(b"context"));
    }

    /// The category grouping is part of the public contract: a caller routes on it.
    #[test]
    fn the_error_kinds_group_every_variant() {
        let malformed = [
            PacketError::HeaderTooShort { actual: 0 },
            PacketError::PacketTooShort {
                actual: HEADER_BYTES,
                minimum: MIN_PACKET_BYTES,
            },
            PacketError::UnsupportedVersion(3),
            PacketError::UnsupportedFlags(0xff),
        ];
        for error in malformed {
            assert_eq!(error.kind(), PacketErrorKind::Malformed, "{error}");
        }
        assert_eq!(
            PacketError::AuthenticationFailed.kind(),
            PacketErrorKind::AuthenticationFailed
        );
        assert_eq!(
            PacketError::SealingFailed.kind(),
            PacketErrorKind::Sealing,
            "a local sealing failure is not an authentication outcome"
        );
        assert_eq!(
            PacketError::Replay {
                n: 7,
                chain_length: 8
            }
            .kind(),
            PacketErrorKind::Replay
        );
        assert_eq!(
            PacketError::from(RatchetError::Replay {
                n: 1,
                chain_length: 2
            }),
            PacketError::Replay {
                n: 1,
                chain_length: 2
            },
            "a replay keeps its own case instead of becoming a generic ratchet failure"
        );
        // A header parse error from the ratchet stays a malformed packet, not a nested one, so
        // that a caller's `match` on the three categories is exhaustive without unwrapping.
        assert_eq!(
            PacketError::from(RatchetError::UnsupportedFlags(0xff)),
            PacketError::UnsupportedFlags(0xff)
        );
        assert_eq!(
            PacketError::from(RatchetError::HeaderTooShort { actual: 3 }),
            PacketError::HeaderTooShort { actual: 3 }
        );
        assert_eq!(
            PacketError::from(RatchetError::TooManySkippedMessages {
                requested: 1001,
                max: 1000
            })
            .kind(),
            PacketErrorKind::Ratchet
        );
    }
}
