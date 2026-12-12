//! Double Ratchet core and the 42-byte wire-v4 header (`docs/PROTOCOL.md` §4, §6, §7).
//!
//! This module is the ratchet itself, in the narrow sense: the root-key ratchet of §6.1, the
//! symmetric chain ratchet of §6.2, the bounded skipped-message-key cache of §6.3, the
//! [`SessionState`] of §7 and the fixed-size header of §4. It stops at the AEAD: a message
//! key is handed to the caller, and the packet codec, the
//! `"CN4:ad" ‖ header ‖ user_aad` associated data and the total, fuzz-hardened packet parser
//! are scope of the wire-format task, not of this one.
//!
//! # X25519 only, deliberately
//!
//! There is no ML-KEM in this ratchet (decision D3, §6.1, §9). ML-KEM is a key-encapsulation
//! mechanism: the responder has no way to encapsulate back without the initiator's
//! encapsulation key, and §4's header does not carry one. Post-quantum protection therefore
//! covers session establishment (§5) only, and an adversary who records traffic now and breaks
//! X25519 later recovers the chains of §6. That is stated in §9 and is not an oversight here.
//!
//! # The construction
//!
//! [`SessionState::for_initiator`] and [`SessionState::for_responder`] turn the
//! [`SessionSecrets`] of §5.3 into the initial state. §5.3 makes `SK` the initial root key and
//! `B.spk_dh` the initial remote ratchet key; the initiator then generates its first ratchet
//! keypair and derives its first sending chain, exactly as Signal's `RatchetInitAlice` does,
//! while the responder keeps its signed prekey as the local ratchet key until it receives the
//! initiator's first message.
//!
//! A ratchet step is the update of §6.1, and it is the standard Signal `DHRatchet` ordering:
//! the **receiving** chain is derived from the local ratchet key *being replaced* and the newly
//! received peer key, then a fresh local ratchet keypair is generated and the **sending** chain
//! is derived from it with the same peer key. Both steps are one `KDF_RK` call each, with the
//! previous root key as the HKDF salt and the DH output as the IKM.
//!
//! # Receiving is two-phase, and that is not cosmetic
//!
//! [`SessionState::receive`] derives the keys for an incoming header *without touching the
//! state*; [`SessionState::commit`] applies the transition once the caller's AEAD has accepted
//! the message. The reason is a real attack, not bookkeeping: §6.1's receiving step replaces
//! the local ratchet key and both chain keys. If a state advance happened before the AEAD
//! check, a single unauthenticated packet carrying an attacker-chosen `dh_pub` would ratchet
//! the receiver onto a key the honest sender does not hold, and the session would be
//! permanently desynchronised by a forged message. Deriving first and committing after
//! authentication keeps a forged header as harmless as it should be: it fails, and nothing
//! moves. Signal's reference implementation gets the same property by decrypting against a
//! copy of the session state.
//!
//! The cost is that a caller must call [`SessionState::commit`]; dropping the
//! [`PendingReceive`] leaves the state exactly as it was, which is the safe outcome.
//!
//! # Rules
//!
//! - No `unsafe`, no panic reachable from caller or network input: every parse step is
//!   length-checked, every counter operation is checked, and every failure is a typed
//!   [`RatchetError`].
//! - Every secret is zeroized: the root key, both chain keys, message keys, the cached skipped
//!   keys on eviction, on consumption and on drop, and the DH outputs and HKDF blocks that
//!   produce them.
//! - `Debug` redacts every secret. It shows `n`, `pn` and the ratchet public keys, which are on
//!   the wire.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::X25519_KEY_BYTES;
use super::handshake::SessionSecrets;
use super::identity::X25519SecretKey;
use super::labels;
use super::state::StateError;

/// Wire version byte of the v4 header (§4).
pub const WIRE_VERSION_V4: u8 = 4;

/// Exact size of the v4 header in bytes (§4, decision D5).
pub const HEADER_BYTES: usize = 42;

/// The only meaningful `flags` bit: bit 1, "the message carries user AAD" (§4).
///
/// Every other bit MUST be `0`, and a parser rejects them instead of ignoring them.
pub const HEADER_FLAG_USER_AAD: u8 = 0x02;

/// Most message keys one chain step may skip (§6.3).
pub const MAX_SKIP: u32 = 1000;

/// Most entries the skipped-message-key cache holds; the oldest is evicted first (§6.3).
pub const MAX_SKIPPED_KEYS: usize = 2000;

/// Size of a per-message AEAD key (§6.2).
pub const MESSAGE_KEY_BYTES: usize = 32;

/// Size of the per-message AEAD nonce derived alongside the key (§6.2).
pub const MESSAGE_NONCE_BYTES: usize = 12;

/// Output of `KDF_RK`: a root key followed by a chain key (§6.1).
const ROOT_AND_CHAIN_BYTES: usize = 2 * X25519_KEY_BYTES;

/// Output of the `CN4:ratchet:msgkey` expansion: `key ‖ nonce` (§6.2).
const MESSAGE_KEY_AND_NONCE_BYTES: usize = MESSAGE_KEY_BYTES + MESSAGE_NONCE_BYTES;

/// SHA-256 output size (FIPS 180-4).
const SHA256_BYTES: usize = 32;

/// `KDF_CK` input byte that yields the message key (§6.2).
const KDF_CK_MESSAGE: [u8; 1] = [0x01];

/// `KDF_CK` input byte that yields the next chain key (§6.2).
const KDF_CK_CHAIN: [u8; 1] = [0x02];

/// Header offsets of §4.
const VERSION_OFFSET: usize = 0;
const FLAGS_OFFSET: usize = 1;
const DH_PUB_OFFSET: usize = 2;
const PN_OFFSET: usize = DH_PUB_OFFSET + X25519_KEY_BYTES;
const N_OFFSET: usize = PN_OFFSET + 4;

/// An X25519 ratchet public key.
pub type RatchetPublicKey = [u8; X25519_KEY_BYTES];

/// A root key (§7 `rk`).
type RootKey = [u8; X25519_KEY_BYTES];

/// A chain key (§7 `cks`, `ckr`).
type ChainKey = [u8; X25519_KEY_BYTES];

/// Cache key of §6.3 / §7: `(dh_pub, n)`.
type SkippedKeyId = (RatchetPublicKey, u32);

/// Failure of a Double Ratchet operation.
///
/// Separated from [`super::Error`] and [`super::HandshakeError`] on purpose: the ratchet adds
/// header, replay and skip-bound failures that neither of them has, and a typed error per
/// condition is what keeps a caller from mistaking "replayed" for "decrypt failed".
///
/// Every variant is reachable from network input except [`RatchetError::StaleReceive`],
/// [`RatchetError::ChainExhausted`] and [`RatchetError::InitialRatchetKeyMismatch`], which are
/// caller and session-lifetime errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatchetError {
    /// The input was shorter than the fixed 42-byte header of §4.
    HeaderTooShort {
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// The version byte was not [`WIRE_VERSION_V4`].
    UnsupportedVersion(u8),
    /// The `flags` byte set a bit other than [`HEADER_FLAG_USER_AAD`].
    UnsupportedFlags(u8),
    /// The message number is behind the receiving chain and its key is not cached, or its key
    /// was already consumed: a replay either way (§6.3).
    Replay {
        /// Message number carried by the header.
        n: u32,
        /// Length of the receiving chain already consumed.
        chain_length: u32,
    },
    /// One chain step would skip more than [`MAX_SKIP`] message keys (§6.3).
    TooManySkippedMessages {
        /// Number of keys the header asks to skip.
        requested: u32,
        /// The bound, [`MAX_SKIP`].
        max: u32,
    },
    /// There is no receiving chain to advance. Unreachable through the public API; reported
    /// instead of panicking if the invariant is ever broken.
    NoReceivingChain,
    /// There is no sending chain yet: the responder must receive the initiator's first message
    /// before it can send (§5.3).
    NoSendingChain,
    /// The local sending chain is full: it holds `u32::MAX` messages, numbered `0 ..=
    /// u32::MAX - 1` (§4, §6.1).
    ///
    /// Distinct from [`RatchetError::Replay`], which is about a *receiving* chain and a key
    /// that is gone, and from [`RatchetError::MessageNumberOutOfRange`], which is a header
    /// number no sender may emit. There is deliberately no unilateral ratchet step to fall
    /// back on (§6.1): the session cannot continue and must be re-established with a new
    /// handshake.
    ChainExhausted,
    /// The header carried `n = u32::MAX`, which §4 excludes: a chain holds at most `u32::MAX`
    /// messages, numbered `0 ..= u32::MAX - 1`, so that value is not a message number any
    /// honest sender can emit.
    MessageNumberOutOfRange,
    /// The internal receive generation reached `u64::MAX`. It exists only to invalidate a plan
    /// made against a state that has since moved, so returning an error rather than saturating
    /// keeps that rule sound: a saturated counter would leave every stale plan's expectation
    /// equal to the current value and let one message key be committed twice. Reaching the
    /// bound requires 2^64 commits and no API can set the counter, so it is unreachable in
    /// practice; the error exists so the guarantee does not rest on that argument.
    GenerationExhausted,
    /// An X25519 Diffie-Hellman produced the all-zero output, i.e. the peer's ratchet key was
    /// a low-order point (RFC 7748).
    NonContributoryKeyAgreement,
    /// The operating-system entropy source failed while generating a ratchet keypair.
    EntropyUnavailable,
    /// HKDF-SHA-256 expansion failed. Unreachable for the fixed output lengths of §6, but
    /// reported rather than leaving a zero-filled key behind.
    KeyDerivationFailed,
    /// The signed prekey handed to [`SessionState::for_responder`] is not the key the session
    /// secrets were established against (§5.3).
    InitialRatchetKeyMismatch,
    /// [`SessionState::commit`] was given a plan derived from a state that has since advanced.
    StaleReceive,
}

impl fmt::Display for RatchetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RatchetError::HeaderTooShort { actual } => write!(
                f,
                "ratchet header must be {HEADER_BYTES} bytes, got {actual}"
            ),
            RatchetError::UnsupportedVersion(version) => {
                write!(
                    f,
                    "ratchet header version must be {WIRE_VERSION_V4}, got {version}"
                )
            }
            RatchetError::UnsupportedFlags(flags) => {
                write!(f, "ratchet header flags are unsupported: 0x{flags:02x}")
            }
            RatchetError::Replay { n, chain_length } => write!(
                f,
                "message {n} was already consumed: the chain is at {chain_length}"
            ),
            RatchetError::TooManySkippedMessages { requested, max } => write!(
                f,
                "one ratchet step may skip at most {max} message keys, this one asks for {requested}"
            ),
            RatchetError::NoReceivingChain => write!(f, "there is no receiving chain to advance"),
            RatchetError::NoSendingChain => {
                write!(f, "there is no sending chain yet: receive a message first")
            }
            RatchetError::ChainExhausted => write!(
                f,
                "the sending chain is full at u32::MAX messages: the session cannot continue and must be re-established"
            ),
            RatchetError::MessageNumberOutOfRange => write!(
                f,
                "n = u32::MAX is not a valid message number: a chain holds at most u32::MAX messages"
            ),
            RatchetError::GenerationExhausted => write!(
                f,
                "the receive generation is exhausted: this state cannot be maintained and the session must be re-established"
            ),
            RatchetError::NonContributoryKeyAgreement => {
                write!(f, "X25519 key agreement produced an all-zero shared secret")
            }
            RatchetError::EntropyUnavailable => {
                write!(f, "the operating-system entropy source failed")
            }
            RatchetError::KeyDerivationFailed => write!(f, "HKDF-SHA-256 expansion failed"),
            RatchetError::InitialRatchetKeyMismatch => write!(
                f,
                "the signed prekey does not match the session's initial ratchet key"
            ),
            RatchetError::StaleReceive => {
                write!(f, "the receive plan is stale: the session state advanced")
            }
        }
    }
}

impl std::error::Error for RatchetError {}

/// The 42-byte header of §4: `version(1) flags(1) dh_pub(32) pn(4) n(4)`.
///
/// Every field is public wire data, so `Debug` and equality are derived without redaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    dh_pub: RatchetPublicKey,
    flags: u8,
    pn: u32,
    n: u32,
}

impl Header {
    /// Builds a header for an outgoing message.
    ///
    /// Only bit 1 of `flags` exists (§4), so `has_user_aad` is the whole flag space and no
    /// invalid `flags` byte can be constructed.
    pub fn new(dh_pub: RatchetPublicKey, pn: u32, n: u32, has_user_aad: bool) -> Self {
        Self {
            dh_pub,
            flags: if has_user_aad {
                HEADER_FLAG_USER_AAD
            } else {
                0
            },
            pn,
            n,
        }
    }

    /// Parses the header at the front of `bytes`, which must hold at least [`HEADER_BYTES`].
    ///
    /// Trailing bytes are not examined: §4 fixes the header at 42 bytes and leaves the total
    /// packet length to the codec that owns the ciphertext. Total on every input — a short
    /// slice yields [`RatchetError::HeaderTooShort`] and nothing here can panic.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RatchetError> {
        let header = bytes
            .get(..HEADER_BYTES)
            .ok_or(RatchetError::HeaderTooShort {
                actual: bytes.len(),
            })?;

        let version = header[VERSION_OFFSET];
        if version != WIRE_VERSION_V4 {
            return Err(RatchetError::UnsupportedVersion(version));
        }
        let flags = header[FLAGS_OFFSET];
        if flags & !HEADER_FLAG_USER_AAD != 0 {
            return Err(RatchetError::UnsupportedFlags(flags));
        }

        let mut dh_pub = [0u8; X25519_KEY_BYTES];
        dh_pub.copy_from_slice(&header[DH_PUB_OFFSET..PN_OFFSET]);
        let mut pn = [0u8; 4];
        pn.copy_from_slice(&header[PN_OFFSET..N_OFFSET]);
        let mut n = [0u8; 4];
        n.copy_from_slice(&header[N_OFFSET..HEADER_BYTES]);

        Ok(Self {
            dh_pub,
            flags,
            pn: u32::from_be_bytes(pn),
            n: u32::from_be_bytes(n),
        })
    }

    /// Serializes to exactly [`HEADER_BYTES`] bytes in the §4 order.
    pub fn to_bytes(&self) -> [u8; HEADER_BYTES] {
        let mut out = [0u8; HEADER_BYTES];
        out[VERSION_OFFSET] = WIRE_VERSION_V4;
        out[FLAGS_OFFSET] = self.flags;
        out[DH_PUB_OFFSET..PN_OFFSET].copy_from_slice(&self.dh_pub);
        out[PN_OFFSET..N_OFFSET].copy_from_slice(&self.pn.to_be_bytes());
        out[N_OFFSET..HEADER_BYTES].copy_from_slice(&self.n.to_be_bytes());
        out
    }

    /// The sender's ratchet public key (§4 `dh_pub`).
    pub fn dh_pub(&self) -> &RatchetPublicKey {
        &self.dh_pub
    }

    /// The number of messages in the sender's previous chain (§4 `pn`).
    pub fn pn(&self) -> u32 {
        self.pn
    }

    /// The message number inside the sender's current chain (§4 `n`).
    pub fn n(&self) -> u32 {
        self.n
    }

    /// The raw `flags` byte, which is always `0` or [`HEADER_FLAG_USER_AAD`].
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Whether the message carries user AAD (§4 flags bit 1).
    pub fn has_user_aad(&self) -> bool {
        self.flags & HEADER_FLAG_USER_AAD != 0
    }
}

/// Key and nonce for one message (§6.2), zeroized on drop.
///
/// The nonce is deterministic and that is correct here: `msg_key` is unique per message
/// because the chain key advances after every use, so `(key, nonce)` is never reused. This is
/// the **opposite** of the rule for the static-key channel modes of this crate, where a
/// deterministic nonce is a catastrophic nonce reuse. Do not "fix" this by drawing a random
/// nonce per message: it would change the wire format and buy nothing.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKeys {
    key: [u8; MESSAGE_KEY_BYTES],
    nonce: [u8; MESSAGE_NONCE_BYTES],
}

impl MessageKeys {
    /// Splits the 44-byte `CN4:ratchet:msgkey` expansion into `key ‖ nonce` (§6.2).
    fn from_expansion(expansion: &[u8; MESSAGE_KEY_AND_NONCE_BYTES]) -> Self {
        let mut key = [0u8; MESSAGE_KEY_BYTES];
        key.copy_from_slice(&expansion[..MESSAGE_KEY_BYTES]);
        let mut nonce = [0u8; MESSAGE_NONCE_BYTES];
        nonce.copy_from_slice(&expansion[MESSAGE_KEY_BYTES..]);
        Self { key, nonce }
    }

    /// The AES-256-GCM key for this one message.
    pub fn key(&self) -> &[u8; MESSAGE_KEY_BYTES] {
        &self.key
    }

    /// The deterministic AES-256-GCM nonce for this one message.
    pub fn nonce(&self) -> &[u8; MESSAGE_NONCE_BYTES] {
        &self.nonce
    }
}

impl fmt::Debug for MessageKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageKeys")
            .field("key", &"<redacted>")
            .field("nonce", &"<redacted>")
            .finish()
    }
}

/// Keys for one received message plus the state transition that produced them.
///
/// Created by [`SessionState::receive`] and applied by [`SessionState::commit`]. Dropping it
/// instead of committing leaves the session state untouched, so a caller that fails to
/// authenticate the message loses nothing but the derived keys, which are zeroized here.
pub struct PendingReceive {
    keys: MessageKeys,
    transition: Transition,
    added: Vec<(SkippedKeyId, Zeroizing<[u8; X25519_KEY_BYTES]>)>,
    expected_generation: u64,
}

impl PendingReceive {
    /// The message key this header selects. Hand it to the AEAD of §4; do not store it.
    pub fn keys(&self) -> &MessageKeys {
        &self.keys
    }
}

impl fmt::Debug for PendingReceive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingReceive")
            .field("keys", &self.keys)
            .field("skipped", &self.added.len())
            .field("expected_generation", &self.expected_generation)
            .finish()
    }
}

/// What [`SessionState::commit`] does to the state.
enum Transition {
    /// A cached skipped key was consumed (§6.3).
    ConsumeSkipped(SkippedKeyId),
    /// The current receiving chain advanced (§6.2).
    AdvanceChain(ChainAdvance),
    /// A root-key ratchet step happened (§6.1).
    Ratchet(RatchetDelta),
}

/// Receiving-chain advance of §6.2.
struct ChainAdvance {
    ckr: Zeroizing<ChainKey>,
    nr: u32,
}

/// The new state produced by one root-key ratchet step of §6.1.
struct RatchetDelta {
    rk: Zeroizing<RootKey>,
    cks: Zeroizing<ChainKey>,
    ckr: Zeroizing<ChainKey>,
    dh_s_sk: X25519SecretKey,
    dh_s_pub: RatchetPublicKey,
    dh_r: RatchetPublicKey,
    pn: u32,
    nr: u32,
}

/// The skipped-message-key cache of §6.3, keyed by `(dh_pub, n)` as in §7.
///
/// A `BTreeMap` alone cannot express "oldest evicted first": its iteration order is the byte
/// order of `dh_pub`, not age. The insertion order therefore lives in `order`, kept in lockstep
/// with `entries` so that eviction means eviction of the *oldest* key.
struct SkippedKeys {
    entries: BTreeMap<SkippedKeyId, Zeroizing<[u8; X25519_KEY_BYTES]>>,
    order: VecDeque<SkippedKeyId>,
}

impl SkippedKeys {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&self, id: &SkippedKeyId) -> Option<&Zeroizing<[u8; X25519_KEY_BYTES]>> {
        self.entries.get(id)
    }

    /// Inserts a skipped key, evicting the oldest entries until the cache fits §6.3's bound.
    ///
    /// A repeated id cannot come from the protocol itself — a chain key is never re-derived —
    /// but it would break the `entries`/`order` lockstep, so the stale position is dropped
    /// first and the fresh insertion becomes the youngest entry.
    fn insert(&mut self, id: SkippedKeyId, key: Zeroizing<[u8; X25519_KEY_BYTES]>) {
        if self.entries.insert(id, key).is_some() {
            self.order.retain(|existing| *existing != id);
        }
        self.order.push_back(id);
        while self.order.len() > MAX_SKIPPED_KEYS {
            match self.order.pop_front() {
                Some(oldest) => {
                    // The removed value is zeroized as it is dropped (§6.3).
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }
    }

    /// Removes a cached key, zeroizing it; `None` means "already consumed or never skipped".
    fn remove(&mut self, id: &SkippedKeyId) -> Option<Zeroizing<[u8; X25519_KEY_BYTES]>> {
        let removed = self.entries.remove(id);
        if removed.is_some() {
            self.order.retain(|existing| existing != id);
        }
        removed
    }
}

/// The Double Ratchet session state of `docs/PROTOCOL.md` §7.
///
/// Built from the [`SessionSecrets`] of §5.3 by [`SessionState::for_initiator`] or
/// [`SessionState::for_responder`]. There is no KEM field: §6.1's ratchet is X25519 only, and
/// the ML-KEM encapsulation of §5.1 is consumed once, when it produces `rk`.
///
/// `Debug` redacts every secret and shows only `n`, `pn`, the ratchet public keys and the size
/// of the skipped-key cache.
pub struct SessionState {
    rk: RootKey,
    cks: Option<ChainKey>,
    ckr: Option<ChainKey>,
    dh_s_sk: X25519SecretKey,
    dh_s_pub: RatchetPublicKey,
    dh_r: Option<RatchetPublicKey>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: SkippedKeys,
    /// Receive generation: incremented on every successful [`SessionState::commit`] (§7.1).
    ///
    /// A plan carries the generation it was derived against, so a plan made before any other
    /// commit is rejected afterwards. `nr` and `dh_r` alone cannot express this: consuming a
    /// cached skipped key changes neither, and without this counter two plans for the same
    /// cached key would both commit and hand out the same message key twice.
    generation: u64,
}

impl SessionState {
    /// The initiator's state after §5.3, i.e. Signal's `RatchetInitAlice`.
    ///
    /// Generates the first ratchet keypair and derives the first sending chain from
    /// `X25519(fresh_sk, B.spk_dh)`, with `SK` as the initial root key. There is no receiving
    /// chain until the responder answers with a header carrying a new `dh_pub`.
    pub fn for_initiator(secrets: &SessionSecrets) -> Result<Self, RatchetError> {
        let dh_s_sk = X25519SecretKey::generate().map_err(|_| RatchetError::EntropyUnavailable)?;
        Self::for_initiator_from_ratchet_key(secrets, &dh_s_sk)
    }

    /// [`SessionState::for_initiator`] with the first ratchet keypair supplied by the caller.
    ///
    /// **Conformance only.** A fixed or reused DH ratchet key destroys forward secrecy and is the
    /// same class of break as the static-key nonce reuse T1 fixed, so this exists only behind the
    /// non-default `test-vectors` cargo feature and is deliberately not part of the documented
    /// API (decision D8, `docs/PROTOCOL.md` §10).
    ///
    /// It accepts key material and returns none.
    #[cfg(feature = "test-vectors")]
    #[doc(hidden)]
    pub fn for_initiator_with_ratchet_key(
        secrets: &SessionSecrets,
        dh_s_sk: &X25519SecretKey,
    ) -> Result<Self, RatchetError> {
        Self::for_initiator_from_ratchet_key(secrets, dh_s_sk)
    }

    /// The one implementation of `RatchetInitAlice`, shared by the public constructor and its
    /// `test-vectors` twin so conformance exercises the same code (decision D8).
    fn for_initiator_from_ratchet_key(
        secrets: &SessionSecrets,
        dh_s_sk: &X25519SecretKey,
    ) -> Result<Self, RatchetError> {
        // The state owns its ratchet secret and `X25519SecretKey` is deliberately not `Clone`,
        // so the caller's key is copied and the copy is zeroized once it is owned.
        let dh_s_sk = copy_secret(dh_s_sk);
        let dh_s_pub = dh_s_sk.public_bytes();
        let dh_r = *secrets.initial_ratchet_public();

        let dh_out = Zeroizing::new(diffie_hellman(&dh_s_sk, &dh_r)?);
        let (rk, cks) = kdf_rk(secrets.root_key(), &dh_out)?;

        Ok(Self {
            rk,
            cks: Some(cks),
            ckr: None,
            dh_s_sk,
            dh_s_pub,
            dh_r: Some(dh_r),
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: SkippedKeys::new(),
            generation: 0,
        })
    }

    /// The responder's state after §5.3, i.e. Signal's `RatchetInitBob`.
    ///
    /// The signed prekey that the handshake was addressed to becomes the local ratchet key;
    /// the first incoming header carries the initiator's fresh key and starts the ratchet. No
    /// chain exists yet, so the responder cannot send anything before it has received a
    /// message.
    ///
    /// `signed_prekey` must be the secret half of the key the session was established against;
    /// nothing else can be checked from the session secrets, so a mismatch is a typed error
    /// rather than a silently desynchronised session.
    pub fn for_responder(
        secrets: &SessionSecrets,
        signed_prekey: &X25519SecretKey,
    ) -> Result<Self, RatchetError> {
        let dh_s_pub = signed_prekey.public_bytes();
        if &dh_s_pub != secrets.initial_ratchet_public() {
            return Err(RatchetError::InitialRatchetKeyMismatch);
        }

        // The state owns its ratchet secret and `X25519SecretKey` is deliberately not `Clone`,
        // so the responder keeps its published prekey and hands the session a copy of it.
        let mut bytes = signed_prekey.to_bytes();
        let dh_s_sk = X25519SecretKey::from(bytes);
        bytes.zeroize();

        Ok(Self {
            rk: *secrets.root_key(),
            cks: None,
            ckr: None,
            dh_s_sk,
            dh_s_pub,
            dh_r: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: SkippedKeys::new(),
            generation: 0,
        })
    }

    /// Derives the header and the message key for the next outgoing message (§4, §6.2).
    ///
    /// The returned header must be sent with the message it belongs to; `n` is its position in
    /// the current sending chain and `pn` the length of the previous one.
    ///
    /// A sending chain holds at most [`u32::MAX`] messages, numbered `0 ..= u32::MAX - 1`
    /// (§4).
    ///
    /// When it is full this returns [`RatchetError::ChainExhausted`] and changes nothing. There
    /// is deliberately **no unilateral ratchet step** to fall back on: a sending chain is
    /// created by the second half of a two-call step (§6.1), so advancing `rk` on one side
    /// alone would leave the two roots one `KDF_RK` apart and desynchronise the session for
    /// good. Reaching the bound means the session cannot continue and must be re-established
    /// with a new handshake.
    pub fn next_message(&mut self) -> Result<(Header, MessageKeys), RatchetError> {
        if self.ns == u32::MAX {
            return Err(RatchetError::ChainExhausted);
        }

        let cks = Zeroizing::new(self.cks.ok_or(RatchetError::NoSendingChain)?);
        let (message_key, next_ck) = kdf_ck(&cks)?;
        let keys = message_key_material(&message_key)?;
        let header = Header::new(self.dh_s_pub, self.pn, self.ns, false);

        self.cks = Some(*next_ck);
        // `ns < u32::MAX` is guaranteed above, so this cannot wrap.
        self.ns += 1;
        Ok((header, keys))
    }

    /// Derives the keys for one incoming message without modifying the state (§6.2, §6.3).
    ///
    /// The header selects one of three paths:
    ///
    /// 1. its `(dh_pub, n)` is in the skipped-key cache — an out-of-order message from a chain
    ///    that has already advanced, possibly across a ratchet step;
    /// 2. its `dh_pub` is the current remote ratchet key — the ordinary in-order or
    ///    within-chain out-of-order case, where up to [`MAX_SKIP`] keys are skipped;
    /// 3. its `dh_pub` is anything else — a root-key ratchet step (§6.1), preceded by skipping
    ///    the rest of the old chain up to the sender's `pn` so late messages of the previous
    ///    chain stay decryptable.
    ///
    /// `n = u32::MAX` is not a message number at all (§4) and is rejected before any path is
    /// taken, with [`RatchetError::MessageNumberOutOfRange`].
    ///
    /// Nothing is committed here: call [`SessionState::commit`] once the message has
    /// authenticated.
    pub fn receive(&self, header: &Header) -> Result<PendingReceive, RatchetError> {
        self.receive_with_fresh_key(header, || {
            X25519SecretKey::generate().map_err(|_| RatchetError::EntropyUnavailable)
        })
    }

    /// [`SessionState::receive`] with the ratchet step's fresh keypair supplied by the caller.
    ///
    /// **Conformance only.** A fixed DH ratchet key destroys forward secrecy, so this exists only
    /// behind the non-default `test-vectors` cargo feature and is deliberately not part of the
    /// documented API (decision D8, `docs/PROTOCOL.md` §10). It accepts key material and returns
    /// none.
    ///
    /// The supplied key is used **only** when the header triggers a root-key step. For a cached
    /// skipped key or a header on the current receiving chain it is ignored exactly as the
    /// one-argument form ignores it, so the two paths cannot diverge on what they accept or
    /// reject.
    #[cfg(feature = "test-vectors")]
    #[doc(hidden)]
    pub fn receive_with_ratchet_key(
        &self,
        header: &Header,
        fresh: &X25519SecretKey,
    ) -> Result<PendingReceive, RatchetError> {
        self.receive_with_fresh_key(header, || Ok(copy_secret(fresh)))
    }

    /// The one implementation of §6.2/§6.3/§6.1's receiving path, shared by [`Self::receive`]
    /// and its `test-vectors` twin so conformance exercises the same code (decision D8).
    ///
    /// `fresh` is consulted only on the root-key path, and only when that path is taken: a
    /// cached skipped key or a current-chain header never calls it, which is what keeps a
    /// caller-supplied key from changing any other outcome.
    fn receive_with_fresh_key<F>(
        &self,
        header: &Header,
        fresh: F,
    ) -> Result<PendingReceive, RatchetError>
    where
        F: FnOnce() -> Result<X25519SecretKey, RatchetError>,
    {
        if header.n() == u32::MAX {
            return Err(RatchetError::MessageNumberOutOfRange);
        }

        let id: SkippedKeyId = (*header.dh_pub(), header.n());
        if let Some(cached) = self.skipped.get(&id) {
            let message_key = Zeroizing::new(**cached);
            return Ok(PendingReceive {
                keys: message_key_material(&message_key)?,
                transition: Transition::ConsumeSkipped(id),
                added: Vec::new(),
                expected_generation: self.generation,
            });
        }

        match self.dh_r {
            Some(remote) if remote == *header.dh_pub() => self.receive_from_current_chain(header),
            _ => self.receive_ratchet_step(header, fresh),
        }
    }

    /// Applies a [`PendingReceive`] to the state (§6.2, §6.3).
    ///
    /// Call this only after the message authenticated. A plan derived from a state that has
    /// moved since is rejected with [`RatchetError::StaleReceive`], so a double commit cannot
    /// consume two messages with one plan.
    ///
    /// "Moved" is tracked by the receive generation, which every successful commit increments,
    /// rather than by `(nr, dh_r)`: a [`Transition::ConsumeSkipped`] plan changes neither of
    /// those, and comparing only them let two plans for the same cached key both commit — the
    /// same message key handed out twice and a second `remove` that was a silent no-op.
    pub fn commit(&mut self, pending: PendingReceive) -> Result<(), RatchetError> {
        let PendingReceive {
            keys,
            transition,
            added,
            expected_generation,
        } = pending;
        drop(keys);

        if self.generation != expected_generation {
            return Err(RatchetError::StaleReceive);
        }

        // Computed before any mutation, so a counter that cannot advance leaves the state
        // untouched. It must not saturate: at `u64::MAX` every stale plan's expectation would
        // compare equal again and one message key could be committed twice, which is exactly
        // the defect E19 fixed. The bound needs 2^64 commits and no API can set the counter,
        // so it is unreachable — but the guarantee rests on this error, not on that argument.
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or(RatchetError::GenerationExhausted)?;

        match transition {
            Transition::ConsumeSkipped(id) => {
                self.skipped.remove(&id);
            }
            Transition::AdvanceChain(advance) => {
                self.ckr = Some(*advance.ckr);
                self.nr = advance.nr;
            }
            Transition::Ratchet(delta) => {
                self.rk = *delta.rk;
                self.cks = Some(*delta.cks);
                self.ckr = Some(*delta.ckr);
                self.dh_s_sk = delta.dh_s_sk;
                self.dh_s_pub = delta.dh_s_pub;
                self.dh_r = Some(delta.dh_r);
                self.pn = delta.pn;
                self.ns = 0;
                self.nr = delta.nr;
            }
        }

        for (id, key) in added {
            self.skipped.insert(id, key);
        }

        // Every successful commit moves the state to a new generation, so a plan derived before
        // it is rejected by the check above. Note that §4's `u32` counters bound a *chain* —
        // `nr` resets on every ratchet step — not the lifetime of a session, so they cannot
        // stand in for this counter.
        self.generation = next_generation;
        Ok(())
    }

    /// The ratchet public key carried in the next outgoing header (§4 `dh_pub`).
    pub fn sending_public_key(&self) -> &RatchetPublicKey {
        &self.dh_s_pub
    }

    /// The current remote ratchet key, once one is known (§7 `dh_r`).
    pub fn remote_public_key(&self) -> Option<&RatchetPublicKey> {
        self.dh_r.as_ref()
    }

    /// Messages already sent in the current sending chain (§7 `ns`).
    pub fn sending_chain_length(&self) -> u32 {
        self.ns
    }

    /// Messages already received in the current receiving chain (§7 `nr`).
    pub fn receiving_chain_length(&self) -> u32 {
        self.nr
    }

    /// Length of the sender's previous chain (§7 `pn`).
    pub fn previous_chain_length(&self) -> u32 {
        self.pn
    }

    /// Number of message keys currently held in the skipped-key cache (§6.3).
    pub fn skipped_key_count(&self) -> usize {
        self.skipped.len()
    }

    /// Path 2 of [`SessionState::receive`]: advance the current receiving chain (§6.2).
    fn receive_from_current_chain(&self, header: &Header) -> Result<PendingReceive, RatchetError> {
        let ckr = self.ckr.ok_or(RatchetError::NoReceivingChain)?;
        let remote = self.dh_r.ok_or(RatchetError::NoReceivingChain)?;

        if self.nr == u32::MAX || header.n() < self.nr {
            // `n < nr` is a message behind the chain: either it was already consumed or it was
            // never cached, and either way its key is gone. `nr == u32::MAX` means this chain
            // is exhausted, so every remaining `n` is behind it — the counter never wraps.
            // (`n = u32::MAX` itself never reaches here: it is not a message number at all and
            // `receive` rejects it before selecting a path.)
            return Err(RatchetError::Replay {
                n: header.n(),
                chain_length: self.nr,
            });
        }
        let to_skip = header.n() - self.nr;
        if to_skip > MAX_SKIP {
            return Err(RatchetError::TooManySkippedMessages {
                requested: to_skip,
                max: MAX_SKIP,
            });
        }

        let mut added = Vec::new();
        let mut ck = Zeroizing::new(ckr);
        let mut n = self.nr;
        while n < header.n() {
            let (message_key, next_ck) = kdf_ck(&ck)?;
            added.push(((remote, n), message_key));
            ck = next_ck;
            n += 1;
        }

        let (message_key, next_ck) = kdf_ck(&ck)?;
        let keys = message_key_material(&message_key)?;
        let next_nr = header.n().saturating_add(1);

        Ok(PendingReceive {
            keys,
            transition: Transition::AdvanceChain(ChainAdvance {
                ckr: next_ck,
                nr: next_nr,
            }),
            added,
            expected_generation: self.generation,
        })
    }

    /// Path 3 of [`SessionState::receive`]: a root-key ratchet step (§6.1).
    ///
    /// `fresh` yields the ratchet keypair of this step's sending half. [`Self::receive`] supplies
    /// a generator, its `test-vectors` twin supplies a caller-chosen key (decision D8), and the
    /// key is asked for at exactly one point: after the replaced chain has been skipped and the
    /// receiving DH computed, before the new chain's skip bound is checked.
    ///
    /// That position is the one the one-argument path has always drawn entropy at, and it is kept
    /// deliberately: an `EntropyUnavailable` failure therefore still takes precedence only over
    /// the checks that came after it, so making the key source injectable cannot change which
    /// typed error a caller sees for any other failure. Concretely, `TooManySkippedMessages` on
    /// the replaced chain and `NonContributoryKeyAgreement` on the receiving DH are reported
    /// first, and only then an entropy failure; an over-large `n` on the opened chain is reported
    /// after. The twins are then as boring as a seam can be: no observable ordering moves.
    ///
    /// §6.3 bounds "one chain step" at [`MAX_SKIP`] skipped keys. A ratchet step skips on two
    /// chains — the remainder of the chain it replaces and the head of the chain it opens — and
    /// each is bounded separately, so one step can add at most `2 × MAX_SKIP` entries, which is
    /// exactly [`MAX_SKIPPED_KEYS`].
    fn receive_ratchet_step<F>(
        &self,
        header: &Header,
        fresh: F,
    ) -> Result<PendingReceive, RatchetError>
    where
        F: FnOnce() -> Result<X25519SecretKey, RatchetError>,
    {
        let remote = *header.dh_pub();
        let mut added = Vec::new();

        // §6.1's step replaces the receiving chain, so the keys of the chain it replaces must
        // be cached first: they are the only way a message sent before the step can still be
        // read after it. The sender's `pn` says how long that chain was.
        if let Some(old_ckr) = self.ckr {
            let old_remote = self.dh_r.ok_or(RatchetError::NoReceivingChain)?;
            if header.pn() > self.nr {
                let to_skip = header.pn() - self.nr;
                if to_skip > MAX_SKIP {
                    return Err(RatchetError::TooManySkippedMessages {
                        requested: to_skip,
                        max: MAX_SKIP,
                    });
                }
                let mut ck = Zeroizing::new(old_ckr);
                let mut n = self.nr;
                while n < header.pn() {
                    let (message_key, next_ck) = kdf_ck(&ck)?;
                    added.push(((old_remote, n), message_key));
                    ck = next_ck;
                    n += 1;
                }
            }
        }

        // Receiving chain: the local ratchet key being replaced, plus the new peer key.
        let dh_recv = Zeroizing::new(diffie_hellman(&self.dh_s_sk, &remote)?);
        // The intermediate root key is the salt of the second half below, so it is wrapped in
        // `Zeroizing` instead of being shadowed and left on the stack.
        let (intermediate_rk, ckr) = kdf_rk(&self.rk, &dh_recv)?;
        let intermediate_rk = Zeroizing::new(intermediate_rk);

        // Sending chain: a fresh local ratchet keypair, plus the same peer key. This is the one
        // point where the key source is consulted, at the position the baseline drew entropy at.
        let fresh = fresh()?;
        let dh_s_pub = fresh.public_bytes();
        let dh_send = Zeroizing::new(diffie_hellman(&fresh, &remote)?);
        let (rk, cks) = kdf_rk(&intermediate_rk, &dh_send)?;

        // The new chain starts at zero, so every message before this one is skipped.
        if header.n() > MAX_SKIP {
            return Err(RatchetError::TooManySkippedMessages {
                requested: header.n(),
                max: MAX_SKIP,
            });
        }
        let mut ck = Zeroizing::new(ckr);
        let mut n = 0u32;
        while n < header.n() {
            let (message_key, next_ck) = kdf_ck(&ck)?;
            added.push(((remote, n), message_key));
            ck = next_ck;
            n += 1;
        }

        let (message_key, next_ck) = kdf_ck(&ck)?;
        let keys = message_key_material(&message_key)?;
        let next_nr = header.n().saturating_add(1);

        Ok(PendingReceive {
            keys,
            transition: Transition::Ratchet(RatchetDelta {
                rk: Zeroizing::new(rk),
                cks: Zeroizing::new(cks),
                ckr: next_ck,
                dh_s_sk: copy_secret(&fresh),
                dh_s_pub,
                dh_r: remote,
                pn: self.ns,
                nr: next_nr,
            }),
            added,
            expected_generation: self.generation,
        })
    }
}

/// Identity of a cached skipped message key: the peer ratchet public key and its `n` (§6.3, §7).
///
/// Named only so the field below says what it holds instead of nesting a tuple inside a tuple. The
/// type, the encoding of §7 and the insertion order are unchanged.
pub(crate) type SkippedKey = ([u8; 32], u32);

/// Everything [`SessionState`] owns, as plain bytes, for the sealed codec of §7.
///
/// Crate-private on purpose. This is the only way the persistence layer can see the root key,
/// the chain keys and the cached skipped keys of §7, and it must never become a public way to
/// read them: `docs/PROTOCOL.md` §7 owns the field list, and [`super::state`] owns the encoding.
///
/// `skipped` is in **insertion order**, because §6.3 makes age the eviction rule. A restore that
/// lost that order would keep every key and silently change which one is discarded first.
///
/// The receive generation of §7.1 is deliberately absent: §7 requires it not to be persisted,
/// so [`SessionState::from_raw`] starts a restored state at zero.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct RawSessionState {
    pub(crate) rk: [u8; 32],
    pub(crate) cks: Option<[u8; 32]>,
    pub(crate) ckr: Option<[u8; 32]>,
    pub(crate) dh_s_sk: [u8; 32],
    pub(crate) dh_s_pub: [u8; 32],
    pub(crate) dh_r: Option<[u8; 32]>,
    pub(crate) ns: u32,
    pub(crate) nr: u32,
    pub(crate) pn: u32,
    /// Cached message keys, in the order they were cached (§6.3, §7).
    pub(crate) skipped: Vec<(SkippedKey, [u8; 32])>,
}

/// The persistence seam of §7: the state as bytes, and a state rebuilt from bytes.
///
/// Neither function is public. The whole point of §7's sealing is that the only way out of a
/// session is ciphertext under a key the application owns, and the only way in is a state the
/// AEAD of §7 authenticated.
impl SessionState {
    /// Every secret and counter of §7, with `skipped` in insertion order.
    pub(crate) fn to_raw(&self) -> RawSessionState {
        let mut skipped = Vec::with_capacity(self.skipped.order.len());
        // Walking `order` rather than `entries` is what preserves insertion order: the map is for
        // lookup, the queue is for age (§6.3).
        for id in &self.skipped.order {
            if let Some(key) = self.skipped.entries.get(id) {
                skipped.push((*id, **key));
            }
        }

        let mut dh_s_sk = self.dh_s_sk.to_bytes();
        let raw = RawSessionState {
            rk: self.rk,
            cks: self.cks,
            ckr: self.ckr,
            dh_s_sk,
            dh_s_pub: self.dh_s_pub,
            dh_r: self.dh_r,
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped,
        };
        dh_s_sk.zeroize();
        raw
    }

    /// Rebuilds a state from [`RawSessionState`], rejecting anything a session cannot hold.
    ///
    /// The checks are the ones §7's cache and key pair invariants require, and each is a typed
    /// error rather than a silent repair: a caller that persisted a state it cannot restore must
    /// find out from the import, not from a session that later fails to send.
    ///
    /// The receive generation starts at zero (§7): a [`PendingReceive`] cannot outlive the
    /// process that derived it, so no plan exists that a restored counter could invalidate.
    pub(crate) fn from_raw(raw: RawSessionState) -> Result<Self, StateError> {
        // §6.3's bound is enforced by `SkippedKeys::insert` through eviction, but a restore must
        // not silently discard keys the caller persisted: an over-full cache is a typed error.
        if raw.skipped.len() > MAX_SKIPPED_KEYS {
            return Err(StateError::TooManySkippedKeys {
                count: raw.skipped.len(),
                max: MAX_SKIPPED_KEYS,
            });
        }

        let dh_s_sk = X25519SecretKey::from(raw.dh_s_sk);
        // §7 stores the public half beside the secret. A pair that does not match would send
        // headers the peer ratchets against a key this session does not hold, so it is refused
        // here instead of desynchronising the session later.
        if dh_s_sk.public_bytes() != raw.dh_s_pub {
            return Err(StateError::PublicKeyMismatch);
        }

        // Built through the same `insert` path a live session uses, so the 2000-entry bound and
        // the `entries`/`order` lockstep stay owned by `SkippedKeys` instead of being re-derived
        // here. Iteration is by reference so `raw` keeps its buffer and zeroizes it on every
        // return path below, including the duplicate.
        let mut skipped = SkippedKeys::new();
        for &(id, key) in &raw.skipped {
            if skipped.get(&id).is_some() {
                return Err(StateError::DuplicateSkippedKey {
                    dh_pub: id.0,
                    n: id.1,
                });
            }
            skipped.insert(id, Zeroizing::new(key));
        }

        Ok(Self {
            rk: raw.rk,
            cks: raw.cks,
            ckr: raw.ckr,
            dh_s_sk,
            dh_s_pub: raw.dh_s_pub,
            dh_r: raw.dh_r,
            ns: raw.ns,
            nr: raw.nr,
            pn: raw.pn,
            skipped,
            generation: 0,
        })
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.rk.zeroize();
        self.cks.zeroize();
        self.ckr.zeroize();
        // `self.dh_s_sk` zeroizes itself, and `self.skipped` zeroizes every cached key through
        // the `Zeroizing` wrapper on each entry.
    }
}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("rk", &"<redacted>")
            .field("cks", &self.cks.map(|_| "<redacted>"))
            .field("ckr", &self.ckr.map(|_| "<redacted>"))
            .field("dh_s_sk", &"<redacted>")
            .field("dh_s_pub", &self.dh_s_pub)
            .field("dh_r", &self.dh_r)
            .field("ns", &self.ns)
            .field("nr", &self.nr)
            .field("pn", &self.pn)
            .field("skipped", &self.skipped.len())
            .field("generation", &self.generation)
            .finish()
    }
}

/// §6.1 `KDF_RK`: `(RK', CK) = HKDF-SHA256(salt = RK, ikm = DH output, info = "CN4:ratchet:root",
/// len = 64)`, split into a 32-byte root key and a 32-byte chain key.
///
/// The previous root key is the salt, not part of the IKM: that is what makes each step depend
/// on every earlier one.
fn kdf_rk(
    root_key: &RootKey,
    dh_output: &[u8; X25519_KEY_BYTES],
) -> Result<(RootKey, ChainKey), RatchetError> {
    let hkdf = Hkdf::<Sha256>::new(Some(root_key), dh_output);
    let mut okm = Zeroizing::new([0u8; ROOT_AND_CHAIN_BYTES]);
    hkdf.expand(labels::RATCHET_ROOT, &mut okm[..])
        .map_err(|_| RatchetError::KeyDerivationFailed)?;

    let mut root = [0u8; X25519_KEY_BYTES];
    root.copy_from_slice(&okm[..X25519_KEY_BYTES]);
    let mut chain = [0u8; X25519_KEY_BYTES];
    chain.copy_from_slice(&okm[X25519_KEY_BYTES..]);
    Ok((root, chain))
}

/// §6.2 `KDF_CK`: `msg_key = HMAC-SHA256(CK, 0x01)` and `next_CK = HMAC-SHA256(CK, 0x02)`.
///
/// The two outputs are domain-separated by the input byte, so a message key can never equal the
/// chain key that produced it.
fn kdf_ck(
    chain_key: &ChainKey,
) -> Result<(Zeroizing<ChainKey>, Zeroizing<ChainKey>), RatchetError> {
    Ok((
        Zeroizing::new(hmac_sha256(chain_key, &KDF_CK_MESSAGE)?),
        Zeroizing::new(hmac_sha256(chain_key, &KDF_CK_CHAIN)?),
    ))
}

/// §6.2: `(key ‖ nonce) = HKDF-SHA256(ikm = msg_key, info = "CN4:ratchet:msgkey", len = 44)`.
fn message_key_material(message_key: &[u8; X25519_KEY_BYTES]) -> Result<MessageKeys, RatchetError> {
    let hkdf = Hkdf::<Sha256>::new(None, message_key);
    let mut expansion = Zeroizing::new([0u8; MESSAGE_KEY_AND_NONCE_BYTES]);
    hkdf.expand(labels::RATCHET_MSGKEY, &mut expansion[..])
        .map_err(|_| RatchetError::KeyDerivationFailed)?;
    Ok(MessageKeys::from_expansion(&expansion))
}

/// Copies a ratchet secret so a state can own it.
///
/// `X25519SecretKey` is deliberately not `Clone`, so the only way to hand an owned key to a
/// [`SessionState`] is byte-wise. The intermediate array is zeroized before returning, so the
/// copy leaves no third representation behind.
fn copy_secret(key: &X25519SecretKey) -> X25519SecretKey {
    let mut bytes = key.to_bytes();
    let owned = X25519SecretKey::from(bytes);
    bytes.zeroize();
    owned
}

/// One X25519 Diffie-Hellman, rejecting a non-contributory peer key.
///
/// X25519 returns an all-zero output for a low-order input point; a peer that forces that
/// contributes nothing to the root key, so the step fails instead (RFC 7748).
fn diffie_hellman(
    secret: &X25519SecretKey,
    their_public: &[u8; X25519_KEY_BYTES],
) -> Result<[u8; X25519_KEY_BYTES], RatchetError> {
    let shared = secret.diffie_hellman(their_public);
    // Constant-time: same low-order-point rejection as the handshake, same reason — a `==` on the
    // array short-circuits and leaks how many leading bytes were zero.
    if bool::from(shared.ct_eq(&[0u8; X25519_KEY_BYTES])) {
        return Err(RatchetError::NonContributoryKeyAgreement);
    }
    Ok(shared)
}

/// HMAC-SHA-256 (RFC 2104, FIPS 198-1), taken from the audited `hmac` crate.
///
/// §6.2's `KDF_CK` is the only caller. An earlier version of this module wrote the construction
/// out over `sha2` to avoid declaring a dependency; it produced correct output and was still
/// the wrong call, because HMAC is exactly the construction that passes its own tests while
/// hiding an ipad/opad or long-key mistake. `hmac` belongs to the RustCrypto stack this crate
/// already uses (`hkdf` depends on it), so declaring it adds no crate to the dependency graph.
///
/// `Hmac::<Sha256>::new_from_slice` takes a key of any length by construction — a key longer
/// than the 64-byte block is hashed first and a shorter one is zero-padded — so its error arm
/// is unreachable. It is mapped to [`RatchetError::KeyDerivationFailed`] instead of being
/// unwrapped, so that no input can reach a panic.
///
/// Zeroization caveat: `Hmac<Sha256>` does not implement `ZeroizeOnDrop` and `sha2` 0.10 has no
/// zeroize feature, so the crate's internal pad and digest state is released without being
/// wiped. That is the same trade the crate's existing `Hkdf` calls already make; every key this
/// function *returns* is wrapped in [`Zeroizing`] by its caller.
fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; SHA256_BYTES], RatchetError> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| RatchetError::KeyDerivationFailed)?;
    mac.update(message);

    let mut out = [0u8; SHA256_BYTES];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

// The header layout of §4 is normative, so pin it to the constants instead of trusting that
// the offsets stay in step.
const _: () = assert!(HEADER_BYTES == 42);
const _: () = assert!(DH_PUB_OFFSET + X25519_KEY_BYTES == PN_OFFSET);
const _: () = assert!(N_OFFSET + 4 == HEADER_BYTES);
const _: () = assert!(MESSAGE_KEY_AND_NONCE_BYTES == 44);

/// Unit tests for what the public API cannot reach or cannot check from the outside.
///
/// Everything else lives in `tests/pr10_pq_ratchet.rs` and in the sibling `ratchet_verify`
/// module; what is here is the HMAC wiring pinned to RFC 4231 vectors, the `KDF_CK` separation,
/// the `KDF_RK` salt rule, the cache eviction rule and the header offsets.
#[cfg(test)]
mod tests {
    use super::*;

    /// The single test that pins the HMAC wiring now that the `hmac` crate owns the
    /// construction: RFC 4231 test case 2 for the ordinary path, and test case 6 for a 131-byte
    /// key — longer than the 64-byte SHA-256 block, which is the branch a hand-written version
    /// gets wrong and the one a "long keys are rare" argument would skip.
    #[test]
    fn hmac_sha256_matches_rfc4231_cases_2_and_6() {
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").expect("any key length"),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43
            ],
            "RFC 4231 test case 2"
        );

        let long_key = [0xaau8; 131];
        assert_eq!(
            hmac_sha256(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .expect("a key longer than the block is hashed first"),
            [
                0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
                0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
                0x0e, 0xe3, 0x7f, 0x54
            ],
            "RFC 4231 test case 6"
        );
    }

    /// The two `KDF_CK` inputs of §6.2, pinned to independently computed vectors so that
    /// swapping the message-key byte for the chain-key byte cannot pass unnoticed.
    #[test]
    fn kdf_ck_separates_the_message_key_from_the_chain_key() {
        let chain_key = [0x42u8; X25519_KEY_BYTES];
        let (message_key, next_ck) = kdf_ck(&chain_key).expect("kdf");

        // HMAC-SHA-256(key = 0x42 × 32, message = 0x01), computed outside this crate.
        assert_eq!(
            *message_key,
            [
                0x0b, 0x17, 0x5b, 0xca, 0x35, 0x24, 0xcc, 0x73, 0x01, 0xc3, 0x39, 0x46, 0xd7, 0xe0,
                0x0d, 0x3f, 0x00, 0x8c, 0xb1, 0x46, 0x32, 0xb7, 0x28, 0x55, 0xb3, 0x44, 0x2a, 0x73,
                0x65, 0x40, 0x38, 0x93
            ],
            "msg_key = HMAC-SHA256(CK, 0x01)"
        );
        // HMAC-SHA-256(key = 0x42 × 32, message = 0x02).
        assert_eq!(
            *next_ck,
            [
                0x4f, 0xa9, 0x23, 0xf5, 0xd1, 0x22, 0x08, 0x01, 0x42, 0x71, 0x6b, 0xf8, 0x0f, 0xec,
                0x49, 0x30, 0x20, 0x38, 0x15, 0xc6, 0xb1, 0x01, 0x99, 0xd1, 0xa8, 0x71, 0xe0, 0x9f,
                0xe0, 0xa3, 0xc7, 0x20
            ],
            "next_CK = HMAC-SHA256(CK, 0x02)"
        );
        assert_ne!(*message_key, *next_ck, "the domains stay separated");
    }

    #[test]
    fn kdf_rk_uses_the_previous_root_key_as_salt() {
        let root = [1u8; X25519_KEY_BYTES];
        let other_root = [2u8; X25519_KEY_BYTES];
        let dh_output = [3u8; X25519_KEY_BYTES];

        let (rk, ck) = kdf_rk(&root, &dh_output).expect("kdf");
        assert_eq!((rk, ck), kdf_rk(&root, &dh_output).expect("kdf"));
        assert_ne!((rk, ck), kdf_rk(&other_root, &dh_output).expect("kdf"));
        assert_ne!(rk, ck);
    }

    #[test]
    fn the_skipped_cache_evicts_the_oldest_entry_first() {
        let mut cache = SkippedKeys::new();
        for n in 0..(MAX_SKIPPED_KEYS as u32 + 5) {
            cache.insert(([1u8; X25519_KEY_BYTES], n), Zeroizing::new([2u8; 32]));
        }
        assert_eq!(cache.len(), MAX_SKIPPED_KEYS);
        assert!(
            cache.get(&([1u8; X25519_KEY_BYTES], 0)).is_none(),
            "the oldest key was evicted"
        );
        assert!(
            cache
                .get(&([1u8; X25519_KEY_BYTES], MAX_SKIPPED_KEYS as u32))
                .is_some(),
            "the newest key stayed"
        );

        // Removing and re-inserting keeps `entries` and `order` in lockstep, so eviction still
        // tracks age instead of leaking an ordering slot.
        cache.remove(&([1u8; X25519_KEY_BYTES], 10));
        cache.insert(([1u8; X25519_KEY_BYTES], 10), Zeroizing::new([3u8; 32]));
        assert_eq!(cache.len(), MAX_SKIPPED_KEYS);
        cache.insert(
            ([1u8; X25519_KEY_BYTES], 100_000),
            Zeroizing::new([4u8; 32]),
        );
        assert!(
            cache.get(&([1u8; X25519_KEY_BYTES], 5)).is_none(),
            "the next-oldest key was evicted"
        );

        // Age, not key bytes (§7): the oldest entry here has the *largest* `dh_pub`, so an
        // ordered map used on its own would evict the wrong entry and keep this one.
        let mut by_age = SkippedKeys::new();
        let old_remote = [0xffu8; X25519_KEY_BYTES];
        let young_remote = [0x00u8; X25519_KEY_BYTES];
        by_age.insert((old_remote, 0), Zeroizing::new([9u8; 32]));
        for n in 1..=MAX_SKIPPED_KEYS as u32 {
            by_age.insert((young_remote, n), Zeroizing::new([8u8; 32]));
        }
        assert_eq!(by_age.len(), MAX_SKIPPED_KEYS);
        assert!(
            by_age.get(&(old_remote, 0)).is_none(),
            "the oldest entry was evicted even though its dh_pub sorts last"
        );
        assert!(
            by_age.get(&(young_remote, 1)).is_some(),
            "the entry a byte-ordered map would have discarded survives"
        );
        assert!(
            by_age
                .get(&(young_remote, MAX_SKIPPED_KEYS as u32))
                .is_some(),
            "the newest entry stays"
        );
    }

    #[test]
    fn the_header_offsets_are_the_ones_documented_in_protocol_4() {
        assert_eq!(VERSION_OFFSET, 0);
        assert_eq!(FLAGS_OFFSET, 1);
        assert_eq!(DH_PUB_OFFSET, 2);
        assert_eq!(PN_OFFSET, 34);
        assert_eq!(N_OFFSET, 38);
        assert_eq!(HEADER_BYTES, 42);
    }
}

/// Verification that needs the private fields of [`SessionState`] — state snapshots, the
/// plan-interlacing matrix, the post-compromise measurement and the root-ratchet ordering —
/// kept in its own file so the inline module above stays about the primitives.
#[cfg(test)]
#[path = "ratchet_verify.rs"]
mod ratchet_verify;
