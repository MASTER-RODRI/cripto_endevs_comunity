//! Sealed ratchet-state persistence (`docs/PROTOCOL.md` §7).
//!
//! A [`SessionState`] lives in memory and dies with the process. §7 says how it survives a
//! restart: the whole state is serialized, sealed under a key the *application* owns, and bound
//! into its own authentication tag together with a caller-supplied `state_epoch`. This module is
//! that codec and nothing else — the ratchet itself, its rules and its secrets stay in
//! [`super::ratchet`].
//!
//! # The encoding
//!
//! ```text
//! magic   "CNPS"          4
//! version                 1
//! state_epoch             8   big-endian
//! dh_s_pub               32   the local ratchet public key, bound by the AAD
//! nonce                  12   random, fresh on every export
//! ciphertext ‖ tag        N   AES-256-GCM over the plaintext below
//! ```
//!
//! The associated data is `magic ‖ version ‖ state_epoch ‖ dh_s_pub`, so a blob whose version,
//! epoch or public key was edited no longer authenticates. That is deliberate: §7 puts the
//! version, the full `dh_s_pub` and the epoch *inside* the AAD rather than beside it, because
//! §7's legacy predecessor (`persistence.rs`, E20/C-3) kept part of its anti-rollback information
//! outside the tag and an attacker with write access could edit it.
//!
//! The plaintext is `flags(1) ‖ rk(32) ‖ [cks(32)] ‖ [ckr(32)] ‖ dh_s_sk(32) ‖ [dh_r(32)] ‖
//! ns(4) ‖ nr(4) ‖ pn(4) ‖ count(4) ‖ count × (dh_pub(32) ‖ n(4) ‖ msg_key(32))`, every integer
//! big-endian and every optional field present exactly when its flag bit says so.
//!
//! # What §7 requires, and where each requirement lives
//!
//! - **The skipped-key cache keeps its insertion order.** Age is the eviction rule of §6.3, so
//!   the entries are written in cache order and rebuilt through the ratchet's own insert path.
//!   Sorting them — by `dh_pub`, by `n`, by anything — would keep every key and silently change
//!   which one is dropped first, which is exactly the failure §7 calls out.
//! - **The receive generation is not persisted.** A pending receive plan cannot outlive the
//!   process that derived it, so a restored session starts its own count at zero and derives
//!   fresh plans. §7.1 keeps holding afterwards, because the counter is live again from the
//!   first commit.
//! - **`state_epoch` belongs to the caller.** It is not a session field and the ratchet has no
//!   notion of a storage timeline. [`SessionState::export_sealed`] and
//!   [`SessionState::import_sealed`] both take one.
//! - **Rollback is a protocol rule, not caller discipline.** [`SessionState::import_sealed`]
//!   takes a floor and rejects any state whose epoch is not strictly greater than it. The floor
//!   is an argument and never a value read from the blob: the anchor that makes the comparison
//!   monotonic has to survive outside the sealed data, or an attacker who replays an old blob
//!   also replays the only counter that could have caught it. This is the rule
//!   `import_state_monotonic` established for the legacy mode, promoted here to the type system.
//!
//! # Rules
//!
//! - No `unsafe`, and no panic reachable from input: every length is checked before slicing,
//!   every arithmetic operation on a length is checked, and every failure is a typed
//!   [`StateError`].
//! - Every byte of plaintext is a secret, so the encoder's buffer and the decoder's scratch are
//!   zeroized on every path, including the error paths, and so is the plaintext the AEAD hands
//!   back.
//! - The wrap key is the caller's. It is never stored in a session, never returned and never
//!   derived from the state.

use core::fmt;

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use zeroize::Zeroizing;

use super::X25519_KEY_BYTES;
use super::ratchet::{MAX_SKIPPED_KEYS, RawSessionState, SessionState};

/// Magic prefix of a sealed ratchet state: `CriptoNugget` **P**Q **S**tate.
///
/// Distinct from `CNST` (ordered-mode snapshot), `CNDS` (dual-slot container) and `CNWL` (WAL
/// frame), so a blob of one kind is never mistaken for another.
pub const STATE_MAGIC: [u8; 4] = *b"CNPS";

/// Version byte of the sealed state produced and accepted here.
///
/// One version exists, so there is no compatibility branch to get wrong. A state written by a
/// future version is refused by [`StateError::UnsupportedVersion`] rather than guessed at.
pub const STATE_VERSION_V1: u8 = 1;

/// Size of the random AES-GCM nonce (§7).
pub const SEALED_STATE_NONCE_BYTES: usize = 12;

/// Size of the AES-GCM authentication tag.
const TAG_BYTES: usize = 16;

/// `magic ‖ version ‖ state_epoch ‖ dh_s_pub`, which is also the AAD of §7.
const FRAME_PREFIX_BYTES: usize = STATE_MAGIC.len() + 1 + 8 + X25519_KEY_BYTES;

/// Mask of the plaintext `flags` byte: sending chain, receiving chain, remote ratchet key.
const FLAGS_KNOWN: u8 = 0b0000_0111;
const FLAG_HAS_SENDING_CHAIN: u8 = 0b0000_0001;
const FLAG_HAS_RECEIVING_CHAIN: u8 = 0b0000_0010;
const FLAG_HAS_REMOTE_RATCHET_KEY: u8 = 0b0000_0100;

/// `flags ‖ rk ‖ dh_s_sk ‖ ns ‖ nr ‖ pn ‖ count`.
const FIXED_PLAINTEXT_BYTES: usize = 1 + 2 * X25519_KEY_BYTES + 4 * 4;

/// The optional fields `cks`, `ckr` and `dh_r`.
const OPTIONAL_PLAINTEXT_BYTES: usize = 3 * X25519_KEY_BYTES;

/// One cached skipped key: `dh_pub ‖ n ‖ msg_key` (§6.3, §7).
const SKIPPED_ENTRY_BYTES: usize = X25519_KEY_BYTES + 4 + X25519_KEY_BYTES;

/// Smallest blob this module can produce: no optional field and an empty cache.
pub const MIN_SEALED_STATE_BYTES: usize =
    FRAME_PREFIX_BYTES + SEALED_STATE_NONCE_BYTES + FIXED_PLAINTEXT_BYTES + TAG_BYTES;

/// Largest blob this module can produce: every optional field and a full cache (§6.3).
pub const MAX_SEALED_STATE_BYTES: usize = FRAME_PREFIX_BYTES
    + SEALED_STATE_NONCE_BYTES
    + FIXED_PLAINTEXT_BYTES
    + OPTIONAL_PLAINTEXT_BYTES
    + SKIPPED_ENTRY_BYTES * MAX_SKIPPED_KEYS
    + TAG_BYTES;

/// Failure of a sealed-state export or import.
///
/// Three classes are separated on purpose, because a caller acts differently on each: a
/// **malformed** blob is not a state at all ([`StateError::BadMagic`],
/// [`StateError::UnsupportedVersion`], [`StateError::Truncated`],
/// [`StateError::TrailingBytes`], [`StateError::UnsupportedFlags`]); a **failed authentication**
/// means the wrap key is wrong or the bytes were modified ([`StateError::Authentication`]); and a
/// **rejected rollback** means the state is genuine but older than the caller's floor
/// ([`StateError::StaleEpoch`]). Confusing "not for me" with "restore an old state" is how a
/// rollback defence ends up reported as a corrupted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    /// The input ended before the field being parsed did.
    Truncated {
        /// Number of bytes the parse needed so far.
        needed: usize,
        /// Number of bytes actually supplied.
        actual: usize,
    },
    /// The input is longer than any sealed state can be ([`MAX_SEALED_STATE_BYTES`]).
    TooLong {
        /// Number of bytes actually supplied.
        actual: usize,
        /// The bound, [`MAX_SEALED_STATE_BYTES`].
        max: usize,
    },
    /// The first four bytes were not [`STATE_MAGIC`].
    BadMagic,
    /// The version byte was not [`STATE_VERSION_V1`].
    UnsupportedVersion(u8),
    /// The plaintext `flags` byte set a bit §7 does not define.
    UnsupportedFlags(u8),
    /// Bytes remained after the last field of the decoded state.
    TrailingBytes {
        /// How many bytes were left over.
        remaining: usize,
    },
    /// The AEAD rejected the blob: wrong wrap key, or the ciphertext, the tag, the version, the
    /// epoch or `dh_s_pub` was modified.
    Authentication,
    /// The state authenticated, but its epoch is not strictly greater than the caller's floor.
    ///
    /// This is the rollback defence of §7, and it is a protocol violation rather than a
    /// suspected corruption: the blob is genuine and it is older than one already accepted.
    StaleEpoch {
        /// Epoch carried by, and authenticated with, the rejected state.
        state_epoch: u64,
        /// The floor the caller supplied.
        min_state_epoch: u64,
    },
    /// The state carried more cached skipped keys than §6.3 allows.
    TooManySkippedKeys {
        /// Number of entries the state carried.
        count: usize,
        /// The bound, [`MAX_SKIPPED_KEYS`].
        max: usize,
    },
    /// Two cached skipped keys had the same `(dh_pub, n)` identity.
    ///
    /// A chain key is never re-derived, so an honest state cannot contain this; a duplicate means
    /// the bytes are not a state this implementation wrote.
    DuplicateSkippedKey {
        /// The repeated remote ratchet public key.
        dh_pub: [u8; X25519_KEY_BYTES],
        /// The repeated message number.
        n: u32,
    },
    /// `dh_s_pub` is not the public half of the stored local ratchet secret.
    PublicKeyMismatch,
    /// Sealing failed. Unreachable for the fixed lengths of §7, but reported instead of being
    /// unwrapped, so no input can reach a panic.
    SealingFailed,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Truncated { needed, actual } => write!(
                f,
                "sealed state is truncated: {needed} bytes needed, {actual} supplied"
            ),
            StateError::TooLong { actual, max } => {
                write!(f, "sealed state must be at most {max} bytes, got {actual}")
            }
            StateError::BadMagic => write!(f, "sealed state does not start with the state magic"),
            StateError::UnsupportedVersion(version) => write!(
                f,
                "sealed state version must be {STATE_VERSION_V1}, got {version}"
            ),
            StateError::UnsupportedFlags(flags) => {
                write!(f, "sealed state flags are unsupported: 0x{flags:02x}")
            }
            StateError::TrailingBytes { remaining } => {
                write!(f, "sealed state has {remaining} trailing bytes")
            }
            StateError::Authentication => {
                write!(
                    f,
                    "sealed state failed authentication: wrong key or modified"
                )
            }
            StateError::StaleEpoch {
                state_epoch,
                min_state_epoch,
            } => write!(
                f,
                "sealed state epoch {state_epoch} is not greater than the accepted floor {min_state_epoch}"
            ),
            StateError::TooManySkippedKeys { count, max } => write!(
                f,
                "sealed state holds {count} skipped keys, at most {max} are allowed"
            ),
            StateError::DuplicateSkippedKey { n, .. } => {
                write!(f, "sealed state caches message {n} of one chain twice")
            }
            StateError::PublicKeyMismatch => write!(
                f,
                "the stored ratchet public key is not the public half of the stored secret"
            ),
            StateError::SealingFailed => write!(f, "sealing the ratchet state failed"),
        }
    }
}

impl std::error::Error for StateError {}

impl SessionState {
    /// Seals the whole session under `wrap_key` (§7).
    ///
    /// `state_epoch` is the caller's monotonic storage counter, not a session field: §7 gives it
    /// to the persistence layer, exactly as `DualSlotContainer` owns its own generation. It is
    /// authenticated together with the version and the full `dh_s_pub`, so it cannot be edited
    /// without breaking the tag.
    ///
    /// Exporting does not change the session — it is an observation, not a step — so the same
    /// state may be sealed as often as the caller likes. Each call draws a fresh random nonce,
    /// so equal states never produce equal bytes; what they produce is an equal session.
    ///
    /// The wrap key is never stored in the state and never derived from it.
    pub fn export_sealed(
        &self,
        wrap_key: &[u8; X25519_KEY_BYTES],
        state_epoch: u64,
    ) -> Result<Vec<u8>, StateError> {
        let raw = self.to_raw();
        let plaintext = encode_plaintext(&raw)?;
        let dh_s_pub = raw.dh_s_pub;
        // `raw` zeroizes its own secrets here; `plaintext` zeroizes at the end of the function.
        drop(raw);
        seal_blob(wrap_key, state_epoch, &dh_s_pub, &plaintext)
    }

    /// Restores a session sealed by [`SessionState::export_sealed`] (§7).
    ///
    /// Returns the state and the `state_epoch` it carried, so the caller can raise its own floor
    /// to that value. Anything at or below `min_state_epoch` is rejected with
    /// [`StateError::StaleEpoch`]: §7 makes a non-increasing epoch a protocol violation, not a
    /// caller's oversight. The floor is a parameter for a reason — an anchor read out of the blob
    /// would be replayed by the same attacker who replayed the blob.
    ///
    /// The restored session is at the same point in the ratchet as the one that was exported: the
    /// root key, both chain keys, the local ratchet keypair, the remote ratchet key, the three
    /// counters and the skipped-key cache with its insertion order all round-trip. Its receive
    /// generation starts at zero (§7), because a pending plan cannot outlive the process that
    /// derived it.
    pub fn import_sealed(
        bytes: &[u8],
        wrap_key: &[u8; X25519_KEY_BYTES],
        min_state_epoch: u64,
    ) -> Result<(Self, u64), StateError> {
        // Length first: nothing below may allocate on an attacker-chosen size, and a blob outside
        // these two bounds is not a state whatever its contents are.
        if bytes.len() > MAX_SEALED_STATE_BYTES {
            return Err(StateError::TooLong {
                actual: bytes.len(),
                max: MAX_SEALED_STATE_BYTES,
            });
        }
        if bytes.len() < MIN_SEALED_STATE_BYTES {
            return Err(StateError::Truncated {
                needed: MIN_SEALED_STATE_BYTES,
                actual: bytes.len(),
            });
        }

        let mut reader = Reader::new(bytes);
        if reader.take(STATE_MAGIC.len())? != STATE_MAGIC {
            return Err(StateError::BadMagic);
        }
        let version = reader.take(1)?[0];
        if version != STATE_VERSION_V1 {
            return Err(StateError::UnsupportedVersion(version));
        }
        let state_epoch = reader.u64()?;
        let dh_s_pub = reader.array::<X25519_KEY_BYTES>()?;
        let nonce = reader.take(SEALED_STATE_NONCE_BYTES)?;
        let ciphertext = reader.rest();

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(wrap_key));
        let aad = associated_data(version, state_epoch, &dh_s_pub);
        // The trusted moment: everything after this point is authenticated, including the epoch
        // the rollback rule below compares.
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| StateError::Authentication)?,
        );

        if state_epoch <= min_state_epoch {
            return Err(StateError::StaleEpoch {
                state_epoch,
                min_state_epoch,
            });
        }

        let raw = decode_plaintext(&plaintext, dh_s_pub)?;
        let state = Self::from_raw(raw)?;
        Ok((state, state_epoch))
    }
}

/// `magic ‖ version ‖ state_epoch ‖ dh_s_pub`, the AAD of §7.
///
/// A fixed-size array rather than a `Vec`: the layout is fixed, so there is no length to get
/// wrong and no allocation on the way to the AEAD.
fn associated_data(
    version: u8,
    state_epoch: u64,
    dh_s_pub: &[u8; X25519_KEY_BYTES],
) -> [u8; FRAME_PREFIX_BYTES] {
    let mut aad = [0u8; FRAME_PREFIX_BYTES];
    aad[..STATE_MAGIC.len()].copy_from_slice(&STATE_MAGIC);
    aad[STATE_MAGIC.len()] = version;
    aad[STATE_MAGIC.len() + 1..STATE_MAGIC.len() + 9].copy_from_slice(&state_epoch.to_be_bytes());
    aad[STATE_MAGIC.len() + 9..].copy_from_slice(dh_s_pub);
    aad
}

/// Builds the sealed blob: the authenticated frame, the nonce and the ciphertext.
fn seal_blob(
    wrap_key: &[u8; X25519_KEY_BYTES],
    state_epoch: u64,
    dh_s_pub: &[u8; X25519_KEY_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>, StateError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(wrap_key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let aad = associated_data(STATE_VERSION_V1, state_epoch, dh_s_pub);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| StateError::SealingFailed)?;

    let mut out =
        Vec::with_capacity(FRAME_PREFIX_BYTES + SEALED_STATE_NONCE_BYTES + ciphertext.len());
    out.extend_from_slice(&STATE_MAGIC);
    out.push(STATE_VERSION_V1);
    out.extend_from_slice(&state_epoch.to_be_bytes());
    out.extend_from_slice(dh_s_pub);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Serializes a state into the plaintext of §7.
///
/// Returned inside [`Zeroizing`] because every byte of it is either a secret or a message key: the
/// caller seals it and drops it, and it is wiped either way.
fn encode_plaintext(raw: &RawSessionState) -> Result<Zeroizing<Vec<u8>>, StateError> {
    let count = raw.skipped.len();
    if count > MAX_SKIPPED_KEYS {
        return Err(StateError::TooManySkippedKeys {
            count,
            max: MAX_SKIPPED_KEYS,
        });
    }
    let count = u32::try_from(count).map_err(|_| StateError::TooManySkippedKeys {
        count,
        max: MAX_SKIPPED_KEYS,
    })?;

    let mut flags = 0u8;
    if raw.cks.is_some() {
        flags |= FLAG_HAS_SENDING_CHAIN;
    }
    if raw.ckr.is_some() {
        flags |= FLAG_HAS_RECEIVING_CHAIN;
    }
    if raw.dh_r.is_some() {
        flags |= FLAG_HAS_REMOTE_RATCHET_KEY;
    }

    let capacity =
        FIXED_PLAINTEXT_BYTES + OPTIONAL_PLAINTEXT_BYTES + SKIPPED_ENTRY_BYTES * count as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    out.push(flags);
    out.extend_from_slice(&raw.rk);
    if let Some(cks) = raw.cks {
        out.extend_from_slice(&cks);
    }
    if let Some(ckr) = raw.ckr {
        out.extend_from_slice(&ckr);
    }
    out.extend_from_slice(&raw.dh_s_sk);
    if let Some(dh_r) = raw.dh_r {
        out.extend_from_slice(&dh_r);
    }
    out.extend_from_slice(&raw.ns.to_be_bytes());
    out.extend_from_slice(&raw.nr.to_be_bytes());
    out.extend_from_slice(&raw.pn.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    // Insertion order, as cached: §6.3 evicts by age, so this order is protocol data.
    for ((dh_pub, n), key) in &raw.skipped {
        out.extend_from_slice(dh_pub);
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(key);
    }
    Ok(out)
}

/// Parses the plaintext of §7 into the ratchet's own representation.
///
/// Total by construction: every length is checked before slicing, every count is bounded by the
/// bytes actually present, and trailing bytes are refused instead of ignored. The returned state
/// is `ZeroizeOnDrop`, so an early return wipes whatever had been parsed.
fn decode_plaintext(
    plaintext: &[u8],
    dh_s_pub: [u8; X25519_KEY_BYTES],
) -> Result<RawSessionState, StateError> {
    let mut reader = Reader::new(plaintext);
    let flags = reader.take(1)?[0];
    if flags & !FLAGS_KNOWN != 0 {
        return Err(StateError::UnsupportedFlags(flags));
    }

    let mut raw = RawSessionState {
        rk: [0u8; X25519_KEY_BYTES],
        cks: None,
        ckr: None,
        dh_s_sk: [0u8; X25519_KEY_BYTES],
        dh_s_pub,
        dh_r: None,
        ns: 0,
        nr: 0,
        pn: 0,
        skipped: Vec::new(),
    };

    raw.rk = reader.array::<X25519_KEY_BYTES>()?;
    if flags & FLAG_HAS_SENDING_CHAIN != 0 {
        raw.cks = Some(reader.array::<X25519_KEY_BYTES>()?);
    }
    if flags & FLAG_HAS_RECEIVING_CHAIN != 0 {
        raw.ckr = Some(reader.array::<X25519_KEY_BYTES>()?);
    }
    raw.dh_s_sk = reader.array::<X25519_KEY_BYTES>()?;
    if flags & FLAG_HAS_REMOTE_RATCHET_KEY != 0 {
        raw.dh_r = Some(reader.array::<X25519_KEY_BYTES>()?);
    }
    raw.ns = reader.u32()?;
    raw.nr = reader.u32()?;
    raw.pn = reader.u32()?;
    let count = reader.u32()? as usize;

    // The cache must account for every remaining byte exactly: short is a truncation, long is
    // trailing garbage. This also bounds `count` by the input, so no attacker-chosen count can
    // make the loop below allocate or iterate more than the bytes present.
    let needed = count
        .checked_mul(SKIPPED_ENTRY_BYTES)
        .ok_or(StateError::Truncated {
            needed: usize::MAX,
            actual: reader.remaining(),
        })?;
    let remaining = reader.remaining();
    if remaining < needed {
        return Err(StateError::Truncated {
            needed: reader.offset() + needed,
            actual: plaintext.len(),
        });
    }
    if remaining > needed {
        return Err(StateError::TrailingBytes {
            remaining: remaining - needed,
        });
    }

    raw.skipped = Vec::with_capacity(count);
    for _ in 0..count {
        let dh_pub = reader.array::<X25519_KEY_BYTES>()?;
        let n = reader.u32()?;
        let key = reader.array::<X25519_KEY_BYTES>()?;
        raw.skipped.push(((dh_pub, n), key));
    }

    Ok(raw)
}

/// A bounds-checked cursor over a byte slice.
///
/// The whole module parses through this, so "check the length, then slice" is enforced in one
/// place instead of being repeated — and forgotten — at every field.
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn offset(&self) -> usize {
        self.offset
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], StateError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(StateError::Truncated {
                needed: usize::MAX,
                actual: self.bytes.len(),
            })?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(StateError::Truncated {
                needed: end,
                actual: self.bytes.len(),
            })?;
        self.offset = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], StateError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, StateError> {
        let bytes = self.array::<4>()?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, StateError> {
        let bytes = self.array::<8>()?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn rest(&mut self) -> &'a [u8] {
        let slice = &self.bytes[self.offset..];
        self.offset = self.bytes.len();
        slice
    }
}

// The wire layout of §7 is normative, so pin the derived sizes to the documented numbers instead
// of trusting that they stay in step.
const _: () = assert!(FRAME_PREFIX_BYTES == 45);
const _: () = assert!(MIN_SEALED_STATE_BYTES == 154);
const _: () = assert!(MAX_SEALED_STATE_BYTES == 136_250);
const _: () = assert!(SKIPPED_ENTRY_BYTES == 68);

/// Unit tests for what the public API cannot reach: the `from_raw` rejections §7 requires and the
/// plaintext framing the sealed blob hides.
///
/// Everything else lives in `tests/pr12_pq_state.rs`, which drives the module through its public
/// interface only.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::X25519SecretKey;

    const WRAP: [u8; X25519_KEY_BYTES] = [0x5a; X25519_KEY_BYTES];
    const SECRET: [u8; X25519_KEY_BYTES] = [0x11; X25519_KEY_BYTES];

    /// One cached entry the way the seam carries it: `((dh_pub, n), msg_key)`.
    type Cached = (([u8; X25519_KEY_BYTES], u32), [u8; X25519_KEY_BYTES]);

    /// A state with a consistent key pair and no cached keys, then the given cache entries.
    fn raw_with(skipped: Vec<Cached>) -> RawSessionState {
        let secret = X25519SecretKey::from(SECRET);
        RawSessionState {
            rk: [0x01; X25519_KEY_BYTES],
            cks: Some([0x02; X25519_KEY_BYTES]),
            ckr: Some([0x03; X25519_KEY_BYTES]),
            dh_s_sk: secret.to_bytes(),
            dh_s_pub: secret.public_bytes(),
            dh_r: Some([0x04; X25519_KEY_BYTES]),
            ns: 1,
            nr: 2,
            pn: 3,
            skipped,
        }
    }

    #[test]
    fn from_raw_rejects_a_duplicate_skipped_key() {
        let id = ([0xaa; X25519_KEY_BYTES], 7);
        let raw = raw_with(vec![
            (id, [0x10; X25519_KEY_BYTES]),
            (id, [0x20; X25519_KEY_BYTES]),
        ]);
        assert_eq!(
            SessionState::from_raw(raw).expect_err("one cached message cannot be two"),
            StateError::DuplicateSkippedKey { dh_pub: id.0, n: 7 }
        );

        // The same message number under a different chain is a different key, so it is fine.
        let raw = raw_with(vec![
            (([0xaa; X25519_KEY_BYTES], 7), [0x10; X25519_KEY_BYTES]),
            (([0xbb; X25519_KEY_BYTES], 7), [0x20; X25519_KEY_BYTES]),
        ]);
        assert!(SessionState::from_raw(raw).is_ok());
    }

    #[test]
    fn from_raw_rejects_more_than_the_cache_bound() {
        let at_bound: Vec<_> = (0..MAX_SKIPPED_KEYS as u32)
            .map(|n| (([0xaa; X25519_KEY_BYTES], n), [0x10; X25519_KEY_BYTES]))
            .collect();
        assert!(
            SessionState::from_raw(raw_with(at_bound)).is_ok(),
            "exactly {MAX_SKIPPED_KEYS} entries is the documented bound"
        );

        let over_bound: Vec<_> = (0..MAX_SKIPPED_KEYS as u32 + 1)
            .map(|n| (([0xaa; X25519_KEY_BYTES], n), [0x10; X25519_KEY_BYTES]))
            .collect();
        assert_eq!(
            SessionState::from_raw(raw_with(over_bound)).expect_err("one entry past the bound"),
            StateError::TooManySkippedKeys {
                count: MAX_SKIPPED_KEYS + 1,
                max: MAX_SKIPPED_KEYS
            }
        );
    }

    #[test]
    fn from_raw_rejects_a_public_key_that_is_not_the_secrets_half() {
        let mut raw = raw_with(Vec::new());
        raw.dh_s_pub = [0x99; X25519_KEY_BYTES];
        assert_eq!(
            SessionState::from_raw(raw).expect_err("the pair must match"),
            StateError::PublicKeyMismatch
        );
    }

    /// The order of the cache is protocol data (§6.3, §7), and it is neither byte order of
    /// `dh_pub` nor numeric order of `n`: those two differences are what make a sort detectable.
    #[test]
    fn the_insertion_order_is_preserved_in_both_directions() {
        let order = [
            (([0xff; X25519_KEY_BYTES], 9), [0x91; X25519_KEY_BYTES]),
            (([0x00; X25519_KEY_BYTES], 2), [0x92; X25519_KEY_BYTES]),
            (([0x80; X25519_KEY_BYTES], 5), [0x93; X25519_KEY_BYTES]),
            (([0x01; X25519_KEY_BYTES], 40), [0x94; X25519_KEY_BYTES]),
        ];
        let raw = raw_with(order.to_vec());
        let counters = (raw.ns, raw.nr, raw.pn);

        let state = SessionState::from_raw(raw).expect("a well formed state");
        let back = state.to_raw();

        let ids: Vec<_> = back.skipped.iter().map(|(id, _)| *id).collect();
        let expected: Vec<_> = order.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, expected, "iteration order is insertion order");

        let keys: Vec<_> = back.skipped.iter().map(|(_, key)| *key).collect();
        let expected_keys: Vec<_> = order.iter().map(|(_, key)| *key).collect();
        assert_eq!(keys, expected_keys, "each id keeps its own key");

        assert_eq!((back.ns, back.nr, back.pn), counters);
        assert_eq!(back.cks, Some([0x02; X25519_KEY_BYTES]));
        assert_eq!(back.ckr, Some([0x03; X25519_KEY_BYTES]));
        assert_eq!(back.dh_r, Some([0x04; X25519_KEY_BYTES]));
        assert_eq!(back.rk, [0x01; X25519_KEY_BYTES]);
        assert_eq!(back.dh_s_sk, SECRET);
        assert_eq!(back.dh_s_pub, X25519SecretKey::from(SECRET).public_bytes());
    }

    #[test]
    fn decoding_rejects_trailing_bytes_after_the_state() {
        let raw = raw_with(vec![(
            ([0xaa; X25519_KEY_BYTES], 0),
            [0x10; X25519_KEY_BYTES],
        )]);
        let mut plaintext = encode_plaintext(&raw).expect("encodes");
        plaintext.push(0x00);
        let blob = seal_blob(&WRAP, 1, &raw.dh_s_pub, &plaintext).expect("seals");
        assert_eq!(
            SessionState::import_sealed(&blob, &WRAP, 0).expect_err("trailing byte"),
            StateError::TrailingBytes { remaining: 1 }
        );
    }

    #[test]
    fn decoding_rejects_a_truncated_cache() {
        let raw = raw_with(vec![(
            ([0xaa; X25519_KEY_BYTES], 0),
            [0x10; X25519_KEY_BYTES],
        )]);
        let plaintext = encode_plaintext(&raw).expect("encodes");
        let short = &plaintext[..plaintext.len() - 1];
        let blob = seal_blob(&WRAP, 1, &raw.dh_s_pub, short).expect("seals");
        assert_eq!(
            SessionState::import_sealed(&blob, &WRAP, 0).expect_err("one byte short"),
            StateError::Truncated {
                needed: plaintext.len(),
                actual: short.len()
            }
        );
    }

    #[test]
    fn decoding_rejects_an_undefined_flag_bit() {
        let raw = raw_with(Vec::new());
        let mut plaintext = encode_plaintext(&raw).expect("encodes");
        plaintext[0] |= 0b0000_1000;
        let flags = plaintext[0];
        let blob = seal_blob(&WRAP, 1, &raw.dh_s_pub, &plaintext).expect("seals");
        assert_eq!(
            SessionState::import_sealed(&blob, &WRAP, 0).expect_err("unknown flag"),
            StateError::UnsupportedFlags(flags)
        );
    }

    /// The error text is part of the contract for a caller that logs one, and every variant has to
    /// be reachable with a message that names the problem rather than "invalid input".
    #[test]
    fn every_error_variant_describes_itself() {
        let cases = [
            StateError::Truncated {
                needed: 10,
                actual: 3,
            },
            StateError::TooLong { actual: 9, max: 4 },
            StateError::BadMagic,
            StateError::UnsupportedVersion(2),
            StateError::UnsupportedFlags(0x80),
            StateError::TrailingBytes { remaining: 1 },
            StateError::Authentication,
            StateError::StaleEpoch {
                state_epoch: 1,
                min_state_epoch: 2,
            },
            StateError::TooManySkippedKeys { count: 3, max: 2 },
            StateError::DuplicateSkippedKey {
                dh_pub: [0; X25519_KEY_BYTES],
                n: 5,
            },
            StateError::PublicKeyMismatch,
            StateError::SealingFailed,
        ];
        for error in cases {
            let text = error.to_string();
            assert!(
                text.len() > 10 && !text.contains("invalid input"),
                "{error:?} must explain itself, got {text:?}"
            );
        }
    }
}
