//! Signed prekeys, prekey bundles and the single-use one-time-prekey store
//! (`docs/PROTOCOL.md` §3).
//!
//! A [`PreKeyBundle`] is what a party publishes so a stranger can start a session. It carries
//! the identity components, a signed prekey (X25519 + ML-KEM-768, both signed by the identity
//! Ed25519 key) and at most one one-time prekey.
//!
//! Three rules of §3 are enforced here:
//!
//! - `spk_sig` MUST be verified before the bundle is used, so [`PreKeyBundle::from_bytes`]
//!   rejects a bundle whose signature does not verify;
//! - an unverified bundle MUST be unconstructible, so [`PreKeyBundle`]'s fields are private
//!   and the type can only be obtained from [`PreKeyBundle::new`] (which signs) or
//!   [`PreKeyBundle::from_bytes`] (which verifies) — never by assembling raw parts;
//! - an `opk` MUST be removed after a single successful handshake, so
//!   [`OneTimePreKeyStore::take`] consumes an id exactly once and refuses every reuse.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use ml_kem::{EncapsulationKey, Key, MlKem768};

use super::identity::{Identity, X25519SecretKey, identity_fingerprint, verify_ed25519};
use super::{
    ED25519_KEY_BYTES, ED25519_SIGNATURE_BYTES, Error, FINGERPRINT_BYTES,
    ML_KEM_768_ENCAPSULATION_KEY_BYTES, X25519_KEY_BYTES, copy_bytes,
};

/// Bytes covered by the Ed25519 signature of a signed prekey: `spk_id ‖ spk_dh ‖ spk_kem`.
pub const SIGNED_PREKEY_SIGNING_INPUT_BYTES: usize =
    4 + X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES;

/// Serialized size of a [`PreKeyBundle`] without a one-time prekey.
pub const PRE_KEY_BUNDLE_BYTES: usize = X25519_KEY_BYTES            // ik_dh
    + ML_KEM_768_ENCAPSULATION_KEY_BYTES                           // ik_kem
    + ED25519_KEY_BYTES                                            // ik_sig
    + X25519_KEY_BYTES                                             // spk_dh
    + ML_KEM_768_ENCAPSULATION_KEY_BYTES                           // spk_kem
    + 4                                                            // spk_id
    + ED25519_SIGNATURE_BYTES                                      // spk_sig
    + 1; // opk presence flag

/// Serialized size of the one-time-prekey tail: flag was already counted, so this is the
/// `opk.dh ‖ opk.id` part.
const OPK_TAIL_BYTES: usize = X25519_KEY_BYTES + 4;

/// Serialized size of a [`PreKeyBundle`] carrying a one-time prekey.
pub const PRE_KEY_BUNDLE_WITH_OPK_BYTES: usize = PRE_KEY_BUNDLE_BYTES + OPK_TAIL_BYTES;

/// The fixed-length input of a signed-prekey signature: `spk_id ‖ spk_dh ‖ spk_kem`.
fn signing_input(
    spk_id: u32,
    spk_dh: &[u8; X25519_KEY_BYTES],
    spk_kem: &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
) -> [u8; SIGNED_PREKEY_SIGNING_INPUT_BYTES] {
    let mut input = [0u8; SIGNED_PREKEY_SIGNING_INPUT_BYTES];
    input[..4].copy_from_slice(&spk_id.to_be_bytes());
    input[4..4 + X25519_KEY_BYTES].copy_from_slice(spk_dh);
    input[4 + X25519_KEY_BYTES..].copy_from_slice(spk_kem);
    input
}

/// A prekey published under the identity signature: X25519 + ML-KEM-768, signed by Ed25519.
///
/// The signature covers `spk_id ‖ spk_dh ‖ spk_kem` with `spk_id` big-endian, binding the
/// prekey to its identifier so a server cannot swap the id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPreKey {
    id: u32,
    dh: [u8; X25519_KEY_BYTES],
    kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    signature: [u8; ED25519_SIGNATURE_BYTES],
}

impl SignedPreKey {
    /// Signs a prekey with the identity signing key.
    pub fn sign(
        identity: &Identity,
        spk_id: u32,
        spk_dh: [u8; X25519_KEY_BYTES],
        spk_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    ) -> Self {
        let signature = identity.sign(&signing_input(spk_id, &spk_dh, &spk_kem));
        Self {
            id: spk_id,
            dh: spk_dh,
            kem: spk_kem,
            signature,
        }
    }

    /// Rebuilds a signed prekey from raw parts **after** verifying the signature.
    ///
    /// This is the only way to obtain a [`SignedPreKey`] from bytes other than signing it,
    /// so a prekey that never passed a signature check cannot be named by a caller.
    pub fn verify_parts(
        identity_signing_key: &[u8; ED25519_KEY_BYTES],
        spk_id: u32,
        spk_dh: [u8; X25519_KEY_BYTES],
        spk_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
        signature: [u8; ED25519_SIGNATURE_BYTES],
    ) -> Result<Self, Error> {
        let spk = Self::from_parts(spk_id, spk_dh, spk_kem, signature);
        spk.verify(identity_signing_key)?;
        Ok(spk)
    }

    /// Rebuilds a signed prekey from raw parts **without** verifying anything.
    ///
    /// Crate-private on purpose: public callers obtain a [`SignedPreKey`] only through
    /// [`SignedPreKey::sign`] or [`SignedPreKey::verify_parts`], so outside this module an
    /// unverified prekey is not representable.
    pub(crate) fn from_parts(
        spk_id: u32,
        spk_dh: [u8; X25519_KEY_BYTES],
        spk_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
        signature: [u8; ED25519_SIGNATURE_BYTES],
    ) -> Self {
        Self {
            id: spk_id,
            dh: spk_dh,
            kem: spk_kem,
            signature,
        }
    }

    /// Verifies the signature against the identity signing public key.
    pub fn verify(&self, identity_signing_key: &[u8; ED25519_KEY_BYTES]) -> Result<(), Error> {
        verify_ed25519(
            identity_signing_key,
            &signing_input(self.id, &self.dh, &self.kem),
            &self.signature,
        )
    }

    /// Prekey identifier.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Prekey X25519 public key.
    pub fn dh(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.dh
    }

    /// Prekey ML-KEM-768 encapsulation key.
    pub fn kem(&self) -> &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES] {
        &self.kem
    }

    /// Ed25519 signature over `spk_id ‖ spk_dh ‖ spk_kem`.
    pub fn signature(&self) -> &[u8; ED25519_SIGNATURE_BYTES] {
        &self.signature
    }
}

/// A published prekey bundle, exactly the field set and byte sizes of §3.
///
/// Every field is private and every construction path checks `spk_sig`: either
/// [`PreKeyBundle::new`], which signs with an [`Identity`], or [`PreKeyBundle::from_bytes`],
/// which verifies the signature it parsed. A bundle that was never signature-checked is
/// therefore not representable, and reading is done through the accessors below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyBundle {
    // X25519 identity public key.
    ik_dh: [u8; X25519_KEY_BYTES],
    // ML-KEM-768 identity encapsulation key.
    ik_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    // Ed25519 identity signing public key.
    ik_sig: [u8; ED25519_KEY_BYTES],
    // Signed-prekey X25519 public key.
    spk_dh: [u8; X25519_KEY_BYTES],
    // Signed-prekey ML-KEM-768 encapsulation key.
    spk_kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    // Signed-prekey identifier, covered by `spk_sig`.
    spk_id: u32,
    // Ed25519 signature over `spk_id ‖ spk_dh ‖ spk_kem`.
    spk_sig: [u8; ED25519_SIGNATURE_BYTES],
    // One-time prekey, `(public key, id)`, consumed at most once.
    opk: Option<([u8; X25519_KEY_BYTES], u32)>,
}

impl PreKeyBundle {
    /// Publishes a bundle for `identity` around an already signed prekey.
    ///
    /// The signed prekey must carry a valid signature from this identity; a bundle that
    /// would not verify is never produced.
    pub fn new(
        identity: &Identity,
        spk: &SignedPreKey,
        opk: Option<([u8; X25519_KEY_BYTES], u32)>,
    ) -> Result<Self, Error> {
        let signing_public = identity.signing_public();
        spk.verify(&signing_public)?;
        Ok(Self {
            ik_dh: identity.dh_public(),
            ik_kem: identity.kem_encapsulation_key().to_owned(),
            ik_sig: signing_public,
            spk_dh: *spk.dh(),
            spk_kem: *spk.kem(),
            spk_id: spk.id(),
            spk_sig: *spk.signature(),
            opk,
        })
    }

    /// X25519 identity public key of the publisher.
    pub fn ik_dh(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.ik_dh
    }

    /// ML-KEM-768 identity encapsulation key of the publisher, as the 1184 canonical bytes
    /// of §3.
    pub fn ik_kem(&self) -> &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES] {
        &self.ik_kem
    }

    /// Ed25519 identity signing public key of the publisher.
    pub fn ik_sig(&self) -> &[u8; ED25519_KEY_BYTES] {
        &self.ik_sig
    }

    /// Signed-prekey X25519 public key.
    pub fn spk_dh(&self) -> &[u8; X25519_KEY_BYTES] {
        &self.spk_dh
    }

    /// Signed-prekey ML-KEM-768 encapsulation key, as canonical bytes.
    pub fn spk_kem(&self) -> &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES] {
        &self.spk_kem
    }

    /// Signed-prekey identifier, covered by [`PreKeyBundle::spk_sig`].
    pub fn spk_id(&self) -> u32 {
        self.spk_id
    }

    /// Ed25519 signature over `spk_id ‖ spk_dh ‖ spk_kem`, with `spk_id` big-endian.
    pub fn spk_sig(&self) -> &[u8; ED25519_SIGNATURE_BYTES] {
        &self.spk_sig
    }

    /// One-time prekey as `(public key, id)`, if the publisher supplied one.
    pub fn opk(&self) -> Option<([u8; X25519_KEY_BYTES], u32)> {
        self.opk
    }

    /// The signed prekey carried by this bundle.
    ///
    /// The bundle could only be built by [`PreKeyBundle::new`] or
    /// [`PreKeyBundle::from_bytes`], both of which check `spk_sig`, so the returned
    /// [`SignedPreKey`] is verified against this bundle's `ik_sig`.
    pub fn spk(&self) -> SignedPreKey {
        SignedPreKey::from_parts(self.spk_id, self.spk_dh, self.spk_kem, self.spk_sig)
    }

    /// Verifies `spk_sig` against the bundle's own identity signing key (§3).
    pub fn verify(&self) -> Result<(), Error> {
        self.spk().verify(&self.ik_sig)
    }

    /// Fingerprint of the bundle's identity components, §3.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_BYTES] {
        identity_fingerprint(&self.ik_dh, &self.ik_kem, &self.ik_sig)
    }

    /// Identifier of the bundled one-time prekey, if any.
    pub fn opk_id(&self) -> Option<u32> {
        self.opk.map(|(_, id)| id)
    }

    /// Public key of the bundled one-time prekey, if any.
    pub fn opk_public_key(&self) -> Option<[u8; X25519_KEY_BYTES]> {
        self.opk.map(|(key, _)| key)
    }

    /// Serializes the bundle.
    ///
    /// Layout, in §3 order: `ik_dh ‖ ik_kem ‖ ik_sig ‖ spk_dh ‖ spk_kem ‖ spk_id (u32 BE) ‖
    /// spk_sig ‖ opk_flag`, and, only when the flag is `1`, `opk_dh ‖ opk_id (u32 BE)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PRE_KEY_BUNDLE_WITH_OPK_BYTES);
        out.extend_from_slice(&self.ik_dh);
        out.extend_from_slice(&self.ik_kem);
        out.extend_from_slice(&self.ik_sig);
        out.extend_from_slice(&self.spk_dh);
        out.extend_from_slice(&self.spk_kem);
        out.extend_from_slice(&self.spk_id.to_be_bytes());
        out.extend_from_slice(&self.spk_sig);
        match self.opk {
            Some((key, id)) => {
                out.push(1);
                out.extend_from_slice(&key);
                out.extend_from_slice(&id.to_be_bytes());
            }
            None => out.push(0),
        }
        out
    }

    /// Parses a bundle from the wire.
    ///
    /// Rejects, with a typed error: any length other than [`PRE_KEY_BUNDLE_BYTES`] or
    /// [`PRE_KEY_BUNDLE_WITH_OPK_BYTES`], a one-time-prekey flag other than `0`/`1`, an
    /// `ik_kem` or `spk_kem` that is not a canonical ML-KEM-768 encapsulation key, and an
    /// `spk_sig` that does not verify. One-time-prekey *reuse* cannot be decided from bytes
    /// alone; that is [`OneTimePreKeyStore::take`]'s job.
    ///
    /// The checks run in that order (length, flag, canonical key decodes, signature), so a
    /// bundle with a malformed key is reported as such even when its signature is valid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.len() {
            PRE_KEY_BUNDLE_BYTES | PRE_KEY_BUNDLE_WITH_OPK_BYTES => {}
            actual => return Err(Error::InvalidBundleLength { actual }),
        }

        let mut reader = Reader::new(bytes);
        let ik_dh = reader.array::<X25519_KEY_BYTES>("ik_dh")?;
        let ik_kem = reader.array::<ML_KEM_768_ENCAPSULATION_KEY_BYTES>("ik_kem")?;
        let ik_sig = reader.array::<ED25519_KEY_BYTES>("ik_sig")?;
        let spk_dh = reader.array::<X25519_KEY_BYTES>("spk_dh")?;
        let spk_kem = reader.array::<ML_KEM_768_ENCAPSULATION_KEY_BYTES>("spk_kem")?;
        let spk_id = u32::from_be_bytes(reader.array::<4>("spk_id")?);
        let spk_sig = reader.array::<ED25519_SIGNATURE_BYTES>("spk_sig")?;
        let opk = match reader.byte("opk flag")? {
            0 => None,
            1 => {
                let key = reader.array::<X25519_KEY_BYTES>("opk")?;
                let id = u32::from_be_bytes(reader.array::<4>("opk_id")?);
                Some((key, id))
            }
            tag => return Err(Error::InvalidOneTimePreKeyTag(tag)),
        };

        if reader.remaining() != 0 {
            // Reachable only with a malformed declared length; never slice past the end.
            return Err(Error::InvalidBundleLength {
                actual: bytes.len(),
            });
        }

        validate_encapsulation_key(&ik_kem)?;
        validate_encapsulation_key(&spk_kem)?;

        let bundle = Self {
            ik_dh,
            ik_kem,
            ik_sig,
            spk_dh,
            spk_kem,
            spk_id,
            spk_sig,
            opk,
        };
        // §3: `spk_sig` MUST be verified before the bundle is used.
        bundle.verify()?;
        Ok(bundle)
    }
}

/// Checks that `bytes` decodes as a canonical ML-KEM-768 encapsulation key (§3).
///
/// ML-KEM keys are not fully validated by decoding (FIPS 203 defines no full public-key
/// validation, §9), but decoding does reject a key whose 12-bit coefficients do not
/// round-trip.
fn validate_encapsulation_key(
    bytes: &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
) -> Result<(), Error> {
    let encoded: Key<EncapsulationKey<MlKem768>> = (*bytes).into();
    EncapsulationKey::<MlKem768>::new(&encoded)
        .map(|_| ())
        .map_err(|_| Error::InvalidEncapsulationKey)
}

/// Bounds-checked reader over the serialized bundle.
///
/// Every `take` checks the end offset against the input length *before* slicing, so a
/// malformed length can only produce [`Error::InvalidBundleLength`].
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

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Error::InvalidBundleLength {
                actual: self.bytes.len(),
            })?;
        if end > self.bytes.len() {
            return Err(Error::InvalidBundleLength {
                actual: self.bytes.len(),
            });
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], Error> {
        copy_bytes(self.take(N)?, field)
    }

    fn byte(&mut self, field: &'static str) -> Result<u8, Error> {
        Ok(self.array::<1>(field)?[0])
    }
}

/// Server-side store of unpublished one-time prekeys with single-use semantics (§3).
///
/// `take` removes a key and remembers the id, so a second `take` of the same id fails: reuse
/// is a protocol violation, not a cache miss. Consumed ids are never re-armed, and their
/// secrets are zeroized on drop.
#[derive(Default)]
pub struct OneTimePreKeyStore {
    available: BTreeMap<u32, X25519SecretKey>,
    consumed: BTreeSet<u32>,
}

impl OneTimePreKeyStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Generates a one-time prekey from the OS entropy source and stores it under `id`.
    ///
    /// Returns the public key to publish in a [`PreKeyBundle`].
    pub fn generate(&mut self, id: u32) -> Result<[u8; X25519_KEY_BYTES], Error> {
        let secret = X25519SecretKey::generate()?;
        let public = secret.public_bytes();
        self.insert_key(id, secret)?;
        Ok(public)
    }

    /// Stores an externally supplied one-time prekey secret.
    pub fn insert(&mut self, id: u32, secret: &[u8; X25519_KEY_BYTES]) -> Result<(), Error> {
        self.insert_key(id, X25519SecretKey::from(*secret))
    }

    fn insert_key(&mut self, id: u32, secret: X25519SecretKey) -> Result<(), Error> {
        if self.available.contains_key(&id) {
            return Err(Error::DuplicateOneTimePreKeyId(id));
        }
        if self.consumed.contains(&id) {
            return Err(Error::OneTimePreKeyAlreadyUsed(id));
        }
        self.available.insert(id, secret);
        Ok(())
    }

    /// Public key for an unpublished one-time prekey.
    pub fn public_key(&self, id: u32) -> Option<[u8; X25519_KEY_BYTES]> {
        self.available.get(&id).map(X25519SecretKey::public_bytes)
    }

    /// Consumes a one-time prekey, exactly once per id.
    pub fn take(&mut self, id: u32) -> Result<X25519SecretKey, Error> {
        if let Some(secret) = self.available.remove(&id) {
            self.consumed.insert(id);
            return Ok(secret);
        }
        if self.consumed.contains(&id) {
            Err(Error::OneTimePreKeyAlreadyUsed(id))
        } else {
            Err(Error::OneTimePreKeyNotFound(id))
        }
    }

    /// Whether the id was consumed by an earlier [`OneTimePreKeyStore::take`].
    pub fn is_consumed(&self, id: u32) -> bool {
        self.consumed.contains(&id)
    }

    /// Ids still available, in ascending order.
    pub fn available_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.available.keys().copied()
    }

    /// Number of unpublished one-time prekeys.
    pub fn len(&self) -> usize {
        self.available.len()
    }

    /// Whether no one-time prekey is available.
    pub fn is_empty(&self) -> bool {
        self.available.is_empty()
    }
}

impl fmt::Debug for OneTimePreKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimePreKeyStore")
            .field("secrets", &"<redacted>")
            .field("available", &self.available.len())
            .field("consumed", &self.consumed.len())
            .finish()
    }
}
