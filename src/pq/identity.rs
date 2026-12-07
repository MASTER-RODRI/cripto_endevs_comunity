//! Long-term identity material and the published fingerprint (`docs/PROTOCOL.md` §3).
//!
//! An [`Identity`] is deliberately three unrelated keypairs rather than one key doing three
//! jobs:
//!
//! - `ik_dh`: X25519, used for Diffie-Hellman in the handshake and the ratchet;
//! - `ik_kem`: ML-KEM-768, the post-quantum identity;
//! - `ik_sig`: Ed25519, used to sign prekeys and the handshake transcript.
//!
//! `ik_sig` is a separate key: deriving a signature key from `ik_dh` would need XEdDSA, which
//! this protocol does not use (§3, decision D2). The cost is 32 bytes and one extra signature
//! verification.

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::Seed as KemSeed;
use ml_kem::{DecapsulationKey, EncapsulationKey, FromSeed, KeyExport, MlKem768};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    ED25519_KEY_BYTES, ED25519_SIGNATURE_BYTES, Error, FINGERPRINT_BYTES,
    ML_KEM_768_ENCAPSULATION_KEY_BYTES, ML_KEM_768_SEED_BYTES, X25519_KEY_BYTES, copy_bytes,
    labels,
};

/// ML-KEM-768 encapsulation key (public half of the identity KEM).
pub type KemEncapsulationKey = EncapsulationKey<MlKem768>;

/// ML-KEM-768 decapsulation key (secret half of the identity KEM).
pub type KemDecapsulationKey = DecapsulationKey<MlKem768>;

/// Total size of the raw identity secrets exported by [`Identity::secret_seed`].
pub const IDENTITY_SEED_BYTES: usize = X25519_KEY_BYTES + ML_KEM_768_SEED_BYTES + ED25519_KEY_BYTES;

/// Size of the HKDF input for the fingerprint: `ik_dh ‖ ik_kem ‖ ik_sig`.
const FINGERPRINT_IKM_BYTES: usize =
    X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES + ED25519_KEY_BYTES;

/// An X25519 secret key.
///
/// Wraps [`StaticSecret`] so that generation goes through `getrandom` and returns a typed
/// error instead of panicking, and so that `Debug` can never print the key bytes. The inner
/// [`StaticSecret`] zeroizes itself on drop.
pub struct X25519SecretKey(StaticSecret);

impl X25519SecretKey {
    /// Generates a key from the operating-system entropy source.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; X25519_KEY_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| Error::EntropyUnavailable)?;
        let key = Self::from(bytes);
        bytes.zeroize();
        Ok(key)
    }

    /// Imports a key from exactly [`X25519_KEY_BYTES`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array = copy_bytes::<X25519_KEY_BYTES>(bytes, "x25519 secret key")?;
        Ok(Self::from(array))
    }

    /// Exports the raw secret bytes.
    pub fn to_bytes(&self) -> [u8; X25519_KEY_BYTES] {
        self.0.to_bytes()
    }

    /// Computes the matching public key.
    pub fn public_bytes(&self) -> [u8; X25519_KEY_BYTES] {
        X25519PublicKey::from(&self.0).to_bytes()
    }

    /// Performs an X25519 Diffie-Hellman with a peer public key.
    pub fn diffie_hellman(&self, their_public: &[u8; X25519_KEY_BYTES]) -> [u8; X25519_KEY_BYTES] {
        self.0
            .diffie_hellman(&X25519PublicKey::from(*their_public))
            .to_bytes()
    }
}

impl From<[u8; X25519_KEY_BYTES]> for X25519SecretKey {
    fn from(bytes: [u8; X25519_KEY_BYTES]) -> Self {
        Self(StaticSecret::from(bytes))
    }
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("X25519SecretKey")
            .field(&"<redacted>")
            .finish()
    }
}

/// Raw identity secrets: `ik_dh ‖ ik_kem seed ‖ ik_sig`, zeroized on drop.
///
/// Holding this is equivalent to holding the identity, so it is only ever handed out by
/// [`Identity::secret_seed`] for backup or import.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentitySeed {
    bytes: [u8; IDENTITY_SEED_BYTES],
}

impl IdentitySeed {
    /// Imports a seed from exactly [`IDENTITY_SEED_BYTES`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            bytes: copy_bytes::<IDENTITY_SEED_BYTES>(bytes, "identity seed")?,
        })
    }

    /// Borrows the raw bytes.
    pub fn as_bytes(&self) -> &[u8; IDENTITY_SEED_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for IdentitySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentitySeed")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// The public half of an [`Identity`], safe to publish and log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityPublic {
    /// X25519 identity public key.
    pub dh: [u8; X25519_KEY_BYTES],
    /// ML-KEM-768 identity encapsulation key.
    pub kem: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    /// Ed25519 identity signing public key.
    pub sig: [u8; ED25519_KEY_BYTES],
}

impl IdentityPublic {
    /// Computes the §3 fingerprint of these three public components.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_BYTES] {
        identity_fingerprint(&self.dh, &self.kem, &self.sig)
    }
}

/// A party's long-term identity: X25519, ML-KEM-768 and Ed25519 keypairs (§3).
pub struct Identity {
    ik_dh: X25519SecretKey,
    ik_kem_dk: KemDecapsulationKey,
    ik_kem_ek: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    ik_sig: SigningKey,
}

impl Identity {
    /// Generates a fresh identity from the operating-system entropy source.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; IDENTITY_SEED_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| Error::EntropyUnavailable)?;
        let identity = Self::from_seed(&bytes);
        bytes.zeroize();
        Ok(identity)
    }

    /// Builds an identity deterministically from raw secret material.
    ///
    /// The seed is used verbatim, not hashed: `ik_dh` takes the first 32 bytes, `ik_kem` the
    /// next 64 (the ML-KEM decapsulation-key seed) and `ik_sig` the last 32. Round-tripping
    /// [`Identity::secret_seed`] through this function reproduces the identity exactly. The
    /// layout is normative in `docs/PROTOCOL.md` §3.3 and is intended for deterministic test
    /// vectors, never for expanding a low-entropy human secret.
    pub fn from_seed(seed: &[u8; IDENTITY_SEED_BYTES]) -> Self {
        let (dh_bytes, rest) = seed.split_at(X25519_KEY_BYTES);
        let (kem_bytes, sig_bytes) = rest.split_at(ML_KEM_768_SEED_BYTES);

        // Each split length is fixed by the seed layout above, so these copies cannot fail.
        let mut dh = [0u8; X25519_KEY_BYTES];
        dh.copy_from_slice(dh_bytes);
        let mut kem = [0u8; ML_KEM_768_SEED_BYTES];
        kem.copy_from_slice(kem_bytes);
        let mut sig = [0u8; ED25519_KEY_BYTES];
        sig.copy_from_slice(sig_bytes);

        let identity = Self::from_parts(dh, &kem, sig);
        dh.zeroize();
        kem.zeroize();
        sig.zeroize();
        identity
    }

    /// Imports an identity from its three secret components, checking every length first.
    ///
    /// Each component is copied into its own buffer, so a wrong length in a later component
    /// must not leave an earlier secret copy in memory: every failure path zeroizes what has
    /// already been built before returning.
    pub fn from_secret_bytes(
        x25519_secret: &[u8],
        kem_seed: &[u8],
        ed25519_secret: &[u8],
    ) -> Result<Self, Error> {
        let mut dh = copy_bytes::<X25519_KEY_BYTES>(x25519_secret, "x25519 secret key")?;
        let mut kem = match copy_bytes::<ML_KEM_768_SEED_BYTES>(kem_seed, "ml-kem seed") {
            Ok(kem) => kem,
            Err(error) => {
                dh.zeroize();
                return Err(error);
            }
        };
        let mut sig = match copy_bytes::<ED25519_KEY_BYTES>(ed25519_secret, "ed25519 secret key") {
            Ok(sig) => sig,
            Err(error) => {
                dh.zeroize();
                kem.zeroize();
                return Err(error);
            }
        };

        let identity = Self::from_parts(dh, &kem, sig);
        dh.zeroize();
        kem.zeroize();
        sig.zeroize();
        Ok(identity)
    }

    fn from_parts(
        dh: [u8; X25519_KEY_BYTES],
        kem_seed: &[u8; ML_KEM_768_SEED_BYTES],
        sig: [u8; ED25519_KEY_BYTES],
    ) -> Self {
        let mut seed = KemSeed::<MlKem768>::from(*kem_seed);
        let (ik_kem_dk, ik_kem_ek) = MlKem768::from_seed(&seed);
        seed.zeroize();
        // `EncapsulationKey::to_bytes` is the 1184-byte canonical encoding of the
        // encapsulation key (§3). The 64-byte seed form belongs to the decapsulation key,
        // which is a different value and is never what this expression returns.
        let ek_bytes: [u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES] = ik_kem_ek.to_bytes().into();
        Self {
            ik_dh: X25519SecretKey::from(dh),
            ik_kem_dk,
            ik_kem_ek: ek_bytes,
            ik_sig: SigningKey::from_bytes(&sig),
        }
    }

    /// Exports the raw identity secrets so the identity can be restored elsewhere.
    ///
    /// The layout is the one [`Identity::from_seed`] takes, documented in `docs/PROTOCOL.md`
    /// §3.3: `ik_dh (32) ‖ ik_kem seed (64) ‖ ik_sig (32)`.
    pub fn secret_seed(&self) -> IdentitySeed {
        let mut bytes = [0u8; IDENTITY_SEED_BYTES];

        let mut dh = self.ik_dh.to_bytes();
        let mut kem: [u8; ML_KEM_768_SEED_BYTES] = self.ik_kem_dk.to_bytes().into();
        let mut sig = self.ik_sig.to_bytes();

        bytes[..X25519_KEY_BYTES].copy_from_slice(&dh);
        bytes[X25519_KEY_BYTES..X25519_KEY_BYTES + ML_KEM_768_SEED_BYTES].copy_from_slice(&kem);
        bytes[X25519_KEY_BYTES + ML_KEM_768_SEED_BYTES..].copy_from_slice(&sig);

        // All three temporaries are secret copies of the identity; none may outlive this
        // call, so every one of them is zeroized, not just the KEM and signature.
        dh.zeroize();
        kem.zeroize();
        sig.zeroize();
        IdentitySeed { bytes }
    }

    /// X25519 identity public key.
    pub fn dh_public(&self) -> [u8; X25519_KEY_BYTES] {
        self.ik_dh.public_bytes()
    }

    /// ML-KEM-768 identity encapsulation key, as the 1184 canonical bytes of §3.
    pub fn kem_encapsulation_key(&self) -> &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES] {
        &self.ik_kem_ek
    }

    /// Ed25519 identity signing public key.
    pub fn signing_public(&self) -> [u8; ED25519_KEY_BYTES] {
        self.ik_sig.verifying_key().to_bytes()
    }

    /// All three public components, i.e. everything a peer needs to reach this identity.
    pub fn public_keys(&self) -> IdentityPublic {
        IdentityPublic {
            dh: self.dh_public(),
            kem: self.ik_kem_ek,
            sig: self.signing_public(),
        }
    }

    /// The §3 fingerprint used for out-of-band verification.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_BYTES] {
        identity_fingerprint(&self.dh_public(), &self.ik_kem_ek, &self.signing_public())
    }

    /// Signs a message with the identity signing key.
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_BYTES] {
        self.ik_sig.sign(message).to_bytes()
    }

    /// Verifies a signature made by this identity's signing key.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIGNATURE_BYTES],
    ) -> Result<(), Error> {
        verify_ed25519(&self.signing_public(), message, signature)
    }

    /// The X25519 identity secret, for the handshake and ratchet.
    pub fn dh_secret(&self) -> &X25519SecretKey {
        &self.ik_dh
    }

    /// The ML-KEM-768 identity decapsulation key.
    pub fn kem_decapsulation_key(&self) -> &KemDecapsulationKey {
        &self.ik_kem_dk
    }

    /// The Ed25519 identity signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.ik_sig
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("ik_dh", &"<redacted>")
            .field("ik_kem", &"<redacted>")
            .field("ik_sig", &"<redacted>")
            .finish()
    }
}

/// Computes the §3 fingerprint over already-serialized public components.
pub(crate) fn identity_fingerprint(
    ik_dh: &[u8; X25519_KEY_BYTES],
    ik_kem: &[u8; ML_KEM_768_ENCAPSULATION_KEY_BYTES],
    ik_sig: &[u8; ED25519_KEY_BYTES],
) -> [u8; FINGERPRINT_BYTES] {
    let mut ikm = [0u8; FINGERPRINT_IKM_BYTES];
    ikm[..X25519_KEY_BYTES].copy_from_slice(ik_dh);
    ikm[X25519_KEY_BYTES..X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES]
        .copy_from_slice(ik_kem);
    ikm[X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES..].copy_from_slice(ik_sig);

    // A `None` salt is the RFC 5869 default: a string of HashLen zero bytes.
    let hkdf = Hkdf::<Sha256>::new(None, &ikm);
    let mut fingerprint = [0u8; FINGERPRINT_BYTES];
    let expanded = hkdf.expand(labels::FINGERPRINT, &mut fingerprint);
    // Expansion below 255·HashLen (8160) bytes cannot fail; 32 bytes is far below that, so
    // there is no input for which this assertion could fire.
    debug_assert!(
        expanded.is_ok(),
        "HKDF-SHA256 expand of {FINGERPRINT_BYTES} bytes cannot fail"
    );
    let _ = expanded;
    fingerprint
}

/// Verifies an Ed25519 signature, mapping every failure to a typed error.
pub(crate) fn verify_ed25519(
    public_key: &[u8; ED25519_KEY_BYTES],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_BYTES],
) -> Result<(), Error> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|_| Error::InvalidSigningKey)?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| Error::InvalidSignature)
}
