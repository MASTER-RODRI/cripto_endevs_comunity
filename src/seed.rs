//! Semilla maestra (`MasterSeed`) y derivación determinista jerárquica.
//!
//! Permite derivar sub-semillas aisladas para almacenamiento persistente (`WAL`),
//! nodos de borde (Web/Mobile) y servicios backend sin exponer la clave raíz.

use aes_gcm::aead::{OsRng, rand_core::RngCore};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::Error;

/// A base64 transfer token for a [`MasterSeed`], held in memory that is wiped on drop.
///
/// This exists because the plain `String` returned by the deprecated
/// `MasterSeed::export_for_transfer` cannot be zeroized: once it is allocated it stays in the
/// allocator's memory until it is reused. A token is a *root key* in text form, so it gets the same
/// treatment as the key itself — no `Clone`, no useful `Debug`, no `Display`, and a wipe on drop.
///
/// The one thing it cannot protect is where the caller sends it: writing the token to a log, a URL,
/// an analytics event or a clipboard defeats it. [`TransferToken::as_str`] is the only way to read
/// the bytes, so a grep for it finds every place a token can escape.
///
/// There is deliberately no `Clone`: a second copy is a second buffer to wipe, and every clone site
/// would be a place where a caller can forget one. The absence is pinned by this doctest, because
/// `needs_drop` only proves a destructor exists, not that the type is uncloneable.
///
/// ```compile_fail
/// # use cripto_endevs_comunity::MasterSeed;
/// let token = MasterSeed::generate().export_transfer_token();
/// let copy = token.clone();
/// ```
pub struct TransferToken(Zeroizing<String>);

impl TransferToken {
    /// Borrows the base64 text so it can be handed to a secure, ephemeral channel.
    ///
    /// The returned slice points into the zeroizing buffer; do not copy it into a `String`,
    /// a `Vec<u8>` or a format string, because none of those wipe themselves.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Consumes the token and returns the zeroizing buffer, for callers that need ownership
    /// (for example pushing it into a channel that outlives this value).
    pub fn into_zeroizing_string(self) -> Zeroizing<String> {
        self.0
    }
}

impl std::fmt::Debug for TransferToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransferToken(<redacted>)")
    }
}

impl PartialEq for TransferToken {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for TransferToken {}

/// Semilla maestra de 256 bits con limpieza automática en RAM al destruirse.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed {
    bytes: [u8; 32],
}

impl std::fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterSeed")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl MasterSeed {
    /// Genera una semilla maestra usando el CSPRNG del sistema operativo.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Construye una semilla desde exactamente 32 bytes verificando que no sea nula
    /// ni trivialmente constante (mitiga fallos de inicialización en FFI).
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Error> {
        use subtle::ConstantTimeEq;

        // Constant-time: este chequeo decide si se acepta material secreto. `all(|&b| b == first)`
        // corta en el primer byte distinto y por tanto revela cuántos bytes iniciales son iguales;
        // el recorrido de abajo visita todos los bytes siempre y acumula en un acumulador AND.
        let first = bytes[0];
        let all_zero = bytes.ct_eq(&[0u8; 32]);
        let mut all_same = 1u8;
        for byte in &bytes {
            all_same &= byte.ct_eq(&first).unwrap_u8();
        }
        if bool::from(all_zero) || all_same == 1 {
            return Err(Error::SemillaInvalida);
        }
        Ok(Self { bytes })
    }

    /// Importa una semilla previamente exportada en Base64 limpiando el buffer intermedio.
    pub fn from_transfer_token(token: &str) -> Result<Self, Error> {
        let mut decoded = STANDARD
            .decode(token)
            .map_err(|e| Error::Base64(e.to_string()))?;
        let res = match decoded.as_slice().try_into() {
            Ok(arr) => Self::from_bytes(arr),
            Err(_) => Err(Error::SemillaInvalida),
        };
        decoded.zeroize();
        res
    }

    /// Exporta la semilla en un [`TransferToken`] que se limpia de RAM al destruirse.
    ///
    /// Preferí esta funcion sobre la obsoleta `MasterSeed::export_for_transfer`: el `String` que
    /// esa devuelve no se puede zeroizar y sobrevive en el allocator hasta que se reutilice.
    pub fn export_transfer_token(&self) -> TransferToken {
        TransferToken(Zeroizing::new(STANDARD.encode(self.bytes)))
    }

    /// Exporta la semilla en Base64 para aprovisionamiento seguro entre nodos.
    ///
    /// # Deprecada, y además detrás de un feature
    ///
    /// El `String` que devuelve **no se puede zeroizar**, asi que la raiz queda en RAM hasta que el
    /// allocator reutilice ese bloque. Por eso esta compilada únicamente con el feature opt-in
    /// `insecure-string-export`: en un build por defecto **no existe ninguna API que entregue la
    /// raíz en un tipo que no se pueda borrar**. Usá [`MasterSeed::export_transfer_token`], que
    /// devuelve un [`TransferToken`] con limpieza en `Drop` y `Debug` redactado.
    #[cfg(feature = "insecure-string-export")]
    #[deprecated(
        note = "use MasterSeed::export_transfer_token(): the returned String cannot be zeroized"
    )]
    pub fn export_for_transfer(&self) -> String {
        STANDARD.encode(self.bytes)
    }

    /// Deriva una sub-semilla determinista aislada por propósito o rol (`purpose`).
    /// Ejemplo: `seed.derive_subseed(b"storage:wal:wrap-key")` para cifrar el estado en disco.
    pub fn derive_subseed(&self, purpose: &[u8]) -> Self {
        let hkdf = Hkdf::<Sha256>::new(Some(b"CryptoNugget:subseed:v1"), &self.bytes);
        let mut sub = [0u8; 32];
        hkdf.expand(purpose, &mut sub)
            .expect("HKDF expand nunca falla con SHA256 y 32 bytes");
        Self { bytes: sub }
    }

    /// Deriva una clave cruda de 32 bytes para envolver snapshots (`wrap_key`) de forma determinista.
    pub fn derive_wrap_key(&self, storage_domain: &[u8]) -> [u8; 32] {
        let hkdf = Hkdf::<Sha256>::new(Some(b"CryptoNugget:wrap-key:v1"), &self.bytes);
        let mut wrap = [0u8; 32];
        hkdf.expand(storage_domain, &mut wrap)
            .expect("HKDF expand nunca falla con SHA256 y 32 bytes");
        wrap
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}
