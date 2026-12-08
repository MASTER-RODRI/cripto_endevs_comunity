//! `ReplayWindowChannel`: canal con ventana anti-replay y entrega fuera de orden.
//!
//! Modelo de nonces (NIST SP 800-38D):
//! - Nonce **aleatorio de 96 bits por paquete**, generado con el CSPRNG del sistema operativo y
//!   transportado en el wire. El receptor lo consume tal cual; GCM autentica el ciphertext.
//! - El esquema anterior derivaba el nonce del contador (`nonce_mask ^ seq`) manteniendo la clave
//!   estática. Eso producía la MISMA tupla (clave, nonce) en instancias distintas o tras un
//!   reinicio del proceso: se reutilizaba el keystream y quedaba recuperable la clave de
//!   autenticación GHASH, lo que permitía forjar paquetes.
//! - Riesgo residual acotado por el bound de cumpleaños de un nonce de 96 bits (~2^32 paquetes
//!   con la misma clave), el mismo supuesto que NIST SP 800-38D admite para claves estáticas.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::packet::{FLAG_AAD_PRESENT, NONCE_LEN, WIRE_VERSION_V2, build_internal_aad_v2};
use crate::{Error, MasterSeed, Packet, Role};

const DEFAULT_CONTEXT: &[u8] = b"cryptonugget:v1";
const MAX_WINDOW: u64 = 128;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ReplayWindowChannel {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_seq: u64,
    highest_seen: Option<u64>,
    seen_bitmap: u128,
    window: u64,
}

impl std::fmt::Debug for ReplayWindowChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayWindowChannel")
            .field("tx_key", &"<redacted>")
            .field("rx_key", &"<redacted>")
            .field("tx_seq", &self.tx_seq)
            .field("highest_seen", &self.highest_seen)
            .field("window", &self.window)
            .finish()
    }
}

impl ReplayWindowChannel {
    pub fn new(seed: &MasterSeed, role: Role, window: u64) -> Result<Self, Error> {
        Self::new_with_context(seed, role, DEFAULT_CONTEXT, window)
    }

    pub fn new_with_context(
        seed: &MasterSeed,
        role: Role,
        context: &[u8],
        window: u64,
    ) -> Result<Self, Error> {
        if window == 0 || window > MAX_WINDOW {
            return Err(Error::ModoInvalido);
        }

        let mut salt = b"CryptoNugget:replay-window:v1".to_vec();
        salt.push(0);
        salt.extend_from_slice(context);
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), seed.as_bytes());
        let mut key_a = [0u8; 32];
        let mut key_b = [0u8; 32];
        hkdf.expand(b"window-key:a", &mut key_a).unwrap();
        hkdf.expand(b"window-key:b", &mut key_b).unwrap();

        let (tx_key, rx_key) = match role {
            Role::Initiator => (key_a, key_b),
            Role::Responder => (key_b, key_a),
        };

        Ok(Self {
            tx_key,
            rx_key,
            tx_seq: 0,
            highest_seen: None,
            seen_bitmap: 0,
            window,
        })
    }

    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Packet, Error> {
        let sequence = self.tx_seq;
        let next_seq = self.tx_seq.checked_add(1).ok_or(Error::Cifrado)?;
        let flags = if aad.is_empty() { 0 } else { FLAG_AAD_PRESENT };
        let internal_aad = build_internal_aad_v2(flags, sequence, aad)?;

        // Nonce aleatorio por paquete. Con clave estática, un nonce determinista reutiliza la
        // tupla (clave, nonce) entre instancias y reinicios: keystream reuse + GHASH recoverable.
        let generated = Aes256Gcm::generate_nonce(&mut OsRng);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(generated.as_slice());

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.tx_key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &internal_aad,
                },
            )
            .map_err(|_| Error::Cifrado)?;

        self.tx_seq = next_seq;
        Ok(Packet {
            version: WIRE_VERSION_V2,
            flags,
            node_id: 0,
            epoch: 0,
            sequence,
            timestamp_ms: 0,
            nonce,
            ciphertext,
        })
    }

    pub fn open(&mut self, packet: &Packet, aad: &[u8]) -> Result<Vec<u8>, Error> {
        if packet.version != WIRE_VERSION_V2 {
            return Err(Error::VersionNoSoportada(packet.version));
        }
        self.ensure_sequence_is_new(packet.sequence)?;

        // No nonce-recomputation guard here. On this branch the sender draws a fresh 96-bit
        // nonce from `OsRng` for every packet and the receiver consumes it from the wire, so
        // there is no locally derivable expected value to compare against: the branch removed
        // the static `rx_nonce_mask`/`compute_nonce` scheme precisely because reusing a
        // deterministic `(key, nonce)` pair across instances or restarts repeated the GCM
        // keystream. The property the comparison would have protected is provided by the AEAD
        // itself: the nonce is an input to the GCM tag, so a caller-chosen nonce that was not
        // the one the sender used fails authentication below.
        let internal_aad = build_internal_aad_v2(packet.flags, packet.sequence, aad)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.rx_key));
        let nonce = Nonce::from_slice(&packet.nonce);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &packet.ciphertext,
                    aad: &internal_aad,
                },
            )
            .map_err(|_| Error::Autenticacion)?;

        self.mark_seen(packet.sequence);
        Ok(plaintext)
    }

    /// Devuelve cuántos paquetes faltan dentro de la ventana actual (útil para detectar pérdidas de red).
    pub fn missing_in_window_count(&self) -> u32 {
        let Some(highest) = self.highest_seen else {
            return 0;
        };
        let expected_bits = (highest + 1).min(self.window) as u32;
        expected_bits.saturating_sub(self.seen_bitmap.count_ones())
    }

    fn ensure_sequence_is_new(&self, sequence: u64) -> Result<(), Error> {
        let Some(highest) = self.highest_seen else {
            return Ok(());
        };
        if sequence > highest {
            return Ok(());
        }
        let delta = highest - sequence;
        if delta >= self.window {
            return Err(Error::FueraDeOrden);
        }
        if (self.seen_bitmap & (1u128 << delta)) != 0 {
            return Err(Error::Repetido);
        }
        Ok(())
    }

    fn mark_seen(&mut self, sequence: u64) {
        match self.highest_seen {
            None => {
                self.highest_seen = Some(sequence);
                self.seen_bitmap = 1;
            }
            Some(highest) if sequence > highest => {
                let shift = sequence - highest;
                self.seen_bitmap = if shift >= 128 {
                    1
                } else {
                    (self.seen_bitmap << shift) | 1
                };
                let mask = if self.window == 128 {
                    u128::MAX
                } else {
                    (1u128 << self.window) - 1
                };
                self.seen_bitmap &= mask;
                self.highest_seen = Some(sequence);
            }
            Some(highest) => {
                let delta = highest - sequence;
                self.seen_bitmap |= 1u128 << delta;
            }
        }
    }
}
