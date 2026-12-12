//! `StatelessEnvelope`: cifrado autenticado sin estado de sesión, apto para almacenamiento en disco
//! resistente a apagones y comunicación entre microservicios independientes.

use std::collections::{HashSet, VecDeque};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::packet::{FLAG_AAD_PRESENT, NONCE_LEN, WIRE_VERSION_V2, build_internal_aad_v2};
use crate::{Error, MasterSeed, Packet};

const DEFAULT_CONTEXT: &[u8] = b"cryptonugget:v1";

/// Techo de [`SeenPackets::new`]. 2^24 nonces son ~16.7 M entradas (unos cientos de MB): más que
/// cualquier ventana de exposición realista y lejos del punto donde el `with_capacity` interno
/// aborta por `capacity overflow`.
pub const MAX_SEEN_CAPACITY: usize = 1 << 24;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StatelessEnvelope {
    root_key: [u8; 32],
}

impl std::fmt::Debug for StatelessEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatelessEnvelope")
            .field("root_key", &"<redacted>")
            .finish()
    }
}

impl StatelessEnvelope {
    pub fn new(seed: &MasterSeed) -> Self {
        Self::new_with_context(seed, DEFAULT_CONTEXT)
    }

    pub fn new_with_context(seed: &MasterSeed, context: &[u8]) -> Self {
        let mut salt = b"CryptoNugget:envelope:v1".to_vec();
        salt.push(0);
        salt.extend_from_slice(context);

        let hkdf = Hkdf::<Sha256>::new(Some(&salt), seed.as_bytes());
        let mut root_key = [0u8; 32];
        hkdf.expand(b"stateless-envelope-root", &mut root_key)
            .expect("HKDF expand nunca falla con SHA256 y 32 bytes");
        Self { root_key }
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Packet, Error> {
        let flags = if aad.is_empty() { 0 } else { FLAG_AAD_PRESENT };
        let internal_aad = build_internal_aad_v2(flags, 0, aad)?;

        let nonce_ga = Aes256Gcm::generate_nonce(&mut OsRng);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(nonce_ga.as_slice());

        let mut key_bytes = self.derive_message_key(&nonce);
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);
        key_bytes.zeroize();

        let ciphertext = cipher
            .encrypt(
                &nonce_ga,
                Payload {
                    msg: plaintext,
                    aad: &internal_aad,
                },
            )
            .map_err(|_| Error::Cifrado)?;

        Ok(Packet {
            version: WIRE_VERSION_V2,
            flags,
            node_id: 0,
            epoch: 0,
            sequence: 0,
            timestamp_ms: 0,
            nonce,
            ciphertext,
        })
    }

    pub fn open(&self, packet: &Packet, aad: &[u8]) -> Result<Vec<u8>, Error> {
        if packet.version != WIRE_VERSION_V2 {
            return Err(Error::VersionNoSoportada(packet.version));
        }
        let internal_aad = build_internal_aad_v2(packet.flags, packet.sequence, aad)?;
        let mut key_bytes = self.derive_message_key(&packet.nonce);
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);
        key_bytes.zeroize();
        let nonce = Nonce::from_slice(&packet.nonce);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &packet.ciphertext,
                    aad: &internal_aad,
                },
            )
            .map_err(|_| Error::Autenticacion)
    }

    fn derive_message_key(&self, nonce: &[u8; NONCE_LEN]) -> [u8; 32] {
        let hkdf = Hkdf::<Sha256>::new(Some(b"CryptoNugget:envelope:message:v1"), &self.root_key);
        let mut key = [0u8; 32];
        hkdf.expand(nonce, &mut key)
            .expect("HKDF expand nunca falla con SHA256 y 32 bytes");
        key
    }
}

/// Guardián de deduplicación opcional para [`StatelessEnvelope`].
///
/// `StatelessEnvelope` **no puede** defenderse de un replay, y eso es por diseño: no guarda estado,
/// así que reenviar el mismo paquete produce el mismo texto plano y el AEAD lo acepta otra vez. Es
/// el precio de la propiedad que lo hace útil —sobrevivir a apagones y servir a microservicios sin
/// sesión— y hasta ahora el crate solo lo advertía: "guardá vos los IDs o los hashes".
///
/// Este tipo es esa pieza, opcional y acotada. El llamador crea una instancia por proceso o por
/// envelope y usa [`SeenPackets::open_once`] en lugar de [`StatelessEnvelope::open`].
///
/// # Límite, dicho explícitamente
///
/// La memoria está acotada por `capacity`, así que un paquete cuya entrada ya fue desalojada puede
/// volver a aceptarse. Elegí `capacity` por encima del número de paquetes que podrían reenviarse
/// dentro de tu ventana de exposición. Si necesitás una garantía sin ventana, necesitás una marca
/// monotónica fuera de este tipo —un contador en tu almacenamiento, no una caché— porque una caché
/// acotada siempre tiene un borde.
pub struct SeenPackets {
    capacity: usize,
    order: VecDeque<[u8; NONCE_LEN]>,
    seen: HashSet<[u8; NONCE_LEN]>,
}

impl SeenPackets {
    /// Crea un guardián que recuerda hasta `capacity` nonces.
    ///
    /// `0` se rechaza porque un guardián de capacidad cero acepta todo y solo da la ilusión de
    /// proteger. También se rechaza una capacidad absurda: sin el techo, `with_capacity` aborta con
    /// un `capacity overflow` en vez de devolver un error, y una función que devuelve `Result` no
    /// debe abortar el proceso del llamador por un argumento.
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 || capacity > MAX_SEEN_CAPACITY {
            return Err(Error::ModoInvalido);
        }
        Ok(Self {
            capacity,
            order: VecDeque::with_capacity(capacity),
            seen: HashSet::with_capacity(capacity),
        })
    }

    /// Abre un sobre y rechaza un nonce ya aceptado con [`Error::Repetido`].
    ///
    /// El nonce se marca **después** de autenticar, no antes: si se marcara primero, un paquete
    /// forjado con el nonce real del emisor bloquearía ese nonce para siempre y el receptor perdería
    /// el mensaje legítimo. Es la misma regla que el contador de `ReplayWindowChannel`.
    pub fn open_once(
        &mut self,
        envelope: &StatelessEnvelope,
        packet: &Packet,
        aad: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if self.seen.contains(&packet.nonce) {
            return Err(Error::Repetido);
        }
        let plaintext = envelope.open(packet, aad)?;
        self.track(&packet.nonce);
        Ok(plaintext)
    }

    /// Registra un nonce como visto, desalojando el más antiguo si se superó `capacity`.
    pub fn track(&mut self, nonce: &[u8; NONCE_LEN]) {
        if self.seen.insert(*nonce) {
            self.order.push_back(*nonce);
            while self.order.len() > self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.seen.remove(&oldest);
                }
            }
        }
    }

    /// `true` si este nonce ya fue aceptado y todavía está en la ventana.
    pub fn contains(&self, nonce: &[u8; NONCE_LEN]) -> bool {
        self.seen.contains(nonce)
    }
}

impl core::fmt::Debug for SeenPackets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeenPackets")
            .field("capacity", &self.capacity)
            .field("tracked", &self.seen.len())
            .finish()
    }
}
