#![deny(unsafe_code)]

//! # CryptoNugget (Multi-Language FFI & Self-Healing Persistence Edition)
//!
//! Desarrollado por: ENRODMONTPAR (https://github.com/MASTER-RODRI)
//! Licencia: MIT
//!
//! La versión publicada es la que declara `Cargo.toml`; este encabezado no la repite.
//!
//! Arquitectura criptográfica basada en el tiempo, distribuida, multi-lenguaje y resistente a apagones:
//! - **Núcleo Rust sin `unsafe` (`#![deny(unsafe_code)]`)** con limpieza determinista `Zeroize`.
//!   El núcleo es seguro en memoria en el sentido de Rust: sin punteros crudos, sin `unsafe`. La
//!   excepción es la frontera FFI — `src/ffi.rs` declara `#![allow(unsafe_code)]` y contiene el
//!   `unsafe` real del crate, que desreferencia punteros entregados por el llamador. El crate **no**
//!   es `unsafe`-free en su conjunto; la parte que lo es, es la librería sin esa capa.
//! - **Persistencia ante apagones (`DualSlotContainer` + `ChronoWalJournal`):** Superbloque A/B que
//!   escribe en la ranura más vieja y hace fallback a la última generación válida, más una bitácora
//!   append-only encadenada con SHA-256 que detecta truncamientos por corte eléctrico y rescata todos
//!   los frames completos anteriores al corte. Ninguno de los dos cubre que el archivo entero sea
//!   reemplazado por uno más viejo: ver [`DualSlotContainer::recover_latest_valid`].
//! - **Interoperabilidad (`ffi.rs`):** C-ABI con bindings en `bindings/` para C, C# (.NET
//!   P/Invoke), Java y TypeScript/Node. No hay binding de WebAssembly: la ABI es una `cdylib`
//!   nativa y una capa WASM requeriría un adaptador que este repositorio no incluye.
//! - **Protocolo post-cuántico híbrido (`pq`, activado por defecto):** un Double Ratchet
//!   X25519 + ML-KEM-768 autocontenido — identidad y prekeys firmadas, handshake PQXDH, ratchet
//!   con caché de claves saltadas, wire v4 y estado de sesión sellado — especificado en
//!   `docs/PROTOCOL.md`. Se accede sólo por su propia API y por 26 símbolos de la C-ABI, nunca
//!   por un `Mode`. Toda la sesión grabada, ratchet incluido, es exactamente tan fuerte como
//!   ML-KEM: romper X25519 o romper ML-KEM por separado no la abre, y si ML-KEM cae, cae cada
//!   mensaje grabado. Su dependencia `ml-kem` nunca ha sido auditada de forma independiente.

mod error;
pub mod ffi;
mod modes;
mod packet;
mod persistence;
#[cfg(feature = "pq")]
pub mod pq;
mod seed;

pub use crate::error::Error;
pub use crate::modes::chrono::ChronoMeshNode;
pub use crate::modes::envelope::{MAX_SEEN_CAPACITY, SeenPackets, StatelessEnvelope};
pub use crate::modes::ordered::{CryptoNugget, Role};
pub use crate::modes::replay::{MAX_MESSAGES_PER_KEY, ReplayWindowChannel};
pub use crate::modes::{Builder, Mode};
pub use crate::packet::{
    FLAG_AAD_PRESENT, FLAG_INTEGRITY_HASH_BOUND, Packet, V1_HEADER_LEN, V2_HEADER_LEN,
    V3_HEADER_LEN, WIRE_VERSION_V1, WIRE_VERSION_V2, WIRE_VERSION_V3,
};
pub use crate::persistence::{ChronoWalJournal, DualSlotContainer, WalRecoveryReport};
pub use crate::seed::{MasterSeed, TransferToken};
