#![deny(unsafe_code)]

//! # CryptoNugget (v0.5 - Multi-Language FFI & Self-Healing Persistence Edition)
//!
//! Desarrollado por: ENRODMONTPAR (https://github.com/MASTER-RODRI)
//! Licencia: MIT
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
//! - **Interoperabilidad Universal (`ffi.rs`):** C-ABI lista para C# (.NET P/Invoke), C/C++, Java,
//!   TypeScript/Node y WebAssembly.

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
pub use crate::modes::envelope::StatelessEnvelope;
pub use crate::modes::ordered::{CryptoNugget, Role};
pub use crate::modes::replay::ReplayWindowChannel;
pub use crate::modes::{Builder, Mode};
pub use crate::packet::{
    FLAG_AAD_PRESENT, FLAG_INTEGRITY_HASH_BOUND, Packet, V1_HEADER_LEN, V2_HEADER_LEN,
    V3_HEADER_LEN, WIRE_VERSION_V1, WIRE_VERSION_V2, WIRE_VERSION_V3,
};
pub use crate::persistence::{ChronoWalJournal, DualSlotContainer, WalRecoveryReport};
pub use crate::seed::MasterSeed;
