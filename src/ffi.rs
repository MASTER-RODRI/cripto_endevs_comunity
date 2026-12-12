//! Capa de Interoperabilidad Universal C-ABI (`extern "C"`) para C#, C/C++, Java (JNI/JNA/Panama),
//! TypeScript (Node FFI / Deno / Bun / WASM) y Python.
//!
//! Principios de Seguridad DevSecOps en esta frontera FFI:
//! 1. **Prohibición de Unwinding a través de FFI (Mitiga CWE-248):** Toda función `extern "C"` está
//!    envuelta en `std::panic::catch_unwind` para garantizar que ningún pánico interno cruce hacia
//!    el CLR de .NET, la JVM de Java o el runtime de V8.
//! 2. **Cero Asignaciones Cruzadas Peligrosas:** El lenguaje anfitrión (C#, Java, TS, C) provee el
//!    buffer de salida (`out_buf`, `out_cap`) y recibe la longitud exacta escrita en `out_len`.
//!    Así el recolector de basura de C#/Java/TS administra su propia memoria sin fugas de heap entre runtimes.
//! 3. **Limpieza Criptográfica (`Zeroize`):** Al liberar un handle opaco con `cn_mesh_free`, toda la
//!    memoria de claves en Rust se sobrescribe con ceros automáticamente.
//! 4. **Unsafe contract is explicit (task T10, evidence E6):** every entry point below is
//!    `pub unsafe extern "C" fn`, because each one dereferences caller-supplied raw pointers. The
//!    `# Safety` section of each function states that function's real obligations: which pointers
//!    must be non-null, how many bytes must be valid, the length-vs-capacity rule, who owns every
//!    buffer, who frees it, which buffers may alias, what a null out-pointer does, and which
//!    functions mutate the handle (and therefore forbid any concurrent call on it). Marking these
//!    functions `unsafe` changed no exported symbol, parameter, type or return code: the C ABI is
//!    byte-identical to the pre-T10 build (proved by diffing the LLVM-level `define` lines and the
//!    PE export table of `cdylib` before and after).
//!
//! Note on aborting panics: `catch_unwind` covers every `extern "C"` body here, but a panic that
//! crosses the boundary would abort regardless — the wrapper is what keeps a caller-visible error
//! code on the non-aborting paths, not a substitute for the obligations listed per function.

#![allow(unsafe_code)]

use std::panic::catch_unwind;
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::packet::{TAG_LEN, V3_HEADER_LEN};
use crate::{ChronoMeshNode, ChronoWalJournal, DualSlotContainer, Error, MasterSeed, Packet};

/// Overhead of a wire-v3 packet written by [`Packet::to_bytes`]: the fixed 42-byte header plus the
/// 16-byte GCM tag. The packet of a `plaintext_len`-byte payload is exactly
/// `V3_PACKET_OVERHEAD + plaintext_len` bytes long.
const V3_PACKET_OVERHEAD: usize = V3_HEADER_LEN + TAG_LEN;

/// Overhead a WAL frame adds on top of the packet it carries: magic, length, previous hash and
/// frame hash (`persistence.rs`, `ChronoWalJournal::encode_append_frame`).
const WAL_FRAME_OVERHEAD: usize = 4 + 4 + 32 + 32;

/// Handle opaco para `ChronoMeshNode` expuesto a C#, Java, C y TypeScript.
///
/// Owned exclusively by the caller that received it from [`cn_mesh_new`] and reclaimable only
/// through [`cn_mesh_free`]. Callers must treat the value as an opaque pointer: its layout is not
/// part of the ABI and may change without notice.
///
/// # Moverse sí, compartirse no — y eso ahora se hace cumplir
///
/// El contrato de esta ABI distingue cuatro entradas **compartidas** (`cn_mesh_seal_realtime`,
/// `cn_mesh_open_realtime`, `cn_mesh_open_persisted`, `cn_mesh_get_integrity_sha256`) de tres
/// **exclusivas** (`cn_mesh_seal_wal_frame`, `cn_mesh_export_dualslot_state`,
/// `cn_mesh_import_dualslot_state`) y de `cn_mesh_free`. Las compartidas **sí** pueden correr en
/// paralelo sobre un mismo handle; mezclar las dos clases, o liberar con una llamada en vuelo, no.
///
/// Hasta hace poco eso era solo prosa, y mezclarlas era una carrera de datos silenciosa. Hoy
/// [`CnMeshHandle::enter`] lo hace cumplir en runtime con un estado lector-escritor que se adquiere
/// **antes** de que el llamador forme la referencia, y una violación devuelve
/// [`Error::UsoConcurrente`] (`-34`) en vez de corromper memoria.
///
/// Se evaluó y se descartó hacerlo por tipos con un `PhantomData<Cell<()>>` (`Send` pero no `Sync`),
/// no por olvido: los consumidores son C, C#, Java y TypeScript y ninguno ve un tipo de Rust, así
/// que el bound no los alcanzaría — y además `!Sync` habría sido **falso**, porque las cuatro
/// compartidas deben poder correr en paralelo y `Sync` es el modelo correcto del diseño. El
/// marcador rompía además `UnwindSafe`, forzando `AssertUnwindSafe` en todos los `catch_unwind` de
/// este archivo para documentar una garantía que el público objetivo no puede leer.
pub struct CnMeshHandle {
    node: ChronoMeshNode,
    wrap_key: [u8; 32],
    dual_slot: DualSlotContainer,
    wal: ChronoWalJournal,
    /// Estado de acceso en runtime. `0` es libre, `1..=N` son N lectores concurrentes, y
    /// [`WRITER`] es un escritor exclusivo. Ver [`CnMeshHandle::enter`].
    state: AtomicUsize,
}

/// Centinela de escritor exclusivo. Ningún contador de lectores puede llegar acá porque está muy
/// por encima de cualquier número realista de llamadas simultáneas.
const WRITER: usize = usize::MAX;

/// Cómo entra una llamada al handle.
#[derive(Clone, Copy)]
enum Access {
    /// Equivalente a `&CnMeshHandle`. Varias a la vez, por contrato.
    Shared,
    /// Equivalente a `&mut CnMeshHandle`. Una sola, y nunca junto a una compartida.
    Exclusive,
}

/// Guard de liberación automática del acceso adquirido.
struct HandleAccess {
    handle: *mut CnMeshHandle,
    exclusive: bool,
}

impl Drop for HandleAccess {
    fn drop(&mut self) {
        // `self.handle` vino de `enter`, que ya verificó que no es nulo y que el handle sigue vivo
        // mientras este guard exista: liberarlo es del llamador, y el llamador no puede liberar
        // mientras el guard vive sin violar el mismo contrato que este guard existe para atrapar.
        let state = unsafe { &(*self.handle).state };
        if self.exclusive {
            state.store(0, Ordering::Release);
        } else {
            state.fetch_sub(1, Ordering::Release);
        }
    }
}

impl CnMeshHandle {
    /// Adquiere acceso **antes** de que el llamador forme `&`/`&mut` sobre el handle.
    ///
    /// Ese orden es lo que hace que esto prevenga el aliasing en vez de solo detectarlo: el contrato
    /// de este ABI ya distinguía las cuatro entradas compartidas (`cn_mesh_seal_realtime`,
    /// `cn_mesh_open_realtime`, `cn_mesh_open_persisted`, `cn_mesh_get_integrity_sha256`) de las
    /// tres exclusivas (`cn_mesh_seal_wal_frame`, `cn_mesh_export_dualslot_state`,
    /// `cn_mesh_import_dualslot_state`) y de `cn_mesh_free`, pero nada lo hacía cumplir: un
    /// llamador de C que mezclaba las dos clases tenía una carrera de datos, no un error. Ahora
    /// tiene `-34`.
    ///
    /// No hace falta (ni conviene) un `PhantomData<Cell<()>>`: las cuatro compartidas **deben*
    /// poder correr en paralelo, así que `Sync` es el modelo correcto y un `!Sync` habría mentido
    /// sobre el diseño.
    unsafe fn enter(handle: *const CnMeshHandle, access: Access) -> Result<HandleAccess, Error> {
        if handle.is_null() {
            return Err(Error::FfiParametroInvalido);
        }
        // Único cast del archivo: las entradas compartidas reciben `*const` y las exclusivas `*mut`,
        // y este guard solo escribe el `AtomicUsize` de acceso, nunca el handle por él.
        let handle = handle as *mut CnMeshHandle;
        let state = unsafe { &(*handle).state };
        match access {
            Access::Exclusive => {
                state
                    .compare_exchange(0, WRITER, Ordering::AcqRel, Ordering::Acquire)
                    .map_err(|_| Error::UsoConcurrente)?;
                Ok(HandleAccess {
                    handle,
                    exclusive: true,
                })
            }
            Access::Shared => {
                let mut current = state.load(Ordering::Acquire);
                loop {
                    if current == WRITER {
                        return Err(Error::UsoConcurrente);
                    }
                    match state.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            return Ok(HandleAccess {
                                handle,
                                exclusive: false,
                            });
                        }
                        Err(actual) => current = actual,
                    }
                }
            }
        }
    }
}

impl Drop for CnMeshHandle {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.wrap_key.zeroize();
    }
}

/// Builds a slice from a caller-supplied pointer/length pair.
///
/// # Safety
///
/// `ptr` must be null or valid for reads of `len` bytes for the returned lifetime, and the memory
/// must not be mutated for that lifetime. `len == 0` is accepted with a null `ptr`; any other
/// `len` with a null `ptr` is rejected before a slice is formed.
unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::FfiParametroInvalido);
    }
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Copies `src` into the caller's output buffer and reports the length.
///
/// `*out_len` is written with the required length **before** the capacity check, so a caller can
/// learn the required size from a failing call. Nothing is written to `out_buf` unless
/// `out_cap >= src.len()`.
///
/// This must only be used once the caller's state is already committed, or on a path that mutates
/// nothing: it rejects the call after `src` exists. Every entry point that mutates state on the way
/// to `src` calls [`require_output_capacity`] *first*, so its -16 never reaches this function.
///
/// # Safety
///
/// - `out_len` must be non-null, writable for one `usize`, naturally aligned, and must not overlap
///   `out_buf` or any input the caller passed.
/// - When `out_cap >= src.len()`, `out_buf` must be valid for writes of `src.len()` bytes and must
///   not overlap `src` (the copy is `copy_nonoverlapping`).
unsafe fn write_output(
    src: &[u8],
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<i32, Error> {
    if out_len.is_null() {
        return Err(Error::FfiParametroInvalido);
    }
    unsafe {
        *out_len = src.len();
    }
    if out_buf.is_null() || out_cap < src.len() {
        return Err(Error::FfiParametroInvalido);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), out_buf, src.len());
    }
    Ok(src.len() as i32)
}

/// Rejects an output buffer that cannot hold `required` bytes, reporting the required length, and
/// is called **before** the entry point mutates anything.
///
/// This is the whole point of the ordering: `-16` (`FfiParametroInvalido`) then leaves the node,
/// the anti-replay window, the journal chain head and the dual-slot generation exactly as they
/// were, so the caller can size its buffer from `*out_len` and retry the identical call.
///
/// # Safety
///
/// - `out_len` must be null or valid for writes of one naturally aligned `usize` that does not
///   overlap `out_buf` or any input buffer. A null `out_len` is rejected without writing.
/// - When `out_buf` is null or `out_cap < required`, `*out_len` is written and nothing else is
///   touched: `out_buf` may be null in that case (a size probe).
/// - When this returns `Ok`, nothing has been written anywhere. The subsequent [`write_output`]
///   performs the copy under its own, stricter obligations.
unsafe fn require_output_capacity(
    required: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<(), Error> {
    if out_len.is_null() {
        return Err(Error::FfiParametroInvalido);
    }
    if out_buf.is_null() || out_cap < required {
        unsafe {
            *out_len = required;
        }
        return Err(Error::FfiParametroInvalido);
    }
    Ok(())
}

/// Genera una semilla maestra de 32 bytes de alta entropía usando el CSPRNG del sistema operativo.
/// Devuelve `0` en éxito o un código negativo (`Error::to_ffi_code`).
///
/// # Safety
///
/// - `out_seed_32` must point to 32 writable bytes owned by the caller for the whole call. The
///   pointee is `u8`, so there is no alignment requirement beyond 1.
/// - `out_seed_32` must be non-null. A null pointer returns `CN_ERR_FFI_INVALID_PARAM` (-16) and
///   writes nothing — it is the only failure mode of this function.
/// - Exactly 32 bytes are written; there is no length or capacity parameter, so the caller cannot
///   over-run a smaller buffer without already violating the obligation above.
/// - The bytes are not retained by Rust and the buffer is not freed by Rust: it stays
///   caller-owned, in the caller's allocator, and the caller must zeroize it when done. Rust keeps
///   no copy apart from a local array that is dropped before returning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_generate_master_seed(out_seed_32: *mut u8) -> i32 {
    catch_unwind(|| {
        if out_seed_32.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let seed = MasterSeed::generate();
        unsafe {
            std::ptr::copy_nonoverlapping(seed.as_bytes().as_ptr(), out_seed_32, 32);
        }
        0
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Crea una instancia de `CnMeshHandle` (Nodo distribuido + Contenedor Dual-Slot + WAL).
/// Devuelve un puntero opaco no nulo en éxito, o `null` si los parámetros son inválidos.
///
/// # Safety
///
/// - `seed_ptr` must be non-null and valid for reads of `32` bytes; `seed_len` must be exactly
///   `32`. Any other combination returns `null` and allocates nothing.
/// - The 32 seed bytes are checked before use: an all-zero or all-identical seed returns `null`
///   (`SemillaInvalida`, -7) instead of a handle. This function reports failures only as `null`;
///   it has no error-code channel.
/// - `context_ptr` must be valid for reads of `context_len` bytes, and may be null **only** when
///   `context_len == 0`. A null pointer with a non-zero length returns `null`. The context bytes
///   are copied into the node (they are the domain separator of every derived key), so the caller
///   keeps ownership and may free them as soon as the call returns.
/// - `seed_ptr` and `context_ptr` are read-only: they may alias each other, and neither may
///   overlap memory Rust owns (nothing yet — this call creates the only Rust allocation).
/// - The returned handle is owned by the caller. It must be released exactly once with
///   [`cn_mesh_free`], never with `free`/`delete`/`Marshal.FreeHGlobal`, and its interior must
///   never be read or written by the caller.
/// - The handle is not shared: until it is handed to another thread by the caller, this call is
///   the only access to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_new(
    seed_ptr: *const u8,
    seed_len: usize,
    context_ptr: *const u8,
    context_len: usize,
    node_id: u32,
    boot_epoch: u64,
    max_time_drift_ms: u64,
) -> *mut CnMeshHandle {
    catch_unwind(|| unsafe {
        mesh_new_core(
            seed_ptr,
            seed_len,
            context_ptr,
            context_len,
            node_id,
            boot_epoch,
            max_time_drift_ms,
        )
    })
    .unwrap_or(Err(Error::Panico))
    .unwrap_or(std::ptr::null_mut())
}

/// Igual que [`cn_mesh_new`], pero devuelve un **código de error** en lugar de un `NULL` ambiguo.
///
/// [`cn_mesh_new`] colapsa en un solo `NULL` tres causas distintas: puntero nulo o longitud
/// inválida, semilla rechazada, y pánico capturado. Desde que existe [`Error::Panico`] (`-33`), esa
/// es la única entrada donde un integrador todavía no puede distinguir un bug del crate de un error
/// propio. Esta variante es **aditiva**: `cn_mesh_new` se queda como está para no romper la ABI.
///
/// Devuelve `0` en éxito y escribe el handle en `out_handle`; en error devuelve un código negativo
/// y deja `*out_handle` en `NULL`.
///
/// # Safety
/// Las mismas obligaciones que [`cn_mesh_new`], más: `out_handle` debe ser un puntero válido y
/// alineado a un `*mut CnMeshHandle` escribible, o nulo (en cuyo caso devuelve `-16`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_new_ex(
    seed_ptr: *const u8,
    seed_len: usize,
    context_ptr: *const u8,
    context_len: usize,
    node_id: u32,
    boot_epoch: u64,
    max_time_drift_ms: u64,
    out_handle: *mut *mut CnMeshHandle,
) -> i32 {
    catch_unwind(|| {
        if out_handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        unsafe { *out_handle = std::ptr::null_mut() };
        match unsafe {
            mesh_new_core(
                seed_ptr,
                seed_len,
                context_ptr,
                context_len,
                node_id,
                boot_epoch,
                max_time_drift_ms,
            )
        } {
            Ok(handle) => {
                unsafe { *out_handle = handle };
                0
            }
            Err(error) => error.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Núcleo compartido por [`cn_mesh_new`] y [`cn_mesh_new_ex`].
///
/// Se separó para que las dos variantes no puedan divergir en qué construyen, y para que la
/// variante que reporta códigos pueda decir cuál de las tres causas falló.
unsafe fn mesh_new_core(
    seed_ptr: *const u8,
    seed_len: usize,
    context_ptr: *const u8,
    context_len: usize,
    node_id: u32,
    boot_epoch: u64,
    max_time_drift_ms: u64,
) -> Result<*mut CnMeshHandle, Error> {
    if seed_ptr.is_null() || seed_len != 32 {
        return Err(Error::FfiParametroInvalido);
    }
    let seed_slice = unsafe { slice::from_raw_parts(seed_ptr, 32) };
    // El buffer temporal se borra: la copia en pila de la raíz sobrevive al `from_bytes`, que la
    // recibe por valor, y sin esto quedaba en el stack hasta que algo reutilizara ese frame.
    let seed = {
        use zeroize::Zeroize;
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(seed_slice);
        let seed = MasterSeed::from_bytes(seed_arr);
        seed_arr.zeroize();
        seed?
    };
    let context = unsafe { slice_from_raw(context_ptr, context_len) }?;

    let wrap_key = seed.derive_wrap_key(context);
    let node = ChronoMeshNode::new(&seed, context, node_id, boot_epoch, max_time_drift_ms);

    Ok(Box::into_raw(Box::new(CnMeshHandle {
        node,
        wrap_key,
        dual_slot: DualSlotContainer::new(),
        wal: ChronoWalJournal::new(),
        state: AtomicUsize::new(0),
    })))
}

/// Libera de forma segura el handle y limpia todas las claves en memoria (`Zeroize`).
///
/// # Safety
///
/// - `handle` must be either null — a documented no-op — or a pointer returned by
///   [`cn_mesh_new`] that has not been freed yet, with the exact value that call returned (no
///   interior offset, no copy of the pointer value).
/// - This function takes ownership back: it reconstructs the `Box`, drops the node, the dual-slot
///   container, the WAL and zeroizes the wrap key. After it returns, the pointer is dangling;
///   using it again — including freeing it a second time — is undefined behaviour (double free).
/// - No other call on this handle may be in flight, on any thread, when it runs. It needs
///   exclusive ownership, so it conflicts with the shared-access calls
///   ([`cn_mesh_seal_realtime`], [`cn_mesh_open_realtime`], [`cn_mesh_open_persisted`],
///   [`cn_mesh_get_integrity_sha256`]) as well as with the exclusive ones
///   ([`cn_mesh_seal_wal_frame`], [`cn_mesh_export_dualslot_state`],
///   [`cn_mesh_import_dualslot_state`]).
/// - Keys live only in this allocation: the caller must not keep a copy of the pointer as a
///   stand-in for the key material, and no part of the freed memory is returned to the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_free(handle: *mut CnMeshHandle) {
    let _ = catch_unwind(|| {
        if handle.is_null() {
            return;
        }
        // Liberar exige acceso exclusivo: soltar el `Box` mientras otra llamada lo está usando es
        // un use-after-free, no una carrera. Si hay una llamada en vuelo, esta función **no libera**
        // y el handle se fuga a propósito: una fuga es un bug que se nota y se acota, un
        // use-after-free en una librería que maneja claves no se nota y no se acota. El contrato
        // documentado ya prohibía esto; ahora tampoco corrompe memoria.
        if unsafe { CnMeshHandle::enter(handle, Access::Exclusive) }.is_err() {
            return;
        }
        unsafe {
            drop(Box::from_raw(handle));
        }
    });
}

/// Cifra un payload en tiempo real (Wire v3: 42 bytes header + payload + 16 bytes tag).
/// Devuelve la cantidad de bytes escritos (`> 0`) o un código de error negativo.
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`]. This function only takes shared access
///   (`&*handle`), and the node's counters are atomics behind a mutex, so several *shared* calls
///   may run concurrently on one handle — but this function must not run concurrently with
///   [`cn_mesh_seal_wal_frame`], [`cn_mesh_export_dualslot_state`],
///   [`cn_mesh_import_dualslot_state`] (they take `&mut` access) or [`cn_mesh_free`].
/// - `plaintext_ptr` must be valid for reads of `plaintext_len` bytes and `aad_ptr` valid for
///   reads of `aad_len` bytes. Either pointer may be null **only** with length `0`, in which case
///   it is treated as an empty input, not as an error. Both are read-only, so they may overlap
///   each other; neither may overlap an output buffer or the handle.
/// - `out_packet_buf` must be valid for writes of `out_packet_cap` bytes and must not overlap the
///   inputs or the handle. The output size is known in advance: `58 + plaintext_len` bytes
///   (42 header + plaintext + 16 tag), so the caller can always size it correctly.
/// - `out_packet_len` must be non-null, writable for one naturally aligned `usize`, and must not
///   overlap `out_packet_buf`: it is written unconditionally before the capacity check. On a
///   too-small `out_packet_cap` (or a null `out_packet_buf`) it receives the required length and
///   the function returns `CN_ERR_FFI_INVALID_PARAM` (-16) without touching `out_packet_buf`.
/// - That -16 is free: the capacity check runs **before** the packet is sealed, so a probing or
///   under-sized call consumes no transmit sequence and leaves the node unchanged. Size the buffer
///   with `58 + plaintext_len`, or read that same value from `out_packet_len` on the -16 and retry
///   the identical call — both work.
/// - An AAD too long to encode is a different failure: it is still rejected with -14
///   (`AadDemasiadoLargo`) *inside* the seal, after the transmit sequence has been reserved, so
///   that path keeps its previous behaviour and does burn one sequence. It is a caller input
///   error, not a buffer-sizing one, and no capacity check can detect it in advance.
/// - Returns the number of bytes written (`> 0`) or a negative code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_seal_realtime(
    handle: *const CnMeshHandle,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    now_ms: u64,
    out_packet_buf: *mut u8,
    out_packet_cap: usize,
    out_packet_len: *mut usize,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Shared) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &*handle };
        let res = (|| -> Result<i32, Error> {
            let pt = unsafe { slice_from_raw(plaintext_ptr, plaintext_len)? };
            let aad = unsafe { slice_from_raw(aad_ptr, aad_len)? };
            // The exact packet size is a pure function of the plaintext length, so the capacity
            // contract is settled before `seal_realtime` consumes a transmit sequence.
            let required = plaintext_len
                .checked_add(V3_PACKET_OVERHEAD)
                .ok_or(Error::AadDemasiadoLargo)?;
            unsafe {
                require_output_capacity(required, out_packet_buf, out_packet_cap, out_packet_len)?
            };
            let pkt = h.node.seal_realtime(pt, aad, now_ms)?;
            let raw = pkt.to_bytes();
            debug_assert_eq!(raw.len(), required, "the v3 packet overhead moved");
            unsafe { write_output(&raw, out_packet_buf, out_packet_cap, out_packet_len) }
        })();
        match res {
            Ok(written) => written,
            Err(e) => e.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Abre y autentica un paquete en tiempo real verificando TTL temporal y ventana anti-replay.
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`]; shared access only, with the same
///   concurrency rule as [`cn_mesh_seal_realtime`] (no concurrent `&mut`-taking call, no
///   concurrent [`cn_mesh_free`]).
/// - `packet_ptr` must be valid for reads of `packet_len` bytes; null is allowed only with
///   `packet_len == 0`, which then fails as a corrupt packet (-2). `aad_ptr` must be valid for
///   reads of `aad_len` bytes and must carry byte-for-byte the AAD used at seal time, or the
///   authentication fails with -4. Both inputs are read-only and may overlap each other.
/// - `out_plaintext_buf` must be valid for writes of `out_plaintext_cap` bytes, must not overlap
///   either input or the handle, and a null pointer is only acceptable for reading the required
///   size. The plaintext of a packet that passes authentication is exactly `packet_len - 58`
///   bytes. That value is computed and checked **before** the packet is opened, so a too-small
///   buffer returns -16 with the plaintext still unread and the anti-replay window untouched: the
///   same packet, byte for byte, opens successfully on the retry with a buffer of the size the
///   -16 reported. Size it with `packet_len - 58` on the first call if you prefer.
/// - `packet_len < 58` cannot hold a v3 packet (42-byte header plus the 16-byte tag), so it is
///   rejected as corrupt (-2) before any parsing, authentication or capacity check; a shorter
///   buffer does not turn that into a -16.
/// - Both length decisions above are reported **before** any parse, authentication or replay
///   judgement, so on this path -16 is the first answer. A caller that passes an undersized
///   buffer with a packet that is also corrupt (-2), of an unsupported version (-3), tampered (-4)
///   or already seen (-10) now gets -16 plus the required length instead of that specific code;
///   the specific code appears on the retry with a correctly sized buffer, which is why that
///   retry is safe. Precedence, in order: null handle -16, null input pointer -16, `packet_len <
///   58` -2, undersized output buffer -16, then the packet's own verdict.
/// - `out_plaintext_len` must be non-null, writable for one naturally aligned `usize`, and
///   distinct from `out_plaintext_buf`; it is written on the -16 path.
/// - A successful call returns the plaintext length, which is `0` for an empty plaintext: a
///   return value of `0` is success, not failure. Only negative values are errors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_open_realtime(
    handle: *const CnMeshHandle,
    packet_ptr: *const u8,
    packet_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    now_ms: u64,
    out_plaintext_buf: *mut u8,
    out_plaintext_cap: usize,
    out_plaintext_len: *mut usize,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Shared) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &*handle };
        let res = (|| -> Result<i32, Error> {
            let pkt_bytes = unsafe { slice_from_raw(packet_ptr, packet_len)? };
            let aad = unsafe { slice_from_raw(aad_ptr, aad_len)? };
            // A v3 packet of `packet_len` bytes carries exactly `packet_len - 58` bytes of
            // plaintext. Deciding that here — before the packet is opened and before the
            // anti-replay window is committed — is what makes the -16 retryable.
            let required = packet_len
                .checked_sub(V3_PACKET_OVERHEAD)
                .ok_or(Error::PaqueteCorrupto)?;
            unsafe {
                require_output_capacity(
                    required,
                    out_plaintext_buf,
                    out_plaintext_cap,
                    out_plaintext_len,
                )?
            };
            let pkt = Packet::from_bytes(pkt_bytes)?;
            let mut pt = h.node.open_realtime(&pkt, aad, now_ms)?;
            debug_assert_eq!(pt.len(), required, "the v3 packet overhead moved");
            let r = unsafe {
                write_output(&pt, out_plaintext_buf, out_plaintext_cap, out_plaintext_len)
            };
            use zeroize::Zeroize;
            pt.zeroize();
            r
        })();
        match res {
            Ok(written) => written,
            Err(e) => e.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Abre un registro o archivo persistido en el pasado (sin expiración de TTL, ideal tras apagones).
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`]; shared access only, with the same
///   concurrency rule as [`cn_mesh_seal_realtime`]. This path deliberately does **not** reject a
///   packet whose `node_id` equals the node's own, because it exists to re-read the records a
///   restarted node wrote itself; it also does not touch the anti-replay window.
/// - `packet_ptr` must be valid for reads of `packet_len` bytes (null only with length `0`, which
///   fails as a corrupt packet, -2) and `aad_ptr` must be valid for reads of `aad_len` bytes and
///   must reproduce the AAD used when the record was sealed. Both are read-only and may overlap.
/// - `out_plaintext_buf` must be valid for writes of `out_plaintext_cap` bytes and must not
///   overlap the inputs or the handle. A v3 packet of `packet_len` bytes yields exactly
///   `packet_len - 58` plaintext bytes, which is therefore the always-sufficient capacity.
/// - Unlike [`cn_mesh_open_realtime`], an under-sized buffer here is recoverable: this path
///   mutates no node state, so after a -16 (with the required length in `out_plaintext_len`) the
///   same packet may be opened again with a larger buffer and still succeed.
/// - `out_plaintext_len` must be non-null, naturally aligned, writable for one `usize`, and
///   distinct from `out_plaintext_buf`; it is written even when the capacity check fails.
/// - A successful call returns the plaintext length, `0` for an empty plaintext; only negative
///   values are errors. The plaintext buffer is caller-owned and zeroized by Rust after the copy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_open_persisted(
    handle: *const CnMeshHandle,
    packet_ptr: *const u8,
    packet_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_plaintext_buf: *mut u8,
    out_plaintext_cap: usize,
    out_plaintext_len: *mut usize,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Shared) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &*handle };
        let res = (|| -> Result<i32, Error> {
            let pkt_bytes = unsafe { slice_from_raw(packet_ptr, packet_len)? };
            let aad = unsafe { slice_from_raw(aad_ptr, aad_len)? };
            let pkt = Packet::from_bytes(pkt_bytes)?;
            let mut pt = h.node.open_persisted_record(&pkt, aad)?;
            let r = unsafe {
                write_output(&pt, out_plaintext_buf, out_plaintext_cap, out_plaintext_len)
            };
            use zeroize::Zeroize;
            pt.zeroize();
            r
        })();
        match res {
            Ok(written) => written,
            Err(e) => e.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Cifra un registro y lo empaqueta en un Frame WAL encadenado por SHA-256 listo para append en disco.
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`]. This function needs **exclusive**
///   access (`&mut *handle`) because it advances the journal's chain head: no other call of any
///   kind — shared or exclusive — and no [`cn_mesh_free`] may run concurrently on the same handle.
/// - `plaintext_ptr` must be valid for reads of `plaintext_len` bytes and `aad_ptr` valid for
///   reads of `aad_len` bytes; either may be null only with length `0`. Both are read-only and may
///   overlap each other, but not an output buffer or the handle.
/// - `out_frame_buf` must be valid for writes of `out_frame_cap` bytes and must not overlap the
///   inputs or the handle. The frame size is known in advance: `130 + plaintext_len` bytes
///   (72 bytes of framing plus the 58-byte packet overhead plus the plaintext).
/// - `out_frame_len` must be non-null, naturally aligned, writable for one `usize`, and distinct
///   from `out_frame_buf`; it is written before the capacity check, so a too-small buffer (or a
///   null `out_frame_buf`) reports the exact frame size and returns -16.
/// - That -16 is free: the check runs before the record is sealed and before the frame is
///   appended, so neither a transmit sequence nor `head_sha256` moves. The retry with a buffer of
///   the reported size therefore chains against the head the caller actually holds, and every
///   later frame keeps chaining. Size with `130 + plaintext_len` if you prefer to compute it.
/// - Returns the frame length (`> 0`) or a negative code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_seal_wal_frame(
    handle: *mut CnMeshHandle,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    now_ms: u64,
    out_frame_buf: *mut u8,
    out_frame_cap: usize,
    out_frame_len: *mut usize,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Exclusive) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &mut *handle };
        let res = (|| -> Result<i32, Error> {
            let pt = unsafe { slice_from_raw(plaintext_ptr, plaintext_len)? };
            let aad = unsafe { slice_from_raw(aad_ptr, aad_len)? };
            // Both mutations of this call — the sealed sequence and the journal chain head — sit
            // behind this check, so a -16 leaves `head_sha256` byte-identical.
            let required = plaintext_len
                .checked_add(V3_PACKET_OVERHEAD + WAL_FRAME_OVERHEAD)
                .ok_or(Error::AadDemasiadoLargo)?;
            unsafe {
                require_output_capacity(required, out_frame_buf, out_frame_cap, out_frame_len)?
            };
            let pkt = h.node.seal_realtime(pt, aad, now_ms)?;
            let frame = h.wal.encode_append_frame(&pkt)?;
            debug_assert_eq!(frame.len(), required, "the WAL frame overhead moved");
            unsafe { write_output(&frame, out_frame_buf, out_frame_cap, out_frame_len) }
        })();
        match res {
            Ok(written) => written,
            Err(e) => e.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Exporta un snapshot Dual-Slot A/B resistente a apagones con el estado completo del nodo.
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`], accessed **exclusively**
///   (`&mut *handle`): it commits a new generation into the in-memory A/B container, so no other
///   call of any kind and no [`cn_mesh_free`] may run concurrently on it.
/// - `out_state_buf` must be valid for writes of `out_state_cap` bytes and must not overlap the
///   handle. The size is not a function of the arguments — it grows by 36 bytes per peer the node
///   has seen — so a caller that cannot bound it must first call with `out_state_buf = NULL` and
///   `out_state_cap = 0` to read the required length.
/// - `out_state_len` must be non-null, writable for one naturally aligned `usize`, and distinct
///   from `out_state_buf`; it is written before the capacity check and therefore also on the -16
///   return.
/// - The size query is free, and the -16 is retryable: the exact blob size is computed before the
///   commit that assigns the next generation, so a probing or under-sized call leaves both slots
///   and both generation counters untouched. The retry with a buffer of the reported size
///   advances the generation exactly once. Persist every successful export.
/// - Returns the number of bytes written (`> 0`) or a negative code. The blob is caller-owned;
///   Rust frees nothing it wrote, and the caller must seal whatever it persists with its own
///   storage discipline (the blob is already encrypted with the node's wrap key).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_export_dualslot_state(
    handle: *mut CnMeshHandle,
    out_state_buf: *mut u8,
    out_state_cap: usize,
    out_state_len: *mut usize,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Exclusive) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &mut *handle };
        let res = (|| -> Result<i32, Error> {
            let checkpoint = h.node.export_checkpoint(&h.wrap_key)?;
            // `export_checkpoint` observes and mutates nothing, and the length of the blob the
            // commit would produce is a pure function of this payload and the current slots. So
            // the capacity is decided here, and the generation only moves once the caller can
            // actually receive the bytes.
            let required = h.dual_slot.blob_len_after_commit(checkpoint.len())?;
            unsafe {
                require_output_capacity(required, out_state_buf, out_state_cap, out_state_len)?
            };
            h.dual_slot.commit_state(&checkpoint, &h.wrap_key)?;
            let bytes = h.dual_slot.to_bytes()?;
            debug_assert_eq!(bytes.len(), required, "the dual-slot blob framing moved");
            unsafe { write_output(&bytes, out_state_buf, out_state_cap, out_state_len) }
        })();
        match res {
            Ok(written) => written,
            Err(e) => e.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Importa y auto-repara el estado del nodo desde un blob Dual-Slot tras un apagón o reinicio.
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`], accessed **exclusively**
///   (`&mut *handle`): it replaces the node's epoch, transmit sequence, anti-replay windows and
///   integrity hash, and adopts the parsed container. No other call of any kind and no
///   [`cn_mesh_free`] may run concurrently on the same handle.
/// - `state_ptr` must be valid for reads of `state_len` bytes. Null is allowed only with
///   `state_len == 0`, which is then rejected as a corrupt container (-2). The buffer is the
///   complete blob previously produced by [`cn_mesh_export_dualslot_state`], unmodified and not
///   truncated: the container formats are length-checked before any slot is decrypted.
/// - There is no output pointer: the imported state lands inside the handle, and Rust retains no
///   reference to `state_ptr` after the call, so the caller keeps ownership and may free the blob
///   immediately.
/// - On success the node resumes at `max(current_epoch, saved_epoch + 1)` and continues from the
///   saved transmit sequence; on any negative return the node is left as it was (the payload is
///   fully validated before any field is stored, with the single exception of a poisoned internal
///   lock, which can only follow a panic raised by Rust code that already violated its own
///   invariants). Returns `0` on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_import_dualslot_state(
    handle: *mut CnMeshHandle,
    state_ptr: *const u8,
    state_len: usize,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Exclusive) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &mut *handle };
        let res = (|| -> Result<i32, Error> {
            let raw = unsafe { slice_from_raw(state_ptr, state_len)? };
            let container = DualSlotContainer::from_bytes(raw)?;
            let (_gen, checkpoint) = container.recover_latest_valid(&h.wrap_key)?;
            h.node.restore_checkpoint(&checkpoint, &h.wrap_key)?;
            h.dual_slot = container;
            Ok(0)
        })();
        match res {
            Ok(code) => code,
            Err(e) => e.to_ffi_code(),
        }
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// Obtiene el hash SHA-256 de integración actual (32 bytes) para auditoría entre nodos.
///
/// # Safety
///
/// - `handle` must be a live pointer from [`cn_mesh_new`]; shared access only, with the same
///   concurrency rule as [`cn_mesh_seal_realtime`]. A null handle returns -16 without writing
///   anything.
/// - `out_sha256_32` must be non-null and valid for writes of exactly 32 bytes, owned by the
///   caller. The pointee is `u8`, so no alignment beyond 1 is required. There is no capacity
///   parameter: 32 bytes are always written, and a null pointer returns -16 with nothing written.
/// - The output must not overlap the handle (that memory is Rust-owned) or any buffer the caller
///   is reading concurrently. It stays caller-owned; Rust retains no reference to it.
/// - Returns `0` on success. The value is the XOR of a per-packet SHA-256 digest over the packets
///   this node has authenticated: it is **not** a MAC and not a chain, it is order-insensitive and
///   self-cancelling, so it can compare what two nodes saw but cannot prove that nothing was lost.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cn_mesh_get_integrity_sha256(
    handle: *const CnMeshHandle,
    out_sha256_32: *mut u8,
) -> i32 {
    catch_unwind(|| {
        if handle.is_null() || out_sha256_32.is_null() {
            return Error::FfiParametroInvalido.to_ffi_code();
        }
        let _access = match unsafe { CnMeshHandle::enter(handle, Access::Shared) } {
            Ok(access) => access,
            Err(error) => return error.to_ffi_code(),
        };
        let h = unsafe { &*handle };
        let sha = h.node.current_integrity_sha256();
        unsafe {
            std::ptr::copy_nonoverlapping(sha.as_ptr(), out_sha256_32, 32);
        }
        0
    })
    .unwrap_or_else(|_| Error::Panico.to_ffi_code())
}

/// C ABI for the post-quantum Double Ratchet (`src/pq`, `docs/PROTOCOL.md` §3–§7).
///
/// The whole module is gated behind the default-on `pq` cargo feature, so
/// `cargo build --no-default-features` exports none of these symbols and still compiles. The ten
/// mesh symbols declared above are untouched by it: not one of them is redeclared, renamed or
/// wrapped, so this unit adds surface without disturbing what already ships.
///
/// # Operations, never secret getters
///
/// No function here returns `rk`, `cks`, `ckr`, a message key, the skipped-key cache or a
/// ratchet private key (decision E23). A session is an opaque handle, and the only things that
/// leave it are ciphertext, plaintext and the sealed state blob of §7 — which is ciphertext
/// under a wrap key the caller supplies and owns. The single exception is
/// [`pq::cn_pq_identity_seed`], which mirrors `pq::Identity::secret_seed` because an application
/// cannot persist an identity without it; its `# Safety` section states that plainly, and the C
/// header repeats it.
///
/// # Buffer sizing (task T15, no exceptions)
///
/// Every entry point whose output length depends on its arguments computes the exact required
/// length, writes it into `*out_len`, and returns `-16` **before** anything mutates. A seal
/// rejected for size therefore consumes no message number, and an open rejected for size
/// commits no receive plan (`SessionState::receive` derives, `SessionState::commit` applies, and
/// this layer never reaches the second when the buffer is too small). The same order the mesh
/// entry points took after T15.
///
/// Two entry points cannot know their length in advance, and both are observations that mutate
/// nothing: [`pq::cn_pq_session_export_sealed`] grows with the skipped-key cache, and
/// [`pq::cn_pq_session_import_sealed`] is a constructor. Their `-16` is retryable for that reason,
/// exactly as `cn_mesh_open_persisted`'s is.
///
/// # Error codes
///
/// The codes of `src/error.rs` are reused wherever the meaning matches: `-2` for a malformed
/// record, `-3` for an unsupported version, `-4` for a failed authentication, `-6` for an
/// internal impossibility, `-10` for a replay and `-16` for a null pointer or a buffer the
/// caller sized wrong. A `pq` failure with no equivalent gets a new code in the `-17..-30`
/// range, documented on its constant and returned as a name by [`pq::cn_pq_error_name`]. There is
/// no global last-error state.
#[cfg(feature = "pq")]
pub mod pq {
    // The C ABI of the post-quantum Double Ratchet, documented above.

    use std::ffi::{CStr, c_char};
    use std::panic::catch_unwind;

    use zeroize::{Zeroize, Zeroizing};

    use super::{require_output_capacity, slice_from_raw, write_output};
    use crate::Error;
    use crate::pq::{
        ED25519_KEY_BYTES, ED25519_SIGNATURE_BYTES, Error as IdentityError, FINGERPRINT_BYTES,
        HEADER_BYTES as V4_HEADER_BYTES, HandshakeError, IDENTITY_SEED_BYTES,
        INITIAL_MESSAGE_BYTES, INITIAL_MESSAGE_WITH_OPK_BYTES, Identity, IdentitySeed,
        MIN_PACKET_BYTES, ML_KEM_768_ENCAPSULATION_KEY_BYTES, OneTimePreKeyStore,
        PRE_KEY_BUNDLE_BYTES, PRE_KEY_BUNDLE_WITH_OPK_BYTES, PacketError, PreKeyBundle,
        RatchetError, SessionState, SignedPreKey, StateError, TAG_BYTES as V4_TAG_BYTES,
        X25519_KEY_BYTES, X25519SecretKey, accept_initial, initial_message, open as pq_open,
        seal as pq_seal,
    };

    /// Overhead a §4 packet adds to its plaintext: the fixed 42-byte header plus the 16-byte
    /// AES-256-GCM tag. A `plaintext_len`-byte payload produces exactly this much more.
    const V4_PACKET_OVERHEAD: usize = V4_HEADER_BYTES + V4_TAG_BYTES;

    /// Size of the `ik_dh ‖ ik_kem ‖ ik_sig` triple [`cn_pq_identity_public_keys`] writes.
    const IDENTITY_PUBLIC_BYTES: usize =
        X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES + ED25519_KEY_BYTES;

    // ------------------------------------------------------------------ error codes
    //
    // `-1..-16` are the crate's own codes (`src/error.rs`) and are reused, not redefined. The
    // ones below exist because a `pq` failure has no equivalent there; they never collide with
    // the shared range and are returned by name from `cn_pq_error_name`.

    /// `-17`: there is no sending chain yet (§5.3). The responder must receive the initiator's
    /// first message before it can send anything.
    pub const CN_PQ_ERR_NO_SENDING_CHAIN: i32 = -17;
    /// `-18`: there is no receiving chain to advance. Unreachable through this ABI; reported
    /// rather than panicking if the ratchet's invariant is ever broken.
    pub const CN_PQ_ERR_NO_RECEIVING_CHAIN: i32 = -18;
    /// `-19`: one chain step would skip more than `MAX_SKIP` (1000) message keys (§6.3). No
    /// state changes, so the caller may retry or resynchronise.
    pub const CN_PQ_ERR_SKIP_LIMIT_EXCEEDED: i32 = -19;
    /// `-20`: the sending chain holds `u32::MAX` messages and the session cannot continue
    /// (§6.1). Re-establish it with a new handshake; there is deliberately no unilateral step.
    pub const CN_PQ_ERR_CHAIN_EXHAUSTED: i32 = -20;
    /// `-21`: the header carried `n = u32::MAX`, which §4 excludes: no honest sender can emit
    /// that message number.
    pub const CN_PQ_ERR_MESSAGE_NUMBER_OUT_OF_RANGE: i32 = -21;
    /// `-22`: an X25519 key agreement produced the all-zero output, i.e. the peer sent a
    /// low-order point (RFC 7748). No session exists with that peer key.
    pub const CN_PQ_ERR_NON_CONTRIBUTORY_KEY: i32 = -22;
    /// `-23`: a key did not decode: a non-canonical ML-KEM-768 encapsulation key or an invalid
    /// Ed25519 public key (§3.2).
    pub const CN_PQ_ERR_INVALID_KEY: i32 = -23;
    /// `-24`: signature verification failed — `spk_sig` of §3.1, or the handshake transcript
    /// signature of §5.2. The message is not reported further, by design.
    pub const CN_PQ_ERR_INVALID_SIGNATURE: i32 = -24;
    /// `-25`: the message names a signed prekey or one-time prekey id this side cannot serve.
    pub const CN_PQ_ERR_PREKEY_NOT_FOUND: i32 = -25;
    /// `-26`: the one-time prekey was already consumed. Reuse is a protocol violation (§3.2),
    /// not a cache miss.
    pub const CN_PQ_ERR_PREKEY_ALREADY_USED: i32 = -26;
    /// `-27`: that one-time prekey id is already held by the store and cannot be overwritten.
    pub const CN_PQ_ERR_PREKEY_DUPLICATE: i32 = -27;
    /// `-28`: the sealed state is genuine but its `state_epoch` is not strictly greater than the
    /// caller's floor, so it was rejected as a rollback (§7).
    pub const CN_PQ_ERR_STALE_STATE: i32 = -28;
    /// `-29`: the operating-system entropy source failed.
    pub const CN_PQ_ERR_ENTROPY_UNAVAILABLE: i32 = -29;
    /// `-30`: a stored or supplied keypair does not match its public half (§7).
    pub const CN_PQ_ERR_PUBLIC_KEY_MISMATCH: i32 = -30;

    // ------------------------------------------------------------------ handles

    /// Opaque handle to a long-term identity (`docs/PROTOCOL.md` §3).
    ///
    /// Owned by the caller that received it and reclaimable only through
    /// [`cn_pq_identity_free`]. Its layout is not part of the ABI.
    pub struct CnPqIdentity {
        identity: Identity,
    }

    /// Opaque handle to a published prekey bundle (§3.1).
    ///
    /// A bundle can only be obtained from [`cn_pq_prekey_bundle_new`] (which signs) or
    /// [`cn_pq_prekey_bundle_from_bytes`] (which verifies), so an unverified bundle is not
    /// representable across this boundary either.
    pub struct CnPqPreKeyBundle {
        bundle: PreKeyBundle,
    }

    /// Opaque handle to a Double Ratchet session (§6, §7).
    ///
    /// Holds the root key, both chain keys, the local ratchet secret and the skipped-key cache.
    /// None of them is reachable from C: the handle is used only through seal, open and the §7
    /// sealed-state calls.
    pub struct CnPqSession {
        session: SessionState,
    }

    /// Opaque handle to the server-side one-time-prekey store of §3.2.
    pub struct CnPqPreKeyStore {
        store: OneTimePreKeyStore,
    }

    // ------------------------------------------------------------------ helpers

    /// Copies exactly `N` caller-supplied bytes into an array.
    ///
    /// # Safety
    ///
    /// `ptr` must be non-null and valid for reads of `N` bytes for the duration of the call.
    /// The bytes are copied and no reference is retained.
    unsafe fn array_from_raw<const N: usize>(ptr: *const u8) -> Result<[u8; N], i32> {
        let bytes = unsafe { slice_from_raw(ptr, N) }.map_err(|error| error.to_ffi_code())?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Stores a freshly allocated handle in the caller's out-pointer.
    ///
    /// Called only after every fallible step has succeeded, so a negative return never leaves a
    /// half-built handle behind.
    ///
    /// # Safety
    ///
    /// `out` must be non-null, aligned and valid for writes of one `*mut T`, and must not alias
    /// any input of the calling function.
    unsafe fn write_handle<T>(value: T, out: *mut *mut T) {
        unsafe {
            *out = Box::into_raw(Box::new(value));
        }
    }

    /// Maps a §3 identity/prekey failure onto the ABI code space.
    fn identity_error_code(error: IdentityError) -> i32 {
        match error {
            // A caller-supplied buffer of the wrong length is an argument error, not corrupt
            // data: nothing was parsed.
            IdentityError::InvalidLength { .. } => Error::FfiParametroInvalido.to_ffi_code(),
            // A record of the wrong length is corrupt data.
            IdentityError::InvalidBundleLength { .. }
            | IdentityError::InvalidOneTimePreKeyTag(_) => Error::PaqueteCorrupto.to_ffi_code(),
            IdentityError::InvalidEncapsulationKey | IdentityError::InvalidSigningKey => {
                CN_PQ_ERR_INVALID_KEY
            }
            IdentityError::InvalidSignature => CN_PQ_ERR_INVALID_SIGNATURE,
            IdentityError::OneTimePreKeyNotFound(_) => CN_PQ_ERR_PREKEY_NOT_FOUND,
            IdentityError::OneTimePreKeyAlreadyUsed(_) => CN_PQ_ERR_PREKEY_ALREADY_USED,
            IdentityError::DuplicateOneTimePreKeyId(_) => CN_PQ_ERR_PREKEY_DUPLICATE,
            IdentityError::EntropyUnavailable => CN_PQ_ERR_ENTROPY_UNAVAILABLE,
        }
    }

    /// Maps a §5 handshake failure onto the ABI code space.
    fn handshake_error_code(error: HandshakeError) -> i32 {
        match error {
            HandshakeError::InvalidMessageLength { .. }
            | HandshakeError::UnsupportedFlags(_)
            | HandshakeError::InvalidPlaintextLength { .. } => Error::PaqueteCorrupto.to_ffi_code(),
            HandshakeError::UnsupportedVersion(_) => Error::VersionNoSoportada(0).to_ffi_code(),
            HandshakeError::InvalidEncapsulationKey => CN_PQ_ERR_INVALID_KEY,
            HandshakeError::UnknownSignedPreKey { .. }
            | HandshakeError::UnknownOneTimePreKey { .. } => CN_PQ_ERR_PREKEY_NOT_FOUND,
            // Unreachable through this ABI: the store is consulted only when the message names
            // an id, so `accept_initial` is never handed an opk the message does not ask for.
            HandshakeError::UnexpectedOneTimePreKey { .. } => {
                Error::FfiParametroInvalido.to_ffi_code()
            }
            HandshakeError::InvalidConfirmation => Error::Autenticacion.to_ffi_code(),
            HandshakeError::InvalidTranscriptSignature => CN_PQ_ERR_INVALID_SIGNATURE,
            HandshakeError::NonContributoryKeyAgreement => CN_PQ_ERR_NON_CONTRIBUTORY_KEY,
            HandshakeError::EntropyUnavailable => CN_PQ_ERR_ENTROPY_UNAVAILABLE,
            HandshakeError::KeyDerivationFailed => Error::Cifrado.to_ffi_code(),
        }
    }

    /// Maps a §6 ratchet refusal onto the ABI code space.
    fn ratchet_error_code(error: RatchetError) -> i32 {
        match error {
            RatchetError::HeaderTooShort { .. } | RatchetError::UnsupportedFlags(_) => {
                Error::PaqueteCorrupto.to_ffi_code()
            }
            RatchetError::UnsupportedVersion(_) => Error::VersionNoSoportada(0).to_ffi_code(),
            RatchetError::Replay { .. } => Error::Repetido.to_ffi_code(),
            RatchetError::TooManySkippedMessages { .. } => CN_PQ_ERR_SKIP_LIMIT_EXCEEDED,
            RatchetError::NoReceivingChain => CN_PQ_ERR_NO_RECEIVING_CHAIN,
            RatchetError::NoSendingChain => CN_PQ_ERR_NO_SENDING_CHAIN,
            RatchetError::ChainExhausted => CN_PQ_ERR_CHAIN_EXHAUSTED,
            RatchetError::MessageNumberOutOfRange => CN_PQ_ERR_MESSAGE_NUMBER_OUT_OF_RANGE,
            RatchetError::NonContributoryKeyAgreement => CN_PQ_ERR_NON_CONTRIBUTORY_KEY,
            RatchetError::InitialRatchetKeyMismatch => CN_PQ_ERR_PUBLIC_KEY_MISMATCH,
            RatchetError::EntropyUnavailable => CN_PQ_ERR_ENTROPY_UNAVAILABLE,
            // Internal impossibilities: the receive generation is exhausted, a plan went stale
            // inside one call, or HKDF failed. None is a caller error to act on beyond
            // re-establishing the session, and none is reachable from a single entry point here.
            RatchetError::GenerationExhausted
            | RatchetError::StaleReceive
            | RatchetError::KeyDerivationFailed => Error::Cifrado.to_ffi_code(),
        }
    }

    /// Maps a §4 packet failure onto the ABI code space.
    fn packet_error_code(error: PacketError) -> i32 {
        match error {
            PacketError::HeaderTooShort { .. } | PacketError::PacketTooShort { .. } => {
                Error::PaqueteCorrupto.to_ffi_code()
            }
            // The header parser's own verdict, never a second copy of the rule (§4).
            PacketError::UnsupportedVersion(version) => {
                Error::VersionNoSoportada(version).to_ffi_code()
            }
            PacketError::UnsupportedFlags(_) => Error::PaqueteCorrupto.to_ffi_code(),
            PacketError::AuthenticationFailed => Error::Autenticacion.to_ffi_code(),
            PacketError::Replay { .. } => Error::Repetido.to_ffi_code(),
            PacketError::Ratchet(error) => ratchet_error_code(error),
            PacketError::SealingFailed => Error::Cifrado.to_ffi_code(),
        }
    }

    /// Maps a §7 sealed-state failure onto the ABI code space.
    ///
    /// The three classes §7 separates stay separated: a malformed blob is `-2`/`-3`, a failed
    /// authentication is `-4`, and a rejected rollback is [`CN_PQ_ERR_STALE_STATE`] — never
    /// "corrupt", because the blob is genuine and merely older than the caller's floor.
    fn state_error_code(error: StateError) -> i32 {
        match error {
            StateError::Truncated { .. }
            | StateError::TooLong { .. }
            | StateError::BadMagic
            | StateError::UnsupportedFlags(_)
            | StateError::TrailingBytes { .. }
            | StateError::TooManySkippedKeys { .. }
            | StateError::DuplicateSkippedKey { .. } => Error::PaqueteCorrupto.to_ffi_code(),
            StateError::UnsupportedVersion(version) => {
                Error::VersionNoSoportada(version).to_ffi_code()
            }
            StateError::Authentication => Error::Autenticacion.to_ffi_code(),
            StateError::StaleEpoch { .. } => CN_PQ_ERR_STALE_STATE,
            StateError::PublicKeyMismatch => CN_PQ_ERR_PUBLIC_KEY_MISMATCH,
            StateError::SealingFailed => Error::Cifrado.to_ffi_code(),
        }
    }

    // ------------------------------------------------------------------ error names

    /// Names of the ABI codes, indexed by `-code - 1`: `ERROR_NAMES[0]` names `-1` and
    /// `ERROR_NAMES[33]` names `-34`. A table rather than a 34-arm `match`, so the mapping is
    /// data and the only branching is the two range checks in [`cn_pq_error_name`].
    const ERROR_NAMES: [&CStr; 34] = [
        c"CN_ERR_BASE64",
        c"CN_ERR_CORRUPT_PACKET",
        c"CN_ERR_UNSUPPORTED_VERSION",
        c"CN_ERR_AUTH_FAILED",
        c"CN_ERR_UTF8",
        c"CN_ERR_CIPHER_OVERFLOW",
        c"CN_ERR_INVALID_SEED",
        c"CN_ERR_INVALID_LINK",
        c"CN_ERR_INVALID_MODE",
        c"CN_ERR_REPLAY_DETECTED",
        c"CN_ERR_OUT_OF_WINDOW",
        c"CN_ERR_UNRESUMED_STATE",
        c"CN_ERR_TIME_EXPIRED",
        c"CN_ERR_AAD_TOO_LONG",
        c"CN_ERR_INTEGRITY_CORRUPTED",
        c"CN_ERR_FFI_INVALID_PARAM",
        c"CN_ERR_PQ_NO_SENDING_CHAIN",
        c"CN_ERR_PQ_NO_RECEIVING_CHAIN",
        c"CN_ERR_PQ_SKIP_LIMIT_EXCEEDED",
        c"CN_ERR_PQ_CHAIN_EXHAUSTED",
        c"CN_ERR_PQ_MESSAGE_NUMBER_OUT_OF_RANGE",
        c"CN_ERR_PQ_NON_CONTRIBUTORY_KEY",
        c"CN_ERR_PQ_INVALID_KEY",
        c"CN_ERR_PQ_INVALID_SIGNATURE",
        c"CN_ERR_PQ_PREKEY_NOT_FOUND",
        c"CN_ERR_PQ_PREKEY_ALREADY_USED",
        c"CN_ERR_PQ_PREKEY_DUPLICATE",
        c"CN_ERR_PQ_STALE_STATE",
        c"CN_ERR_PQ_ENTROPY_UNAVAILABLE",
        c"CN_ERR_PQ_PUBLIC_KEY_MISMATCH",
        c"CN_ERR_IO",
        c"CN_ERR_MESSAGE_LIMIT",
        c"CN_ERR_PANIC",
        c"CN_ERR_CONCURRENT_USE",
    ];

    /// Returns the symbolic name of a `pq` ABI code as a NUL-terminated static string.
    ///
    /// Every code this surface can return has a name: `0` and any positive value (a byte count)
    /// answer `"CN_OK"`, `-1..-16` answer their `src/error.rs` names, `-17..-30` answer the
    /// `CN_PQ_ERR_*` names declared above, `-31..-34` answer `CN_ERR_IO`, `CN_ERR_MESSAGE_LIMIT`,
    /// `CN_ERR_PANIC` and `CN_ERR_CONCURRENT_USE`, and anything else answers `"CN_ERR_UNKNOWN"`.
    /// The string is static and must not be freed or modified.
    ///
    /// This exists so a caller can log a real name instead of an integer, and so that the
    /// library — not a binding's hand-written table — decides what a code means. There is no
    /// global last-error state to read.
    ///
    /// # Safety
    ///
    /// Nothing is dereferenced and no pointer is retained: the returned pointer refers to a
    /// `'static` string literal that is never freed, so the caller may read it at any time and
    /// need not (and must not) free it.
    #[unsafe(no_mangle)]
    pub extern "C" fn cn_pq_error_name(code: i32) -> *const c_char {
        catch_unwind(|| {
            let name: &'static CStr = if code >= 0 {
                c"CN_OK"
            } else {
                // `unsigned_abs` keeps `i32::MIN` from panicking, and the `get` turns every code
                // outside the table into the documented "unknown" name instead of an index panic.
                match ERROR_NAMES.get(code.unsigned_abs() as usize - 1) {
                    Some(name) => name,
                    None => c"CN_ERR_UNKNOWN",
                }
            };
            name.as_ptr()
        })
        // A range check and a slice index cannot panic, so this arm is unreachable; it returns a
        // static string rather than a null pointer so a caller never has to check for null.
        .unwrap_or_else(|_| c"CN_ERR_UNKNOWN".as_ptr())
    }

    // ------------------------------------------------------------------ identity

    /// Builds an identity from its 128-byte deterministic seed (`docs/PROTOCOL.md` §3.3).
    ///
    /// On success `*out_identity` receives a handle the caller owns and must release exactly
    /// once with [`cn_pq_identity_free`]; it is written only when the call returns `0`.
    ///
    /// # Safety
    ///
    /// - `seed_ptr` must be non-null and valid for reads of `seed_len` bytes. `seed_len` must be
    ///   exactly `128` (`ik_dh_sk(32) ‖ ik_kem_seed(64) ‖ ik_sig_sk(32)`); any other length is
    ///   rejected with `-16` and nothing is allocated. The bytes are copied and zeroized here,
    ///   so the caller keeps ownership and should zeroize its own copy.
    /// - The seed is used **verbatim and unvalidated**, exactly as `Identity::from_seed` uses it:
    ///   this function does not reject a low-entropy seed. §3.3 states what that costs — an
    ///   identity made from a human secret is only as strong as that secret.
    /// - `out_identity` must be non-null, aligned and valid for writes of one `*mut
    ///   CnPqIdentity`, distinct from `seed_ptr`. A null pointer returns `-16` and nothing is
    ///   written. On any negative return the pointee is **untouched**: read it only after `0`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_from_seed(
        seed_ptr: *const u8,
        seed_len: usize,
        out_identity: *mut *mut CnPqIdentity,
    ) -> i32 {
        catch_unwind(|| {
            if out_identity.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let result = (|| -> Result<i32, i32> {
                let seed_bytes = unsafe { slice_from_raw(seed_ptr, seed_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let seed = IdentitySeed::from_bytes(seed_bytes).map_err(identity_error_code)?;
                let identity = Identity::from_seed(seed.as_bytes());
                // `seed` is `ZeroizeOnDrop`; the handle now owns the derived key material.
                unsafe { write_handle(CnPqIdentity { identity }, out_identity) };
                Ok(0)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Generates a fresh identity from the operating-system entropy source.
    ///
    /// # Safety
    ///
    /// `out_identity` must be non-null, aligned and valid for writes of one `*mut CnPqIdentity`.
    /// A null pointer returns `-16` with nothing written, and on any negative return the
    /// pointee is untouched. The returned handle is owned by the caller and released exactly
    /// once with [`cn_pq_identity_free`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_generate(out_identity: *mut *mut CnPqIdentity) -> i32 {
        catch_unwind(|| {
            if out_identity.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            match Identity::generate() {
                Ok(identity) => {
                    unsafe { write_handle(CnPqIdentity { identity }, out_identity) };
                    0
                }
                Err(error) => identity_error_code(error),
            }
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Releases an identity handle and zeroizes its key material.
    ///
    /// # Safety
    ///
    /// `identity` must be either null — a documented no-op — or a pointer returned by
    /// [`cn_pq_identity_from_seed`] or [`cn_pq_identity_generate`] that has not been freed yet,
    /// with the exact value that call returned. After it returns the pointer is dangling and any
    /// further use, including a second free, is undefined behaviour. No other call on this
    /// handle may be in flight on any thread.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_free(identity: *mut CnPqIdentity) {
        let _ = catch_unwind(|| {
            if !identity.is_null() {
                unsafe {
                    drop(Box::from_raw(identity));
                }
            }
        });
    }

    /// Writes the three public keys of an identity: `ik_dh(32) ‖ ik_kem(1184) ‖ ik_sig(32)`.
    ///
    /// The total is always 1248 bytes, written into `*out_len` before the capacity check, so a
    /// probe with `out_buf = NULL, out_cap = 0` reports the size and a correctly sized retry
    /// succeeds. Nothing is secret here: these are the bytes a peer needs to reach the identity.
    ///
    /// # Safety
    ///
    /// - `identity` must be a live handle from [`cn_pq_identity_from_seed`] or
    ///   [`cn_pq_identity_generate`], accessed shared, with no concurrent free.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, and distinct from
    ///   `out_buf`; it is written on the `-16` path too.
    /// - When `out_cap >= 1248`, `out_buf` must be valid for writes of 1248 bytes and must not
    ///   overlap the handle. When it is null or smaller, nothing is written and the call returns
    ///   `-16` — the state is an observation, so the retry is identical.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_public_keys(
        identity: *const CnPqIdentity,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if identity.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*identity };
            let public = handle.identity.public_keys();

            let mut bytes = [0u8; IDENTITY_PUBLIC_BYTES];
            bytes[..X25519_KEY_BYTES].copy_from_slice(&public.dh);
            bytes[X25519_KEY_BYTES..X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES]
                .copy_from_slice(&public.kem);
            bytes[X25519_KEY_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES..]
                .copy_from_slice(&public.sig);

            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(bytes.len(), out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                unsafe { write_output(&bytes, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Writes the §3 fingerprint of an identity, the value a human compares out of band.
    ///
    /// Always 32 bytes; see [`cn_pq_identity_public_keys`] for the buffer contract.
    ///
    /// # Safety
    ///
    /// - `identity` must be a live identity handle, shared, with no concurrent free.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, distinct from `out_buf`,
    ///   and is written on the `-16` path too.
    /// - When `out_cap >= 32`, `out_buf` must be valid for writes of 32 bytes and must not
    ///   overlap the handle; otherwise `-16` is returned and nothing is written.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_fingerprint(
        identity: *const CnPqIdentity,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if identity.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*identity };
            let fingerprint: [u8; FINGERPRINT_BYTES] = handle.identity.fingerprint();
            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(fingerprint.len(), out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                unsafe { write_output(&fingerprint, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Exports the identity's 128-byte secret seed (`docs/PROTOCOL.md` §3.3).
    ///
    /// **This is the one secret this ABI hands out.** It exists because an application cannot
    /// persist or migrate its identity without it, and it mirrors `Identity::secret_seed` byte
    /// for byte. Everything else in the `pq` surface operates on the identity and returns only
    /// public data or ciphertext: there is no getter for `rk`, `cks`, `ckr`, a message key, the
    /// skipped-key cache or any ratchet private key (decision E23).
    ///
    /// Treat the 128 bytes exactly as the private key file they are: anyone holding them **is**
    /// this identity for every purpose the protocol has, including decrypting future sessions
    /// established against it. [`cn_pq_identity_from_seed`] is the inverse.
    ///
    /// # Safety
    ///
    /// - `identity` must be a live identity handle, shared, with no concurrent free.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, distinct from `out_buf`,
    ///   and is written on the `-16` path too.
    /// - When `out_cap >= 128`, `out_buf` must be valid for writes of 128 bytes and must not
    ///   overlap the handle. **The 128 bytes written are the identity's private key material**:
    ///   the caller becomes responsible for them, must persist them only under its own storage
    ///   protection, and must zeroize the buffer when done. Rust keeps no copy — the internal
    ///   `IdentitySeed` is `ZeroizeOnDrop` and the staging buffer is wiped before returning.
    /// - On `-16` nothing is written, including nothing secret.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_seed(
        identity: *const CnPqIdentity,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if identity.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*identity };
            let seed = handle.identity.secret_seed();
            // The staging copy is wiped on every path, including the `-16` one.
            let mut bytes = Zeroizing::new([0u8; IDENTITY_SEED_BYTES]);
            bytes.copy_from_slice(seed.as_bytes());
            drop(seed);

            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(bytes.len(), out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                unsafe { write_output(&bytes[..], out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            let code = result.unwrap_or_else(|code| code);
            bytes.zeroize();
            code
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Signs a message with the identity's Ed25519 key, producing 64 bytes (RFC 8032).
    ///
    /// # Safety
    ///
    /// - `identity` must be a live identity handle, shared, with no concurrent free.
    /// - `message_ptr` must be valid for reads of `message_len` bytes and may be null only with
    ///   `message_len == 0`; it is read-only and must not overlap an output buffer.
    /// - `out_sig_len` must be non-null, aligned, writable for one `usize` and distinct from
    ///   `out_sig_buf`; it is written on the `-16` path too.
    /// - When `out_sig_cap >= 64`, `out_sig_buf` must be valid for writes of 64 bytes and must
    ///   not overlap the handle or the message; otherwise `-16` is returned, nothing is written
    ///   and no signature is made (signing is stateless, so the retry is identical).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_identity_sign(
        identity: *const CnPqIdentity,
        message_ptr: *const u8,
        message_len: usize,
        out_sig_buf: *mut u8,
        out_sig_cap: usize,
        out_sig_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if identity.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*identity };
            let result = (|| -> Result<i32, i32> {
                let message = unsafe { slice_from_raw(message_ptr, message_len) }
                    .map_err(|error| error.to_ffi_code())?;
                // A fixed 64-byte output, decided before the (stateless) signature is made so an
                // under-sized buffer never produces bytes the caller cannot receive.
                unsafe {
                    require_output_capacity(
                        ED25519_SIGNATURE_BYTES,
                        out_sig_buf,
                        out_sig_cap,
                        out_sig_len,
                    )
                }
                .map_err(|error| error.to_ffi_code())?;
                let signature = handle.identity.sign(message);
                unsafe { write_output(&signature, out_sig_buf, out_sig_cap, out_sig_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    // ------------------------------------------------------------------ prekey bundle

    /// Builds and signs a prekey bundle from an identity and a signed-prekey secret
    /// (`docs/PROTOCOL.md` §3, §3.1).
    ///
    /// The signed prekey is generated from `spk_secret` exactly as `SignedPreKey::sign` does:
    /// this function derives its public half, signs `spk_id ‖ spk_dh` with the identity's
    /// Ed25519 key and places all of it in the bundle. The caller supplies the secret because a
    /// C application has no other way to obtain the matching public key from this crate; keep
    /// the same bytes, because [`cn_pq_accept_initial`] needs them to accept a handshake
    /// addressed to this prekey.
    ///
    /// # Safety
    ///
    /// - `identity` must be a live identity handle, shared, with no concurrent free.
    /// - `spk_secret_ptr` must be non-null and valid for reads of 32 bytes. The bytes are copied
    ///   into a `StaticSecret` that zeroizes itself; the caller's buffer is untouched.
    /// - `opk_public_ptr` must be either null — no one-time prekey, and `opk_id` is then ignored
    ///   — or valid for reads of 32 bytes holding the public half of a key whose secret the
    ///   responder can supply to [`cn_pq_accept_initial`] (usually
    ///   [`cn_pq_prekey_store_generate`]).
    /// - `out_bundle` must be non-null, aligned and valid for writes of one
    ///   `*mut CnPqPreKeyBundle`, and on any negative return its pointee is untouched. The
    ///   returned handle is owned by the caller and released exactly once with
    ///   [`cn_pq_prekey_bundle_free`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_bundle_new(
        identity: *const CnPqIdentity,
        spk_id: u32,
        spk_secret_ptr: *const u8,
        opk_public_ptr: *const u8,
        opk_id: u32,
        out_bundle: *mut *mut CnPqPreKeyBundle,
    ) -> i32 {
        catch_unwind(|| {
            if identity.is_null() || out_bundle.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*identity };
            let result = (|| -> Result<i32, i32> {
                // `Zeroizing` so the raw copy of the caller's prekey material is wiped even if a
                // later step returns early.
                let spk_bytes =
                    Zeroizing::new(unsafe { array_from_raw::<X25519_KEY_BYTES>(spk_secret_ptr) }?);
                let spk_secret =
                    X25519SecretKey::from_bytes(&spk_bytes[..]).map_err(identity_error_code)?;

                let opk = if opk_public_ptr.is_null() {
                    None
                } else {
                    let key = unsafe { array_from_raw::<X25519_KEY_BYTES>(opk_public_ptr) }?;
                    Some((key, opk_id))
                };
                let signed =
                    SignedPreKey::sign(&handle.identity, spk_id, spk_secret.public_bytes());
                let bundle = PreKeyBundle::new(&handle.identity, &signed, opk)
                    .map_err(identity_error_code)?;
                unsafe { write_handle(CnPqPreKeyBundle { bundle }, out_bundle) };
                Ok(0)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Parses a bundle from the wire, verifying `spk_sig` before it is usable (§3.1, §3.4).
    ///
    /// Rejects with `-2` a total length other than 1349 or 1385 bytes, a tag byte other than
    /// `0x00`/`0x01` and trailing bytes; with `-23` a non-canonical `ik_kem` or an invalid
    /// signing key; with `-24` a signature that does not verify. A successful parse is **not**
    /// an authentication of the identity — §3.4 says why, and only the fingerprint compared out
    /// of band answers who the publisher is.
    ///
    /// # Safety
    ///
    /// - `bytes_ptr` must be valid for reads of `bytes_len` bytes (null only with
    ///   `bytes_len == 0`, which is rejected as a corrupt bundle, `-2`).
    /// - `out_bundle` must be non-null, aligned and valid for writes of one
    ///   `*mut CnPqPreKeyBundle`; on any negative return its pointee is untouched. The handle is
    ///   owned by the caller and released exactly once with [`cn_pq_prekey_bundle_free`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_bundle_from_bytes(
        bytes_ptr: *const u8,
        bytes_len: usize,
        out_bundle: *mut *mut CnPqPreKeyBundle,
    ) -> i32 {
        catch_unwind(|| {
            if out_bundle.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let result = (|| -> Result<i32, i32> {
                let bytes = unsafe { slice_from_raw(bytes_ptr, bytes_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let bundle = PreKeyBundle::from_bytes(bytes).map_err(identity_error_code)?;
                unsafe { write_handle(CnPqPreKeyBundle { bundle }, out_bundle) };
                Ok(0)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Serializes a bundle: 1349 bytes without a one-time prekey, 1385 with one (§3.1).
    ///
    /// The size is a pure function of the bundle, so it is reported in `*out_len` before the
    /// capacity check and the `-16` retry is identical.
    ///
    /// # Safety
    ///
    /// - `bundle` must be a live bundle handle, shared, with no concurrent free.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, distinct from `out_buf`,
    ///   and is written on the `-16` path too.
    /// - When `out_cap >= required`, `out_buf` must be valid for writes of that many bytes and
    ///   must not overlap the handle; otherwise `-16` is returned and nothing is written.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_bundle_to_bytes(
        bundle: *const CnPqPreKeyBundle,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if bundle.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*bundle };
            let required = if handle.bundle.opk().is_some() {
                PRE_KEY_BUNDLE_WITH_OPK_BYTES
            } else {
                PRE_KEY_BUNDLE_BYTES
            };
            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(required, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let bytes = handle.bundle.to_bytes();
                debug_assert_eq!(bytes.len(), required, "the bundle framing moved");
                unsafe { write_output(&bytes, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Re-verifies `spk_sig` against the bundle's own `ik_sig` (§3.1).
    ///
    /// Every bundle that exists has already passed this check — [`cn_pq_prekey_bundle_new`]
    /// signs and [`cn_pq_prekey_bundle_from_bytes`] verifies — so this returns `0` for any
    /// handle this ABI produced. It is exposed so an application can assert the invariant after
    /// moving a bundle between its own components, and so a wrapper that stores bundles can
    /// re-check one it loaded itself.
    ///
    /// # Safety
    ///
    /// `bundle` must be a live bundle handle, shared, with no concurrent free.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_bundle_verify(bundle: *const CnPqPreKeyBundle) -> i32 {
        catch_unwind(|| {
            if bundle.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*bundle };
            match handle.bundle.verify() {
                Ok(()) => 0,
                Err(error) => identity_error_code(error),
            }
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Writes the §3 fingerprint of the bundle's identity components (32 bytes).
    ///
    /// This is the value a human compares out of band. A bundle that parses proves nothing
    /// about who published it (§3.4); this value, compared against a known one, does.
    ///
    /// # Safety
    ///
    /// - `bundle` must be a live bundle handle, shared, with no concurrent free.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, distinct from `out_buf`,
    ///   and is written on the `-16` path too.
    /// - When `out_cap >= 32`, `out_buf` must be valid for writes of 32 bytes and must not
    ///   overlap the handle; otherwise `-16` is returned and nothing is written.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_bundle_fingerprint(
        bundle: *const CnPqPreKeyBundle,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if bundle.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*bundle };
            let fingerprint: [u8; FINGERPRINT_BYTES] = handle.bundle.fingerprint();
            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(fingerprint.len(), out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                unsafe { write_output(&fingerprint, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Releases a bundle handle.
    ///
    /// # Safety
    ///
    /// `bundle` must be either null — a no-op — or a pointer returned by
    /// [`cn_pq_prekey_bundle_new`] or [`cn_pq_prekey_bundle_from_bytes`] that has not been
    /// freed yet, with the exact value that call returned. Afterwards the pointer is dangling;
    /// a second free is undefined behaviour, and no other call on it may be in flight.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_bundle_free(bundle: *mut CnPqPreKeyBundle) {
        let _ = catch_unwind(|| {
            if !bundle.is_null() {
                unsafe {
                    drop(Box::from_raw(bundle));
                }
            }
        });
    }

    // ------------------------------------------------------------------ one-time prekeys

    /// Creates an empty one-time-prekey store (§3.2).
    ///
    /// The store is where unpublished one-time prekeys wait to be served in a bundle and
    /// consumed by the first handshake that names them. Consuming is not reversible: `-26` means
    /// the id was already spent, and the key is gone for good.
    ///
    /// # Safety
    ///
    /// `out_store` must be non-null, aligned and valid for writes of one
    /// `*mut CnPqPreKeyStore`; on any negative return its pointee is untouched. The handle is
    /// owned by the caller and released exactly once with [`cn_pq_prekey_store_free`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_store_new(out_store: *mut *mut CnPqPreKeyStore) -> i32 {
        catch_unwind(|| {
            if out_store.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            unsafe {
                write_handle(
                    CnPqPreKeyStore {
                        store: OneTimePreKeyStore::new(),
                    },
                    out_store,
                )
            };
            0
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Releases a one-time-prekey store and zeroizes every key it still holds.
    ///
    /// # Safety
    ///
    /// `store` must be either null — a no-op — or a pointer returned by
    /// [`cn_pq_prekey_store_new`] that has not been freed yet, with the exact value that call
    /// returned. Afterwards the pointer is dangling, a second free is undefined behaviour, and
    /// no other call on it — including a concurrent [`cn_pq_accept_initial`] — may be in flight.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_store_free(store: *mut CnPqPreKeyStore) {
        let _ = catch_unwind(|| {
            if !store.is_null() {
                unsafe {
                    drop(Box::from_raw(store));
                }
            }
        });
    }

    /// Generates a one-time prekey under `id` and writes its 32-byte public half.
    ///
    /// The secret stays inside the store and never crosses the boundary; the public key is what
    /// goes into a bundle via [`cn_pq_prekey_bundle_new`]. Sizing is decided first, because
    /// generating mutates the store: a `-16` therefore leaves the store exactly as it was, with
    /// no key created under `id`, and the retry is identical.
    ///
    /// # Safety
    ///
    /// - `store` must be a live store handle accessed **exclusively**: no other call on it, and
    ///   no free, may run concurrently.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, distinct from `out_buf`,
    ///   and is written on the `-16` path too.
    /// - When `out_cap >= 32`, `out_buf` must be valid for writes of 32 bytes and must not
    ///   overlap the handle; otherwise `-16` is returned, nothing is written and no key is
    ///   generated.
    /// - Returns `-29` if the entropy source fails, `-27` if `id` is already held, and `-26` if
    ///   `id` was already consumed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_store_generate(
        store: *mut CnPqPreKeyStore,
        id: u32,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if store.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &mut *store };
            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(X25519_KEY_BYTES, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let public = handle.store.generate(id).map_err(identity_error_code)?;
                unsafe { write_output(&public, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Stores a caller-supplied one-time-prekey secret under `id`.
    ///
    /// This is the import path for prekeys an application generated or persisted itself; the
    /// public half is derivable by the caller and is what
    /// [`cn_pq_prekey_store_public_key`] returns. Nothing is exported: the secret goes in and
    /// stays in, and only [`cn_pq_accept_initial`] can spend it.
    ///
    /// # Safety
    ///
    /// - `store` must be a live store handle accessed **exclusively**: no other call and no free
    ///   may run concurrently.
    /// - `secret_ptr` must be non-null and valid for reads of 32 bytes. The bytes are copied
    ///   into a secret that zeroizes itself; the caller's buffer is untouched.
    /// - Returns `0` on success, `-16` for a null pointer, `-27` if `id` is already held and
    ///   `-26` if it was already consumed — an id is never re-armed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_store_insert(
        store: *mut CnPqPreKeyStore,
        id: u32,
        secret_ptr: *const u8,
    ) -> i32 {
        catch_unwind(|| {
            if store.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &mut *store };
            let result = (|| -> Result<i32, i32> {
                let secret = unsafe { array_from_raw::<X25519_KEY_BYTES>(secret_ptr) }?;
                handle
                    .store
                    .insert(id, &secret)
                    .map_err(identity_error_code)?;
                Ok(0)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Writes the 32-byte public half of an unpublished one-time prekey.
    ///
    /// # Safety
    ///
    /// - `store` must be a live store handle, shared, with no concurrent free or `&mut` call.
    /// - `out_len` must be non-null, aligned, writable for one `usize`, distinct from `out_buf`,
    ///   and is written on the `-16` path too.
    /// - When `out_cap >= 32`, `out_buf` must be valid for writes of 32 bytes and must not
    ///   overlap the handle; otherwise `-16` is returned and nothing is written.
    /// - Returns `-25` when `id` is not an unpublished key of this store (never inserted, or
    ///   already consumed — a spent id has no public half left to serve).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_prekey_store_public_key(
        store: *const CnPqPreKeyStore,
        id: u32,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if store.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*store };
            let result = (|| -> Result<i32, i32> {
                unsafe { require_output_capacity(X25519_KEY_BYTES, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let public = handle
                    .store
                    .public_key(id)
                    .ok_or(CN_PQ_ERR_PREKEY_NOT_FOUND)?;
                unsafe { write_output(&public, out_buf, out_cap, out_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    // ------------------------------------------------------------------ handshake

    /// Runs the §5 handshake as the initiator: writes the initial message and returns a session.
    ///
    /// Both outputs come from one `initial_message` call, so the message the peer receives and
    /// the session this side keeps are the same handshake by construction. The ephemeral X25519
    /// key and the first ratchet keypair are generated here, from the operating-system entropy
    /// source; neither is exposed.
    ///
    /// The message is 2454 bytes without a one-time prekey and 2458 with one, which is a pure
    /// function of the bundle, so the capacity is settled **before** the handshake runs: a `-16`
    /// draws no entropy, allocates no session and leaves nothing behind.
    ///
    /// # Safety
    ///
    /// - `initiator` and `bundle` must be live handles, shared, with no concurrent free. The
    ///   bundle may be one this application published or one parsed from a peer; §3.4 applies in
    ///   both cases — a parsed bundle is not an authenticated one, and only the fingerprint
    ///   compared out of band says whose identity it carries.
    /// - `out_message_len` must be non-null, aligned, writable for one `usize`, distinct from
    ///   `out_message_buf`, and is written on the `-16` path too.
    /// - When `out_message_cap >= required`, `out_message_buf` must be valid for writes of that
    ///   many bytes and must not overlap either handle; otherwise `-16` is returned and nothing
    ///   is written.
    /// - `out_session` must be non-null, aligned and valid for writes of one
    ///   `*mut CnPqSession`, distinct from the other out-pointers. It is written only on `0`.
    /// - The session is owned by the caller and released exactly once with
    ///   [`cn_pq_session_free`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_initial_message(
        initiator: *const CnPqIdentity,
        bundle: *const CnPqPreKeyBundle,
        out_message_buf: *mut u8,
        out_message_cap: usize,
        out_message_len: *mut usize,
        out_session: *mut *mut CnPqSession,
    ) -> i32 {
        catch_unwind(|| {
            if initiator.is_null() || bundle.is_null() || out_session.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let initiator = unsafe { &*initiator };
            let bundle = unsafe { &*bundle };
            let required = if bundle.bundle.opk().is_some() {
                INITIAL_MESSAGE_WITH_OPK_BYTES
            } else {
                INITIAL_MESSAGE_BYTES
            };
            let result = (|| -> Result<i32, i32> {
                unsafe {
                    require_output_capacity(
                        required,
                        out_message_buf,
                        out_message_cap,
                        out_message_len,
                    )
                }
                .map_err(|error| error.to_ffi_code())?;

                let ephemeral = X25519SecretKey::generate().map_err(identity_error_code)?;
                let (message, session_material) =
                    initial_message(&initiator.identity, &bundle.bundle, &ephemeral)
                        .map_err(handshake_error_code)?;
                let session =
                    SessionState::for_initiator(&session_material).map_err(ratchet_error_code)?;
                let bytes = message.to_bytes();
                debug_assert_eq!(bytes.len(), required, "the initial message framing moved");
                let written = unsafe {
                    write_output(&bytes, out_message_buf, out_message_cap, out_message_len)
                }
                .map_err(|error| error.to_ffi_code())?;
                unsafe { write_handle(CnPqSession { session }, out_session) };
                Ok(written)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Runs the §5 handshake as the responder: verifies an initial message and returns a session.
    ///
    /// The signed-prekey material is the private half of the prekey this side published in the
    /// bundle the message is addressed to; the one-time prekey, when the message names one, is
    /// taken from `one_time_prekeys` and **consumed**, so the same id can never serve a second
    /// handshake (§3.2).
    ///
    /// Consumption happens before the confirmation is verified, because the store's only
    /// accessor that yields key material is `take` and that value is needed to run the
    /// handshake. The consequence, stated rather than hidden: a well-framed message that names an
    /// unconsumed one-time-prekey id spends it even if the confirmation or transcript signature
    /// later fails. A caller that cannot accept this must not attach a store, and then a message
    /// naming a one-time prekey is rejected with `-25` instead.
    ///
    /// # Safety
    ///
    /// - `responder` must be a live identity handle, shared, with no concurrent free.
    /// - `signed_prekey_secret_ptr` must be non-null and valid for reads of 32 bytes: the private
    ///   half of the `spk_dh` in the published bundle.
    /// - `one_time_prekeys` must be either null — no store, in which case a message naming a
    ///   one-time prekey is rejected with `-25` — or a live store handle accessed
    ///   **exclusively**: no other call on it, and no free, may run concurrently.
    /// - `message_ptr` must be valid for reads of `message_len` bytes (null only with
    ///   `message_len == 0`, which is rejected as corrupt, `-2`).
    /// - `out_session` must be non-null, aligned and valid for writes of one
    ///   `*mut CnPqSession`; it is written only on `0` and is untouched on every negative
    ///   return. The session is owned by the caller and released exactly once with
    ///   [`cn_pq_session_free`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_accept_initial(
        responder: *const CnPqIdentity,
        signed_prekey_id: u32,
        signed_prekey_secret_ptr: *const u8,
        one_time_prekeys: *mut CnPqPreKeyStore,
        message_ptr: *const u8,
        message_len: usize,
        out_session: *mut *mut CnPqSession,
    ) -> i32 {
        catch_unwind(|| {
            if responder.is_null() || out_session.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let responder = unsafe { &*responder };
            let result = (|| -> Result<i32, i32> {
                // `Zeroizing` so the raw copy of the caller's prekey material is wiped on every
                // path, including the early returns below.
                let spk_bytes = Zeroizing::new(unsafe {
                    array_from_raw::<X25519_KEY_BYTES>(signed_prekey_secret_ptr)
                }?);
                let signed_prekey =
                    X25519SecretKey::from_bytes(&spk_bytes[..]).map_err(identity_error_code)?;
                let message = unsafe { slice_from_raw(message_ptr, message_len) }
                    .map_err(|error| error.to_ffi_code())?;

                // Framing first, so a message that is not even an initial message spends no
                // one-time prekey. `accept_initial` parses the same bytes again; that second
                // parse is the one that decides, and this one only says whether a store is
                // needed at all.
                let parsed =
                    crate::pq::InitialMessage::from_bytes(message).map_err(handshake_error_code)?;
                // Verificar **antes** de gastar el prekey. El `take` corría primero, así que un
                // mensaje inicial forjado quemaba un prekey real por intento y el mensaje legítimo
                // siguiente fallaba con `-26`: el agotamiento de OPKs que `docs/PROTOCOL.md` §9
                // advierte, alcanzable por cualquiera que pueda enviar bytes, con `-4` como único
                // costo para el atacante. `peek` presta el secreto sin consumirlo y reporta los
                // mismos errores que `take`.
                let accepted = match parsed.opk_id() {
                    None => accept_initial(
                        &responder.identity,
                        signed_prekey_id,
                        &signed_prekey,
                        None,
                        message,
                    ),
                    Some(id) => {
                        if one_time_prekeys.is_null() {
                            return Err(CN_PQ_ERR_PREKEY_NOT_FOUND);
                        }
                        let store = unsafe { &mut *one_time_prekeys };
                        let key = store.store.peek(id).map_err(identity_error_code)?;
                        accept_initial(
                            &responder.identity,
                            signed_prekey_id,
                            &signed_prekey,
                            Some((id, key)),
                            message,
                        )
                    }
                }
                .map_err(handshake_error_code)?;

                // Aceptado: ahora sí el prekey está gastado, y solo este.
                if let Some(id) = parsed.opk_id() {
                    let store = unsafe { &mut *one_time_prekeys };
                    store.store.take(id).map_err(identity_error_code)?;
                }
                let session = SessionState::for_responder(accepted.session(), &signed_prekey)
                    .map_err(ratchet_error_code)?;
                unsafe { write_handle(CnPqSession { session }, out_session) };
                Ok(0)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    // ------------------------------------------------------------------ session

    /// Seals one message into a §4 packet under the session's next message key.
    ///
    /// The packet is `header(42) ‖ ciphertext ‖ tag(16)`, so a `plaintext_len`-byte payload
    /// yields exactly `58 + plaintext_len` bytes. That size is a pure function of the arguments
    /// and is checked **before** `seal` runs, which is what keeps a `-16` free: it consumes no
    /// message number, so the retry seals the same `n` the caller expects rather than skipping
    /// one. Sealing is one-way once it succeeds — the message key is spent whether or not the
    /// bytes reach the wire (§7.1).
    ///
    /// # Safety
    ///
    /// - `session` must be a live session handle accessed **exclusively** (`&mut`): sealing
    ///   advances the sending chain, so no other call of any kind and no free may run
    ///   concurrently.
    /// - `plaintext_ptr` must be valid for reads of `plaintext_len` bytes and `aad_ptr` valid for
    ///   reads of `aad_len` bytes; either may be null only with length `0`. Both are read-only,
    ///   may overlap each other, and must not overlap `out_packet_buf` or the handle.
    /// - `out_packet_len` must be non-null, aligned, writable for one `usize`, distinct from
    ///   `out_packet_buf`; it is written before the capacity check and therefore also on `-16`.
    /// - When `out_packet_cap >= 58 + plaintext_len`, `out_packet_buf` must be valid for writes
    ///   of that many bytes; otherwise `-16` is returned, nothing is written and no message
    ///   number is consumed.
    /// - Returns the packet length (`> 0`) or a negative code: `-17` when there is no sending
    ///   chain yet, `-20` when the chain is full.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_session_seal(
        session: *mut CnPqSession,
        plaintext_ptr: *const u8,
        plaintext_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
        out_packet_buf: *mut u8,
        out_packet_cap: usize,
        out_packet_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if session.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &mut *session };
            let result = (|| -> Result<i32, i32> {
                let plaintext = unsafe { slice_from_raw(plaintext_ptr, plaintext_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let aad = unsafe { slice_from_raw(aad_ptr, aad_len) }
                    .map_err(|error| error.to_ffi_code())?;
                // The exact packet size is a pure function of the plaintext length, so the
                // capacity contract is settled before a message number is spent.
                let required = plaintext_len
                    .checked_add(V4_PACKET_OVERHEAD)
                    .ok_or(Error::FfiParametroInvalido.to_ffi_code())?;
                unsafe {
                    require_output_capacity(
                        required,
                        out_packet_buf,
                        out_packet_cap,
                        out_packet_len,
                    )
                }
                .map_err(|error| error.to_ffi_code())?;

                let packet =
                    pq_seal(&mut handle.session, plaintext, aad).map_err(packet_error_code)?;
                debug_assert_eq!(packet.len(), required, "the v4 packet overhead moved");
                unsafe { write_output(&packet, out_packet_buf, out_packet_cap, out_packet_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Opens and authenticates one §4 packet, committing the ratchet only after it verifies.
    ///
    /// A packet of `packet_len` bytes carries exactly `packet_len - 58` bytes of plaintext. That
    /// value is computed and checked **before** `open` runs, so a `-16` never reaches the
    /// receive plan at all: `SessionState::receive` is not called, nothing is derived, no cached
    /// key is consumed and the same packet still opens on the retry with a correctly sized
    /// buffer. This is §7.1 applied to a buffer-size failure, and it is the T15 rule with no
    /// exception.
    ///
    /// # Safety
    ///
    /// - `session` must be a live session handle accessed **exclusively** (`&mut`): a successful
    ///   open commits a ratchet transition. No other call and no free may run concurrently.
    /// - `packet_ptr` must be valid for reads of `packet_len` bytes (null only with
    ///   `packet_len == 0`, which is rejected as corrupt, `-2`) and `aad_ptr` valid for reads of
    ///   `aad_len` bytes, carrying byte for byte the AAD used at seal time. Both are read-only
    ///   and may overlap each other, but not the output buffer or the handle.
    /// - `out_plaintext_len` must be non-null, aligned, writable for one `usize`, distinct from
    ///   `out_plaintext_buf`, and is written on the `-16` path too.
    /// - When `out_plaintext_cap >= packet_len - 58`, `out_plaintext_buf` must be valid for
    ///   writes of that many bytes; otherwise `-16` is returned and nothing is written. A null
    ///   `out_plaintext_buf` is always read as a size probe, even for an empty plaintext: to
    ///   receive zero bytes, pass a non-null pointer with `out_plaintext_cap == 0`.
    /// - A return of `0` is success with an empty plaintext; only negative values are errors.
    ///   Precedence on the failure paths mirrors `cn_mesh_open_realtime`: null handle `-16`, null
    ///   input `-16`, `packet_len < 58` `-2`, undersized buffer `-16`, then the packet's own
    ///   verdict (`-3` version, `-4` authentication, `-10` replay, `-19` skip limit, …).
    /// - The plaintext buffer stays caller-owned and is zeroized by Rust after the copy.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_session_open(
        session: *mut CnPqSession,
        packet_ptr: *const u8,
        packet_len: usize,
        aad_ptr: *const u8,
        aad_len: usize,
        out_plaintext_buf: *mut u8,
        out_plaintext_cap: usize,
        out_plaintext_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if session.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &mut *session };
            let result = (|| -> Result<i32, i32> {
                let packet = unsafe { slice_from_raw(packet_ptr, packet_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let aad = unsafe { slice_from_raw(aad_ptr, aad_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let required = packet_len
                    .checked_sub(MIN_PACKET_BYTES)
                    .ok_or(Error::PaqueteCorrupto.to_ffi_code())?;
                unsafe {
                    require_output_capacity(
                        required,
                        out_plaintext_buf,
                        out_plaintext_cap,
                        out_plaintext_len,
                    )
                }
                .map_err(|error| error.to_ffi_code())?;

                let mut plaintext =
                    pq_open(&mut handle.session, packet, aad).map_err(packet_error_code)?;
                debug_assert_eq!(plaintext.len(), required, "the v4 packet overhead moved");
                let written = unsafe {
                    write_output(
                        &plaintext,
                        out_plaintext_buf,
                        out_plaintext_cap,
                        out_plaintext_len,
                    )
                }
                .map_err(|error| error.to_ffi_code());
                plaintext.zeroize();
                written
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Exports the whole session as an AES-256-GCM sealed blob under a caller-supplied wrap key
    /// (`docs/PROTOCOL.md` §7).
    ///
    /// `state_epoch` is the caller's monotonic storage counter. It is not a session field: it is
    /// authenticated together with the version and the local ratchet public key, and
    /// [`cn_pq_session_import_sealed`] rejects any blob whose epoch is not strictly greater than
    /// the floor the caller passes. The blob is `CNPS ‖ version ‖ state_epoch ‖ dh_s_pub ‖ nonce
    /// ‖ ciphertext ‖ tag`, at least 154 and at most 136250 bytes; its size grows with the
    /// skipped-key cache, so it is not a function of the arguments.
    ///
    /// Exporting mutates nothing — it is an observation, not a ratchet step — so this path is
    /// safe in the same way `cn_mesh_open_persisted` is: the size is known before the capacity
    /// check, a `-16` leaves the session byte-identical, and the retry (which draws a fresh
    /// nonce and therefore produces different bytes for the same state) restores the same
    /// session.
    ///
    /// # Safety
    ///
    /// - `session` must be a live session handle, shared, with no concurrent free or `&mut`
    ///   call.
    /// - `wrap_key_ptr` must be non-null and valid for reads of 32 bytes. §7 makes the wrap key
    ///   the caller's: this module derives nothing from it, never stores it and never returns
    ///   it. Rust copies it into a zeroizing buffer for the duration of the call and wipes that
    ///   copy.
    /// - `out_state_len` must be non-null, aligned, writable for one `usize`, distinct from
    ///   `out_state_buf`; it is written on the `-16` path too.
    /// - When `out_state_cap >= required`, `out_state_buf` must be valid for writes of that many
    ///   bytes and must not overlap the handle; otherwise `-16` is returned with the exact
    ///   required length and nothing is written. The blob is caller-owned and already encrypted.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_session_export_sealed(
        session: *const CnPqSession,
        wrap_key_ptr: *const u8,
        state_epoch: u64,
        out_state_buf: *mut u8,
        out_state_cap: usize,
        out_state_len: *mut usize,
    ) -> i32 {
        catch_unwind(|| {
            if session.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let handle = unsafe { &*session };
            let result = (|| -> Result<i32, i32> {
                let wrap_key =
                    Zeroizing::new(unsafe { array_from_raw::<X25519_KEY_BYTES>(wrap_key_ptr)? });
                let blob = handle
                    .session
                    .export_sealed(&wrap_key, state_epoch)
                    .map_err(state_error_code)?;
                unsafe {
                    require_output_capacity(blob.len(), out_state_buf, out_state_cap, out_state_len)
                }
                .map_err(|error| error.to_ffi_code())?;
                unsafe { write_output(&blob, out_state_buf, out_state_cap, out_state_len) }
                    .map_err(|error| error.to_ffi_code())
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Restores a session from a blob produced by [`cn_pq_session_export_sealed`] (§7).
    ///
    /// `min_state_epoch` is the rollback floor: a blob whose authenticated epoch is not strictly
    /// greater is rejected. It is a parameter and never a value read out of the blob — the
    /// anchor has to survive outside the sealed data, or an attacker replaying an old blob also
    /// replays the only counter that could have caught it. The floor is not persisted in the
    /// handle: keep it in your own storage between imports and raise it to the epoch you just
    /// accepted.
    ///
    /// A rejected import allocates nothing and writes nothing.
    ///
    /// # Safety
    ///
    /// - `state_ptr` must be valid for reads of `state_len` bytes (null only with
    ///   `state_len == 0`, which is rejected as truncated, `-2`). The blob is fully validated
    ///   before any field is stored, so the caller may free it as soon as the call returns.
    /// - `wrap_key_ptr` must be non-null and valid for reads of 32 bytes, and must be the same
    ///   key the blob was sealed with; a wrong key is `-4`, not a corrupt blob.
    /// - `out_session` must be non-null, aligned and valid for writes of one
    ///   `*mut CnPqSession`; it is written only on `0` and is untouched on every negative
    ///   return. The session is owned by the caller and released exactly once with
    ///   [`cn_pq_session_free`].
    /// - Returns `-28` for a genuine blob older than the floor, `-4` for a wrong key or edited
    ///   bytes, `-2`/`-3` for a blob that is not a state at all, and `-30` when the stored key
    ///   pair does not match.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_session_import_sealed(
        state_ptr: *const u8,
        state_len: usize,
        wrap_key_ptr: *const u8,
        min_state_epoch: u64,
        out_session: *mut *mut CnPqSession,
    ) -> i32 {
        catch_unwind(|| {
            if out_session.is_null() {
                return Error::FfiParametroInvalido.to_ffi_code();
            }
            let result = (|| -> Result<i32, i32> {
                let state = unsafe { slice_from_raw(state_ptr, state_len) }
                    .map_err(|error| error.to_ffi_code())?;
                let wrap_key =
                    Zeroizing::new(unsafe { array_from_raw::<X25519_KEY_BYTES>(wrap_key_ptr)? });
                let (session, _state_epoch) =
                    SessionState::import_sealed(state, &wrap_key, min_state_epoch)
                        .map_err(state_error_code)?;
                unsafe { write_handle(CnPqSession { session }, out_session) };
                Ok(0)
            })();
            result.unwrap_or_else(|code| code)
        })
        .unwrap_or_else(|_| Error::Panico.to_ffi_code())
    }

    /// Releases a session handle, zeroizing the root key, both chain keys, the ratchet secret and
    /// every cached skipped key.
    ///
    /// # Safety
    ///
    /// `session` must be either null — a no-op — or a pointer returned by
    /// [`cn_pq_initial_message`], [`cn_pq_accept_initial`] or [`cn_pq_session_import_sealed`]
    /// that has not been freed yet, with the exact value that call returned. Afterwards the
    /// pointer is dangling, a second free is undefined behaviour, and no other call on it may be
    /// in flight on any thread.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn cn_pq_session_free(session: *mut CnPqSession) {
        let _ = catch_unwind(|| {
            if !session.is_null() {
                unsafe {
                    drop(Box::from_raw(session));
                }
            }
        });
    }
}
