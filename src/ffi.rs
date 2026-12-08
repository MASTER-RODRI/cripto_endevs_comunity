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
pub struct CnMeshHandle {
    node: ChronoMeshNode,
    wrap_key: [u8; 32],
    dual_slot: DualSlotContainer,
    wal: ChronoWalJournal,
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
    catch_unwind(|| {
        if seed_ptr.is_null() || seed_len != 32 {
            return std::ptr::null_mut();
        }
        let seed_slice = unsafe { slice::from_raw_parts(seed_ptr, 32) };
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(seed_slice);
        let Ok(seed) = MasterSeed::from_bytes(seed_arr) else {
            return std::ptr::null_mut();
        };
        let Ok(context) = (unsafe { slice_from_raw(context_ptr, context_len) }) else {
            return std::ptr::null_mut();
        };

        let wrap_key = seed.derive_wrap_key(context);
        let node = ChronoMeshNode::new(&seed, context, node_id, boot_epoch, max_time_drift_ms);

        Box::into_raw(Box::new(CnMeshHandle {
            node,
            wrap_key,
            dual_slot: DualSlotContainer::new(),
            wal: ChronoWalJournal::new(),
        }))
    })
    .unwrap_or(std::ptr::null_mut())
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
        if !handle.is_null() {
            unsafe {
                drop(Box::from_raw(handle));
            }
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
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
        let h = unsafe { &*handle };
        let sha = h.node.current_integrity_sha256();
        unsafe {
            std::ptr::copy_nonoverlapping(sha.as_ptr(), out_sha256_32, 32);
        }
        0
    })
    .unwrap_or_else(|_| Error::FfiParametroInvalido.to_ffi_code())
}
