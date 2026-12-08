//! FFI output sizing across container *shapes* (`odd/tasks/pq-double-ratchet.md`, T15).
//!
//! `tests/ffi_sizing.rs` proves the probe/commit contract on a fresh handle. The dual-slot export
//! is the one entry point whose required size is not a function of the arguments, so its arithmetic
//! has one term a fresh container never exercises: the slot the commit leaves untouched. That term
//! is where `DualSlotContainer::blob_len_after_commit` can under-report, and an under-report is the
//! worst failure of this whole unit — the caller's correctly sized retry fails with `-16` again,
//! which is exactly the loop this task exists to remove.
//!
//! Every assertion here goes through the public C ABI only: blobs and packets are built and parsed
//! from their documented framing, never through crate internals.

use std::ptr;

use cripto_endevs_comunity::Error;
use cripto_endevs_comunity::ffi::{
    CnMeshHandle, cn_mesh_export_dualslot_state, cn_mesh_free, cn_mesh_get_integrity_sha256,
    cn_mesh_import_dualslot_state, cn_mesh_new, cn_mesh_open_realtime, cn_mesh_seal_realtime,
};

/// v3 packet overhead: 42-byte header plus the 16-byte GCM tag.
const V3_OVERHEAD: usize = 58;
/// `CNDS ‖ gen_a ‖ len_a ‖ slot_a ‖ gen_b ‖ len_b ‖ slot_b` framing, minus the slot bodies.
const BLOB_OVERHEAD: usize = 4 + 8 + 4 + 8 + 4;
/// Byte written into every output buffer before a call, so "wrote nothing" is testable.
const SENTINEL: u8 = 0xCC;
const NOW_MS: u64 = 10_000;

fn code(error: Error) -> i32 {
    error.to_ffi_code()
}

fn seed(tag: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (index as u8)
            .wrapping_mul(37)
            .wrapping_add(tag)
            .wrapping_add(3);
    }
    out
}

struct Handle {
    raw: *mut CnMeshHandle,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `raw` is the non-null pointer `cn_mesh_new` returned, never copied, and this is
        // its single free (Drop runs once). Nothing else is in flight: the tests are
        // single-threaded and every borrow has ended by the time the handle drops.
        unsafe { cn_mesh_free(self.raw) };
    }
}

fn new_handle(seed: &[u8; 32], context: &[u8], node_id: u32) -> Handle {
    // SAFETY: `seed` is a live `[u8; 32]` passed with its true length, so its bytes are valid for
    // reads; `context` is a live non-null slice passed with its true length, also valid for reads.
    // Neither overlaps memory Rust owns.
    let raw = unsafe {
        cn_mesh_new(
            seed.as_ptr(),
            seed.len(),
            context.as_ptr(),
            context.len(),
            node_id,
            1,
            60_000,
        )
    };
    assert!(!raw.is_null(), "cn_mesh_new rejected a valid seed/context");
    Handle { raw }
}

fn seal(handle: &Handle, plaintext: &[u8], aad: &[u8], out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle.raw` is live and only shared-borrowed here; no `&mut`-taking call and no free
    // is in flight. `plaintext` and `aad` are live slices passed with their true lengths and are
    // valid for reads (a zero-length `aad` may be a dangling non-null pointer, which the contract
    // allows). `out` is a live uniquely borrowed buffer valid for writes of `out.len()` bytes and
    // `out_len` is a distinct live aligned `usize` in the caller's frame.
    unsafe {
        cn_mesh_seal_realtime(
            handle.raw,
            plaintext.as_ptr(),
            plaintext.len(),
            aad.as_ptr(),
            aad.len(),
            NOW_MS,
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn open(handle: &Handle, packet: &[u8], aad: &[u8], out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle.raw` is live and only shared-borrowed (this entry point takes shared access
    // and nothing else is in flight). `packet` and `aad` are live slices passed with their true
    // lengths, valid for reads. `out` is a live uniquely borrowed buffer valid for writes of
    // `out.len()` bytes — for the zero-capacity case the slice is empty and its pointer is still
    // non-null and aligned, which is what the contract requires — and `out_len` is a distinct live
    // aligned `usize` in the caller's frame.
    unsafe {
        cn_mesh_open_realtime(
            handle.raw,
            packet.as_ptr(),
            packet.len(),
            aad.as_ptr(),
            aad.len(),
            NOW_MS,
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn open_probe(handle: &Handle, packet: &[u8], aad: &[u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle.raw` is live and only shared-borrowed. `packet` and `aad` are live slices
    // passed with their true lengths. The documented probe passes a NULL output buffer with
    // capacity 0, which the contract accepts: nothing is written through it. `out_len` is a live
    // aligned `usize` in the caller's frame.
    unsafe {
        cn_mesh_open_realtime(
            handle.raw,
            packet.as_ptr(),
            packet.len(),
            aad.as_ptr(),
            aad.len(),
            NOW_MS,
            ptr::null_mut(),
            0,
            out_len,
        )
    }
}

fn export(handle: &Handle, out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle` is live and exclusively accessed (no call in flight), which is what this
    // entry point requires for its `&mut` access. `out` is a live uniquely borrowed buffer valid
    // for writes of `out.len()` bytes and does not overlap the handle; `out_len` is a distinct live
    // aligned `usize` in the caller's frame.
    unsafe { cn_mesh_export_dualslot_state(handle.raw, out.as_mut_ptr(), out.len(), out_len) }
}

fn export_probe(handle: &Handle, out_len: &mut usize) -> i32 {
    // SAFETY: `handle` is live and exclusively accessed (no call in flight). The documented probe
    // passes a NULL output buffer with capacity 0, so nothing is written through it. `out_len` is a
    // live aligned `usize` in the caller's frame.
    unsafe { cn_mesh_export_dualslot_state(handle.raw, ptr::null_mut(), 0, out_len) }
}

fn import(handle: &Handle, state: &[u8]) -> i32 {
    // SAFETY: `handle` is live and exclusively accessed (no call in flight), as this entry point
    // requires. `state` is a live slice passed with its true length and is valid for reads; Rust
    // retains no reference to it after the call.
    unsafe { cn_mesh_import_dualslot_state(handle.raw, state.as_ptr(), state.len()) }
}

fn integrity(handle: &Handle) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: `handle.raw` is live and only shared-borrowed. `out` is a live array of exactly the
    // 32 bytes this function writes, owned by this frame, and does not overlap the handle.
    let rc = unsafe { cn_mesh_get_integrity_sha256(handle.raw, out.as_mut_ptr()) };
    assert_eq!(rc, 0, "cn_mesh_get_integrity_sha256 failed");
    out
}

/// Seals through the FFI with a correctly sized buffer and returns the packet bytes.
fn seal_packet(sender: &Handle, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let required = V3_OVERHEAD + plaintext.len();
    let mut out = vec![SENTINEL; required];
    let mut out_len = 0;
    assert_eq!(
        seal(sender, plaintext, aad, &mut out, &mut out_len),
        required as i32
    );
    assert_eq!(out_len, required);
    out.truncate(out_len);
    out
}

/// Opens through the FFI using probe-then-retry, and returns the plaintext it recovered.
fn open_after_probe(receiver: &Handle, packet: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut probe_len = 0;
    assert_eq!(
        open_probe(receiver, packet, aad, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    let mut out = vec![SENTINEL; probe_len.max(1)];
    let mut out_len = 0;
    assert_eq!(
        open(receiver, packet, aad, &mut out, &mut out_len),
        probe_len as i32,
        "the retry after a -16 must succeed"
    );
    out.truncate(out_len);
    out
}

/// One full export cycle: the probe, then the real call sized from it. Returns
/// `(reported size, blob)` and insists the retry fits the size the probe reported exactly.
fn export_once(handle: &Handle) -> (usize, Vec<u8>) {
    let mut probe_len = 0;
    assert_eq!(
        export_probe(handle, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    let mut blob = vec![SENTINEL; probe_len];
    let mut blob_len = 0;
    assert_eq!(
        export(handle, &mut blob, &mut blob_len),
        probe_len as i32,
        "the retry must fit exactly the size the probe reported"
    );
    assert_eq!(blob_len, probe_len);
    blob.truncate(blob_len);
    (probe_len, blob)
}

/// `((generation_a, slot_a), (generation_b, slot_b))`, from the documented `CNDS` framing.
fn slots(blob: &[u8]) -> ((u64, Vec<u8>), (u64, Vec<u8>)) {
    assert_eq!(&blob[..4], b"CNDS", "not a dual-slot blob");
    let generation_a = u64::from_be_bytes(blob[4..12].try_into().unwrap());
    let len_a = u32::from_be_bytes(blob[12..16].try_into().unwrap()) as usize;
    let slot_a = blob[16..16 + len_a].to_vec();
    let generation_b = u64::from_be_bytes(blob[16 + len_a..24 + len_a].try_into().unwrap());
    let len_b = u32::from_be_bytes(blob[24 + len_a..28 + len_a].try_into().unwrap()) as usize;
    let slot_b = blob[28 + len_a..28 + len_a + len_b].to_vec();
    ((generation_a, slot_a), (generation_b, slot_b))
}

/// Rewrites a blob so slot B holds exactly `junk`, declaring that length: the shape a torn write
/// of the second slot leaves on disk.
fn with_torn_slot_b(blob: &[u8], generation_b: u64, junk: &[u8]) -> Vec<u8> {
    let len_a = u32::from_be_bytes(blob[12..16].try_into().unwrap()) as usize;
    let mut out = blob[..16 + len_a].to_vec();
    out.extend_from_slice(&generation_b.to_be_bytes());
    out.extend_from_slice(&(junk.len() as u32).to_be_bytes());
    out.extend_from_slice(junk);
    out
}

/// The mirror: slot A holds exactly `junk`, slot B is kept intact.
fn with_torn_slot_a(blob: &[u8], generation_a: u64, junk: &[u8]) -> Vec<u8> {
    let len_a = u32::from_be_bytes(blob[12..16].try_into().unwrap()) as usize;
    let rest = &blob[16 + len_a..];
    let mut out = Vec::new();
    out.extend_from_slice(b"CNDS");
    out.extend_from_slice(&generation_a.to_be_bytes());
    out.extend_from_slice(&(junk.len() as u32).to_be_bytes());
    out.extend_from_slice(junk);
    out.extend_from_slice(rest);
    out
}

fn junk(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(7) ^ salt)
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Slots of different lengths (the untouched-slot term)
// ---------------------------------------------------------------------------

#[test]
fn probe_reports_the_commit_size_when_the_slots_differ_in_length() {
    let shared = seed(21);
    let exporter = new_handle(&shared, b"t15/shapes/grow", 7);
    let sender_a = new_handle(&shared, b"t15/shapes/grow", 9);
    let sender_b = new_handle(&shared, b"t15/shapes/grow", 11);

    // First export: slot A filled, slot B empty.
    let (first_reported, first) = export_once(&exporter);
    let ((gen_a, _slot_a), (gen_b, slot_b)) = slots(&first);
    assert_eq!((gen_a, gen_b), (1, 0));
    assert!(slot_b.is_empty(), "the second slot starts empty");
    assert_eq!(first_reported, first.len());

    // The node now knows a peer, so the checkpoint payload grows by 36 bytes and the next commit
    // writes a longer slot.
    let packet_a = seal_packet(&sender_a, b"hola", b"");
    assert_eq!(open_after_probe(&exporter, &packet_a, b""), b"hola");
    let (second_reported, second) = export_once(&exporter);
    let ((gen_a2, slot_a2), (gen_b2, slot_b2)) = slots(&second);
    assert_eq!((gen_a2, gen_b2), (1, 2));
    assert_eq!(second_reported, second.len());
    assert!(
        slot_b2.len() > slot_a2.len(),
        "the payload grew, so the newest slot must be longer"
    );

    // A second peer grows it again, and this commit leaves slot B untouched: the reported size is
    // only right if that 161-byte slot is counted.
    let packet_b = seal_packet(&sender_b, b"adios", b"");
    assert_eq!(open_after_probe(&exporter, &packet_b, b""), b"adios");
    let (third_reported, third) = export_once(&exporter);
    let ((gen_a3, slot_a3), (gen_b3, slot_b3)) = slots(&third);
    assert_eq!((gen_a3, gen_b3), (3, 2));
    assert_eq!(
        slot_b3, slot_b2,
        "the untouched slot must be carried over byte for byte"
    );
    assert_ne!(slot_a3.len(), slot_b3.len());
    assert_eq!(
        third_reported,
        BLOB_OVERHEAD + slot_a3.len() + slot_b3.len(),
        "the reported size must be the framing plus both slots, differing lengths included"
    );
}

// ---------------------------------------------------------------------------
// 2. A torn slot is ignored by recovery and still counted by the size
// ---------------------------------------------------------------------------

#[test]
fn a_torn_slot_is_carried_over_verbatim_and_counted_in_the_reported_size() {
    // Slot B torn: a header declaring 77 junk bytes, which recovery must ignore.
    let handle = new_handle(&seed(22), b"t15/shapes/torn-b", 7);
    let (_, fresh) = export_once(&handle);
    let ((gen_a, slot_a), (gen_b, slot_b)) = slots(&fresh);
    assert_eq!((gen_a, gen_b), (1, 0));
    assert!(slot_b.is_empty());

    let torn_slot = junk(77, 0x5A);
    let torn = with_torn_slot_b(&fresh, 2, &torn_slot);
    assert_eq!(
        import(&handle, &torn),
        0,
        "recovery must fall back to slot A"
    );

    let (reported, exported) = export_once(&handle);
    let ((gen_a, slot_a_after), (gen_b, slot_b_after)) = slots(&exported);
    assert_eq!(
        slot_b_after, torn_slot,
        "the untouched torn slot must come back byte for byte"
    );
    assert_eq!(
        (gen_a, gen_b),
        (3, 2),
        "the valid slot advanced by one; the torn header did not move"
    );
    assert_eq!(
        reported,
        BLOB_OVERHEAD + slot_a_after.len() + torn_slot.len(),
        "the reported size must include the torn slot it carries over"
    );
    assert_eq!(exported.len(), reported);
    assert_eq!(slot_a_after.len(), slot_a.len());

    // Mirror: slot A torn with 101 junk bytes and a generation above B, so the next commit writes
    // B and leaves the torn slot alone.
    let mirror = new_handle(&seed(23), b"t15/shapes/torn-a", 7);
    export_once(&mirror);
    let (_, full) = export_once(&mirror);
    let ((gen_a, slot_a), (gen_b, slot_b)) = slots(&full);
    assert_eq!((gen_a, gen_b), (1, 2));
    assert!(!slot_a.is_empty() && !slot_b.is_empty());

    let torn_slot = junk(101, 0xA5);
    let torn = with_torn_slot_a(&full, 3, &torn_slot);
    assert_eq!(
        import(&mirror, &torn),
        0,
        "recovery must fall back to slot B"
    );

    let (reported, exported) = export_once(&mirror);
    let ((gen_a, slot_a_after), (gen_b, slot_b_after)) = slots(&exported);
    assert_eq!(
        slot_a_after, torn_slot,
        "the untouched torn slot must come back byte for byte"
    );
    assert_eq!(
        (gen_a, gen_b),
        (3, 4),
        "the valid slot advanced by one; the torn header did not move"
    );
    assert_eq!(
        reported,
        BLOB_OVERHEAD + torn_slot.len() + slot_b_after.len(),
        "the reported size must include the torn slot it carries over"
    );
    assert_eq!(exported.len(), reported);
    assert_ne!(
        slot_b_after, slot_b,
        "slot B is the commit target in this case, so it must be the one that was resealed"
    );
}

// ---------------------------------------------------------------------------
// 3. One generation per successful export, never one per probe
// ---------------------------------------------------------------------------

#[test]
fn the_generation_advances_exactly_once_per_successful_export() {
    let handle = new_handle(&seed(24), b"t15/shapes/generations", 7);

    let mut generations_seen = Vec::new();
    for round in 0..5 {
        let (reported, blob) = export_once(&handle);
        assert_eq!(reported, blob.len());
        let ((gen_a, slot_a), (gen_b, slot_b)) = slots(&blob);
        assert_eq!(
            reported,
            BLOB_OVERHEAD + slot_a.len() + slot_b.len(),
            "round {round} reported a size that is not the blob it produced"
        );
        generations_seen.push(gen_a.max(gen_b));
    }

    assert_eq!(
        generations_seen,
        vec![1, 2, 3, 4, 5],
        "a probe must not advance the generation, and a successful export must advance it once"
    );
}

// ---------------------------------------------------------------------------
// 4. A rejected open moves neither the replay window nor the integrity hash
// ---------------------------------------------------------------------------

#[test]
fn a_rejected_open_moves_neither_the_replay_window_nor_the_integrity_hash() {
    let shared = seed(25);
    let sender = new_handle(&shared, b"t15/shapes/replay", 7);
    let receiver = new_handle(&shared, b"t15/shapes/replay", 9);
    let plaintext = b"sin perdida";

    let packet = seal_packet(&sender, plaintext, b"");
    let required = packet.len() - V3_OVERHEAD;
    assert_eq!(required, plaintext.len());

    let before = integrity(&receiver);

    let mut small = vec![SENTINEL; required - 1];
    let mut probe_len = 0;
    assert_eq!(
        open(&receiver, &packet, b"", &mut small, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(probe_len, required);
    assert!(
        small.iter().all(|byte| *byte == SENTINEL),
        "the rejected call wrote into the output buffer"
    );
    assert_eq!(
        integrity(&receiver),
        before,
        "the rejected call folded the packet into the integrity hash"
    );

    // The anti-replay window was not closed either: the same packet still opens, byte for byte.
    let mut out = vec![SENTINEL; probe_len];
    let mut out_len = 0;
    assert_eq!(
        open(&receiver, &packet, b"", &mut out, &mut out_len),
        probe_len as i32,
        "the retry after -16 must succeed"
    );
    assert_eq!(&out[..out_len], plaintext);
    assert_ne!(
        integrity(&receiver),
        before,
        "a successful open must fold the packet into the integrity hash"
    );

    // And exactly one -10 follows, once per attempt: the packet is in the window now.
    let mut again = vec![SENTINEL; probe_len];
    let mut again_len = 0;
    assert_eq!(
        open(&receiver, &packet, b"", &mut again, &mut again_len),
        code(Error::Repetido)
    );
    let mut third = vec![SENTINEL; probe_len];
    let mut third_len = 0;
    assert_eq!(
        open(&receiver, &packet, b"", &mut third, &mut third_len),
        code(Error::Repetido)
    );
}

// ---------------------------------------------------------------------------
// 5. The size boundaries
// ---------------------------------------------------------------------------

#[test]
fn the_size_boundaries_are_exact() {
    let shared = seed(26);
    let sender = new_handle(&shared, b"t15/shapes/bounds", 7);
    let receiver = new_handle(&shared, b"t15/shapes/bounds", 9);

    // An empty plaintext still carries the full v3 framing: exactly 58 bytes, no more.
    let mut empty = vec![SENTINEL; V3_OVERHEAD];
    let mut empty_len = 0;
    assert_eq!(
        seal(&sender, b"", b"", &mut empty, &mut empty_len),
        V3_OVERHEAD as i32
    );
    assert_eq!(empty_len, V3_OVERHEAD);

    // Opening it: a null buffer reports a required length of zero ...
    let packet = &empty[..empty_len];
    let mut probe_len = usize::MAX;
    assert_eq!(
        open_probe(&receiver, packet, b"", &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(probe_len, 0);

    // ... and a zero-capacity buffer is enough, returning 0 bytes of plaintext — success, not a
    // failure. A -16 probe here would already have closed the replay window.
    let mut zero_capacity = [SENTINEL; 1];
    let mut out_len = usize::MAX;
    assert_eq!(
        open(
            &receiver,
            packet,
            b"",
            &mut zero_capacity[..0],
            &mut out_len
        ),
        0,
        "0 is success for an empty plaintext"
    );
    assert_eq!(out_len, 0);
    assert_eq!(
        zero_capacity[0], SENTINEL,
        "a zero-capacity buffer must not be written"
    );

    // A 100 000-byte AAD does not change the required size: it is derived from the plaintext only.
    let aad = junk(100_000, 0x33);
    let plaintext = b"hola";
    let required = V3_OVERHEAD + plaintext.len();
    let mut small = vec![SENTINEL; required - 1];
    let mut probe_len = 0;
    assert_eq!(
        seal(&sender, plaintext, &aad, &mut small, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(
        probe_len, required,
        "the AAD must not enter the required packet size"
    );
    assert!(small.iter().all(|byte| *byte == SENTINEL));

    let mut packet = vec![SENTINEL; probe_len];
    let mut packet_len = 0;
    assert_eq!(
        seal(&sender, plaintext, &aad, &mut packet, &mut packet_len),
        required as i32
    );
    assert_eq!(
        open_after_probe(&receiver, &packet[..packet_len], &aad),
        plaintext
    );
}
