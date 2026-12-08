//! FFI output-sizing contract (`odd/tasks/pq-double-ratchet.md`, T15).
//!
//! Four entry points report the required output length and *then* reject an undersized buffer.
//! When that rejection happens after state has moved the caller cannot recover: a `-16` burns a
//! transmit sequence, closes an anti-replay window over a plaintext that is then discarded, moves
//! a WAL chain head past a frame nobody received, or advances a dual-slot generation whose bytes
//! were thrown away. `cn_mesh_open_persisted` already has the shape the other four must have —
//! reject before mutating — so every test below asserts the same three things:
//!
//! 1. the `-16` reports the **exact** required length;
//! 2. the state is **unchanged** afterwards;
//! 3. the **immediate retry** with a correctly sized buffer succeeds.
//!
//! These tests drive the `unsafe extern "C"` surface directly, because that is the surface the C,
//! C#, Java and TypeScript bindings call and the defect is only reachable from it.

use std::ptr;

use cripto_endevs_comunity::ffi::{
    CnMeshHandle, cn_mesh_export_dualslot_state, cn_mesh_free, cn_mesh_import_dualslot_state,
    cn_mesh_new, cn_mesh_open_persisted, cn_mesh_open_realtime, cn_mesh_seal_realtime,
    cn_mesh_seal_wal_frame,
};
use cripto_endevs_comunity::{ChronoWalJournal, Error};

/// v3 packet overhead: 42-byte header plus the 16-byte GCM tag.
const V3_OVERHEAD: usize = 58;
/// Byte written into an output buffer before a call, so "the rejected call wrote nothing" is a
/// real assertion rather than a check that a zero-fill still looks untouched.
const SENTINEL: u8 = 0xCC;
/// WAL frame overhead: 72 bytes of framing (magic, length, previous hash and frame hash) plus the
/// 58 bytes of a v3 packet.
const WAL_OVERHEAD: usize = 130;
const NOW_MS: u64 = 10_000;

fn code(error: Error) -> i32 {
    error.to_ffi_code()
}

/// A non-trivial 32-byte seed. `MasterSeed` rejects all-zero and all-identical seeds, and each
/// test derives its own so that no two tests share a wrap key.
fn seed(tag: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (index as u8)
            .wrapping_mul(31)
            .wrapping_add(tag)
            .wrapping_add(1);
    }
    out
}

struct Handle {
    raw: *mut CnMeshHandle,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `raw` is the non-null pointer `cn_mesh_new` returned and this test never copies
        // it; this is its single free (Drop runs once). No other call is in flight — the tests are
        // single-threaded and every borrow of the handle has ended before this point.
        unsafe { cn_mesh_free(self.raw) };
    }
}

fn new_handle(seed: &[u8; 32], context: &[u8], node_id: u32) -> Handle {
    // SAFETY: `seed` is a live `[u8; 32]` passed with its true length, so its 32 bytes are valid
    // for reads; `context` is a live slice passed with its true length, valid for reads, and
    // non-null (every caller passes a literal). Neither overlaps memory Rust owns.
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
    assert!(
        !raw.is_null(),
        "cn_mesh_new rejected a valid seed and context"
    );
    Handle { raw }
}

fn seal_realtime(handle: &Handle, plaintext: &[u8], out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle.raw` is live and only shared-borrowed here (no `&mut`-taking call and no
    // free in flight). `plaintext` is a live slice passed with its true length, valid for reads.
    // The AAD is empty, so its pointer is null with length 0, which the contract allows. `out` is
    // a live uniquely borrowed buffer valid for writes of `out.len()` bytes, `out_len` is a live
    // aligned `usize` in the caller's frame distinct from `out`, and neither overlaps an input.
    unsafe {
        cn_mesh_seal_realtime(
            handle.raw,
            plaintext.as_ptr(),
            plaintext.len(),
            ptr::null(),
            0,
            NOW_MS,
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn open_realtime(handle: &Handle, packet: &[u8], out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle.raw` is live and only shared-borrowed (this entry point takes shared access
    // and nothing else is in flight). `packet` is a live slice passed with its true length and is
    // valid for reads; the AAD is empty, so its pointer is null with length 0, as allowed. `out`
    // is a live uniquely borrowed buffer valid for writes of `out.len()` bytes; `out_len` is a
    // live aligned `usize` in the caller's frame, distinct from every input and from `out`.
    unsafe {
        cn_mesh_open_realtime(
            handle.raw,
            packet.as_ptr(),
            packet.len(),
            ptr::null(),
            0,
            NOW_MS,
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn open_persisted(handle: &Handle, packet: &[u8], out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: same obligations as `open_realtime` and discharged the same way: live shared handle,
    // live `packet` slice with its true length, empty AAD (null pointer with length 0), and a live
    // uniquely borrowed `out` buffer plus a distinct aligned `out_len`.
    unsafe {
        cn_mesh_open_persisted(
            handle.raw,
            packet.as_ptr(),
            packet.len(),
            ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn seal_wal_frame(handle: &Handle, plaintext: &[u8], out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle` is live and the only access: `Handle` holds an exclusive raw pointer, the
    // tests are single-threaded, and no other call is in flight, which is what this entry point
    // requires for its `&mut` access. `plaintext` is a live slice with its true length; the AAD is
    // empty (null pointer, length 0). `out` is a live uniquely borrowed buffer valid for writes of
    // `out.len()` bytes and `out_len` is a distinct live aligned `usize` in the caller's frame.
    unsafe {
        cn_mesh_seal_wal_frame(
            handle.raw,
            plaintext.as_ptr(),
            plaintext.len(),
            ptr::null(),
            0,
            NOW_MS,
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn export_dualslot(handle: &Handle, out: &mut [u8], out_len: &mut usize) -> i32 {
    // SAFETY: `handle` is live and exclusively accessed — no other call is in flight — which is
    // what this entry point needs for its `&mut` access to the dual-slot container. `out` is a
    // live uniquely borrowed buffer valid for writes of `out.len()` bytes and does not overlap the
    // handle (it is a test-local `Vec`); `out_len` is a distinct live aligned `usize` in the
    // caller's frame.
    unsafe { cn_mesh_export_dualslot_state(handle.raw, out.as_mut_ptr(), out.len(), out_len) }
}

fn export_probe(handle: &Handle, out_len: &mut usize) -> i32 {
    // SAFETY: `handle` is live and exclusively accessed (no call in flight). The documented probe
    // passes a NULL output buffer with capacity 0, which the contract accepts: nothing is written
    // through it. `out_len` is a live aligned `usize` in the caller's frame.
    unsafe { cn_mesh_export_dualslot_state(handle.raw, ptr::null_mut(), 0, out_len) }
}

fn import_dualslot(handle: &Handle, state: &[u8]) -> i32 {
    // SAFETY: `handle` is live and exclusively accessed (no call in flight), as this entry point
    // requires. `state` is a live slice passed with its true length and is valid for reads; Rust
    // keeps no reference to it after the call.
    unsafe { cn_mesh_import_dualslot_state(handle.raw, state.as_ptr(), state.len()) }
}

/// The v3 `sequence` field, which is how a caller observes the transmit counter.
fn sequence_of(packet: &[u8]) -> u64 {
    assert_eq!(packet[0], 3, "expected a v3 packet");
    u64::from_be_bytes(packet[14..22].try_into().unwrap())
}

/// The chain head a WAL frame commits: its trailing SHA-256.
fn frame_head(frame: &[u8]) -> [u8; 32] {
    frame[frame.len() - 32..].try_into().unwrap()
}

/// The two in-container generations, read from the dual-slot framing
/// (`CNDS ‖ gen_a ‖ len_a ‖ slot_a ‖ gen_b ‖ len_b ‖ slot_b`).
fn generations(blob: &[u8]) -> (u64, u64) {
    assert_eq!(&blob[..4], b"CNDS");
    let generation_a = u64::from_be_bytes(blob[4..12].try_into().unwrap());
    let len_a = u32::from_be_bytes(blob[12..16].try_into().unwrap()) as usize;
    let generation_b = u64::from_be_bytes(blob[16 + len_a..24 + len_a].try_into().unwrap());
    (generation_a, generation_b)
}

// ---------------------------------------------------------------------------
// 1. cn_mesh_seal_realtime
// ---------------------------------------------------------------------------

#[test]
fn seal_realtime_reports_the_required_size_without_burning_a_sequence() {
    let handle = new_handle(&seed(1), b"t15/seal", 7);
    let plaintext = b"hola mundo";
    let required = V3_OVERHEAD + plaintext.len();

    // A correctly sized first seal fixes the sequence the node is at.
    let mut packet = vec![0u8; required];
    let mut packet_len = 0;
    let sealed = seal_realtime(&handle, plaintext, &mut packet, &mut packet_len);
    assert_eq!(sealed, required as i32);
    assert_eq!(packet_len, required);
    assert_eq!(sequence_of(&packet[..packet_len]), 0);

    // (i) One byte short: -16 carrying the exact required length, and no byte written.
    let mut small = vec![SENTINEL; required - 1];
    let mut probe_len = 0;
    assert_eq!(
        seal_realtime(&handle, plaintext, &mut small, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(
        probe_len, required,
        "the -16 reported the wrong required size"
    );
    assert!(
        small.iter().all(|byte| *byte == SENTINEL),
        "the rejected call wrote into the output buffer"
    );

    // (ii) + (iii) The rejected call consumed nothing: the retry succeeds and the next packet
    // this node produces carries sequence 1, not 2.
    let mut retry = vec![0u8; probe_len];
    let mut retry_len = 0;
    assert_eq!(
        seal_realtime(&handle, plaintext, &mut retry, &mut retry_len),
        required as i32
    );
    assert_eq!(retry_len, required);
    assert_eq!(
        sequence_of(&retry[..retry_len]),
        1,
        "the rejected call consumed a tx_seq"
    );
}

// ---------------------------------------------------------------------------
// 2. cn_mesh_open_realtime
// ---------------------------------------------------------------------------

#[test]
fn open_realtime_reports_the_required_size_and_the_retry_recovers_the_plaintext() {
    let peer_seed = seed(2);
    let alice = new_handle(&peer_seed, b"t15/open", 7);
    let bob = new_handle(&peer_seed, b"t15/open", 9);
    let plaintext = b"mensaje que no se puede perder";

    let mut packet_buf = vec![0u8; V3_OVERHEAD + plaintext.len()];
    let mut packet_len = 0;
    let sealed = seal_realtime(&alice, plaintext, &mut packet_buf, &mut packet_len);
    assert_eq!(sealed, (V3_OVERHEAD + plaintext.len()) as i32);
    let packet = &packet_buf[..sealed as usize];
    let required = packet.len() - V3_OVERHEAD;
    assert_eq!(required, plaintext.len());

    // A packet shorter than the v3 overhead is corrupt (-2), decided before any work at all.
    let mut short_out = [0u8; 1];
    let mut short_len = 0;
    assert_eq!(
        open_realtime(
            &bob,
            &packet[..V3_OVERHEAD - 1],
            &mut short_out,
            &mut short_len
        ),
        code(Error::PaqueteCorrupto)
    );
    assert_eq!(short_len, 0, "a -2 must not report an output length");

    // (i) One byte short: -16 carrying `packet_len - 58`, nothing written.
    let mut small = vec![0u8; required - 1];
    let mut probe_len = 0;
    assert_eq!(
        open_realtime(&bob, packet, &mut small, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(
        probe_len, required,
        "the -16 reported the wrong required size"
    );

    // (ii) + (iii) The anti-replay window was not committed, so the very same packet still opens,
    // and the plaintext comes back byte-identical. Today the retry fails with -10 (Repetido) and
    // the plaintext is gone.
    let mut out = vec![0u8; probe_len];
    let mut out_len = 0;
    let opened = open_realtime(&bob, packet, &mut out, &mut out_len);
    assert_eq!(
        opened, required as i32,
        "the retry after -16 must succeed, got {opened}"
    );
    assert_eq!(out_len, required);
    assert_eq!(&out[..out_len], plaintext, "the plaintext was lost");
}

// ---------------------------------------------------------------------------
// 3. cn_mesh_seal_wal_frame
// ---------------------------------------------------------------------------

#[test]
fn seal_wal_frame_reports_the_required_size_without_moving_the_chain_head() {
    let handle = new_handle(&seed(3), b"t15/wal", 7);
    let plaintext = b"frame uno";
    let required = WAL_OVERHEAD + plaintext.len();

    let mut frame_buf = vec![0u8; required];
    let mut frame_len = 0;
    assert_eq!(
        seal_wal_frame(&handle, plaintext, &mut frame_buf, &mut frame_len),
        required as i32
    );
    assert_eq!(frame_len, required);
    let first = frame_buf[..frame_len].to_vec();
    assert_eq!(
        &first[8..40],
        &[0u8; 32],
        "a fresh journal chains from the genesis head"
    );
    let head = frame_head(&first);

    // (i) One byte short: -16 with the exact frame size, nothing written.
    let mut small = vec![0u8; required - 1];
    let mut probe_len = 0;
    assert_eq!(
        seal_wal_frame(&handle, plaintext, &mut small, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(
        probe_len, required,
        "the -16 reported the wrong required size"
    );

    // (ii) + (iii) The retry succeeds, chains against the head the caller actually received, and
    // the packet inside carries the next transmit sequence.
    let mut retry = vec![0u8; probe_len];
    let mut retry_len = 0;
    assert_eq!(
        seal_wal_frame(&handle, plaintext, &mut retry, &mut retry_len),
        required as i32
    );
    assert_eq!(retry_len, required);
    let second = retry[..retry_len].to_vec();
    assert_eq!(
        &second[8..40],
        &head,
        "the rejected call advanced head_sha256"
    );
    let second_pkt_len = u32::from_be_bytes(second[4..8].try_into().unwrap()) as usize;
    assert_eq!(
        sequence_of(&second[40..40 + second_pkt_len]),
        1,
        "the rejected call consumed a tx_seq"
    );

    // The two frames the caller did receive still form one valid chain.
    let mut wal = first;
    wal.extend_from_slice(&second);
    let report =
        ChronoWalJournal::recover_from_bytes(&wal).expect("the received frames must chain");
    assert_eq!(report.packets.len(), 2);
    assert!(!report.had_truncated_tail);
}

// ---------------------------------------------------------------------------
// 4. cn_mesh_export_dualslot_state
// ---------------------------------------------------------------------------

#[test]
fn export_dualslot_state_reports_the_required_size_without_advancing_the_generation() {
    let handle = new_handle(&seed(4), b"t15/dual", 7);

    // (i) A caller that cannot bound the size probes with a null buffer, and the -16 reports the
    // exact size the next real export needs.
    let mut probe_len = 0;
    assert_eq!(
        export_probe(&handle, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    let required = probe_len;
    assert!(required > 0, "the probe reported an empty state");

    let mut blob = vec![0u8; required];
    let mut blob_len = 0;
    assert_eq!(
        export_dualslot(&handle, &mut blob, &mut blob_len),
        required as i32,
        "the retry after a probe must fit the size that probe reported"
    );
    assert_eq!(blob_len, required);
    assert_eq!(
        generations(&blob[..blob_len]),
        (1, 0),
        "the first export must assign generation 1"
    );

    // (ii) A second probe must leave the container exactly as it was ...
    let mut probe_len = 0;
    assert_eq!(
        export_probe(&handle, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );

    // (iii) ... so the retry assigns generation 2, not 3, and still fits.
    let mut blob = vec![0u8; probe_len];
    let mut blob_len = 0;
    assert_eq!(
        export_dualslot(&handle, &mut blob, &mut blob_len),
        probe_len as i32
    );
    assert_eq!(blob_len, probe_len);
    assert_eq!(
        generations(&blob[..blob_len]),
        (1, 2),
        "the rejected probe advanced the generation"
    );
}

// ---------------------------------------------------------------------------
// Preserved behaviour of the paths that share the output-copy helper
// ---------------------------------------------------------------------------

#[test]
fn open_persisted_keeps_its_retryable_size_probe() {
    let handle = new_handle(&seed(5), b"t15/persisted", 7);
    let plaintext = b"registro persistido";

    let mut packet_buf = vec![0u8; V3_OVERHEAD + plaintext.len()];
    let mut packet_len = 0;
    assert_eq!(
        seal_realtime(&handle, plaintext, &mut packet_buf, &mut packet_len),
        (V3_OVERHEAD + plaintext.len()) as i32
    );
    let packet = &packet_buf[..packet_len];
    let required = packet.len() - V3_OVERHEAD;

    let mut small = vec![0u8; required - 1];
    let mut probe_len = 0;
    assert_eq!(
        open_persisted(&handle, packet, &mut small, &mut probe_len),
        code(Error::FfiParametroInvalido)
    );
    assert_eq!(probe_len, required);

    let mut out = vec![0u8; probe_len];
    let mut out_len = 0;
    assert_eq!(
        open_persisted(&handle, packet, &mut out, &mut out_len),
        required as i32
    );
    assert_eq!(&out[..out_len], plaintext);
}

#[test]
fn dualslot_export_import_round_trip_still_restores_the_node() {
    let handle = new_handle(&seed(6), b"t15/roundtrip", 7);
    let mut blob = vec![0u8; 8192];
    let mut blob_len = 0;
    let exported = export_dualslot(&handle, &mut blob, &mut blob_len);
    assert!(exported > 0, "export failed with {exported}");
    assert_eq!(blob_len, exported as usize);

    assert_eq!(import_dualslot(&handle, &blob[..blob_len]), 0);

    // The node keeps exporting after a restore, and the generation only moves forward.
    let mut next = vec![0u8; 8192];
    let mut next_len = 0;
    let re_exported = export_dualslot(&handle, &mut next, &mut next_len);
    assert!(
        re_exported > 0,
        "export after import failed with {re_exported}"
    );
    let (before_a, before_b) = generations(&blob[..blob_len]);
    let (after_a, after_b) = generations(&next[..re_exported as usize]);
    assert!(after_a.max(after_b) > before_a.max(before_b));
}
