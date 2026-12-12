//! T10b — the `pq` C ABI (`odd/tasks/pq-double-ratchet.md` T10b, specs S1 and S7).
//!
//! Every test below drives the `unsafe extern "C"` surface directly, because that is the surface
//! a C, C#, Java or TypeScript application links against. The Rust API is used for exactly one
//! thing: taking a cross-check reference value in
//! `the_identity_seed_round_trips_and_matches_the_rust_fingerprint`. No test performs a protocol
//! step through it.
//!
//! The module under test is gated behind the default-on `pq` cargo feature, so this file is gated
//! too: `cargo test --no-default-features` must still build.
//!
//! Four properties are asserted, in the order the task states them:
//!
//! 1. a whole session works through the ABI alone — identity, bundle, initial message, accept,
//!    then several messages in both directions with and without AAD;
//! 2. every `-16` is retryable and leaves the state exactly as it was: a rejected seal produces
//!    the message number the caller expects next, and a rejected open still opens that same
//!    packet (the T15 standard, on the new surface);
//! 3. a null pointer, a zero length, an undersized buffer, a truncated packet and a mangled
//!    packet each produce a documented negative code and never panic — a panic crossing
//!    `extern "C"` aborts the process, so a regression here is not a flaky assertion but a dead
//!    test binary;
//! 4. the one secret that legitimately crosses the boundary — the identity seed — round-trips,
//!    and the sealed-state path round-trips with a rollback floor that rejects a replayed blob.

#![cfg(feature = "pq")]

use std::ffi::CStr;
use std::ptr;

use cripto_endevs_comunity::Error;
use cripto_endevs_comunity::ffi::pq::{
    CN_PQ_ERR_MESSAGE_NUMBER_OUT_OF_RANGE, CN_PQ_ERR_NO_SENDING_CHAIN,
    CN_PQ_ERR_PREKEY_ALREADY_USED, CN_PQ_ERR_PREKEY_DUPLICATE, CN_PQ_ERR_PREKEY_NOT_FOUND,
    CN_PQ_ERR_STALE_STATE, CnPqIdentity, CnPqPreKeyBundle, CnPqPreKeyStore, CnPqSession,
    cn_pq_accept_initial, cn_pq_error_name, cn_pq_identity_fingerprint, cn_pq_identity_free,
    cn_pq_identity_from_seed, cn_pq_identity_generate, cn_pq_identity_public_keys,
    cn_pq_identity_seed, cn_pq_identity_sign, cn_pq_initial_message,
    cn_pq_prekey_bundle_fingerprint, cn_pq_prekey_bundle_free, cn_pq_prekey_bundle_from_bytes,
    cn_pq_prekey_bundle_new, cn_pq_prekey_bundle_to_bytes, cn_pq_prekey_bundle_verify,
    cn_pq_prekey_store_free, cn_pq_prekey_store_generate, cn_pq_prekey_store_insert,
    cn_pq_prekey_store_new, cn_pq_prekey_store_public_key, cn_pq_session_export_sealed,
    cn_pq_session_free, cn_pq_session_import_sealed, cn_pq_session_open, cn_pq_session_seal,
};

/// §3.3: `ik_dh_sk(32) ‖ ik_kem_seed(64) ‖ ik_sig_sk(32)`.
const IDENTITY_SEED_LEN: usize = 128;
/// X25519 key size (RFC 7748), used for keys and for the §7 wrap key.
const X25519_LEN: usize = 32;
/// `ik_dh(32) ‖ ik_kem(1184) ‖ ik_sig(32)`.
const PUBLIC_KEYS_LEN: usize = 1248;
/// §3: the published fingerprint.
const FINGERPRINT_LEN: usize = 32;
/// Ed25519 signature size (RFC 8032).
const SIGNATURE_LEN: usize = 64;
/// §3.1: the bundle without and with a one-time prekey.
const BUNDLE_LEN: usize = 1349;
const BUNDLE_WITH_OPK_LEN: usize = 1385;
/// §5.2.1: the initial message without and with a one-time prekey id.
const INITIAL_MESSAGE_LEN: usize = 2454;
const INITIAL_MESSAGE_WITH_OPK_LEN: usize = 2458;
/// §4: the fixed 42-byte header plus the 16-byte AES-256-GCM tag.
const V4_OVERHEAD: usize = 58;
/// §4: `n` sits at offset 38 of the header, big-endian.
const N_OFFSET: usize = 38;
/// §7: the smallest and largest sealed-state blob.
const MIN_SEALED_STATE_LEN: usize = 154;
const MAX_SEALED_STATE_LEN: usize = 136_250;
/// §5.2: the signed-prekey id used by every handshake in this file.
const SPK_ID: u32 = 9;
/// The signed-prekey private half. A constant is fine: §3.1 signs the **public** half, and the
/// acceptance path only needs the pair to match.
const SPK_PRIVATE: [u8; X25519_LEN] = [0x20; X25519_LEN];
/// The application's storage key for §7 sealing. §7 makes it the caller's, so a constant is the
/// documented usage rather than a shortcut.
const WRAP: [u8; X25519_LEN] = [0x5a; X25519_LEN];
/// Byte written into an output buffer before a call, so "the rejected call wrote nothing" is a
/// real assertion rather than a check that a zero-fill still looks untouched.
const SENTINEL: u8 = 0xCC;

/// The shared codes, taken from the crate's own mapping instead of being re-typed here.
fn code(error: Error) -> i32 {
    error.to_ffi_code()
}

/// A non-trivial 128-byte identity seed; §3.3 uses it verbatim.
fn seed(tag: u8) -> [u8; IDENTITY_SEED_LEN] {
    let mut out = [0u8; IDENTITY_SEED_LEN];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (index as u8)
            .wrapping_mul(37)
            .wrapping_add(tag)
            .wrapping_add(1);
    }
    out
}

fn error_name(code: i32) -> String {
    let name = cn_pq_error_name(code);
    assert!(!name.is_null(), "every code answers with a static name");
    // SAFETY: `cn_pq_error_name` returns a pointer to a `'static` NUL-terminated string that is
    // never freed, so reading it here is valid and needs no lifetime management.
    unsafe { CStr::from_ptr(name) }
        .to_str()
        .expect("the code names are ASCII literals")
        .to_owned()
}

// ------------------------------------------------------------------------------- handles

/// Owns an identity handle and frees it exactly once.
struct Identity(*mut CnPqIdentity);

impl Drop for Identity {
    fn drop(&mut self) {
        // SAFETY: `0` is the pointer the constructor returned and this test never copies it;
        // Drop runs once, and no other call on the handle is in flight (every test is
        // single-threaded and all borrows have ended by the time the owner is dropped).
        unsafe { cn_pq_identity_free(self.0) };
    }
}

struct Bundle(*mut CnPqPreKeyBundle);

impl Drop for Bundle {
    fn drop(&mut self) {
        // SAFETY: as above — the exact pointer from the constructor, freed once.
        unsafe { cn_pq_prekey_bundle_free(self.0) };
    }
}

struct Session(*mut CnPqSession);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: as above — the exact pointer from the constructor, freed once.
        unsafe { cn_pq_session_free(self.0) };
    }
}

struct PreKeyStore(*mut CnPqPreKeyStore);

impl Drop for PreKeyStore {
    fn drop(&mut self) {
        // SAFETY: as above — the exact pointer from the constructor, freed once.
        unsafe { cn_pq_prekey_store_free(self.0) };
    }
}

// ------------------------------------------------------------------------------- helpers

fn identity_from_seed(seed: &[u8; IDENTITY_SEED_LEN]) -> Identity {
    let mut out: *mut CnPqIdentity = ptr::null_mut();
    // SAFETY: `seed` is a live 128-byte array passed with its true length, valid for reads and
    // not overlapping `out`; `out` is a live aligned local valid for one pointer write.
    let rc = unsafe {
        cn_pq_identity_from_seed(
            seed.as_ptr(),
            seed.len(),
            &mut out as *mut *mut CnPqIdentity,
        )
    };
    assert_eq!(rc, 0, "a 128-byte seed must build an identity");
    assert!(!out.is_null());
    Identity(out)
}

fn identity_generate() -> Identity {
    let mut out: *mut CnPqIdentity = ptr::null_mut();
    // SAFETY: `out` is a live aligned local valid for one pointer write.
    let rc = unsafe { cn_pq_identity_generate(&mut out as *mut *mut CnPqIdentity) };
    assert_eq!(rc, 0, "identity generation must succeed");
    Identity(out)
}

fn public_keys(identity: &Identity) -> Vec<u8> {
    let mut buf = vec![SENTINEL; PUBLIC_KEYS_LEN];
    let mut len = 0usize;
    // SAFETY: `identity.0` is live and only shared-borrowed; `buf` is valid for writes of
    // `buf.len()` bytes; `len` is a live aligned local distinct from `buf`; neither overlaps the
    // handle.
    let rc =
        unsafe { cn_pq_identity_public_keys(identity.0, buf.as_mut_ptr(), buf.len(), &mut len) };
    assert_eq!(rc as usize, PUBLIC_KEYS_LEN);
    assert_eq!(len, PUBLIC_KEYS_LEN);
    buf
}

fn fingerprint(identity: &Identity) -> Vec<u8> {
    let mut buf = vec![SENTINEL; FINGERPRINT_LEN];
    let mut len = 0usize;
    // SAFETY: as in `public_keys`, with a 32-byte output buffer.
    let rc =
        unsafe { cn_pq_identity_fingerprint(identity.0, buf.as_mut_ptr(), buf.len(), &mut len) };
    assert_eq!(rc, FINGERPRINT_LEN as i32);
    assert_eq!(len, FINGERPRINT_LEN);
    buf
}

fn export_seed(identity: &Identity) -> Vec<u8> {
    let mut buf = vec![SENTINEL; IDENTITY_SEED_LEN];
    let mut len = 0usize;
    // SAFETY: as in `public_keys`, with a 128-byte output buffer. The buffer receives the
    // identity's private key material and is zeroized by the owner of this test value.
    let rc = unsafe { cn_pq_identity_seed(identity.0, buf.as_mut_ptr(), buf.len(), &mut len) };
    assert_eq!(rc, IDENTITY_SEED_LEN as i32);
    assert_eq!(len, IDENTITY_SEED_LEN);
    buf
}

fn bundle_new(
    identity: &Identity,
    spk_id: u32,
    spk_private: &[u8; X25519_LEN],
    opk: Option<(&[u8; X25519_LEN], u32)>,
) -> Bundle {
    let (opk_ptr, opk_id) = match opk {
        Some((key, id)) => (key.as_ptr(), id),
        None => (ptr::null(), 0),
    };
    let mut out: *mut CnPqPreKeyBundle = ptr::null_mut();
    // SAFETY: `identity.0` is live and shared-borrowed; `spk_private` is a live 32-byte array and
    // `opk_ptr` is either null or a live 32-byte array, both valid for reads; `out` is a live
    // aligned local valid for one pointer write.
    let rc = unsafe {
        cn_pq_prekey_bundle_new(
            identity.0,
            spk_id,
            spk_private.as_ptr(),
            opk_ptr,
            opk_id,
            &mut out as *mut *mut CnPqPreKeyBundle,
        )
    };
    assert_eq!(
        rc, 0,
        "a signed prekey from this identity must build a bundle"
    );
    Bundle(out)
}

fn bundle_bytes(bundle: &Bundle) -> Vec<u8> {
    // A bundle is at most 1385 bytes, so a buffer of that size always suffices.
    let mut buf = vec![SENTINEL; BUNDLE_WITH_OPK_LEN];
    let mut len = 0usize;
    // SAFETY: `bundle.0` is live and shared-borrowed; `buf` is valid for writes of its length;
    // `len` is a live aligned local distinct from `buf`.
    let rc =
        unsafe { cn_pq_prekey_bundle_to_bytes(bundle.0, buf.as_mut_ptr(), buf.len(), &mut len) };
    assert!(rc > 0);
    assert_eq!(rc as usize, len);
    buf.truncate(len);
    buf
}

fn bundle_from_bytes(bytes: &[u8]) -> (i32, Option<Bundle>) {
    let mut out: *mut CnPqPreKeyBundle = ptr::null_mut();
    // SAFETY: `bytes` is a live slice passed with its true length and is only read; `out` is a
    // live aligned local valid for one pointer write.
    let rc = unsafe {
        cn_pq_prekey_bundle_from_bytes(
            bytes.as_ptr(),
            bytes.len(),
            &mut out as *mut *mut CnPqPreKeyBundle,
        )
    };
    if rc == 0 {
        assert!(!out.is_null());
        (rc, Some(Bundle(out)))
    } else {
        assert!(
            out.is_null(),
            "a failed parse must not write the out-pointer"
        );
        (rc, None)
    }
}

fn initial_message(initiator: &Identity, bundle: &Bundle) -> (Vec<u8>, Session) {
    let mut buf = vec![0u8; INITIAL_MESSAGE_WITH_OPK_LEN];
    let mut len = 0usize;
    let mut out: *mut CnPqSession = ptr::null_mut();
    // SAFETY: both handles are live and shared-borrowed; `buf` is valid for writes of its length
    // and is the exact maximum of either initial-message size; `len` and `out` are live aligned
    // locals distinct from `buf` and from each other.
    let rc = unsafe {
        cn_pq_initial_message(
            initiator.0,
            bundle.0,
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
            &mut out as *mut *mut CnPqSession,
        )
    };
    assert_eq!(rc as usize, len, "the return value is the bytes written");
    assert!(rc == INITIAL_MESSAGE_LEN as i32 || rc == INITIAL_MESSAGE_WITH_OPK_LEN as i32);
    buf.truncate(len);
    (buf, Session(out))
}

fn accept_initial(
    responder: &Identity,
    spk_id: u32,
    spk_private: &[u8; X25519_LEN],
    store: Option<&PreKeyStore>,
    message: &[u8],
) -> (i32, *mut CnPqSession) {
    let mut out: *mut CnPqSession = ptr::null_mut();
    let store_ptr = match store {
        Some(store) => store.0,
        None => ptr::null_mut(),
    };
    // SAFETY: `responder.0` is live and shared-borrowed; `spk_private` is a live 32-byte array
    // valid for reads; `store_ptr` is either null (allowed) or a live, exclusively borrowed
    // store; `message` is a live slice passed with its true length; `out` is a live aligned local
    // valid for one pointer write.
    let rc = unsafe {
        cn_pq_accept_initial(
            responder.0,
            spk_id,
            spk_private.as_ptr(),
            store_ptr,
            message.as_ptr(),
            message.len(),
            &mut out as *mut *mut CnPqSession,
        )
    };
    (rc, out)
}

fn accepted_session(
    responder: &Identity,
    spk_id: u32,
    spk_private: &[u8; X25519_LEN],
    store: Option<&PreKeyStore>,
    message: &[u8],
) -> Session {
    let (rc, out) = accept_initial(responder, spk_id, spk_private, store, message);
    assert_eq!(
        rc,
        0,
        "a well-formed initial message must be accepted ({})",
        error_name(rc)
    );
    assert!(!out.is_null());
    Session(out)
}

fn seal(session: &Session, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut buf = vec![SENTINEL; plaintext.len() + V4_OVERHEAD];
    let mut len = 0usize;
    // SAFETY: `session.0` is live and exclusively borrowed by this call (no other call on it is in
    // flight); `plaintext` and `aad` are live slices passed with their true lengths; `buf` is
    // valid for writes of its length; `len` is a live aligned local distinct from `buf`.
    let rc = unsafe {
        cn_pq_session_seal(
            session.0,
            plaintext.as_ptr(),
            plaintext.len(),
            aad.as_ptr(),
            aad.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    assert_eq!(
        rc as usize,
        len,
        "seal returns the bytes written (code {}: {})",
        rc,
        error_name(rc)
    );
    assert_eq!(len, plaintext.len() + V4_OVERHEAD);
    buf.truncate(len);
    buf
}

fn try_seal(
    session: &Session,
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
    out_len: &mut usize,
) -> i32 {
    // SAFETY: `session.0` is live and exclusively borrowed; the inputs are live slices passed
    // with their true lengths; `out` is a live uniquely borrowed buffer; `out_len` is a live
    // aligned local distinct from `out`.
    unsafe {
        cn_pq_session_seal(
            session.0,
            plaintext.as_ptr(),
            plaintext.len(),
            aad.as_ptr(),
            aad.len(),
            out.as_mut_ptr(),
            out.len(),
            out_len,
        )
    }
}

fn open(session: &Session, packet: &[u8], aad: &[u8]) -> (i32, Vec<u8>) {
    // A v4 packet of `packet.len()` bytes carries exactly `packet.len() - 58` plaintext bytes;
    // one byte is reserved so the buffer is never null, which the contract would read as a probe.
    let capacity = packet.len().saturating_sub(V4_OVERHEAD).max(1);
    let mut buf = vec![SENTINEL; capacity];
    let mut len = 0usize;
    // SAFETY: `session.0` is live and exclusively borrowed by this call; `packet` and `aad` are
    // live slices passed with their true lengths; `buf` is valid for writes of its length; `len`
    // is a live aligned local distinct from `buf`.
    let rc = unsafe {
        cn_pq_session_open(
            session.0,
            packet.as_ptr(),
            packet.len(),
            aad.as_ptr(),
            aad.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    if rc >= 0 {
        assert_eq!(rc as usize, len, "open returns the plaintext length");
        buf.truncate(len);
    } else {
        buf.clear();
    }
    (rc, buf)
}

fn opened(session: &Session, packet: &[u8], aad: &[u8]) -> Vec<u8> {
    let (rc, plaintext) = open(session, packet, aad);
    assert!(rc >= 0, "open failed with {} ({})", rc, error_name(rc));
    plaintext
}

fn export_sealed(
    session: &Session,
    wrap: &[u8; X25519_LEN],
    epoch: u64,
    out: &mut [u8],
) -> (i32, usize) {
    let mut len = 0usize;
    // SAFETY: `session.0` is live and shared-borrowed; `wrap` is a live 32-byte array valid for
    // reads; `out` is a live uniquely borrowed buffer; `len` is a live aligned local distinct
    // from `out`.
    let rc = unsafe {
        cn_pq_session_export_sealed(
            session.0,
            wrap.as_ptr(),
            epoch,
            out.as_mut_ptr(),
            out.len(),
            &mut len,
        )
    };
    (rc, len)
}

fn sealed_state(session: &Session, wrap: &[u8; X25519_LEN], epoch: u64) -> Vec<u8> {
    let mut buf = vec![0u8; MAX_SEALED_STATE_LEN];
    let (rc, len) = export_sealed(session, wrap, epoch, &mut buf);
    assert!(rc > 0, "export failed with {} ({})", rc, error_name(rc));
    assert_eq!(rc as usize, len);
    buf.truncate(len);
    buf
}

fn import_sealed(blob: &[u8], wrap: &[u8; X25519_LEN], floor: u64) -> (i32, *mut CnPqSession) {
    let mut out: *mut CnPqSession = ptr::null_mut();
    // SAFETY: `blob` is a live slice passed with its true length and only read; `wrap` is a live
    // 32-byte array; `out` is a live aligned local valid for one pointer write.
    let rc = unsafe {
        cn_pq_session_import_sealed(
            blob.as_ptr(),
            blob.len(),
            wrap.as_ptr(),
            floor,
            &mut out as *mut *mut CnPqSession,
        )
    };
    (rc, out)
}

fn imported_session(blob: &[u8], wrap: &[u8; X25519_LEN], floor: u64) -> Session {
    let (rc, out) = import_sealed(blob, wrap, floor);
    assert_eq!(rc, 0, "a genuine blob above the floor must import");
    assert!(!out.is_null());
    Session(out)
}

fn store_new() -> PreKeyStore {
    let mut out: *mut CnPqPreKeyStore = ptr::null_mut();
    // SAFETY: `out` is a live aligned local valid for one pointer write.
    let rc = unsafe { cn_pq_prekey_store_new(&mut out as *mut *mut CnPqPreKeyStore) };
    assert_eq!(rc, 0);
    PreKeyStore(out)
}

fn store_generate(store: &PreKeyStore, id: u32) -> [u8; X25519_LEN] {
    let mut buf = [SENTINEL; X25519_LEN];
    let mut len = 0usize;
    // SAFETY: `store.0` is live and exclusively borrowed by this call; `buf` is valid for writes
    // of 32 bytes; `len` is a live aligned local distinct from `buf`.
    let rc =
        unsafe { cn_pq_prekey_store_generate(store.0, id, buf.as_mut_ptr(), buf.len(), &mut len) };
    assert_eq!(
        rc,
        X25519_LEN as i32,
        "generate failed with {}",
        error_name(rc)
    );
    assert_eq!(len, X25519_LEN);
    buf
}

fn store_insert(store: &PreKeyStore, id: u32, private: &[u8; X25519_LEN]) -> i32 {
    // SAFETY: `store.0` is live and exclusively borrowed; `private` is a live 32-byte array valid
    // for reads and is only copied.
    unsafe { cn_pq_prekey_store_insert(store.0, id, private.as_ptr()) }
}

fn store_public_key(store: &PreKeyStore, id: u32) -> (i32, [u8; X25519_LEN]) {
    let mut buf = [SENTINEL; X25519_LEN];
    let mut len = 0usize;
    // SAFETY: `store.0` is live and shared-borrowed; `buf` is valid for writes of 32 bytes; `len`
    // is a live aligned local distinct from `buf`.
    let rc = unsafe {
        cn_pq_prekey_store_public_key(store.0, id, buf.as_mut_ptr(), buf.len(), &mut len)
    };
    (rc, buf)
}

/// The `n` of a v4 packet's header (§4), which is how a test observes a consumed message number
/// without reading any session state.
fn message_number(packet: &[u8]) -> u32 {
    assert!(packet.len() >= V4_OVERHEAD);
    u32::from_be_bytes([
        packet[N_OFFSET],
        packet[N_OFFSET + 1],
        packet[N_OFFSET + 2],
        packet[N_OFFSET + 3],
    ])
}

// ------------------------------------------------------------------------------- fixtures

/// Both sides of a complete §5 handshake, produced through the ABI alone.
struct Pair {
    initiator: Identity,
    responder: Identity,
    a: Session,
    b: Session,
}

/// A pair with no one-time prekey: the simplest §5 handshake the protocol allows.
fn pair() -> Pair {
    let responder = identity_from_seed(&seed(0x40));
    let initiator = identity_from_seed(&seed(0x10));
    let bundle = bundle_new(&responder, SPK_ID, &SPK_PRIVATE, None);
    let (message, a) = initial_message(&initiator, &bundle);
    let b = accepted_session(&responder, SPK_ID, &SPK_PRIVATE, None, &message);
    Pair {
        initiator,
        responder,
        a,
        b,
    }
}

// ------------------------------------------------------------------------------- round trip

#[test]
fn a_full_session_round_trip_through_the_c_abi_alone() {
    // Identity → bundle bytes → initial message → accept, then several messages in both
    // directions, with and without user AAD. Nothing here touches the Rust API.
    let session = pair();
    assert_ne!(
        public_keys(&session.initiator),
        public_keys(&session.responder),
        "the two sides must be different identities"
    );

    // §3.1: the bundle is 1349 bytes without a one-time prekey, and its bytes parse back into a
    // verified bundle with the same fingerprint.
    let bytes = bundle_bytes(&bundle_new(&session.responder, SPK_ID, &SPK_PRIVATE, None));
    assert_eq!(bytes.len(), BUNDLE_LEN, "§3.1 total without an opk");
    let (rc, parsed) = bundle_from_bytes(&bytes);
    assert_eq!(
        rc,
        0,
        "a self-produced bundle must parse: {}",
        error_name(rc)
    );
    let parsed = parsed.expect("a successful parse yields a handle");
    // SAFETY: `parsed.0` is live and shared-borrowed; nothing is freed concurrently.
    assert_eq!(unsafe { cn_pq_prekey_bundle_verify(parsed.0) }, 0);
    let mut bundled = [SENTINEL; FINGERPRINT_LEN];
    let mut bundled_len = 0usize;
    // SAFETY: `parsed.0` is live and shared-borrowed; `bundled` is a live 32-byte buffer and
    // `bundled_len` a live aligned local distinct from it.
    assert_eq!(
        unsafe {
            cn_pq_prekey_bundle_fingerprint(
                parsed.0,
                bundled.as_mut_ptr(),
                bundled.len(),
                &mut bundled_len,
            )
        },
        FINGERPRINT_LEN as i32
    );
    assert_eq!(
        bundled.to_vec(),
        fingerprint(&session.responder),
        "the bundle's fingerprint is its identity's fingerprint (§3)"
    );
    assert_eq!(
        bundle_bytes(&parsed),
        bytes,
        "the encoding round-trips byte for byte"
    );

    // A speaks first: three rounds of A → B and B → A. Each round's first message opens a fresh
    // chain on the sender's side, so its `n` is 0.
    for round in 0..3u8 {
        let aad: &[u8] = if round % 2 == 0 {
            b"round-context"
        } else {
            b""
        };
        let plaintext = vec![b'A' + round; 4 + round as usize];
        let packet = seal(&session.a, &plaintext, aad);
        assert_eq!(
            message_number(&packet),
            0,
            "every round opens a fresh sending chain"
        );
        assert_eq!(opened(&session.b, &packet, aad), plaintext);

        // B can only answer once it has received something (§5.3).
        let reply = vec![b'a' + round; 3];
        let reply_aad: &[u8] = if round % 2 == 0 {
            b""
        } else {
            b"reply-context"
        };
        let reply_packet = seal(&session.b, &reply, reply_aad);
        assert_eq!(message_number(&reply_packet), 0);
        assert_eq!(opened(&session.a, &reply_packet, reply_aad), reply);
    }

    // Within one chain the message numbers advance, and an out-of-order delivery still works
    // through the skipped-key cache of §6.3.
    let first = seal(&session.a, b"first", b"");
    let second = seal(&session.a, b"second", b"");
    assert_eq!(message_number(&first), 0);
    assert_eq!(message_number(&second), 1);
    assert_eq!(opened(&session.b, &second, b""), b"second".to_vec());
    assert_eq!(
        opened(&session.b, &first, b""),
        b"first".to_vec(),
        "the skipped key kept the earlier message openable"
    );

    // An empty plaintext is a valid message and its packet is exactly the overhead.
    let empty = seal(&session.a, b"", b"");
    assert_eq!(empty.len(), V4_OVERHEAD);
    assert_eq!(opened(&session.b, &empty, b""), Vec::<u8>::new());

    // A replay is refused as a replay, not as a corrupt packet or an authentication failure.
    let (rc, plaintext) = open(&session.b, &empty, b"");
    assert_eq!(rc, code(Error::Repetido), "replay code");
    assert!(
        plaintext.is_empty(),
        "a refused open hands back no plaintext"
    );
}

#[test]
fn a_session_without_a_one_time_prekey_cannot_send_before_receiving() {
    // §5.3: the responder has no sending chain until the initiator's first message arrives, and
    // that is reported as its own code rather than as a replay or a corrupt packet.
    let session = pair();
    let mut buf = vec![SENTINEL; V4_OVERHEAD + 9];
    let mut len = 0usize;
    assert_eq!(
        try_seal(&session.b, b"too early", b"", &mut buf, &mut len),
        CN_PQ_ERR_NO_SENDING_CHAIN,
        "a responder cannot send before the first message"
    );
    assert_eq!(len, 0, "nothing was written and no size was reported");

    // The refusal changed nothing: B's first answer after receiving carries n = 0.
    let packet = seal(&session.a, b"hello", b"");
    assert_eq!(opened(&session.b, &packet, b""), b"hello".to_vec());
    let reply = seal(&session.b, b"answer", b"");
    assert_eq!(message_number(&reply), 0);
    assert_eq!(opened(&session.a, &reply, b""), b"answer".to_vec());
}

// ------------------------------------------------------------------------------- sizing

#[test]
fn a_rejected_seal_size_does_not_consume_a_message_number() {
    // T15's rule on the new surface: the required length is exact, the rejected call writes
    // nothing, and the retry produces the message number the caller expected — `n = 0`, not 1.
    let session = pair();
    let plaintext = b"seal-me";

    let mut tiny = [SENTINEL; 8];
    let mut len = 0usize;
    let rc = try_seal(&session.a, plaintext, b"ctx", &mut tiny, &mut len);
    assert_eq!(
        rc,
        code(Error::FfiParametroInvalido),
        "-16 on an undersized buffer"
    );
    assert_eq!(
        len,
        plaintext.len() + V4_OVERHEAD,
        "the exact required length is reported"
    );
    assert_eq!(tiny, [SENTINEL; 8], "the rejected call wrote nothing");

    // A null buffer is the documented size probe: same code, same reported length.
    let mut probe_len = 0usize;
    // SAFETY: `session.a.0` is live and exclusively borrowed; the inputs are live slices; a null
    // output buffer with capacity 0 is the documented probe form; `probe_len` is a live local.
    let probe = unsafe {
        cn_pq_session_seal(
            session.a.0,
            plaintext.as_ptr(),
            plaintext.len(),
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &mut probe_len,
        )
    };
    assert_eq!(probe, code(Error::FfiParametroInvalido));
    assert_eq!(probe_len, plaintext.len() + V4_OVERHEAD);

    // The retry seals the message the caller expected: the first of the chain.
    let packet = seal(&session.a, plaintext, b"ctx");
    assert_eq!(
        message_number(&packet),
        0,
        "two rejected seals consumed no message number"
    );
    assert_eq!(opened(&session.b, &packet, b"ctx"), plaintext.to_vec());
}

#[test]
fn a_rejected_open_size_does_not_commit_the_receive_plan() {
    // The receiving half of the same rule, and the more important one: a -16 must not reach
    // `SessionState::receive`, so the identical packet still opens on the retry instead of
    // coming back as a replay.
    let session = pair();
    let packet = seal(&session.a, b"plaintext", b"aad");
    let expected = b"plaintext".to_vec();

    let mut tiny = [SENTINEL; 3];
    let mut len = 0usize;
    let aad = b"aad";
    // SAFETY: `session.b.0` is live and exclusively borrowed; `packet` and `aad` are live slices
    // passed with their true lengths; `tiny` is a live buffer; `len` is a live aligned local
    // distinct from it.
    let rc = unsafe {
        cn_pq_session_open(
            session.b.0,
            packet.as_ptr(),
            packet.len(),
            aad.as_ptr(),
            aad.len(),
            tiny.as_mut_ptr(),
            tiny.len(),
            &mut len,
        )
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(
        len,
        expected.len(),
        "the exact plaintext length is reported"
    );
    assert_eq!(tiny, [SENTINEL; 3], "the rejected call wrote nothing");

    assert_eq!(
        opened(&session.b, &packet, aad),
        expected,
        "the retry opens the packet the -16 was for"
    );
    // And only now is the message spent.
    let (rc, _) = open(&session.b, &packet, aad);
    assert_eq!(rc, code(Error::Repetido));
}

#[test]
fn the_size_probes_of_every_sized_output_are_exact_and_retryable() {
    // The remaining sized outputs: public keys, the identity seed, a signature, the bundle bytes,
    // the initial message and a stored public key. Each is probed with a null or zero-capacity
    // buffer and then retried with the reported length.
    let responder = identity_from_seed(&seed(0x40));
    let initiator = identity_from_seed(&seed(0x10));

    let mut len = 0usize;
    // SAFETY: `responder.0` is live and shared-borrowed; a null buffer with capacity 0 is the
    // probe form; `len` is a live aligned local.
    let rc = unsafe { cn_pq_identity_public_keys(responder.0, ptr::null_mut(), 0, &mut len) };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(len, PUBLIC_KEYS_LEN);
    assert_eq!(public_keys(&responder).len(), PUBLIC_KEYS_LEN);

    // The one secret that crosses the boundary follows the same rule, and a `-16` writes no key
    // material at all.
    let mut seed_len = 0usize;
    // SAFETY: `responder.0` is live; a null buffer with capacity 0 is the probe form.
    let rc = unsafe { cn_pq_identity_seed(responder.0, ptr::null_mut(), 0, &mut seed_len) };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(seed_len, IDENTITY_SEED_LEN);
    let mut tiny_seed = [SENTINEL; 8];
    // SAFETY: `responder.0` is live; `tiny_seed` is a live 8-byte buffer; `seed_len` is a live
    // aligned local distinct from it.
    let rc = unsafe {
        cn_pq_identity_seed(
            responder.0,
            tiny_seed.as_mut_ptr(),
            tiny_seed.len(),
            &mut seed_len,
        )
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(seed_len, IDENTITY_SEED_LEN);
    assert_eq!(tiny_seed, [SENTINEL; 8], "no key byte was written");
    assert_eq!(export_seed(&responder), seed(0x40).to_vec());

    // A signature is 64 bytes whatever the message length, and a rejected buffer signs nothing.
    let mut signature_len = 0usize;
    // SAFETY: `responder.0` is live; `b"message"` is a live slice; a null output buffer with
    // capacity 0 is the probe form.
    let rc = unsafe {
        cn_pq_identity_sign(
            responder.0,
            b"message".as_ptr(),
            b"message".len(),
            ptr::null_mut(),
            0,
            &mut signature_len,
        )
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(signature_len, SIGNATURE_LEN);
    let mut signature = [SENTINEL; SIGNATURE_LEN];
    // SAFETY: as above, with the correctly sized buffer.
    let rc = unsafe {
        cn_pq_identity_sign(
            responder.0,
            b"message".as_ptr(),
            b"message".len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
        )
    };
    assert_eq!(rc, SIGNATURE_LEN as i32);
    assert_ne!(signature, [SENTINEL; SIGNATURE_LEN]);

    // The bundle: 1349 without a one-time prekey, 1385 with one.
    let store = store_new();
    let opk_public = store_generate(&store, 3);
    let wrapped = bundle_new(&responder, SPK_ID, &SPK_PRIVATE, Some((&opk_public, 3)));
    let mut bundle_len = 0usize;
    let mut bundle_buf = vec![SENTINEL; BUNDLE_WITH_OPK_LEN];
    // SAFETY: `wrapped.0` is live and shared-borrowed; `bundle_buf` is a live buffer with
    // capacity 0, which is the probe form; `bundle_len` is a live aligned local.
    let rc = unsafe {
        cn_pq_prekey_bundle_to_bytes(wrapped.0, bundle_buf.as_mut_ptr(), 0, &mut bundle_len)
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(bundle_len, BUNDLE_WITH_OPK_LEN);
    assert_eq!(bundle_buf[0], SENTINEL, "the probe wrote nothing");
    assert_eq!(bundle_bytes(&wrapped).len(), BUNDLE_WITH_OPK_LEN);
    assert_eq!(
        bundle_bytes(&bundle_new(&responder, SPK_ID, &SPK_PRIVATE, None)).len(),
        BUNDLE_LEN
    );

    // The initial message: 2454 bytes without a one-time prekey, 2458 with one, and a rejected
    // handshake allocates no session.
    let plain_bundle = bundle_new(&responder, SPK_ID, &SPK_PRIVATE, None);
    let mut message_len = 0usize;
    let mut session_out: *mut CnPqSession = ptr::null_mut();
    // SAFETY: both handles are live and shared-borrowed; a capacity of 0 is the probe form;
    // `message_len` and `session_out` are live locals, distinct from each other and from the
    // (unused) buffer.
    let rc = unsafe {
        cn_pq_initial_message(
            initiator.0,
            plain_bundle.0,
            ptr::null_mut(),
            0,
            &mut message_len,
            &mut session_out as *mut *mut CnPqSession,
        )
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(message_len, INITIAL_MESSAGE_LEN);
    assert!(
        session_out.is_null(),
        "a rejected handshake allocates no session"
    );
    let (message, session) = initial_message(&initiator, &plain_bundle);
    assert_eq!(message.len(), INITIAL_MESSAGE_LEN);

    // The one-time-prekey variant is four bytes longer, decided before the handshake runs.
    let initiator_two = identity_from_seed(&seed(0x11));
    let mut with_opk_len = 0usize;
    let mut session_out: *mut CnPqSession = ptr::null_mut();
    // SAFETY: as above, with the opk-carrying bundle and a null buffer.
    let rc = unsafe {
        cn_pq_initial_message(
            initiator_two.0,
            wrapped.0,
            ptr::null_mut(),
            0,
            &mut with_opk_len,
            &mut session_out as *mut *mut CnPqSession,
        )
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(with_opk_len, INITIAL_MESSAGE_WITH_OPK_LEN);
    assert!(session_out.is_null());

    // The stored public key of a one-time prekey: 32 bytes.
    let (rc, public) = store_public_key(&store, 3);
    assert_eq!(rc, X25519_LEN as i32);
    assert_eq!(public, opk_public);
    // SAFETY: `session` is a live handle this test owns and does not use further.
    drop(session);
}

#[test]
fn a_rejected_store_size_generates_no_key() {
    // The one place where a `-16` could silently burn a prekey: generation mutates the store, so
    // the capacity is settled first and nothing is generated when it fails.
    let store = store_new();
    let mut tiny = [SENTINEL; 4];
    let mut len = 0usize;
    // SAFETY: `store.0` is live and exclusively borrowed; `tiny` is a live buffer; `len` is a
    // live aligned local distinct from it.
    let rc = unsafe {
        cn_pq_prekey_store_generate(store.0, 11, tiny.as_mut_ptr(), tiny.len(), &mut len)
    };
    assert_eq!(rc, code(Error::FfiParametroInvalido));
    assert_eq!(len, X25519_LEN);
    assert_eq!(tiny, [SENTINEL; 4], "nothing was written");

    // The id was not created: the retry with a correctly sized buffer succeeds, which it would
    // not if the rejected call had already claimed it.
    let public = store_generate(&store, 11);
    assert_ne!(public, [0u8; X25519_LEN]);
    // A duplicate id is refused with its own code.
    let mut again = [SENTINEL; X25519_LEN];
    let mut again_len = 0usize;
    // SAFETY: `store.0` is live and exclusively borrowed; `again` is a live 32-byte buffer.
    let rc = unsafe {
        cn_pq_prekey_store_generate(store.0, 11, again.as_mut_ptr(), again.len(), &mut again_len)
    };
    assert_eq!(rc, CN_PQ_ERR_PREKEY_DUPLICATE);
    assert_eq!(again, [SENTINEL; X25519_LEN]);
}

// ------------------------------------------------------------------------------- bad input

#[test]
fn null_pointers_zero_lengths_and_undersized_buffers_return_documented_codes() {
    let identity = identity_from_seed(&seed(0x40));
    let bundle = bundle_new(&identity, SPK_ID, &SPK_PRIVATE, None);
    let (message, session) = initial_message(&identity_from_seed(&seed(0x10)), &bundle);
    let packet = seal(&session, b"x", b"");
    let mut sink = [SENTINEL; 64];
    let mut len = 0usize;

    // Null handles are always -16, never a dereference.
    // SAFETY: every argument is null or a live local; each call is expected to reject before
    // touching anything.
    unsafe {
        assert_eq!(
            cn_pq_identity_public_keys(ptr::null(), sink.as_mut_ptr(), sink.len(), &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_identity_fingerprint(ptr::null(), sink.as_mut_ptr(), sink.len(), &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_identity_seed(ptr::null(), sink.as_mut_ptr(), sink.len(), &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_identity_sign(
                ptr::null(),
                b"m".as_ptr(),
                1,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len
            ),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_bundle_verify(ptr::null()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_bundle_to_bytes(ptr::null(), sink.as_mut_ptr(), sink.len(), &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_bundle_fingerprint(ptr::null(), sink.as_mut_ptr(), sink.len(), &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_store_public_key(ptr::null(), 1, sink.as_mut_ptr(), sink.len(), &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_session_seal(
                ptr::null_mut(),
                b"x".as_ptr(),
                1,
                ptr::null(),
                0,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len
            ),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_session_open(
                ptr::null_mut(),
                packet.as_ptr(),
                packet.len(),
                ptr::null(),
                0,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len
            ),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_session_export_sealed(
                ptr::null(),
                WRAP.as_ptr(),
                1,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len
            ),
            code(Error::FfiParametroInvalido)
        );
    }

    // A null out-pointer is -16 for every constructor, and nothing is allocated.
    let seed_bytes = seed(0x40);
    // SAFETY: every out-pointer is null here and each call rejects it first; the seed slice is
    // live and passed with its true length.
    unsafe {
        assert_eq!(
            cn_pq_identity_generate(ptr::null_mut()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_identity_from_seed(seed_bytes.as_ptr(), seed_bytes.len(), ptr::null_mut()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_store_new(ptr::null_mut()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_bundle_from_bytes(b"x".as_ptr(), 1, ptr::null_mut()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_session_import_sealed(b"x".as_ptr(), 1, WRAP.as_ptr(), 0, ptr::null_mut()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_initial_message(
                identity.0,
                bundle.0,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len,
                ptr::null_mut()
            ),
            code(Error::FfiParametroInvalido)
        );
        // A null length out-pointer is -16 even when the buffer is fine.
        assert_eq!(
            cn_pq_identity_fingerprint(identity.0, sink.as_mut_ptr(), sink.len(), ptr::null_mut()),
            code(Error::FfiParametroInvalido)
        );
    }

    // A wrong seed length is a bad argument (-16), not a corrupt record; a null seed with a
    // non-zero length likewise.
    let mut out_identity: *mut CnPqIdentity = ptr::null_mut();
    let long_seed = [0x11u8; IDENTITY_SEED_LEN + 1];
    // SAFETY: `long_seed` is a live buffer passed with its true length (which is the wrong length
    // for a seed, so the callee rejects it), and `out_identity` is a live local.
    let wrong_length = unsafe {
        cn_pq_identity_from_seed(
            long_seed.as_ptr(),
            long_seed.len(),
            &mut out_identity as *mut *mut CnPqIdentity,
        )
    };
    assert_eq!(wrong_length, code(Error::FfiParametroInvalido));
    assert!(out_identity.is_null());
    // SAFETY: as above, with a null pointer and a non-zero length.
    let null_seed = unsafe {
        cn_pq_identity_from_seed(
            ptr::null(),
            IDENTITY_SEED_LEN,
            &mut out_identity as *mut *mut CnPqIdentity,
        )
    };
    assert_eq!(null_seed, code(Error::FfiParametroInvalido));
    assert!(out_identity.is_null());

    // A null input with a non-zero length is rejected before any slice is formed.
    // SAFETY: `session.0` is live and exclusively borrowed; the packet pointer is null with a
    // non-zero length, which the contract rejects.
    unsafe {
        assert_eq!(
            cn_pq_session_open(
                session.0,
                ptr::null(),
                8,
                ptr::null(),
                0,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len
            ),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_store_insert(ptr::null_mut(), 1, SPK_PRIVATE.as_ptr()),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_prekey_store_generate(ptr::null_mut(), 1, sink.as_mut_ptr(), 32, &mut len),
            code(Error::FfiParametroInvalido)
        );
        assert_eq!(
            cn_pq_accept_initial(
                identity.0,
                SPK_ID,
                SPK_PRIVATE.as_ptr(),
                ptr::null_mut(),
                message.as_ptr(),
                message.len(),
                ptr::null_mut()
            ),
            code(Error::FfiParametroInvalido)
        );
    }
}

#[test]
fn a_truncated_and_a_mangled_packet_are_rejected_without_panicking() {
    let session = pair();
    let packet = seal(&session.a, b"payload", b"aad");

    // Short of the fixed header plus tag: corrupt, `-2`, decided before any parse.
    for length in [0usize, 1, 41, 57] {
        let (rc, _) = open(&session.b, &packet[..length], b"aad");
        assert_eq!(
            rc,
            code(Error::PaqueteCorrupto),
            "a {length}-byte packet is corrupt"
        );
        let (rc, _) = open(&session.b, &vec![0u8; length], b"aad");
        assert_eq!(
            rc,
            code(Error::PaqueteCorrupto),
            "a zero-filled {length}-byte packet is corrupt"
        );
    }

    // One byte short of a valid packet moves the tag, so the AEAD refuses it: §4 says an appended
    // or removed byte is an authentication failure, not a framing error (E22).
    let (rc, _) = open(&session.b, &packet[..packet.len() - 1], b"aad");
    assert_eq!(rc, code(Error::Autenticacion), "truncated by one byte");

    // A flipped ciphertext byte is an authentication failure.
    let mut mangled = packet.clone();
    let last = mangled.len() - 1;
    mangled[last] ^= 0x01;
    let (rc, _) = open(&session.b, &mangled, b"aad");
    assert_eq!(rc, code(Error::Autenticacion));

    // A flipped byte of `dh_pub` is authenticated too, so it fails as an authentication failure.
    let mut mangled_header = packet.clone();
    mangled_header[2] ^= 0x01;
    let (rc, _) = open(&session.b, &mangled_header, b"aad");
    assert_eq!(rc, code(Error::Autenticacion));

    // A header that claims a huge `n` is refused by the §6.3 skip bound before any AEAD work:
    // deriving 16 million message keys is not something a header may ask for.
    let mut huge_skip = packet.clone();
    huge_skip[N_OFFSET] ^= 0x01;
    let (rc, _) = open(&session.b, &huge_skip, b"aad");
    assert_eq!(
        rc,
        cripto_endevs_comunity::ffi::pq::CN_PQ_ERR_SKIP_LIMIT_EXCEEDED
    );

    // An unsupported version byte is its own code, from the header parser (§4).
    let mut wrong_version = packet.clone();
    wrong_version[0] = 3;
    let (rc, _) = open(&session.b, &wrong_version, b"aad");
    assert_eq!(rc, code(Error::VersionNoSoportada(3)));

    // A reserved flags bit is rejected instead of ignored (§4 defines only bit 1).
    let mut wrong_flags = packet.clone();
    wrong_flags[1] |= 0x01;
    let (rc, _) = open(&session.b, &wrong_flags, b"aad");
    assert_eq!(rc, code(Error::PaqueteCorrupto));

    // A wrong AAD is an authentication failure, and the packet is still intact afterwards.
    let (rc, _) = open(&session.b, &packet, b"wrong-aad");
    assert_eq!(rc, code(Error::Autenticacion));
    assert_eq!(opened(&session.b, &packet, b"aad"), b"payload".to_vec());

    // `n = u32::MAX` is not a message number (§4) and has its own code.
    let mut out_of_range = packet.clone();
    out_of_range[N_OFFSET..N_OFFSET + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    let (rc, _) = open(&session.b, &out_of_range, b"aad");
    assert_eq!(rc, CN_PQ_ERR_MESSAGE_NUMBER_OUT_OF_RANGE);
}

#[test]
fn garbage_input_never_panics_on_any_parser() {
    // A sweep over every length a caller can plausibly hand over, on the three parsers that take
    // attacker-reachable bytes. A panic in an `extern "C"` function aborts this process, so the
    // assertion that matters is that the test reaches the end.
    let identity = identity_from_seed(&seed(0x40));
    let bundle = bundle_new(&identity, SPK_ID, &SPK_PRIVATE, None);
    let (_message, session) = initial_message(&identity_from_seed(&seed(0x10)), &bundle);
    let mut sink = vec![SENTINEL; 256];
    let mut len = 0usize;

    for length in 0..=200usize {
        let bytes: Vec<u8> = (0..length)
            .map(|index| (index as u8).wrapping_mul(29))
            .collect();

        let (rc, handle) = bundle_from_bytes(&bytes);
        assert!(rc < 0, "a {length}-byte bundle must be rejected, got {rc}");
        assert!(handle.is_none());

        let (rc, out) = import_sealed(&bytes, &WRAP, 0);
        assert!(rc < 0, "a {length}-byte blob must be rejected, got {rc}");
        assert!(out.is_null());

        // SAFETY: `session.0` is live and exclusively borrowed; `bytes` is a live slice passed
        // with its true length; `sink` is valid for writes of its length; `len` is a live local
        // distinct from `sink`.
        let rc = unsafe {
            cn_pq_session_open(
                session.0,
                bytes.as_ptr(),
                bytes.len(),
                ptr::null(),
                0,
                sink.as_mut_ptr(),
                sink.len(),
                &mut len,
            )
        };
        assert!(rc < 0, "a {length}-byte packet must be rejected, got {rc}");
        assert_eq!(sink[0], SENTINEL, "a rejected open writes nothing");
    }
}

// ------------------------------------------------------------------------------- identity

#[test]
fn the_identity_seed_round_trips_and_matches_the_rust_fingerprint() {
    use cripto_endevs_comunity::pq::Identity as RustIdentity;

    // seed → identity → seed reproduces the same public keys, and the ABI's fingerprint is the
    // Rust API's for the same seed.
    let seed_bytes = seed(0x33);
    let identity = identity_from_seed(&seed_bytes);
    let exported = export_seed(&identity);
    assert_eq!(exported, seed_bytes.to_vec(), "§3.3 is verbatim");

    let rebuilt = identity_from_seed(&exported.clone().try_into().expect("128 bytes"));
    assert_eq!(public_keys(&identity), public_keys(&rebuilt));
    assert_eq!(fingerprint(&identity), fingerprint(&rebuilt));

    // Cross-check against the Rust API for the same seed, so the ABI cannot drift from it.
    let reference = RustIdentity::from_seed(&seed_bytes);
    assert_eq!(fingerprint(&identity), reference.fingerprint().to_vec());
    let public = public_keys(&identity);
    assert_eq!(&public[..X25519_LEN], &reference.dh_public());
    assert_eq!(
        &public[X25519_LEN..PUBLIC_KEYS_LEN - X25519_LEN],
        reference.kem_encapsulation_key().as_slice()
    );
    assert_eq!(
        &public[PUBLIC_KEYS_LEN - X25519_LEN..],
        &reference.signing_public()
    );

    // A signature over the same message is the same 64 bytes the Rust API produces.
    let mut signature = [SENTINEL; SIGNATURE_LEN];
    let mut signature_len = 0usize;
    // SAFETY: `identity.0` is live and shared-borrowed; the message and the output buffer are
    // live locals with their true lengths; `signature_len` is a live aligned local distinct from
    // the buffer.
    let rc = unsafe {
        cn_pq_identity_sign(
            identity.0,
            b"transcript".as_ptr(),
            b"transcript".len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
        )
    };
    assert_eq!(rc, SIGNATURE_LEN as i32);
    assert_eq!(signature.to_vec(), reference.sign(b"transcript").to_vec());

    // A generated identity exports a 128-byte seed that rebuilds it exactly.
    let generated = identity_generate();
    let generated_seed = export_seed(&generated);
    assert_eq!(generated_seed.len(), IDENTITY_SEED_LEN);
    assert_ne!(
        generated_seed,
        vec![0u8; IDENTITY_SEED_LEN],
        "the entropy source produced a zero seed"
    );
    let rebuilt_generated =
        identity_from_seed(&generated_seed.clone().try_into().expect("128 bytes"));
    assert_eq!(public_keys(&generated), public_keys(&rebuilt_generated));
}

// ------------------------------------------------------------------------------- sealed state

#[test]
fn the_sealed_state_path_round_trips_with_a_rollback_floor() {
    let session = pair();

    // One message, so the exported state carries both a chain and a receiving position.
    let first = seal(&session.a, b"m0", b"");
    assert_eq!(opened(&session.b, &first, b""), b"m0".to_vec());

    // The blob size is not a function of the arguments, so the probe reports it and the retry
    // with the reported size succeeds. Export mutates nothing, which is what makes that safe.
    let mut probe = [SENTINEL; 0];
    let (rc, reported) = export_sealed(&session.b, &WRAP, 1, &mut probe);
    assert_eq!(
        rc,
        code(Error::FfiParametroInvalido),
        "a null buffer is a probe"
    );
    assert!(
        (MIN_SEALED_STATE_LEN..=MAX_SEALED_STATE_LEN).contains(&reported),
        "§7 bounds are {MIN_SEALED_STATE_LEN}..={MAX_SEALED_STATE_LEN}, got {reported}"
    );

    let blob_one = sealed_state(&session.b, &WRAP, 1);
    assert_eq!(blob_one.len(), reported);
    let blob_two = sealed_state(&session.b, &WRAP, 2);
    assert_ne!(
        blob_one, blob_two,
        "every export draws a fresh nonce, so equal states give unequal bytes"
    );

    // A restored session continues the conversation where the export left it.
    let restored = imported_session(&blob_one, &WRAP, 0);
    let second = seal(&session.a, b"m1", b"ctx");
    assert_eq!(opened(&restored, &second, b"ctx"), b"m1".to_vec());

    // The rollback floor: an epoch that is not strictly greater is refused as a rollback, never
    // as a corrupt blob, and replaying the older blob is refused too.
    let (rc, out) = import_sealed(&blob_one, &WRAP, 2);
    assert_eq!(
        rc, CN_PQ_ERR_STALE_STATE,
        "a replayed blob is below the floor"
    );
    assert!(out.is_null(), "a rejected import allocates nothing");
    let (rc, out) = import_sealed(&blob_two, &WRAP, 2);
    assert_eq!(rc, CN_PQ_ERR_STALE_STATE, "the floor compares strictly");
    assert!(out.is_null());
    // The same blob is accepted once the floor is below its epoch.
    let accepted = imported_session(&blob_two, &WRAP, 1);
    drop(accepted);

    // A wrong wrap key and an edited blob are authentication failures (§7 keeps "not for me"
    // apart from "corrupted" and from "rolled back").
    let wrong_key = [0x11u8; X25519_LEN];
    let (rc, out) = import_sealed(&blob_one, &wrong_key, 0);
    assert_eq!(rc, code(Error::Autenticacion));
    assert!(out.is_null());
    let mut edited = blob_one.clone();
    let last = edited.len() - 1;
    edited[last] ^= 0x01;
    let (rc, out) = import_sealed(&edited, &WRAP, 0);
    assert_eq!(rc, code(Error::Autenticacion));
    assert!(out.is_null());
    // A truncated blob one byte short of a complete tag is an authentication failure (§7 has no
    // ciphertext length field, so the tag is what catches it); a blob below the minimum framing
    // length is refused before any decryption.
    let (rc, out) = import_sealed(&blob_one[..blob_one.len() - 1], &WRAP, 0);
    assert_eq!(rc, code(Error::Autenticacion));
    assert!(out.is_null());
    let (rc, out) = import_sealed(&blob_one[..MIN_SEALED_STATE_LEN - 1], &WRAP, 0);
    assert_eq!(rc, code(Error::PaqueteCorrupto));
    assert!(out.is_null());
    // So is a blob that is not a state at all.
    let (rc, out) = import_sealed(b"CNPS", &WRAP, 0);
    assert_eq!(rc, code(Error::PaqueteCorrupto));
    assert!(out.is_null());
}

// ------------------------------------------------------------------------------- prekeys

#[test]
fn a_one_time_prekey_is_consumed_exactly_once() {
    let store = store_new();
    let responder = identity_from_seed(&seed(0x40));
    let initiator = identity_from_seed(&seed(0x10));
    let opk_id = 7u32;
    let opk_public = store_generate(&store, opk_id);

    // The public half the store serves is the one the bundle publishes, and the bundle bytes are
    // the longer of the two §3.1 sizes.
    let (rc, served) = store_public_key(&store, opk_id);
    assert_eq!(rc, X25519_LEN as i32);
    assert_eq!(served, opk_public);
    let bundle = bundle_new(
        &responder,
        SPK_ID,
        &SPK_PRIVATE,
        Some((&opk_public, opk_id)),
    );
    assert_eq!(bundle_bytes(&bundle).len(), BUNDLE_WITH_OPK_LEN);

    // Without a store the message cannot be served, and that is its own code. This refusal
    // consumes nothing, which the successful accept below proves.
    let (message, a) = initial_message(&initiator, &bundle);
    assert_eq!(message.len(), INITIAL_MESSAGE_WITH_OPK_LEN);
    let (rc, out) = accept_initial(&responder, SPK_ID, &SPK_PRIVATE, None, &message);
    assert_eq!(rc, CN_PQ_ERR_PREKEY_NOT_FOUND);
    assert!(out.is_null());

    // With the store it succeeds and spends the key.
    let b = accepted_session(&responder, SPK_ID, &SPK_PRIVATE, Some(&store), &message);

    // A second accept of the same message is a reuse, not a cache miss (§3.2).
    let (rc, out) = accept_initial(&responder, SPK_ID, &SPK_PRIVATE, Some(&store), &message);
    assert_eq!(rc, CN_PQ_ERR_PREKEY_ALREADY_USED);
    assert!(out.is_null());
    let (rc, _) = store_public_key(&store, opk_id);
    assert_eq!(
        rc, CN_PQ_ERR_PREKEY_NOT_FOUND,
        "a spent id serves no public key"
    );

    // The session built from the one-time prekey works in both directions.
    let packet = seal(&a, b"with-opk", b"opk");
    assert_eq!(opened(&b, &packet, b"opk"), b"with-opk".to_vec());
    let reply = seal(&b, b"reply", b"");
    assert_eq!(opened(&a, &reply, b""), b"reply".to_vec());
}

#[test]
fn a_forged_message_does_not_spend_a_one_time_prekey() {
    // Part 1 — this reverses a decision that used to be pinned here (feature log E37). The old
    // behaviour consulted the store before §5.2's confirmation was authenticated, so a message
    // that named an unconsumed one-time prekey spent it even when authentication then failed.
    // The stated reasoning was that the damage was availability only.
    //
    // That premise does not hold. An attacker who can send bytes can drain a responder's whole
    // stock of one-time prekeys and push every later handshake onto the signed-prekey-only shape,
    // which loses one-time post-quantum forward secrecy for the first message — the
    // harvest-now-decrypt-later exposure this crate exists to reduce. That is a confidentiality
    // loss reached by an availability attack, and it costs the attacker one `-4` per attempt.
    //
    // So the store is peeked to verify and consumed only on success. The cost of the reversal is
    // honest and recorded: a forged message now does full handshake work without spending
    // anything, so the caller must apply its own attempt budget. A consumed prekey used to be a
    // crude rate limiter; it was a bad one, because it let an outsider strip forward secrecy.
    let store = store_new();
    let responder = identity_from_seed(&seed(0x40));
    let initiator = identity_from_seed(&seed(0x10));
    let opk_id = 11u32;
    let opk_public = store_generate(&store, opk_id);
    let bundle = bundle_new(
        &responder,
        SPK_ID,
        &SPK_PRIVATE,
        Some((&opk_public, opk_id)),
    );
    let (message, a) = initial_message(&initiator, &bundle);

    // Flip the last byte. The initial message ends with the §5.2.1 confirmation ciphertext, so
    // this destroys the AEAD tag: the bytes still frame and still name the same prekey ids, and
    // only authentication fails.
    let mut forged = message.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;

    let (rc, out) = accept_initial(&responder, SPK_ID, &SPK_PRIVATE, Some(&store), &forged);
    assert_eq!(
        rc,
        code(Error::Autenticacion),
        "a flipped confirmation tag is an authentication failure ({})",
        error_name(rc)
    );
    assert!(out.is_null(), "a rejected handshake yields no session");

    // …and the prekey that message named is still servable, because a forgery must cost nothing.
    let (rc, still) = store_public_key(&store, opk_id);
    assert_eq!(
        rc, X25519_LEN as i32,
        "a forged message must not spend the prekey it named"
    );
    assert_eq!(still, opk_public, "the key is untouched, not just present");

    // The genuine message still uses that prekey, and acceptance is what spends it.
    let _b = accepted_session(&responder, SPK_ID, &SPK_PRIVATE, Some(&store), &message);
    let (rc, _) = store_public_key(&store, opk_id);
    assert_eq!(
        rc, CN_PQ_ERR_PREKEY_NOT_FOUND,
        "acceptance is what spends the prekey"
    );
    drop(a);

    // Part 2 — a responder whose one-time prekeys really are gone (legitimate exhaustion, not a
    // drain) still serves a first-class handshake: no one-time prekey in the bundle, no store at
    // all, and a session that carries messages both ways. Only the one-time forward secrecy is
    // lost. This part is unchanged by the reversal above; it is what makes the drain a degradation
    // rather than an outage.
    let fresh_bundle = bundle_new(&responder, SPK_ID, &SPK_PRIVATE, None);
    assert_eq!(
        bundle_bytes(&fresh_bundle).len(),
        BUNDLE_LEN,
        "§3.1 without an opk"
    );
    let (fresh_message, a) = initial_message(&initiator, &fresh_bundle);
    assert_eq!(
        fresh_message.len(),
        INITIAL_MESSAGE_LEN,
        "§5.2.1 without an opk id"
    );
    let b = accepted_session(&responder, SPK_ID, &SPK_PRIVATE, None, &fresh_message);

    let packet = seal(&a, b"signed-prekey-only", b"spk-only");
    assert_eq!(
        opened(&b, &packet, b"spk-only"),
        b"signed-prekey-only".to_vec()
    );
    let reply = seal(&b, b"and it answers", b"");
    assert_eq!(opened(&a, &reply, b""), b"and it answers".to_vec());
}

#[test]
fn a_caller_supplied_one_time_prekey_is_imported_and_never_overwritten() {
    let store = store_new();
    let private = [0x77u8; X25519_LEN];
    assert_eq!(store_insert(&store, 42, &private), 0);
    let (rc, derived) = store_public_key(&store, 42);
    assert_eq!(rc, X25519_LEN as i32);
    assert_ne!(derived, [0u8; X25519_LEN]);

    // Inserting the same id again is a duplicate, and never overwrites the held key.
    assert_eq!(
        store_insert(&store, 42, &[0x78u8; X25519_LEN]),
        CN_PQ_ERR_PREKEY_DUPLICATE
    );
    let (_, still) = store_public_key(&store, 42);
    assert_eq!(still, derived);

    // The imported prekey serves a bundle and a handshake, exactly like a generated one.
    let responder = identity_from_seed(&seed(0x40));
    let initiator = identity_from_seed(&seed(0x10));
    let bundle = bundle_new(&responder, SPK_ID, &SPK_PRIVATE, Some((&derived, 42)));
    let (message, a) = initial_message(&initiator, &bundle);
    let b = accepted_session(&responder, SPK_ID, &SPK_PRIVATE, Some(&store), &message);
    let packet = seal(&a, b"imported-opk", b"");
    assert_eq!(opened(&b, &packet, b""), b"imported-opk".to_vec());
}

#[test]
fn a_message_addressed_to_a_different_signed_prekey_is_refused() {
    // §5.2: the responder checks the `spk_id` the message names against the prekey it holds.
    let responder = identity_from_seed(&seed(0x40));
    let initiator = identity_from_seed(&seed(0x10));
    let bundle = bundle_new(&responder, SPK_ID + 1, &SPK_PRIVATE, None);
    let (message, a) = initial_message(&initiator, &bundle);

    let (rc, out) = accept_initial(&responder, SPK_ID, &SPK_PRIVATE, None, &message);
    assert_eq!(rc, CN_PQ_ERR_PREKEY_NOT_FOUND, "spk_id mismatch");
    assert!(out.is_null());

    // A truncated initial message is corrupt, and a tampered one fails authentication.
    let (rc, out) = accept_initial(&responder, SPK_ID + 1, &SPK_PRIVATE, None, &message[..10]);
    assert_eq!(rc, code(Error::PaqueteCorrupto));
    assert!(out.is_null());
    let mut tampered = message.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let (rc, out) = accept_initial(&responder, SPK_ID + 1, &SPK_PRIVATE, None, &tampered);
    assert_eq!(rc, code(Error::Autenticacion));
    assert!(out.is_null());

    // The genuine message still succeeds afterwards, so none of the refusals consumed it.
    let b = accepted_session(&responder, SPK_ID + 1, &SPK_PRIVATE, None, &message);
    let packet = seal(&a, b"ok", b"");
    assert_eq!(opened(&b, &packet, b""), b"ok".to_vec());
}

// ------------------------------------------------------------------------------- error names

#[test]
fn every_documented_code_has_its_own_name() {
    use cripto_endevs_comunity::ffi::pq::{
        CN_PQ_ERR_CHAIN_EXHAUSTED, CN_PQ_ERR_ENTROPY_UNAVAILABLE, CN_PQ_ERR_INVALID_KEY,
        CN_PQ_ERR_INVALID_SIGNATURE, CN_PQ_ERR_NO_RECEIVING_CHAIN, CN_PQ_ERR_NON_CONTRIBUTORY_KEY,
        CN_PQ_ERR_PUBLIC_KEY_MISMATCH, CN_PQ_ERR_SKIP_LIMIT_EXCEEDED,
    };

    // The shared names of `src/error.rs`, then every `pq` code. A caller logs these, so a code
    // without a name — or two codes sharing one — is a real defect, not a cosmetic one.
    let expected = [
        (0, "CN_OK"),
        (code(Error::Base64(String::new())), "CN_ERR_BASE64"),
        (code(Error::PaqueteCorrupto), "CN_ERR_CORRUPT_PACKET"),
        (
            code(Error::VersionNoSoportada(3)),
            "CN_ERR_UNSUPPORTED_VERSION",
        ),
        (code(Error::Autenticacion), "CN_ERR_AUTH_FAILED"),
        (code(Error::Utf8), "CN_ERR_UTF8"),
        (code(Error::Cifrado), "CN_ERR_CIPHER_OVERFLOW"),
        (code(Error::SemillaInvalida), "CN_ERR_INVALID_SEED"),
        (code(Error::EnlaceInvalido), "CN_ERR_INVALID_LINK"),
        (code(Error::ModoInvalido), "CN_ERR_INVALID_MODE"),
        (code(Error::Repetido), "CN_ERR_REPLAY_DETECTED"),
        (code(Error::FueraDeOrden), "CN_ERR_OUT_OF_WINDOW"),
        (code(Error::EstadoSinReanudar), "CN_ERR_UNRESUMED_STATE"),
        (code(Error::TiempoExpiradoOInvalido), "CN_ERR_TIME_EXPIRED"),
        (code(Error::AadDemasiadoLargo), "CN_ERR_AAD_TOO_LONG"),
        (
            code(Error::IntegridadContextoCorrupta),
            "CN_ERR_INTEGRITY_CORRUPTED",
        ),
        (
            code(Error::FfiParametroInvalido),
            "CN_ERR_FFI_INVALID_PARAM",
        ),
        (CN_PQ_ERR_NO_SENDING_CHAIN, "CN_ERR_PQ_NO_SENDING_CHAIN"),
        (CN_PQ_ERR_NO_RECEIVING_CHAIN, "CN_ERR_PQ_NO_RECEIVING_CHAIN"),
        (
            CN_PQ_ERR_SKIP_LIMIT_EXCEEDED,
            "CN_ERR_PQ_SKIP_LIMIT_EXCEEDED",
        ),
        (CN_PQ_ERR_CHAIN_EXHAUSTED, "CN_ERR_PQ_CHAIN_EXHAUSTED"),
        (
            CN_PQ_ERR_MESSAGE_NUMBER_OUT_OF_RANGE,
            "CN_ERR_PQ_MESSAGE_NUMBER_OUT_OF_RANGE",
        ),
        (
            CN_PQ_ERR_NON_CONTRIBUTORY_KEY,
            "CN_ERR_PQ_NON_CONTRIBUTORY_KEY",
        ),
        (CN_PQ_ERR_INVALID_KEY, "CN_ERR_PQ_INVALID_KEY"),
        (CN_PQ_ERR_INVALID_SIGNATURE, "CN_ERR_PQ_INVALID_SIGNATURE"),
        (CN_PQ_ERR_PREKEY_NOT_FOUND, "CN_ERR_PQ_PREKEY_NOT_FOUND"),
        (
            CN_PQ_ERR_PREKEY_ALREADY_USED,
            "CN_ERR_PQ_PREKEY_ALREADY_USED",
        ),
        (CN_PQ_ERR_PREKEY_DUPLICATE, "CN_ERR_PQ_PREKEY_DUPLICATE"),
        (CN_PQ_ERR_STALE_STATE, "CN_ERR_PQ_STALE_STATE"),
        (
            CN_PQ_ERR_ENTROPY_UNAVAILABLE,
            "CN_ERR_PQ_ENTROPY_UNAVAILABLE",
        ),
        (
            CN_PQ_ERR_PUBLIC_KEY_MISMATCH,
            "CN_ERR_PQ_PUBLIC_KEY_MISMATCH",
        ),
    ];
    for (code, name) in expected {
        assert_eq!(error_name(code), name, "code {code}");
    }
    // A positive return is a byte count, so it is reported as success rather than as an error.
    assert_eq!(error_name(7), "CN_OK");

    // Names are unique, and anything outside the table is named as unknown rather than silently
    // mislabelled.
    let mut names: Vec<&str> = expected.iter().map(|(_, name)| *name).collect();
    names.sort_unstable();
    let total = names.len();
    names.dedup();
    assert_eq!(names.len(), total, "two codes share a name");
    // `-31..-34` used to answer "unknown" while this file's own doc claimed every returnable code
    // had a name. A caller that logs names saw "CN_ERR_UNKNOWN" for a panic.
    assert_eq!(error_name(-31), "CN_ERR_IO");
    assert_eq!(error_name(-32), "CN_ERR_MESSAGE_LIMIT");
    assert_eq!(error_name(-33), "CN_ERR_PANIC");
    assert_eq!(error_name(-34), "CN_ERR_CONCURRENT_USE");
    assert_eq!(error_name(-35), "CN_ERR_UNKNOWN");
    assert_eq!(error_name(-99), "CN_ERR_UNKNOWN");
    assert_eq!(error_name(i32::MIN), "CN_ERR_UNKNOWN");
}
