/*
 * CryptoNugget v0.5 - C/C++ Header for Universal FFI Integration
 *
 * C99, and consumable from C++, Go (cgo), Python (ctypes/cffi) and JNI: nothing here is C11-only and
 * every type is a fixed width. "Consumable" is not "wrapped". This header is the only binding C and
 * C++ have, and it is the source every other wrapper reads; see bindings/README.md for which
 * languages actually have one and which one CI executes.
 */
#ifndef CRYPTONUGGET_H
#define CRYPTONUGGET_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CnMeshHandle CnMeshHandle;

/* Error codes returned by FFI functions (< 0 on error) */
#define CN_OK                          0
#define CN_ERR_BASE64                 -1
#define CN_ERR_CORRUPT_PACKET         -2
#define CN_ERR_UNSUPPORTED_VERSION    -3
#define CN_ERR_AUTH_FAILED            -4
#define CN_ERR_UTF8                   -5
#define CN_ERR_CIPHER_OVERFLOW        -6
#define CN_ERR_INVALID_SEED           -7
#define CN_ERR_INVALID_LINK           -8
#define CN_ERR_INVALID_MODE           -9
#define CN_ERR_REPLAY_DETECTED       -10
#define CN_ERR_OUT_OF_WINDOW         -11
#define CN_ERR_UNRESUMED_STATE       -12
#define CN_ERR_TIME_EXPIRED          -13
#define CN_ERR_AAD_TOO_LONG          -14
#define CN_ERR_INTEGRITY_CORRUPTED   -15
#define CN_ERR_FFI_INVALID_PARAM     -16
#define CN_ERR_IO                    -31
#define CN_ERR_MESSAGE_LIMIT         -32  /* per-key message ceiling reached: open a new channel */
#define CN_ERR_PANIC                 -33  /* a panic was caught at the FFI boundary: a crate bug, not a caller bug */
#define CN_ERR_CONCURRENT_USE        -34  /* exclusive op found a shared one in flight, or vice versa */

/* Post-quantum Double Ratchet only (cn_pq_*, -17..-30). A pq failure with no
 * equivalent above gets its own code; cn_pq_error_name() names every one. */
#define CN_ERR_PQ_NO_SENDING_CHAIN         -17  /* no sending chain yet: receive first */
#define CN_ERR_PQ_NO_RECEIVING_CHAIN       -18  /* no receiving chain to advance */
#define CN_ERR_PQ_SKIP_LIMIT_EXCEEDED      -19  /* one step would skip > 1000 keys */
#define CN_ERR_PQ_CHAIN_EXHAUSTED          -20  /* chain full: re-establish the session */
#define CN_ERR_PQ_MESSAGE_NUMBER_OUT_OF_RANGE -21 /* n == u32::MAX is not a message */
#define CN_ERR_PQ_NON_CONTRIBUTORY_KEY     -22  /* X25519 gave an all-zero secret */
#define CN_ERR_PQ_INVALID_KEY              -23  /* malformed / non-canonical key */
#define CN_ERR_PQ_INVALID_SIGNATURE        -24  /* a signature did not verify */
#define CN_ERR_PQ_PREKEY_NOT_FOUND         -25  /* unknown prekey id */
#define CN_ERR_PQ_PREKEY_ALREADY_USED      -26  /* one-time prekey reused */
#define CN_ERR_PQ_PREKEY_DUPLICATE         -27  /* id already held by the store */
#define CN_ERR_PQ_STALE_STATE              -28  /* sealed state below the rollback floor */
#define CN_ERR_PQ_ENTROPY_UNAVAILABLE      -29  /* the OS entropy source failed */
#define CN_ERR_PQ_PUBLIC_KEY_MISMATCH      -30  /* key pair halves disagree */

int32_t cn_generate_master_seed(uint8_t* out_seed_32);

CnMeshHandle* cn_mesh_new(
    const uint8_t* seed_ptr,
    size_t seed_len,
    const uint8_t* context_ptr,
    size_t context_len,
    uint32_t node_id,
    uint64_t boot_epoch,
    uint64_t max_time_drift_ms
);

/* Same construction as cn_mesh_new, but reports *why* it failed instead of collapsing
 * every cause into a bare NULL: 0 on success (handle written to *out_handle), or a negative
 * code — CN_ERR_FFI_INVALID_PARAM for a bad pointer or length, CN_ERR_INVALID_SEED for a
 * rejected seed, CN_ERR_PANIC for a caught panic. On error *out_handle is left NULL. */
int32_t cn_mesh_new_ex(
    const uint8_t* seed_ptr,
    size_t seed_len,
    const uint8_t* context_ptr,
    size_t context_len,
    uint32_t node_id,
    uint64_t boot_epoch,
    uint64_t max_time_drift_ms,
    CnMeshHandle** out_handle
);

void cn_mesh_free(CnMeshHandle* handle);

int32_t cn_mesh_seal_realtime(
    const CnMeshHandle* handle,
    const uint8_t* plaintext_ptr,
    size_t plaintext_len,
    const uint8_t* aad_ptr,
    size_t aad_len,
    uint64_t now_ms,
    uint8_t* out_packet_buf,
    size_t out_packet_cap,
    size_t* out_packet_len
);

int32_t cn_mesh_open_realtime(
    const CnMeshHandle* handle,
    const uint8_t* packet_ptr,
    size_t packet_len,
    const uint8_t* aad_ptr,
    size_t aad_len,
    uint64_t now_ms,
    uint8_t* out_plaintext_buf,
    size_t out_plaintext_cap,
    size_t* out_plaintext_len
);

int32_t cn_mesh_open_persisted(
    const CnMeshHandle* handle,
    const uint8_t* packet_ptr,
    size_t packet_len,
    const uint8_t* aad_ptr,
    size_t aad_len,
    uint8_t* out_plaintext_buf,
    size_t out_plaintext_cap,
    size_t* out_plaintext_len
);

int32_t cn_mesh_seal_wal_frame(
    CnMeshHandle* handle,
    const uint8_t* plaintext_ptr,
    size_t plaintext_len,
    const uint8_t* aad_ptr,
    size_t aad_len,
    uint64_t now_ms,
    uint8_t* out_frame_buf,
    size_t out_frame_cap,
    size_t* out_frame_len
);

int32_t cn_mesh_export_dualslot_state(
    CnMeshHandle* handle,
    uint8_t* out_state_buf,
    size_t out_state_cap,
    size_t* out_state_len
);

int32_t cn_mesh_import_dualslot_state(
    CnMeshHandle* handle,
    const uint8_t* state_ptr,
    size_t state_len
);

int32_t cn_mesh_get_integrity_sha256(
    const CnMeshHandle* handle,
    uint8_t* out_sha256_32
);

/* ===========================================================================
 * Post-quantum Double Ratchet (docs/PROTOCOL.md §3-§7)
 * ===========================================================================
 *
 * Available when the crate is built with its default "pq" feature. A build made
 * with --no-default-features exports none of the symbols below.
 *
 * Rules this surface keeps, because they are what make it safe to call from a
 * foreign runtime:
 *
 *  - Opaque handles. Every CnPq* type is owned by the caller that received it and
 *    released exactly once with the matching _free. Never free()/delete it, never
 *    read its interior, never free it twice.
 *  - Operations, never secret getters. There is no way to read the root key,
 *    either chain key, a message key, the skipped-key cache or a ratchet private
 *    key. The ONE exception is cn_pq_identity_seed(), documented loudly below.
 *  - Sizing. Every output has an (out_buf, out_cap, out_len) triple. Pass NULL/0
 *    to learn the exact required size, or pass a buffer and get -16 plus that size
 *    if it is too small. A -16 never moves state: a rejected seal consumes no
 *    message number and a rejected open still opens the same packet on the retry.
 *  - No panics cross the boundary; every failure is one of the codes above, and
 *    cn_pq_error_name() turns a code into a static string you can log. There is no
 *    last-error state, so the name is safe to call from any thread at any time.
 *  - A return > 0 is a byte count, 0 is success where there is nothing to return,
 *    and anything negative is an error.
 */

typedef struct CnPqIdentity     CnPqIdentity;     /* §3 long-term identity */
typedef struct CnPqPreKeyBundle CnPqPreKeyBundle; /* §3.1 published bundle */
typedef struct CnPqSession      CnPqSession;      /* §6/§7 Double Ratchet session */
typedef struct CnPqPreKeyStore  CnPqPreKeyStore;  /* §3.2 one-time prekeys */

/* Sizes that are part of the wire format, so a caller can size buffers exactly. */
#define CN_PQ_IDENTITY_SEED_BYTES            128  /* ik_dh | ik_kem_seed | ik_sig */
#define CN_PQ_X25519_KEY_BYTES                32
#define CN_PQ_KEM_PUBLIC_KEY_BYTES          1184
#define CN_PQ_IDENTITY_PUBLIC_BYTES         1248  /* ik_dh | ik_kem | ik_sig */
#define CN_PQ_FINGERPRINT_BYTES               32
#define CN_PQ_SIGNATURE_BYTES                 64
#define CN_PQ_PREKEY_BUNDLE_BYTES           1349
#define CN_PQ_PREKEY_BUNDLE_WITH_OPK_BYTES  1385
#define CN_PQ_INITIAL_MESSAGE_BYTES         2454
#define CN_PQ_INITIAL_MESSAGE_WITH_OPK_BYTES 2458
#define CN_PQ_PACKET_OVERHEAD                 58  /* 42-byte header + 16-byte tag */
#define CN_PQ_MIN_SEALED_STATE_BYTES         154
#define CN_PQ_MAX_SEALED_STATE_BYTES      136250

/* Error naming ------------------------------------------------------------ */

/* Symbolic name of any code above, as a static NUL-terminated string. 0 and any
 * positive value answer "CN_OK"; an unknown negative answers "CN_ERR_UNKNOWN".
 * The string is static: never free it. */
const char* cn_pq_error_name(int32_t code);

/* Identity (§3, §3.3) ----------------------------------------------------- */

/* seed_len must be exactly 128. The seed is used verbatim and is NOT validated
 * for entropy: an identity built from a passphrase is only as strong as it is. */
int32_t cn_pq_identity_from_seed(const uint8_t* seed_ptr, size_t seed_len,
                                 CnPqIdentity** out_identity);
int32_t cn_pq_identity_generate(CnPqIdentity** out_identity);
void    cn_pq_identity_free(CnPqIdentity* identity);

/* Writes ik_dh(32) | ik_kem(1184) | ik_sig(32) into out_buf; *out_len is always
 * 1248. Public data: this is what a peer needs to reach the identity. */
int32_t cn_pq_identity_public_keys(const CnPqIdentity* identity,
                                   uint8_t* out_buf, size_t out_cap, size_t* out_len);

/* The §3 fingerprint a human compares OUT OF BAND, 32 bytes. A bundle that
 * parses proves nothing about its publisher; only this value does. */
int32_t cn_pq_identity_fingerprint(const CnPqIdentity* identity,
                                   uint8_t* out_buf, size_t out_cap, size_t* out_len);

/* !!! SECURITY !!! Exports the identity's 128-byte private seed.
 *
 * This is the ONLY secret the C ABI returns, and it exists because an application
 * cannot persist or migrate an identity without it. Anyone holding these bytes IS
 * this identity: they can accept new sessions addressed to it, and every future
 * message key derives from it. Persist it only under your own storage protection,
 * and zero the buffer when you are done with it. Nothing else in this header
 * exposes key material: sessions are sealed state (ciphertext) and nothing else. */
int32_t cn_pq_identity_seed(const CnPqIdentity* identity,
                            uint8_t* out_buf, size_t out_cap, size_t* out_len);

/* Ed25519 signature over message, exactly 64 bytes. */
int32_t cn_pq_identity_sign(const CnPqIdentity* identity,
                            const uint8_t* message_ptr, size_t message_len,
                            uint8_t* out_sig_buf, size_t out_sig_cap, size_t* out_sig_len);

/* Prekey bundle (§3.1) ---------------------------------------------------- */

/* Builds and signs a bundle. spk_secret_ptr is the 32-byte private half of the
 * signed prekey; its public half is derived here and signed with the identity key.
 * KEEP that secret: cn_pq_accept_initial() needs it. opk_public_ptr is NULL when
 * the bundle carries no one-time prekey, otherwise the 32-byte public half of a
 * key the store can still serve (usually from cn_pq_prekey_store_generate). */
int32_t cn_pq_prekey_bundle_new(const CnPqIdentity* identity, uint32_t spk_id,
                                const uint8_t* spk_secret_ptr,
                                const uint8_t* opk_public_ptr, uint32_t opk_id,
                                CnPqPreKeyBundle** out_bundle);

/* Parses and VERIFIES spk_sig before the bundle is usable. Reject codes: -2 wrong
 * length or tag, -23 bad key, -24 bad signature. */
int32_t cn_pq_prekey_bundle_from_bytes(const uint8_t* bytes_ptr, size_t bytes_len,
                                       CnPqPreKeyBundle** out_bundle);
int32_t cn_pq_prekey_bundle_to_bytes(const CnPqPreKeyBundle* bundle,
                                     uint8_t* out_buf, size_t out_cap, size_t* out_len);
int32_t cn_pq_prekey_bundle_verify(const CnPqPreKeyBundle* bundle);
int32_t cn_pq_prekey_bundle_fingerprint(const CnPqPreKeyBundle* bundle,
                                        uint8_t* out_buf, size_t out_cap, size_t* out_len);
void    cn_pq_prekey_bundle_free(CnPqPreKeyBundle* bundle);

/* One-time prekey store (§3.2) -------------------------------------------- */

int32_t cn_pq_prekey_store_new(CnPqPreKeyStore** out_store);
void    cn_pq_prekey_store_free(CnPqPreKeyStore* store);

/* Generates a key under id and writes its 32-byte public half. The secret stays
 * inside the store; -27 if id is already held, -26 if it was consumed. (-28 is
 * CN_ERR_PQ_STALE_STATE, which has nothing to do with prekeys.) */
int32_t cn_pq_prekey_store_generate(CnPqPreKeyStore* store, uint32_t id,
                                    uint8_t* out_buf, size_t out_cap, size_t* out_len);

/* Imports a 32-byte one-time-prekey secret you generated or persisted yourself. */
int32_t cn_pq_prekey_store_insert(CnPqPreKeyStore* store, uint32_t id,
                                  const uint8_t* secret_ptr);
int32_t cn_pq_prekey_store_public_key(const CnPqPreKeyStore* store, uint32_t id,
                                      uint8_t* out_buf, size_t out_cap, size_t* out_len);

/* Initial handshake (§5) -------------------------------------------------- */

/* Initiator: writes the initial message (2454 or 2458 bytes, decided by the
 * bundle) and hands back the matching session. A -16 draws no entropy and
 * allocates nothing. */
int32_t cn_pq_initial_message(const CnPqIdentity* initiator, const CnPqPreKeyBundle* bundle,
                              uint8_t* out_message_buf, size_t out_message_cap,
                              size_t* out_message_len, CnPqSession** out_session);

/* Responder: verifies the initial message and hands back the session.
 *
 * one_time_prekeys may be NULL, and then a message that names a one-time prekey
 * is rejected with -25. When a store is given, the named prekey is CONSUMED —
 * even if the confirmation later fails, because the store's only key-yielding
 * accessor spends it. Do not attach a store if that is unacceptable, and do not
 * expect the id to be servable again afterwards (-26 on reuse). */
int32_t cn_pq_accept_initial(const CnPqIdentity* responder, uint32_t signed_prekey_id,
                             const uint8_t* signed_prekey_secret_ptr,
                             CnPqPreKeyStore* one_time_prekeys,
                             const uint8_t* message_ptr, size_t message_len,
                             CnPqSession** out_session);

/* Session (§4, §6, §7) ---------------------------------------------------- */

/* Seals one message: the packet is exactly 58 + plaintext_len bytes. A -16 here
 * consumes NO message number, so the retry sends the n you expected. */
int32_t cn_pq_session_seal(CnPqSession* session,
                           const uint8_t* plaintext_ptr, size_t plaintext_len,
                           const uint8_t* aad_ptr, size_t aad_len,
                           uint8_t* out_packet_buf, size_t out_packet_cap,
                           size_t* out_packet_len);

/* Opens one packet: the plaintext is exactly packet_len - 58 bytes. A -16 here
 * commits NOTHING, so the same packet opens on the retry instead of coming back
 * as a replay (-10). A return of 0 is an empty plaintext, not a failure. */
int32_t cn_pq_session_open(CnPqSession* session,
                           const uint8_t* packet_ptr, size_t packet_len,
                           const uint8_t* aad_ptr, size_t aad_len,
                           uint8_t* out_plaintext_buf, size_t out_plaintext_cap,
                           size_t* out_plaintext_len);

/* Sealed session state (§7), so a session survives a restart.
 *
 * wrap_key_ptr is 32 bytes YOU supply and keep: this module derives nothing from
 * it and never returns it. state_epoch is your monotonic storage counter; it is
 * authenticated inside the blob. The blob size is not known in advance (it grows
 * with the skipped-key cache), so probe with NULL/0 first. Exporting mutates the
 * session in no way, so a -16 is always retryable. */
int32_t cn_pq_session_export_sealed(const CnPqSession* session,
                                    const uint8_t* wrap_key_ptr, uint64_t state_epoch,
                                    uint8_t* out_state_buf, size_t out_state_cap,
                                    size_t* out_state_len);

/* Restores a sealed session. min_state_epoch is the rollback floor: a genuine
 * blob whose epoch is not strictly greater is rejected with -28. Keep that floor
 * in your own storage and raise it to the epoch you just accepted — reading it
 * back out of the blob would let an attacker replay both. */
int32_t cn_pq_session_import_sealed(const uint8_t* state_ptr, size_t state_len,
                                    const uint8_t* wrap_key_ptr, uint64_t min_state_epoch,
                                    CnPqSession** out_session);

/* Zeroizes the root key, both chain keys, the ratchet secret and every cached
 * skipped key. */
void    cn_pq_session_free(CnPqSession* session);

/* ---------------------------------------------------------------------------
 * Usage sketch (C99). Two processes; A initiates, B answers.
 *
 *   // ---- B (responder) publishes a bundle
 *   CnPqIdentity      *b_id   = NULL;
 *   CnPqPreKeyStore   *store  = NULL;
 *   CnPqPreKeyBundle  *bundle = NULL;
 *   uint8_t  opk_pub[CN_PQ_X25519_KEY_BYTES];
 *   size_t   opk_len = 0, bundle_len = 0, msg_len = 0, packet_len = 0;
 *   uint8_t  bundle_bytes[CN_PQ_PREKEY_BUNDLE_WITH_OPK_BYTES];
 *   uint8_t  packet[512];
 *
 *   if (cn_pq_identity_from_seed(b_seed_128, 128, &b_id) != 0) return 1;
 *   if (cn_pq_prekey_store_new(&store) != 0) return 1;
 *   if (cn_pq_prekey_store_generate(store, 1, opk_pub, sizeof opk_pub, &opk_len) != 0) return 1;
 *   if (cn_pq_prekey_bundle_new(b_id, 9, b_spk_private_32, opk_pub, 1, &bundle) != 0) return 1;
 *   if (cn_pq_prekey_bundle_to_bytes(bundle, bundle_bytes, sizeof bundle_bytes,
 *                                    &bundle_len) <= 0) return 1;
 *   // ... serve bundle_bytes[0 .. bundle_len] ...
 *
 *   // ---- A (initiator) parses it, handshakes, and gets a session
 *   CnPqIdentity      *a_id    = NULL;
 *   CnPqPreKeyBundle  *served  = NULL;
 *   CnPqSession       *a_session = NULL, *b_session = NULL;
 *   uint8_t  init[CN_PQ_INITIAL_MESSAGE_WITH_OPK_BYTES];
 *
 *   if (cn_pq_identity_from_seed(a_seed_128, 128, &a_id) != 0) return 1;
 *   if (cn_pq_prekey_bundle_from_bytes(bundle_bytes, bundle_len, &served) != 0) return 1;
 *   // Compare cn_pq_prekey_bundle_fingerprint() with B's out-of-band value HERE:
 *   // a parsed bundle is not an authenticated bundle (docs/PROTOCOL.md §3.4).
 *   if (cn_pq_initial_message(a_id, served, init, sizeof init, &msg_len, &a_session) != 0) return 1;
 *   // ... send init[0 .. msg_len] ...
 *
 *   // ---- B accepts
 *   if (cn_pq_accept_initial(b_id, 9, b_spk_private_32, store, init, msg_len,
 *                            &b_session) != 0) return 1;
 *
 *   // ---- A seals, B opens (the reverse direction works the same way)
 *   int32_t rc = cn_pq_session_seal(a_session, (const uint8_t *)"hi", 2, NULL, 0,
 *                                   packet, sizeof packet, &packet_len);
 *   if (rc <= 0) { fprintf(stderr, "seal: %s\n", cn_pq_error_name(rc)); return 1; }
 *   uint8_t plain[512];
 *   size_t  plain_len = 0;
 *   rc = cn_pq_session_open(b_session, packet, packet_len, NULL, 0,
 *                           plain, sizeof plain, &plain_len);
 *   if (rc < 0) { fprintf(stderr, "open: %s\n", cn_pq_error_name(rc)); return 1; }
 *
 *   // ---- persisting either side (§7): probe, then export; import with a floor
 *   size_t blob_len = 0;
 *   cn_pq_session_export_sealed(b_session, wrap_key_32, 1, NULL, 0, &blob_len); // -16 + size
 *   uint8_t *blob = malloc(blob_len);      // never smaller than CN_PQ_MIN_SEALED_STATE_BYTES
 *   cn_pq_session_export_sealed(b_session, wrap_key_32, 1, blob, blob_len, &blob_len);
 *
 *   CnPqSession *restored = NULL;
 *   if (cn_pq_session_import_sealed(blob, blob_len, wrap_key_32, 0, &restored) != 0) return 1;
 *   // next time pass min_state_epoch = 1 (or higher) to refuse a replayed blob: -28
 */

#ifdef __cplusplus
}
#endif

#endif /* CRYPTONUGGET_H */
