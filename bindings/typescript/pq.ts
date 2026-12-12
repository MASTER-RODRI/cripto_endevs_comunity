/**
 * CryptoNugget — post-quantum surface for Node.js (`cn_pq_*`).
 *
 * This module closes the gap `bindings/README.md` documents: the 25 operations behind PQXDH and the
 * Double Ratchet were exported by the `cdylib` with **no typed wrapper** outside Rust and C. They
 * still existed — a caller could bind them by hand — but a binding nobody wrote and nobody ran is a
 * promise, and the matrix said so.
 *
 * ## Why this is a separate module
 *
 * `cryptonugget.ts` owns the symmetric `cn_mesh_*` surface. This file owns `cn_pq_*` and touches
 * nothing else, so the existing, verified binding keeps its byte-for-byte behaviour. The only thing
 * shared is the loaded library: `loadPq(native.raw)` reuses the `koffi` handle `loadNative()` already
 * opened, so the `.so` is loaded once per process.
 *
 * ## The rules of this ABI, as implemented (not as hoped)
 *
 * - **Sizing.** Every output has `(out_buf, out_cap, out_len)`. A buffer that is too small, or a
 *   `null` buffer, returns `-16` *and writes the exact required size* into `out_len`. That is the
 *   sizing mechanism, not an error to swallow. For the fixed-size outputs (`1248`, `32`, `128`, `64`)
 *   this module allocates the documented size directly and still retries once on `-16`, so a future
 *   format change surfaces as a retry rather than a silent truncation.
 * - **Return values are not booleans.** A success is `>= 0` and its value is the **byte count
 *   written**, not `0`. `session.open()` returning `0` is an empty plaintext — a success. Treating
 *   `rc === 0` as the only success would misread every decryption as a failure.
 * - **A rejected call consumes nothing.** `-16` never spends a message number and never commits a
 *   receive plan, so the retry opens the same packet instead of reporting a replay.
 * - **No secret getters, one exception.** Within `cn_pq_*`, `PqIdentity.exportSeed()` is the only
 *   call that returns secret material: an application cannot persist or migrate an identity without
 *   it. Sessions are sealed state (ciphertext) only. (`cn_generate_master_seed`, which belongs to the
 *   symmetric surface, also returns a seed — see `SECURITY.md` for the whole ABI.)
 *
 * - **Fixed-size inputs are checked here, because the native side cannot.** The ABI reads a constant
 *   width from several pointers — 32 bytes for every X25519 key, 128 for an identity seed — and has
 *   no way to learn how long the caller's buffer really was. Passing a shorter `Uint8Array` is
 *   therefore not "a small key": it is a pointer whose following bytes belong to somebody else, and
 *   a bundle built from it would carry them, signed, to every peer that fetched it. Every such
 *   argument is length-checked in this module before the call, and `pq.fixed-size-inputs.test.ts`
 *   pins it.
 *
 * ## Where zeroization stops (C5)
 *
 * Native handles zeroize their key material on `free()`. JavaScript cannot hold up its half of that
 * bargain: a `Uint8Array` returned here is a copy the collector may move and abandon at any time, so
 * `exportSeed()`'s output is zeroizable only if the caller overwrites it. `SECURITY.md` states this
 * limit; this module does not pretend otherwise, and no other call returns key material.
 *
 * ## Concurrency
 *
 * Unlike `CnMeshHandle`, the `cn_pq_*` handles have **no runtime shared/exclusive guard**: the
 * distinction is `const` vs mutable in the signature, and violating it is undefined behaviour, not an
 * error code. The classes below are not safe to use from two async tasks at once; a caller that needs
 * that must keep one session per task.
 *
 * ## Ownership
 *
 * Every handle is released exactly once with `free()`, which is idempotent here for the same reason a
 * double `free()` of a `Box` is not: the wrapper nulls its own reference first, so the native pointer
 * is never returned twice.
 */

import koffi from "koffi";

import { CryptoNuggetError, CryptoNuggetErrorCode } from "./cryptonugget.ts";

/** Sizes that are part of the wire format, copied from `bindings/c/cryptonugget.h`. */
export const PQ_SIZES = {  /** `ik_dh(32) | ik_kem_seed(64) | ik_sig(32)` — the identity seed. */
  identitySeedBytes: 128,
  x25519KeyBytes: 32,
  kemPublicKeyBytes: 1184,
  /** `ik_dh(32) | ik_kem(1184) | ik_sig(32)`. */
  identityPublicBytes: 1248,
  fingerprintBytes: 32,
  signatureBytes: 64,
  prekeyBundleBytes: 1349,
  prekeyBundleWithOpkBytes: 1385,
  initialMessageBytes: 2454,
  initialMessageWithOpkBytes: 2458,
  /** 42-byte header + 16-byte tag. A sealed packet is exactly this much larger than its plaintext. */
  packetOverhead: 58,
  minSealedStateBytes: 154,
  maxSealedStateBytes: 136250,
} as const;

/**
 * The `cn_pq_*` half of the ABI code space (-17..-30), from `bindings/c/cryptonugget.h`.
 *
 * `CryptoNuggetErrorCode` deliberately stops at -16: -17..-30 belong to this module, and it used to
 * read -17 as an I/O failure, which is -31. Naming them here is what lets a TypeScript caller tell
 * "the one-time prekey was already spent" from "the peer sent a replay".
 */
export const PqErrorCode = {
  NoSendingChain: -17,
  NoReceivingChain: -18,
  SkipLimitExceeded: -19,
  ChainExhausted: -20,
  MessageNumberOutOfRange: -21,
  NonContributoryKey: -22,
  InvalidKey: -23,
  InvalidSignature: -24,
  PreKeyNotFound: -25,
  PreKeyAlreadyUsed: -26,
  PreKeyDuplicate: -27,
  StaleState: -28,
  EntropyUnavailable: -29,
  PublicKeyMismatch: -30,
} as const;

export type PqErrorCode = (typeof PqErrorCode)[keyof typeof PqErrorCode];

declare const pqIdentityBrand: unique symbol;
declare const pqBundleBrand: unique symbol;
declare const pqSessionBrand: unique symbol;
declare const pqStoreBrand: unique symbol;

/** Opaque native `CnPqIdentity`. Only ever handed back to the native layer. */
export type PqIdentityHandle = { readonly [pqIdentityBrand]: true };
/** Opaque native `CnPqPreKeyBundle`. */
export type PqPreKeyBundleHandle = { readonly [pqBundleBrand]: true };
/** Opaque native `CnPqSession`. */
export type PqSessionHandle = { readonly [pqSessionBrand]: true };
/** Opaque native `CnPqPreKeyStore`. */
export type PqPreKeyStoreHandle = { readonly [pqStoreBrand]: true };

const MAX_RETRIES = 3;

/**
 * Key of the native-handle accessor on every wrapper in this module.
 *
 * A module-private symbol rather than a `protected` method: the wrappers need each other's handles
 * (`PqPreKeyBundle.create` needs the identity's), and `protected` is not reachable across sibling
 * classes. A string-named public accessor would put the handle in the API a consumer reads, which is
 * the opacity this module promises to keep.
 */
const HANDLE = Symbol("cryptonugget.nativeHandle");

/** The native `cn_pq_*` entry points, each mirroring one prototype in the C header. */
export interface PqNative {
  identityFromSeed(seed: Uint8Array): PqIdentityHandle;
  identityGenerate(): PqIdentityHandle;
  identityFree(handle: PqIdentityHandle): void;
  identityPublicKeys(handle: PqIdentityHandle): Uint8Array;
  identityFingerprint(handle: PqIdentityHandle): Uint8Array;
  identitySeed(handle: PqIdentityHandle): Uint8Array;
  identitySign(handle: PqIdentityHandle, message: Uint8Array): Uint8Array;

  preKeyBundleNew(
    identity: PqIdentityHandle,
    signedPreKeyId: number,
    signedPreKeySecret: Uint8Array,
    oneTimePreKeyPublic: Uint8Array | null,
    oneTimePreKeyId: number,
  ): PqPreKeyBundleHandle;
  preKeyBundleFromBytes(bytes: Uint8Array): PqPreKeyBundleHandle;
  preKeyBundleToBytes(bundle: PqPreKeyBundleHandle): Uint8Array;
  preKeyBundleVerify(bundle: PqPreKeyBundleHandle): void;
  preKeyBundleFingerprint(bundle: PqPreKeyBundleHandle): Uint8Array;
  preKeyBundleFree(bundle: PqPreKeyBundleHandle): void;

  preKeyStoreNew(): PqPreKeyStoreHandle;
  preKeyStoreFree(store: PqPreKeyStoreHandle): void;
  preKeyStoreGenerate(store: PqPreKeyStoreHandle, id: number): Uint8Array;
  preKeyStoreInsert(store: PqPreKeyStoreHandle, id: number, secret: Uint8Array): void;
  preKeyStorePublicKey(store: PqPreKeyStoreHandle, id: number): Uint8Array;

  initialMessage(
    initiator: PqIdentityHandle,
    bundle: PqPreKeyBundleHandle,
  ): { message: Uint8Array; session: PqSessionHandle };
  acceptInitial(options: {
    responder: PqIdentityHandle;
    signedPreKeyId: number;
    signedPreKeySecret: Uint8Array;
    oneTimePreKeys: PqPreKeyStoreHandle | null;
    message: Uint8Array;
  }): PqSessionHandle;

  sessionSeal(session: PqSessionHandle, plaintext: Uint8Array, aad: Uint8Array | null): Uint8Array;
  sessionOpen(session: PqSessionHandle, packet: Uint8Array, aad: Uint8Array | null): Uint8Array;
  sessionExportSealed(
    session: PqSessionHandle,
    wrapKey: Uint8Array,
    stateEpoch: bigint,
  ): Uint8Array;
  sessionImportSealed(
    state: Uint8Array,
    wrapKey: Uint8Array,
    minStateEpoch: bigint,
  ): PqSessionHandle;
  sessionFree(session: PqSessionHandle): void;

  /** Symbolic name for any ABI code, from the native table. */
  errorName(code: number): string;
}

function toBytes(value: Uint8Array | null): Uint8Array {
  return value ?? new Uint8Array(0);
}

/**
 * Registers the four opaque handle types with `koffi`.
 *
 * `koffi` resolves a type name once per process and throws on a second registration, while `loadPq`
 * is a plain function two modules of one application may both call. Guarding here keeps that a
 * normal use rather than a dependency on who loaded the library first.
 */
let opaqueTypesRegistered = false;
function registerOpaqueTypes(): void {
  if (opaqueTypesRegistered) return;
  koffi.pointer("CnPqIdentity", koffi.opaque());
  koffi.pointer("CnPqPreKeyBundle", koffi.opaque());
  koffi.pointer("CnPqSession", koffi.opaque());
  koffi.pointer("CnPqPreKeyStore", koffi.opaque());
  opaqueTypesRegistered = true;
}

/**
 * Loads the `cn_pq_*` symbols from an already-loaded library.
 *
 * `raw` is `NativeLibrary.raw` — the handle `loadNative()` returns — so this never opens the shared
 * library a second time and never guesses a path. The four opaque types are registered here because
 * `koffi` needs the name before it can parse a prototype that mentions it.
 *
 * Throws if the library was built with `--no-default-features`: the whole `pq` module is behind the
 * default-on `pq` feature, so in that build none of these symbols exist.
 */
export function loadPq(raw: ReturnType<typeof koffi.load>): PqNative {
  registerOpaqueTypes();

  // Error naming. Declared here as well as in the symmetric binding: it is the only way to turn a
  // code into something a log can carry, and this module must not depend on the other one having
  // loaded it.
  const errorNameNative = raw.func("const char *cn_pq_error_name(int32_t code)");

  const identityFromSeedNative = raw.func(
    "int32_t cn_pq_identity_from_seed(const uint8_t *seed, size_t seedLen, " +
      "_Out_ void **outIdentity)",
  );
  const identityGenerateNative = raw.func(
    "int32_t cn_pq_identity_generate(_Out_ void **outIdentity)",
  );
  const identityFreeNative = raw.func("void cn_pq_identity_free(CnPqIdentity *identity)");
  const identityPublicKeysNative = raw.func(
    "int32_t cn_pq_identity_public_keys(const CnPqIdentity *identity, uint8_t *out, " +
      "size_t outCap, _Out_ size_t *outLen)",
  );
  const identityFingerprintNative = raw.func(
    "int32_t cn_pq_identity_fingerprint(const CnPqIdentity *identity, uint8_t *out, " +
      "size_t outCap, _Out_ size_t *outLen)",
  );
  const identitySeedNative = raw.func(
    "int32_t cn_pq_identity_seed(const CnPqIdentity *identity, uint8_t *out, " +
      "size_t outCap, _Out_ size_t *outLen)",
  );
  const identitySignNative = raw.func(
    "int32_t cn_pq_identity_sign(const CnPqIdentity *identity, const uint8_t *message, " +
      "size_t messageLen, uint8_t *out, size_t outCap, _Out_ size_t *outLen)",
  );

  const bundleNewNative = raw.func(
    "int32_t cn_pq_prekey_bundle_new(const CnPqIdentity *identity, uint32_t spkId, " +
      "const uint8_t *spkSecret, const uint8_t *opkPublic, uint32_t opkId, " +
      "_Out_ void **outBundle)",
  );
  const bundleFromBytesNative = raw.func(
    "int32_t cn_pq_prekey_bundle_from_bytes(const uint8_t *bytes, size_t bytesLen, " +
      "_Out_ void **outBundle)",
  );
  const bundleToBytesNative = raw.func(
    "int32_t cn_pq_prekey_bundle_to_bytes(const CnPqPreKeyBundle *bundle, uint8_t *out, " +
      "size_t outCap, _Out_ size_t *outLen)",
  );
  const bundleVerifyNative = raw.func("int32_t cn_pq_prekey_bundle_verify(const CnPqPreKeyBundle *bundle)");
  const bundleFingerprintNative = raw.func(
    "int32_t cn_pq_prekey_bundle_fingerprint(const CnPqPreKeyBundle *bundle, uint8_t *out, " +
      "size_t outCap, _Out_ size_t *outLen)",
  );
  const bundleFreeNative = raw.func("void cn_pq_prekey_bundle_free(CnPqPreKeyBundle *bundle)");

  const storeNewNative = raw.func("int32_t cn_pq_prekey_store_new(_Out_ void **outStore)");
  const storeFreeNative = raw.func("void cn_pq_prekey_store_free(CnPqPreKeyStore *store)");
  const storeGenerateNative = raw.func(
    "int32_t cn_pq_prekey_store_generate(CnPqPreKeyStore *store, uint32_t id, uint8_t *out, " +
      "size_t outCap, _Out_ size_t *outLen)",
  );
  const storeInsertNative = raw.func(
    "int32_t cn_pq_prekey_store_insert(CnPqPreKeyStore *store, uint32_t id, " +
      "const uint8_t *secret)",
  );
  const storePublicKeyNative = raw.func(
    "int32_t cn_pq_prekey_store_public_key(const CnPqPreKeyStore *store, uint32_t id, " +
      "uint8_t *out, size_t outCap, _Out_ size_t *outLen)",
  );

  const initialMessageNative = raw.func(
    "int32_t cn_pq_initial_message(const CnPqIdentity *initiator, " +
      "const CnPqPreKeyBundle *bundle, uint8_t *out, size_t outCap, _Out_ size_t *outLen, " +
      "_Out_ void **outSession)",
  );
  const acceptInitialNative = raw.func(
    "int32_t cn_pq_accept_initial(const CnPqIdentity *responder, uint32_t spkId, " +
      "const uint8_t *spkSecret, CnPqPreKeyStore *oneTimePreKeys, const uint8_t *message, " +
      "size_t messageLen, _Out_ void **outSession)",
  );

  const sessionSealNative = raw.func(
    "int32_t cn_pq_session_seal(CnPqSession *session, const uint8_t *plaintext, " +
      "size_t plaintextLen, const uint8_t *aad, size_t aadLen, uint8_t *out, size_t outCap, " +
      "_Out_ size_t *outLen)",
  );
  const sessionOpenNative = raw.func(
    "int32_t cn_pq_session_open(CnPqSession *session, const uint8_t *packet, size_t packetLen, " +
      "const uint8_t *aad, size_t aadLen, uint8_t *out, size_t outCap, _Out_ size_t *outLen)",
  );
  const exportSealedNative = raw.func(
    "int32_t cn_pq_session_export_sealed(const CnPqSession *session, const uint8_t *wrapKey, " +
      "uint64_t stateEpoch, uint8_t *out, size_t outCap, _Out_ size_t *outLen)",
  );
  const importSealedNative = raw.func(
    "int32_t cn_pq_session_import_sealed(const uint8_t *state, size_t stateLen, " +
      "const uint8_t *wrapKey, uint64_t minStateEpoch, _Out_ void **outSession)",
  );
  const sessionFreeNative = raw.func("void cn_pq_session_free(CnPqSession *session)");

  const errorName = (code: number): string => {
    try {
      return String(errorNameNative(code) ?? code);
    } catch {
      return String(code);
    }
  };

  const fail = (operation: string, code: number): never => {
    throw new CryptoNuggetError(code, operation, errorName(code));
  };

  /**
   * Drives one `(out_buf, out_cap, out_len)` call to completion.
   *
   * `initialCap` is the documented size when the protocol fixes one; `0` asks the native layer for it.
   * A `-16` that reports a different required size is retried once with that size — which is safe
   * because a `-16` is documented to consume nothing.
   */
  const sized = (
    operation: string,
    initialCap: number,
    call: (buffer: Uint8Array | null, capacity: number, outLen: number[]) => number,
  ): Uint8Array => {
    let capacity = initialCap;
    for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
      const buffer = capacity === 0 ? null : new Uint8Array(capacity);
      const outLen = [0];
      const rc = call(buffer, capacity, outLen) as number;
      if (rc >= 0) {
        return buffer === null ? new Uint8Array(0) : buffer.subarray(0, outLen[0]);
      }
      if (rc === CryptoNuggetErrorCode.FfiParametroInvalido && outLen[0] !== capacity) {
        capacity = outLen[0];
        continue;
      }
      fail(operation, rc);
    }
    throw new Error(`${operation}: capacity did not settle`);
  };

  const allocate = <T>(operation: string, rc: number, out: unknown[], label: string): T => {
    if (rc !== 0) fail(operation, rc);
    const handle = out[0];
    if (handle === null || handle === undefined) {
      throw new Error(`${operation}: ${label} returned 0 without writing a handle`);
    }
    return handle as T;
  };

  return {
    identityFromSeed(seed) {
      const out: unknown[] = [null];
      const rc = identityFromSeedNative(seed, seed.length, out) as number;
      return allocate<PqIdentityHandle>("cn_pq_identity_from_seed", rc, out, "identity");
    },

    identityGenerate() {
      const out: unknown[] = [null];
      const rc = identityGenerateNative(out) as number;
      return allocate<PqIdentityHandle>("cn_pq_identity_generate", rc, out, "identity");
    },

    identityFree(handle) {
      identityFreeNative(handle);
    },

    identityPublicKeys(handle) {
      return sized("cn_pq_identity_public_keys", PQ_SIZES.identityPublicBytes, (buffer, cap, outLen) =>
        identityPublicKeysNative(handle, buffer, cap, outLen),
      );
    },

    identityFingerprint(handle) {
      return sized("cn_pq_identity_fingerprint", PQ_SIZES.fingerprintBytes, (buffer, cap, outLen) =>
        identityFingerprintNative(handle, buffer, cap, outLen),
      );
    },

    identitySeed(handle) {
      return sized("cn_pq_identity_seed", PQ_SIZES.identitySeedBytes, (buffer, cap, outLen) =>
        identitySeedNative(handle, buffer, cap, outLen),
      );
    },

    identitySign(handle, message) {
      return sized("cn_pq_identity_sign", PQ_SIZES.signatureBytes, (buffer, cap, outLen) =>
        identitySignNative(handle, message, message.length, buffer, cap, outLen),
      );
    },

    preKeyBundleNew(identity, signedPreKeyId, signedPreKeySecret, oneTimePreKeyPublic, oneTimePreKeyId) {
      const out: unknown[] = [null];
      const rc = bundleNewNative(
        identity,
        signedPreKeyId,
        signedPreKeySecret,
        oneTimePreKeyPublic,
        oneTimePreKeyId,
        out,
      ) as number;
      return allocate<PqPreKeyBundleHandle>("cn_pq_prekey_bundle_new", rc, out, "bundle");
    },

    preKeyBundleFromBytes(bytes) {
      const out: unknown[] = [null];
      const rc = bundleFromBytesNative(bytes, bytes.length, out) as number;
      return allocate<PqPreKeyBundleHandle>("cn_pq_prekey_bundle_from_bytes", rc, out, "bundle");
    },

    preKeyBundleToBytes(bundle) {
      return sized(
        "cn_pq_prekey_bundle_to_bytes",
        PQ_SIZES.prekeyBundleWithOpkBytes,
        (buffer, cap, outLen) => bundleToBytesNative(bundle, buffer, cap, outLen),
      );
    },

    preKeyBundleVerify(bundle) {
      const rc = bundleVerifyNative(bundle) as number;
      if (rc !== 0) fail("cn_pq_prekey_bundle_verify", rc);
    },

    preKeyBundleFingerprint(bundle) {
      return sized("cn_pq_prekey_bundle_fingerprint", PQ_SIZES.fingerprintBytes, (buffer, cap, outLen) =>
        bundleFingerprintNative(bundle, buffer, cap, outLen),
      );
    },

    preKeyBundleFree(bundle) {
      bundleFreeNative(bundle);
    },

    preKeyStoreNew() {
      const out: unknown[] = [null];
      const rc = storeNewNative(out) as number;
      return allocate<PqPreKeyStoreHandle>("cn_pq_prekey_store_new", rc, out, "store");
    },

    preKeyStoreFree(store) {
      storeFreeNative(store);
    },

    preKeyStoreGenerate(store, id) {
      return sized("cn_pq_prekey_store_generate", PQ_SIZES.x25519KeyBytes, (buffer, cap, outLen) =>
        storeGenerateNative(store, id, buffer, cap, outLen),
      );
    },

    preKeyStoreInsert(store, id, secret) {
      const rc = storeInsertNative(store, id, secret) as number;
      if (rc !== 0) fail("cn_pq_prekey_store_insert", rc);
    },

    preKeyStorePublicKey(store, id) {
      return sized("cn_pq_prekey_store_public_key", PQ_SIZES.x25519KeyBytes, (buffer, cap, outLen) =>
        storePublicKeyNative(store, id, buffer, cap, outLen),
      );
    },

    initialMessage(initiator, bundle) {
      const out: unknown[] = [null];
      // The size depends on whether the bundle carries a one-time prekey; a `-16` here settles the
      // capacity *before* any entropy is drawn, so the retry is the same handshake, not a second one.
      const message = sized(
        "cn_pq_initial_message",
        PQ_SIZES.initialMessageWithOpkBytes,
        (buffer, cap, outLen) =>
          initialMessageNative(initiator, bundle, buffer, cap, outLen, out) as number,
      );
      const session = allocate<PqSessionHandle>("cn_pq_initial_message", 0, out, "session");
      return { message, session };
    },

    acceptInitial({ responder, signedPreKeyId, signedPreKeySecret, oneTimePreKeys, message }) {
      const out: unknown[] = [null];
      const rc = acceptInitialNative(
        responder,
        signedPreKeyId,
        signedPreKeySecret,
        oneTimePreKeys,
        message,
        message.length,
        out,
      ) as number;
      return allocate<PqSessionHandle>("cn_pq_accept_initial", rc, out, "session");
    },

    sessionSeal(session, plaintext, aad) {
      const aadBytes = toBytes(aad);
      return sized(
        "cn_pq_session_seal",
        plaintext.length + PQ_SIZES.packetOverhead,
        (buffer, cap, outLen) =>
          sessionSealNative(
            session,
            plaintext,
            plaintext.length,
            aadBytes.length === 0 ? null : aadBytes,
            aadBytes.length,
            buffer,
            cap,
            outLen,
          ),
      );
    },

    sessionOpen(session, packet, aad) {
      const aadBytes = toBytes(aad);
      // The plaintext is exactly `packet_len - 58`, so no probe is needed. Two details are
      // load-bearing, and both come from the ABI rather than from this wrapper:
      //
      // * the floor of one byte, because a zero-capacity buffer is read as a size probe and an empty
      //   plaintext is a legitimate success;
      // * no length pre-check, because a truncated packet has a documented refusal of its own
      //   (HeaderTooShort -> -2). Refusing it here with a RangeError would report a different code
      //   than every other consumer of this ABI gets for the same bytes.
      return sized("cn_pq_session_open", Math.max(packet.length - PQ_SIZES.packetOverhead, 1), (buffer, cap, outLen) =>
        sessionOpenNative(
          session,
          packet,
          packet.length,
          aadBytes.length === 0 ? null : aadBytes,
          aadBytes.length,
          buffer,
          cap,
          outLen,
        ),
      );
    },

    sessionExportSealed(session, wrapKey, stateEpoch) {
      // The blob grows with the skipped-key cache, so the size is genuinely unknown: `0` asks for it.
      return sized("cn_pq_session_export_sealed", 0, (buffer, cap, outLen) =>
        exportSealedNative(session, wrapKey, stateEpoch, buffer, cap, outLen),
      );
    },

    sessionImportSealed(state, wrapKey, minStateEpoch) {
      const out: unknown[] = [null];
      const rc = importSealedNative(state, state.length, wrapKey, minStateEpoch, out) as number;
      return allocate<PqSessionHandle>("cn_pq_session_import_sealed", rc, out, "session");
    },

    sessionFree(session) {
      sessionFreeNative(session);
    },

    errorName,
  };
}

/** Frees a handle once, and makes a second `free()` a no-op instead of a double free. */
abstract class Owned<T> {
  readonly #native: PqNative;
  #handle: T | null;

  protected constructor(native: PqNative, handle: T) {
    this.#native = native;
    this.#handle = handle;
  }

  protected get native(): PqNative {
    return this.#native;
  }

  [HANDLE](operation: string): T {
    if (this.#handle === null) {
      throw new Error(`${this.constructor.name} was already freed, cannot ${operation}`);
    }
    return this.#handle;
  }

  free(): void {
    if (this.#handle !== null) {
      const handle = this.#handle;
      this.#handle = null;
      this.release(handle);
    }
  }

  [Symbol.dispose](): void {
    this.free();
  }

  protected abstract release(handle: T): void;
}

/**
 * A long-term identity (§3): X25519 + ML-KEM-768 + Ed25519.
 *
 * ```ts
 * using identity = PqIdentity.generate(pq);
 * const fingerprint = identity.fingerprint(); // compare this out of band, not the bundle
 * ```
 */
export class PqIdentity extends Owned<PqIdentityHandle> {
  private constructor(native: PqNative, handle: PqIdentityHandle) {
    super(native, handle);
  }

  /** From an exact 128-byte seed. The seed is used verbatim and is **not** checked for entropy. */
  static fromSeed(native: PqNative, seed: Uint8Array): PqIdentity {
    if (seed.length !== PQ_SIZES.identitySeedBytes) {
      throw new RangeError(
        `identity seed must be exactly ${PQ_SIZES.identitySeedBytes} bytes, got ${seed.length}`,
      );
    }
    return new PqIdentity(native, native.identityFromSeed(seed));
  }

  /** From the operating system CSPRNG. */
  static generate(native: PqNative): PqIdentity {
    return new PqIdentity(native, native.identityGenerate());
  }

  /** `ik_dh(32) | ik_kem(1184) | ik_sig(32)` — public data, what a peer needs to reach you. */
  publicKeys(): Uint8Array {
    return this.native.identityPublicKeys(this[HANDLE]("publicKeys"));
  }

  /** The §3 fingerprint a human compares **out of band**. A parsed bundle proves nothing. */
  fingerprint(): Uint8Array {
    return this.native.identityFingerprint(this[HANDLE]("fingerprint"));
  }

  /**
   * !!! SECURITY !!! Exports the 128-byte private seed.
   *
   * Anyone holding these bytes **is** this identity. This is the only secret the C ABI returns, and
   * it exists because an identity cannot be persisted without it. JavaScript cannot zeroize a
   * `Uint8Array`, so overwrite it yourself when you are done.
   */
  exportSeed(): Uint8Array {
    return this.native.identitySeed(this[HANDLE]("exportSeed"));
  }

  /** Ed25519 signature over `message`, exactly 64 bytes. */
  sign(message: Uint8Array): Uint8Array {
    return this.native.identitySign(this[HANDLE]("sign"), message);
  }

  protected release(handle: PqIdentityHandle): void {
    this.native.identityFree(handle);
  }
}

/** The one-time prekey store (§3.2). A key's secret never leaves it. */
export class PqPreKeyStore extends Owned<PqPreKeyStoreHandle> {
  private constructor(native: PqNative, handle: PqPreKeyStoreHandle) {
    super(native, handle);
  }

  static create(native: PqNative): PqPreKeyStore {
    return new PqPreKeyStore(native, native.preKeyStoreNew());
  }

  /** Generates a key under `id` and returns its 32-byte public half. */
  generate(id: number): Uint8Array {
    return this.native.preKeyStoreGenerate(this[HANDLE]("generate"), id);
  }

  /** Imports a 32-byte one-time-prekey secret you generated or persisted yourself. */
  insert(id: number, secret: Uint8Array): void {
    if (secret.length !== PQ_SIZES.x25519KeyBytes) {
      throw new RangeError(
        `one-time prekey secret must be exactly ${PQ_SIZES.x25519KeyBytes} bytes, got ${secret.length}`,
      );
    }
    this.native.preKeyStoreInsert(this[HANDLE]("insert"), id, secret);
  }

  publicKey(id: number): Uint8Array {
    return this.native.preKeyStorePublicKey(this[HANDLE]("publicKey"), id);
  }

  protected release(handle: PqPreKeyStoreHandle): void {
    this.native.preKeyStoreFree(handle);
  }
}

/**
 * A published prekey bundle (§3.1).
 *
 * `fromBytes` **verifies** the signed prekey before the bundle is usable: a bundle that parses is not
 * an authenticated bundle. Compare `fingerprint()` with the publisher's out-of-band value before you
 * trust the keys inside it.
 */
export class PqPreKeyBundle extends Owned<PqPreKeyBundleHandle> {
  private constructor(native: PqNative, handle: PqPreKeyBundleHandle) {
    super(native, handle);
  }

  static create(
    native: PqNative,
    identity: PqIdentity,
    signedPreKeyId: number,
    signedPreKeySecret: Uint8Array,
    oneTimePreKey?: { publicKey: Uint8Array; id: number },
  ): PqPreKeyBundle {
    if (signedPreKeySecret.length !== PQ_SIZES.x25519KeyBytes) {
      throw new RangeError(
        `signed prekey secret must be exactly ${PQ_SIZES.x25519KeyBytes} bytes, ` +
          `got ${signedPreKeySecret.length}`,
      );
    }
    // `cn_pq_prekey_bundle_new` copies 32 bytes from this pointer unconditionally. Without the check
    // a short buffer hands it heap residue, which is then signed into a bundle peers fetch.
    if (oneTimePreKey !== undefined && oneTimePreKey.publicKey.length !== PQ_SIZES.x25519KeyBytes) {
      throw new RangeError(
        `one-time prekey public key must be exactly ${PQ_SIZES.x25519KeyBytes} bytes, ` +
          `got ${oneTimePreKey.publicKey.length}`,
      );
    }
    const handle = native.preKeyBundleNew(
      identity[HANDLE]("create bundle"),
      signedPreKeyId,
      signedPreKeySecret,
      oneTimePreKey?.publicKey ?? null,
      oneTimePreKey?.id ?? 0,
    );
    return new PqPreKeyBundle(native, handle);
  }

  static fromBytes(native: PqNative, bytes: Uint8Array): PqPreKeyBundle {
    return new PqPreKeyBundle(native, native.preKeyBundleFromBytes(bytes));
  }

  /** 1349 bytes without a one-time prekey, 1385 with one. */
  toBytes(): Uint8Array {
    return this.native.preKeyBundleToBytes(this[HANDLE]("toBytes"));
  }

  /** Throws unless the signed prekey's signature verifies under the identity key. */
  verify(): void {
    this.native.preKeyBundleVerify(this[HANDLE]("verify"));
  }

  fingerprint(): Uint8Array {
    return this.native.preKeyBundleFingerprint(this[HANDLE]("fingerprint"));
  }

  protected release(handle: PqPreKeyBundleHandle): void {
    this.native.preKeyBundleFree(handle);
  }
}

/**
 * A Double Ratchet session (§4, §6, §7).
 *
 * ```ts
 * const { message, session } = PqSession.initiate(pq, alice, bobBundle);
 * // ... deliver `message` to Bob ...
 * const bobSession = PqSession.accept(pq, { responder: bob, signedPreKeyId, signedPreKeySecret, oneTimePreKeys: store, message });
 * const packet = session.seal(encoder.encode("hola"), null);
 * bobSession.open(packet, null);
 * ```
 */
export class PqSession extends Owned<PqSessionHandle> {
  private constructor(native: PqNative, handle: PqSessionHandle) {
    super(native, handle);
  }

  /** Initiator: builds the initial message (2454 or 2458 bytes) and the matching session. */
  static initiate(
    native: PqNative,
    initiator: PqIdentity,
    bundle: PqPreKeyBundle,
  ): { message: Uint8Array; session: PqSession } {
    const { message, session } = native.initialMessage(
      initiator[HANDLE]("initiate"),
      bundle[HANDLE]("initiate"),
    );
    return { message, session: new PqSession(native, session) };
  }

  /**
   * Responder: verifies the initial message and builds the session.
   *
   * When `oneTimePreKeys` is supplied, the named prekey is **consumed** — even if a later step fails.
   * Pass `null` when that is unacceptable; a message naming a one-time prekey is then rejected with
   * `PqPreKeyNotFound` (-25).
   */
  static accept(
    native: PqNative,
    options: {
      responder: PqIdentity;
      signedPreKeyId: number;
      signedPreKeySecret: Uint8Array;
      oneTimePreKeys?: PqPreKeyStore | null;
      message: Uint8Array;
    },
  ): PqSession {
    // `cn_pq_accept_initial` reads exactly 32 bytes from this pointer; same reason as the bundle's
    // one-time prekey above. Without it, a 5-byte secret reached the decoder and surfaced as -4.
    if (options.signedPreKeySecret.length !== PQ_SIZES.x25519KeyBytes) {
      throw new RangeError(
        `signed prekey secret must be exactly ${PQ_SIZES.x25519KeyBytes} bytes, ` +
          `got ${options.signedPreKeySecret.length}`,
      );
    }
    const handle = native.acceptInitial({
      responder: options.responder[HANDLE]("accept"),
      signedPreKeyId: options.signedPreKeyId,
      signedPreKeySecret: options.signedPreKeySecret,
      oneTimePreKeys: options.oneTimePreKeys?.[HANDLE]("accept") ?? null,
      message: options.message,
    });
    return new PqSession(native, handle);
  }

  /** Seals one message: the packet is exactly `58 + plaintext.length` bytes. */
  seal(plaintext: Uint8Array, aad: Uint8Array | null): Uint8Array {
    return this.native.sessionSeal(this[HANDLE]("seal"), plaintext, aad);
  }

  /** Opens one packet. An empty plaintext is `Uint8Array(0)`, not a failure. */
  open(packet: Uint8Array, aad: Uint8Array | null): Uint8Array {
    return this.native.sessionOpen(this[HANDLE]("open"), packet, aad);
  }

  /**
   * Sealed state (§7), so a session survives a restart.
   *
   * `wrapKey` is 32 bytes you supply and keep: this module derives nothing from it and never returns
   * it. `stateEpoch` is your monotonic storage counter and is authenticated inside the blob.
   */
  exportSealed(wrapKey: Uint8Array, stateEpoch: bigint): Uint8Array {
    if (wrapKey.length !== 32) {
      throw new RangeError(`wrap key must be exactly 32 bytes, got ${wrapKey.length}`);
    }
    return this.native.sessionExportSealed(this[HANDLE]("exportSealed"), wrapKey, stateEpoch);
  }

  /**
   * Restores a sealed session. `minStateEpoch` is the rollback floor: a genuine blob whose epoch is
   * not strictly greater is refused with `-28`. Keep that floor in your own storage and raise it to
   * the epoch you just accepted — reading it back out of the blob would let an attacker replay both.
   */
  static importSealed(
    native: PqNative,
    state: Uint8Array,
    wrapKey: Uint8Array,
    minStateEpoch: bigint,
  ): PqSession {
    if (wrapKey.length !== 32) {
      throw new RangeError(`wrap key must be exactly 32 bytes, got ${wrapKey.length}`);
    }
    return new PqSession(native, native.sessionImportSealed(state, wrapKey, minStateEpoch));
  }

  protected release(handle: PqSessionHandle): void {
    this.native.sessionFree(handle);
  }
}
