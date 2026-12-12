/**
 * CryptoNugget — native Node.js binding (real FFI, not a header parser).
 *
 * Loads the `cdylib` this crate builds (`libcripto_endevs_comunity.so` / `.dylib` / `.dll`)
 * through [koffi](https://koffi.dev) and exposes the `cn_mesh_*` surface with typed arguments,
 * error handling and explicit ownership.
 *
 * ## What was here before
 *
 * This file used to be an error enum plus a zero-copy parser for the Wire v3 header, and an
 * `interface` describing native exports that nothing loaded. It compiled, it documented a promise,
 * and it could not talk to the library. That is a stub, not a binding: a TypeScript consumer had
 * no way to seal or open a single packet. `tests/pr20` now runs this against the real `cdylib`.
 *
 * ## Ownership
 *
 * A `MeshNode` owns a native handle. It must be released exactly once — `using` (or an explicit
 * `free()`) does that; abandoning it leaks. The handle is not shareable between concurrent calls:
 * `sealRealtime`/`openRealtime` are the *shared* entry points and may run concurrently, while the
 * WAL and state operations are exclusive. Violating that returns `CryptoNuggetErrorCode.UsoConcurrente`.
 */

import koffi from "koffi";

/**
 * ABI error codes, mirroring `src/error.rs`.
 *
 * A frozen object rather than a TypeScript `enum`: `enum` emits runtime code, so it cannot be
 * consumed by Node's type stripping, and a const object gives the same `CryptoNuggetErrorCode.Ok`
 * call shape.
 */
export const CryptoNuggetErrorCode = {
  Ok: 0,
  Base64: -1,
  PaqueteCorrupto: -2,
  VersionNoSoportada: -3,
  Autenticacion: -4,
  Utf8: -5,
  Cifrado: -6,
  SemillaInvalida: -7,
  EnlaceInvalido: -8,
  ModoInvalido: -9,
  Repetido: -10,
  FueraDeOrden: -11,
  EstadoSinReanudar: -12,
  TiempoExpiradoOInvalido: -13,
  AadDemasiadoLargo: -14,
  IntegridadContextoCorrupta: -15,
  FfiParametroInvalido: -16,
  // -17..-30 belong to the pq module's code space (CN_PQ_ERR_*). This used to read -17, which is
  // CN_ERR_PQ_NO_SENDING_CHAIN in the C header: a TypeScript caller saw "no sending chain yet" and
  // reported it as an I/O failure. I/O is -31 in Rust, in the C header, and here.
  Io: -31,
  LimiteMensajesPorClave: -32,
  Panico: -33,
  UsoConcurrente: -34,
} as const;

export type CryptoNuggetErrorCode =
  (typeof CryptoNuggetErrorCode)[keyof typeof CryptoNuggetErrorCode];

/** A non-zero return from the native layer, carrying the ABI code and where it happened. */
export class CryptoNuggetError extends Error {
  readonly code: number;
  readonly operation: string;
  /** Symbolic name from the native `cn_pq_error_name`, when the library is loaded. */
  readonly nativeName: string | undefined;

  constructor(code: number, operation: string, nativeName?: string) {
    super(`${operation} failed with ${nativeName ?? "code"} ${code}`);
    this.name = "CryptoNuggetError";
    this.code = code;
    this.operation = operation;
    this.nativeName = nativeName;
  }
}

export interface PacketV3Header {
  version: number;
  flags: number;
  nodeId: number;
  epoch: bigint;
  sequence: bigint;
  timestampMs: bigint;
  nonce: Uint8Array;
}

export const V3_HEADER_LEN = 42;
export const GCM_TAG_LEN = 16;
/** A Wire v3 packet is exactly this many bytes larger than its plaintext. */
export const V3_PACKET_OVERHEAD = V3_HEADER_LEN + GCM_TAG_LEN;

declare const meshHandleBrand: unique symbol;
/**
 * Opaque native `CnMeshHandle`.
 *
 * Branded rather than `unknown` so it cannot be confused with any other native value on the way
 * through this module, and so its only legitimate fate — being handed back to `meshFree` — is
 * visible in the types. JavaScript never dereferences it; koffi owns the pointer.
 */
export type MeshHandle = { readonly [meshHandleBrand]: true };

/** Environment variable that points at the native library, for tests and packaged apps. */
export const LIBRARY_PATH_ENV = "CRYPTONUGGET_LIBRARY";

/** Native entry points, declared once. Signatures are copied from `bindings/c/cryptonugget.h`. */
export interface NativeLibrary {
  generateMasterSeed(): Uint8Array;
  meshNewEx(
    seed: Uint8Array,
    context: Uint8Array | null,
    nodeId: number,
    bootEpoch: bigint,
    maxTimeDriftMs: bigint,
  ): MeshHandle;
  meshFree(handle: MeshHandle): void;
  meshSealRealtime(
    handle: MeshHandle,
    plaintext: Uint8Array,
    aad: Uint8Array | null,
    nowMs: bigint,
  ): Uint8Array;
  meshOpenRealtime(
    handle: MeshHandle,
    packet: Uint8Array,
    aad: Uint8Array | null,
    nowMs: bigint,
  ): Uint8Array;
  errorName(code: number): string;
  /** Raw koffi functions, for callers that need a symbol this wrapper does not model yet. */
  raw: Record<string, (...args: unknown[]) => unknown>;
}

const MAX_RETRIES = 3;

function toBytes(value: Uint8Array | null): Uint8Array {
  return value ?? new Uint8Array(0);
}

/**
 * Loads the native library and binds its symbols.
 *
 * `path` defaults to `process.env.CRYPTONUGGET_LIBRARY`. There is no silent PATH search on purpose:
 * loading an unexpected `.so` into a process that handles keys is worse than failing loudly.
 */
export function loadNative(path = process.env[LIBRARY_PATH_ENV]): NativeLibrary {
  if (!path) {
    throw new Error(
      `${LIBRARY_PATH_ENV} is not set; point it at the cripto_endevs_comunity shared library ` +
        "(target/release/libcripto_endevs_comunity.so on Linux)",
    );
  }
  const lib = koffi.load(path);
  // Registers the opaque type so the pointer-to-pointer out-parameter can be declared.
  koffi.pointer("CnMeshHandle", koffi.opaque());

  const generateMasterSeedNative = lib.func("int32_t cn_generate_master_seed(uint8_t *out)");
  const meshNewExNative = lib.func(
    "int32_t cn_mesh_new_ex(const uint8_t *seed, size_t seedLen, const uint8_t *ctx, size_t ctxLen, " +
      "uint32_t nodeId, uint64_t bootEpoch, uint64_t maxDrift, _Out_ void **outHandle)",
  );
  const meshFreeNative = lib.func("void cn_mesh_free(CnMeshHandle *handle)");
  const sealNative = lib.func(
    "int32_t cn_mesh_seal_realtime(const CnMeshHandle *handle, const uint8_t *pt, size_t ptLen, " +
      "const uint8_t *aad, size_t aadLen, uint64_t nowMs, uint8_t *out, size_t outCap, " +
      "_Out_ size_t *outLen)",
  );
  const openNative = lib.func(
    "int32_t cn_mesh_open_realtime(const CnMeshHandle *handle, const uint8_t *pkt, size_t pktLen, " +
      "const uint8_t *aad, size_t aadLen, uint64_t nowMs, uint8_t *out, size_t outCap, " +
      "_Out_ size_t *outLen)",
  );
  const errorNameNative = lib.func("const char *cn_pq_error_name(int32_t code)");

  let errorName = (code: number): string => String(code);
  try {
    errorName = (code: number): string => String(errorNameNative(code) ?? code);
  } catch {
    // The name table lives behind the default-on `pq` feature. Without it, codes still work.
  }

  const fail = (operation: string, code: number): never => {
    throw new CryptoNuggetError(code, operation, errorName(code));
  };

  return {
    generateMasterSeed() {
      const out = new Uint8Array(32);
      const rc = generateMasterSeedNative(out) as number;
      if (rc !== 0) fail("cn_generate_master_seed", rc);
      return out;
    },

    meshNewEx(seed, context, nodeId, bootEpoch, maxTimeDriftMs) {
      const ctx = toBytes(context);
      const out = [null];
      const rc = meshNewExNative(
        seed,
        seed.length,
        ctx.length === 0 ? null : ctx,
        ctx.length,
        nodeId,
        bootEpoch,
        maxTimeDriftMs,
        out,
      ) as number;
      if (rc !== 0) fail("cn_mesh_new_ex", rc);
      // Boundary cast: koffi hands back its own External object, which is the pointer. The brand is
      // the module's promise that this value is only ever passed back to the native layer.
      return out[0] as MeshHandle;
    },

    meshFree(handle) {
      // Freeing under contention is refused by the native side (it leaks instead of risking a
      // use-after-free), and returns nothing, so there is no code to check here.
      meshFreeNative(handle);
    },

    meshSealRealtime(handle, plaintext, aad, nowMs) {
      const aadBytes = toBytes(aad);
      // The packet size is a pure function of the plaintext length, so the first call always has
      // the right capacity. The retry only covers a future format change.
      let capacity = plaintext.length + V3_PACKET_OVERHEAD;
      for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
        const out = new Uint8Array(capacity);
        const outLen = [0];
        const rc = sealNative(
          handle,
          plaintext,
          plaintext.length,
          aadBytes.length === 0 ? null : aadBytes,
          aadBytes.length,
          nowMs,
          out,
          out.length,
          outLen,
        ) as number;
        if (rc > 0) return out.subarray(0, outLen[0]);
        if (rc === CryptoNuggetErrorCode.FfiParametroInvalido && outLen[0] > out.length) {
          capacity = outLen[0];
          continue;
        }
        fail("cn_mesh_seal_realtime", rc);
      }
      throw new Error("cn_mesh_seal_realtime: capacity did not settle");
    },

    meshOpenRealtime(handle, packet, aad, nowMs) {
      const aadBytes = toBytes(aad);
      // The plaintext length is not knowable in advance, so the documented `-16` path — which
      // writes the required length — is the sizing mechanism, not an error to swallow.
      let capacity = Math.max(packet.length, 64);
      for (let attempt = 0; attempt < MAX_RETRIES; attempt += 1) {
        const out = new Uint8Array(capacity);
        const outLen = [0];
        const rc = openNative(
          handle,
          packet,
          packet.length,
          aadBytes.length === 0 ? null : aadBytes,
          aadBytes.length,
          nowMs,
          out,
          out.length,
          outLen,
        ) as number;
        if (rc > 0) return out.subarray(0, outLen[0]);
        if (rc === CryptoNuggetErrorCode.FfiParametroInvalido && outLen[0] > out.length) {
          capacity = outLen[0];
          continue;
        }
        fail("cn_mesh_open_realtime", rc);
      }
      throw new Error("cn_mesh_open_realtime: capacity did not settle");
    },

    errorName,

    raw: lib,
  };
}

/**
 * A `ChronoMeshNode` handle with a typed lifetime.
 *
 * ```ts
 * using node = MeshNode.open(native, seed, null, 1, 1n, 60_000n);
 * const packet = node.seal(new TextEncoder().encode("hi"), null, 1_000n);
 * ```
 */
export class MeshNode {
  readonly #native: NativeLibrary;
  #handle: MeshHandle | null;

  private constructor(native: NativeLibrary, handle: MeshHandle) {
    this.#native = native;
    this.#handle = handle;
  }

  static open(
    native: NativeLibrary,
    seed: Uint8Array,
    context: Uint8Array | null,
    nodeId: number,
    bootEpoch: bigint,
    maxTimeDriftMs: bigint,
  ): MeshNode {
    if (seed.length !== 32) {
      throw new RangeError(`seed must be exactly 32 bytes, got ${seed.length}`);
    }
    return new MeshNode(
      native,
      native.meshNewEx(seed, context, nodeId, bootEpoch, maxTimeDriftMs),
    );
  }

  seal(plaintext: Uint8Array, aad: Uint8Array | null, nowMs: bigint): Uint8Array {
    return this.#native.meshSealRealtime(this.#mustHandle("seal"), plaintext, aad, nowMs);
  }

  open(packet: Uint8Array, aad: Uint8Array | null, nowMs: bigint): Uint8Array {
    return this.#native.meshOpenRealtime(this.#mustHandle("open"), packet, aad, nowMs);
  }

  /** Releases the native handle. Idempotent: a second call does nothing. */
  free(): void {
    if (this.#handle !== null) {
      this.#native.meshFree(this.#handle);
      this.#handle = null;
    }
  }

  [Symbol.dispose](): void {
    this.free();
  }

  #mustHandle(_operation: string): MeshHandle {
    if (this.#handle === null) {
      throw new Error(`mesh node was already freed, cannot ${_operation}`);
    }
    return this.#handle;
  }
}

/**
 * Reads the Wire v3 header without decrypting. Kept in pure JS on purpose: it needs no native call,
 * so it works in an edge worker that only forwards packets.
 */
export function inspectPacketV3Header(wireBytes: Uint8Array): PacketV3Header {
  if (wireBytes.length < V3_HEADER_LEN + GCM_TAG_LEN) {
    throw new RangeError(
      `packet is ${wireBytes.length} bytes; Wire v3 requires at least ${V3_HEADER_LEN + GCM_TAG_LEN}`,
    );
  }
  const view = new DataView(wireBytes.buffer, wireBytes.byteOffset, wireBytes.byteLength);
  const version = view.getUint8(0);
  if (version !== 3) {
    throw new RangeError(`unsupported wire version ${version}; this parser reads v3`);
  }
  return {
    version,
    flags: view.getUint8(1),
    nodeId: view.getUint32(2, false),
    epoch: view.getBigUint64(6, false),
    sequence: view.getBigUint64(14, false),
    timestampMs: view.getBigUint64(22, false),
    nonce: wireBytes.subarray(30, 30 + 12),
  };
}
