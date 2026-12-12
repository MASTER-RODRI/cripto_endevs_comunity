/**
 * Fixed-size ABI inputs — the two pointers the native layer reads a constant width from.
 *
 * `src/ffi.rs` reads exactly 32 bytes from these two arguments
 * (`array_from_raw::<X25519_KEY_BYTES>`, `src/ffi.rs:1063`) and cannot know how long the caller's
 * buffer really was. A shorter `Uint8Array` is therefore not "a small key": it is a pointer whose
 * next 31 bytes belong to somebody else, and the bundle that comes back carries them, signed, to
 * every peer that fetches it.
 *
 * Every other fixed-size input in this module already refuses a wrong length before the call —
 * `PqIdentity.fromSeed` (128), `PqPreKeyStore.insert` (32), `PqPreKeyBundle.create`'s signed prekey
 * (32), `exportSealed`/`importSealed`'s wrap key (32). These two were the exceptions, which is
 * exactly the kind of gap that survives a happy-path suite: the correct usage never notices.
 *
 * Found by an independent verification pass, not by the tests that were written alongside the code.
 * Each case below was observed RED before the checks existed: a 0-byte one-time prekey returned a
 * 1349-byte bundle that silently dropped the requested id, a 1-byte one returned a 1385-byte bundle
 * whose key field was one supplied byte and 31 bytes of heap residue, and a 5-byte signed prekey
 * secret reached the native decoder and came back as `-4 AUTH_FAILED`.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { LIBRARY_PATH_ENV, loadNative } from "./cryptonugget.ts";
import { PqIdentity, PqPreKeyBundle, PqSession, loadPq } from "./pq.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(here, "../..");

const LIBRARY_NAME_BY_PLATFORM: Record<string, string> = {
  darwin: "libcripto_endevs_comunity.dylib",
  win32: "cripto_endevs_comunity.dll",
};

function libraryPath(): string {
  const name = LIBRARY_NAME_BY_PLATFORM[process.platform] ?? "libcripto_endevs_comunity.so";
  return join(repositoryRoot, "target", "release", name);
}

const libPath = process.env[LIBRARY_PATH_ENV] ?? libraryPath();
if (!existsSync(libPath)) {
  throw new Error(`native library not found at ${libPath}; run \`cargo build --release --lib\` first`);
}

const pq = loadPq(loadNative(libPath).raw);

/** Lengths that are not 32, including the two that are closest to it. */
const WRONG_LENGTHS = [0, 1, 5, 31, 33, 64];

test("PqPreKeyBundle.create refuses a one-time prekey public that is not 32 bytes", () => {
  using identity = PqIdentity.generate(pq);
  const signedPreKeySecret = new Uint8Array(32).fill(7);

  for (const length of WRONG_LENGTHS) {
    assert.throws(
      () =>
        PqPreKeyBundle.create(pq, identity, 9, signedPreKeySecret, {
          publicKey: new Uint8Array(length),
          id: 1,
        }),
      RangeError,
      `a ${length}-byte one-time prekey public must be refused before any native call`,
    );
  }

  // The 32-byte case still works: the check must not reject the legitimate input.
  using bundle = PqPreKeyBundle.create(pq, identity, 9, signedPreKeySecret, {
    publicKey: new Uint8Array(32).fill(9),
    id: 1,
  });
  assert.equal(bundle.toBytes().length, 1385, "a 32-byte one-time prekey yields the longer bundle");
});

test("PqSession.accept refuses a signed prekey secret that is not 32 bytes", () => {
  using responder = PqIdentity.generate(pq);

  for (const length of WRONG_LENGTHS) {
    assert.throws(
      () =>
        PqSession.accept(pq, {
          responder,
          signedPreKeyId: 9,
          signedPreKeySecret: new Uint8Array(length),
          oneTimePreKeys: null,
          message: new Uint8Array(0),
        }),
      RangeError,
      `a ${length}-byte signed prekey secret must be refused before any native call`,
    );
  }
});
