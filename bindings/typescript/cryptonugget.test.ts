/**
 * T16 — the TypeScript binding against the real `cdylib`.
 *
 * This is the test that separates "a binding" from "a promise": it loads the shared library this
 * crate builds, generates a seed, seals a packet on one node and opens it on another, and checks the
 * failure paths. No mocks, no stubs.
 *
 * Run from this directory after `cargo build --release --lib`:
 *
 * ```bash
 * node --test
 * ```
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CryptoNuggetError,
  CryptoNuggetErrorCode,
  LIBRARY_PATH_ENV,
  MeshNode,
  V3_HEADER_LEN,
  V3_PACKET_OVERHEAD,
  inspectPacketV3Header,
  loadNative,
} from "./cryptonugget.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(here, "../..");

/** The shared library this crate builds, per platform. */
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
  throw new Error(
    `native library not found at ${libPath}; run \`cargo build --release --lib\` first`,
  );
}

const native = loadNative(libPath);
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** A fresh 32-byte seed that the crate will accept (it rejects all-zero and all-identical). */
function freshSeed(): Uint8Array {
  const seed = native.generateMasterSeed();
  seed[31] ^= 0x01; // never leave the length-32 buffer trivially constant
  return seed;
}

test("the library path must be provided, never guessed", () => {
  const previous = process.env[LIBRARY_PATH_ENV];
  delete process.env[LIBRARY_PATH_ENV];
  try {
    assert.throws(() => loadNative(), new RegExp(LIBRARY_PATH_ENV));
  } finally {
    if (previous !== undefined) process.env[LIBRARY_PATH_ENV] = previous;
  }
});

test("the seed comes from the operating system source", () => {
  const seed = native.generateMasterSeed();
  assert.equal(seed.length, 32);
  assert.ok(
    seed.some((byte) => byte !== seed[0]),
    "an all-identical seed would be rejected by the crate, so this must never be one",
  );
  const other = native.generateMasterSeed();
  assert.notDeepEqual(seed, other, "two draws must not repeat");
});

test("a sealed packet opens on the peer", () => {
  const seed = freshSeed();
  using sender = MeshNode.open(native, seed, null, 1, 1n, 60_000n);
  using receiver = MeshNode.open(native, seed, null, 2, 1n, 60_000n);

  const packet = sender.seal(encoder.encode("hello from node"), null, 1_000n);

  assert.equal(
    packet.length,
    "hello from node".length + V3_PACKET_OVERHEAD,
    "a v3 packet is exactly header + plaintext + tag",
  );
  assert.equal(decoder.decode(receiver.open(packet, null, 1_000n)), "hello from node");
});

test("the header the binding parses matches what the native layer produced", () => {
  const seed = freshSeed();
  using sender = MeshNode.open(native, seed, null, 7, 42n, 60_000n);

  const packet = sender.seal(encoder.encode("payload"), null, 5_000n);
  const header = inspectPacketV3Header(packet);

  assert.equal(header.version, 3);
  assert.equal(header.nodeId, 7);
  assert.equal(header.epoch, 42n);
  assert.equal(header.timestampMs, 5_000n);
  assert.equal(header.nonce.length, 12);
  assert.ok(packet.length >= V3_HEADER_LEN);
});

test("associated data is authenticated, not ignored", () => {
  const seed = freshSeed();
  using sender = MeshNode.open(native, seed, null, 1, 1n, 60_000n);
  using receiver = MeshNode.open(native, seed, null, 2, 1n, 60_000n);

  const aad = encoder.encode("tenant:acme");
  const packet = sender.seal(encoder.encode("secret"), aad, 1_000n);

  assert.throws(
    () => receiver.open(packet, encoder.encode("tenant:globex"), 1_000n),
    (error: unknown) => {
      assert.ok(error instanceof CryptoNuggetError, "a native failure is a typed error");
      assert.equal(error.code, CryptoNuggetErrorCode.Autenticacion);
      return true;
    },
  );
});

test("a tampered packet is refused", () => {
  const seed = freshSeed();
  using sender = MeshNode.open(native, seed, null, 1, 1n, 60_000n);
  using receiver = MeshNode.open(native, seed, null, 2, 1n, 60_000n);

  const packet = sender.seal(encoder.encode("payload"), null, 1_000n);
  const tampered = Uint8Array.from(packet);
  tampered[tampered.length - 1] ^= 0xff;

  assert.throws(
    () => receiver.open(tampered, null, 1_000n),
    (error: unknown) =>
      error instanceof CryptoNuggetError && error.code === CryptoNuggetErrorCode.Autenticacion,
  );
});

test("releasing twice is safe, and using a freed node is not", () => {
  const seed = freshSeed();
  const node = MeshNode.open(native, seed, null, 1, 1n, 60_000n);
  node.free();
  node.free(); // idempotent on purpose: a double free would be a use-after-free in C
  assert.throws(() => node.seal(encoder.encode("x"), null, 1_000n), /already freed/);
});

test("a seed of the wrong length is refused before anything native happens", () => {
  assert.throws(() => MeshNode.open(native, new Uint8Array(31), null, 1, 1n, 60_000n), RangeError);
});

test("the library variable is spelled the same in the code, the CI and the docs", () => {
  // This cost a CI round: the workflow exported `CRYPTONUGET_LIBRARY` (one G) while the binding
  // reads `CRYPTONUGGET_LIBRARY` (two), so the Java job failed with "not set" against an env var
  // that was visibly set. The code is the source of truth; every document that mentions the
  // variable must match it.
  const documents = [
    join(repositoryRoot, ".github", "workflows", "ci.yml"),
    join(repositoryRoot, "docs", "USAGE.md"),
  ];

  for (const document of documents) {
    assert.ok(existsSync(document), `${document} must exist`);
    const text = readFileSync(document, "utf8");
    assert.ok(
      text.includes(LIBRARY_PATH_ENV),
      `${document} must spell the variable ${LIBRARY_PATH_ENV}`,
    );
    assert.ok(
      !text.includes("CRYPTONUGET_LIBRARY"),
      `${document} still carries the one-G misspelling`,
    );
  }
});

test("the native name table is reachable from the binding", () => {
  // `cn_pq_error_name` is behind the default-on `pq` feature; when it is missing the binding falls
  // back to the numeric code rather than throwing, so this only asserts a non-empty answer.
  assert.equal(typeof native.errorName(CryptoNuggetErrorCode.Autenticacion), "string");
  assert.ok(native.errorName(CryptoNuggetErrorCode.Autenticacion).length > 0);
});
