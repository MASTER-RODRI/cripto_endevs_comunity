/**
 * PQ round trip — the behaviour the published vectors cannot pin.
 *
 * `pq.conformance.test.ts` proves the binding reproduces bytes the crate already published. That
 * leaves the half no vector can reach: the **initiator** side, because `cn_pq_initial_message` draws
 * its ephemeral key and its ML-KEM encapsulation seed from the operating system. There is no way to
 * pin those bytes, so the honest proof is an end-to-end transcript between two real identities.
 *
 * This file is a functional suite, not a conformance one. It asserts what a consumer can observe
 * through the public surface — packets, plaintexts, sealed blobs, ABI codes — and never reaches into
 * native state. Anything that needs intermediate key material lives in the Rust suite, which has the
 * vectors `g3` and `g4` for it.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { CryptoNuggetError, CryptoNuggetErrorCode, LIBRARY_PATH_ENV, loadNative } from "./cryptonugget.ts";
import { PQ_SIZES, PqErrorCode, PqIdentity, PqPreKeyBundle, PqPreKeyStore, PqSession, loadPq } from "./pq.ts";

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

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** A 32-byte X25519 secret. Any 32 bytes are a valid clamped secret for this API. */
const secret32 = (): Uint8Array => new Uint8Array(randomBytes(32));

function assertBytes(actual: Uint8Array, expected: Uint8Array, label: string): void {
  assert.equal(actual.length, expected.length, `${label}: length ${actual.length} vs ${expected.length}`);
  if (Buffer.from(actual).equals(Buffer.from(expected))) return;
  assert.fail(`${label}: the bytes differ`);
}

function assertThrowsCode(expected: number, action: () => unknown, label: string): void {
  try {
    action();
  } catch (error) {
    assert.ok(error instanceof CryptoNuggetError, `${label}: expected a CryptoNuggetError, got ${String(error)}`);
    assert.equal(error.code, expected, `${label}: ${error.nativeName ?? "code"}`);
    return;
  }
  assert.fail(`${label}: expected code ${expected} and nothing was thrown`);
}

/**
 * A complete two-party setup: Bob publishes a bundle with a one-time prekey, Alice parses it and
 * initiates. Returns the live objects so each test can drive its own transcript from the same start.
 */
function handshake(): {
  alice: PqIdentity;
  bob: PqIdentity;
  bobStore: PqPreKeyStore;
  aliceSession: PqSession;
  bobSession: PqSession;
  signedPreKeyId: number;
  signedPreKeySecret: Uint8Array;
} {
  const alice = PqIdentity.generate(pq);
  const bob = PqIdentity.generate(pq);

  const bobStore = PqPreKeyStore.create(pq);
  const oneTimePreKeyId = 1;
  const oneTimePreKeyPublic = bobStore.generate(oneTimePreKeyId);

  const signedPreKeyId = 9;
  const signedPreKeySecret = secret32();
  const bobBundle = PqPreKeyBundle.create(pq, bob, signedPreKeyId, signedPreKeySecret, {
    publicKey: oneTimePreKeyPublic,
    id: oneTimePreKeyId,
  });

  const servedBytes = bobBundle.toBytes();
  const servedFingerprint = bobBundle.fingerprint();

  // Alice sees the bundle exactly as a wire would deliver it: bytes only.
  const served = PqPreKeyBundle.fromBytes(pq, servedBytes);
  assertBytes(
    served.fingerprint(),
    servedFingerprint,
    "a bundle that crossed a wire fingerprints identically to the one that was built",
  );

  const { message, session: aliceSession } = PqSession.initiate(pq, alice, served);
  assert.equal(
    message.length,
    PQ_SIZES.initialMessageWithOpkBytes,
    "a bundle carrying a one-time prekey yields the longer initial message",
  );

  const bobSession = PqSession.accept(pq, {
    responder: bob,
    signedPreKeyId,
    signedPreKeySecret,
    oneTimePreKeys: bobStore,
    message,
  });

  bobBundle.free();
  served.free();

  return { alice, bob, bobStore, aliceSession, bobSession, signedPreKeyId, signedPreKeySecret };
}

test("a full PQXDH handshake carries a conversation in both directions", () => {
  const setup = handshake();
  try {
    // The identities and the store are owned by the `finally` below, not by a `using` here: only the
    // two sessions need the lexical lifetime that keeps the transcript readable.
    using aliceSession = setup.aliceSession;
    using bobSession = setup.bobSession;

    // A -> B. This first message is also what gives the responder a sending chain.
    const first = aliceSession.seal(encoder.encode("hola desde Alice"), null);
    assert.equal(first.length, "hola desde Alice".length + PQ_SIZES.packetOverhead);
    assert.equal(decoder.decode(bobSession.open(first, null)), "hola desde Alice");

    // B -> A. Before the line above this returned -17: the ratchet has one direction until it is used.
    const reply = bobSession.seal(encoder.encode("hola desde Bob"), null);
    assert.equal(decoder.decode(aliceSession.open(reply, null)), "hola desde Bob");

    // A -> B again, after a ratchet step on both sides.
    const second = aliceSession.seal(encoder.encode("segundo mensaje"), null);
    assert.equal(decoder.decode(bobSession.open(second, null)), "segundo mensaje");
  } finally {
    setup.aliceSession.free();
    setup.bobSession.free();
    setup.alice.free();
    setup.bob.free();
    setup.bobStore.free();
  }
});

test("an empty plaintext is a success, not a failure", () => {
  // The ABI returns 0 for an empty plaintext and a binding that reads `0` as failure would break
  // every keepalive frame. This pins the distinction between `0` and a negative code.
  const setup = handshake();
  try {
    using aliceSession = setup.aliceSession;
    using bobSession = setup.bobSession;

    const packet = aliceSession.seal(new Uint8Array(0), null);
    assert.equal(packet.length, PQ_SIZES.packetOverhead, "an empty plaintext still produces a packet");

    const opened = bobSession.open(packet, null);
    assert.equal(opened.length, 0, "the peer recovers an empty plaintext");
  } finally {
    setup.aliceSession.free();
    setup.bobSession.free();
    setup.alice.free();
    setup.bob.free();
    setup.bobStore.free();
  }
});

test("associated data is authenticated on both directions", () => {
  const setup = handshake();
  try {
    using aliceSession = setup.aliceSession;
    using bobSession = setup.bobSession;

    const packet = aliceSession.seal(encoder.encode("secreto"), encoder.encode("tenant:acme"));

    assertThrowsCode(
      CryptoNuggetErrorCode.Autenticacion,
      () => bobSession.open(packet, encoder.encode("tenant:globex")),
      "a different AAD must not decrypt",
    );

    assert.equal(
      decoder.decode(bobSession.open(packet, encoder.encode("tenant:acme"))),
      "secreto",
      "the same packet opens once the AAD matches, because the failed attempt committed nothing",
    );
  } finally {
    setup.aliceSession.free();
    setup.bobSession.free();
    setup.alice.free();
    setup.bob.free();
    setup.bobStore.free();
  }
});

test("sealed state restores a session, and the rollback floor refuses a replay (§7)", () => {
  const setup = handshake();
  try {
    using aliceSession = setup.aliceSession;
    using bobSession = setup.bobSession;

    // Get both sides past the first ratchet step, so the exported state has two chains.
    const first = aliceSession.seal(encoder.encode("uno"), null);
    bobSession.open(first, null);
    const reply = bobSession.seal(encoder.encode("dos"), null);
    aliceSession.open(reply, null);

    const wrapKey = secret32();
    const blob = bobSession.exportSealed(wrapKey, 1n);
    assert.ok(
      blob.length >= PQ_SIZES.minSealedStateBytes && blob.length <= PQ_SIZES.maxSealedStateBytes,
      `a sealed blob is within its documented bounds, got ${blob.length}`,
    );

    using restored = PqSession.importSealed(pq, blob, wrapKey, 0n);

    // The restored session continues the same conversation: the ratchet state survived, not just the
    // ciphertext that wrapped it.
    const next = aliceSession.seal(encoder.encode("tres"), null);
    assert.equal(decoder.decode(restored.open(next, null)), "tres");

    // A genuine blob whose epoch is not strictly greater than the caller's floor is stale, not
    // corrupt: -28, which is what keeps a replayed blob from rewinding the session.
    assertThrowsCode(
      PqErrorCode.StaleState,
      () => PqSession.importSealed(pq, blob, wrapKey, 1n),
      "the rollback floor",
    );

    // The wrong wrap key is an authentication failure, not a parse error.
    const wrongKey = secret32();
    assertThrowsCode(
      CryptoNuggetErrorCode.Autenticacion,
      () => PqSession.importSealed(pq, blob, wrongKey, 0n),
      "a wrong wrap key",
    );
  } finally {
    setup.aliceSession.free();
    setup.bobSession.free();
    setup.alice.free();
    setup.bob.free();
    setup.bobStore.free();
  }
});

test("an identity survives a restart through its exported seed (§3.3)", () => {
  using original = PqIdentity.generate(pq);
  const seed = original.exportSeed();

  using restored = PqIdentity.fromSeed(pq, seed);

  assertBytes(restored.fingerprint(), original.fingerprint(), "the restored identity is the same identity");
  assertBytes(restored.publicKeys(), original.publicKeys(), "and it publishes the same keys");
});

test("a prekey that was already spent cannot be served twice", () => {
  using store = PqPreKeyStore.create(pq);
  const publicKey = store.generate(7);
  assert.equal(publicKey.length, PQ_SIZES.x25519KeyBytes);

  // The same id under a different secret is a duplicate, not a silent overwrite: a bundle that
  // advertises an id while the store holds another key would strand every initiator that used it.
  assertThrowsCode(PqErrorCode.PreKeyDuplicate, () => store.generate(7), "generating an id twice");
  store.insert(8, secret32());
  assertThrowsCode(PqErrorCode.PreKeyDuplicate, () => store.insert(8, secret32()), "inserting an id twice");
});

test("a freed handle refuses further use instead of reaching native code", () => {
  const identity = PqIdentity.generate(pq);
  identity.free();
  identity.free(); // idempotent: the wrapper nulls its own reference, so no double free reaches native
  assert.throws(() => identity.fingerprint(), /already freed/);
});

test("a seed of the wrong length is refused before anything native happens", () => {
  assert.throws(() => PqIdentity.fromSeed(pq, new Uint8Array(127)), RangeError);
});

test("a short packet is refused by the native layer with its own code", () => {
  // The binding must not pre-empt this with a RangeError: every other consumer of the ABI gets
  // HeaderTooShort (-2) for the same bytes, and a wrapper that invented its own verdict would
  // report a different code for the same input.
  const setup = handshake();
  try {
    using bobSession = setup.bobSession;
    assertThrowsCode(
      CryptoNuggetErrorCode.PaqueteCorrupto,
      () => bobSession.open(new Uint8Array(41), null),
      "a packet shorter than its 42-byte header",
    );
  } finally {
    setup.aliceSession.free();
    setup.bobSession.free();
    setup.alice.free();
    setup.bob.free();
    setup.bobStore.free();
  }
});
