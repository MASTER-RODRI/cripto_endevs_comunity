# CryptoNugget

[![CI](https://github.com/MASTER-RODRI/cripto_endevs_comunity/actions/workflows/ci.yml/badge.svg)](https://github.com/MASTER-RODRI/cripto_endevs_comunity/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Crates.io](https://img.shields.io/crates/v/cripto_endevs_comunity?label=crates.io%20published)](https://crates.io/crates/cripto_endevs_comunity)

> A small **two-party authenticated channel** in Rust. AES-256-GCM, HKDF-SHA-256, one symmetric HKDF chain per direction, zeroized state, no `unsafe` outside the FFI layer — plus an optional, self-contained **post-quantum Double Ratchet** (`pq`, on by default) in its own API.

**Use it when** you have two participants, a way to share a 32-byte secret over a separate secure channel, and you need an authenticated, ordered, replay-resistant message stream — or when you need PQXDH key exchange, forward secrecy and post-compromise security, and can publish a signed prekey bundle: that is the `pq` module, and it needs no shared secret at all.

If post-compromise security is why you are here, read its limit before you rely on it: `pq` heals **one direction at a time, and only after one full round trip**, and that healing is against a *classical* attacker only — a captured session state plus a quantum computer follows every later X25519 ratchet step indefinitely. `docs/PROTOCOL.md` §8 measures the first limit and §9 states the second. It is not instant and it is not quantum-proof.

**Don't use it when** you need group messaging, multi-device sync, a prekey server, or identity verification out of the box. The legacy `Mode` channels also give you no key exchange, no post-compromise security and no out-of-order delivery; the `pq` module gives you the first two but is still not a prekey server and does not verify identities for you. See [Limitations](#limitations--non-goals).

---

## Table of contents

- [Quickstart](#quickstart)
- [Post-quantum quickstart (`pq`)](#post-quantum-quickstart-pq)
- [Install](#install)
- [API at a glance](#api-at-a-glance)
- [Security model](#security-model)
- [Threat model](#threat-model)
- [Limitations & non-goals](#limitations--non-goals)
- [Performance & reliability](#performance--reliability)
- [Testing & CI](#testing--ci)
- [Fuzzing](#fuzzing)
- [Safe-usage checklist](#safe-usage-checklist)
- [Versioning & wire format](#versioning--wire-format)
- [License](#license)

---

## Quickstart

```rust
use cripto_endevs_comunity::{CryptoNugget, MasterSeed, Role};

// 1. One side generates the seed.
let seed = MasterSeed::generate();

// 2. Transfer the seed to the other side over a SECURE, EPHEMERAL channel.
//    The token below IS the root key in text form — never log it, never put it in a URL.
//    `export_transfer_token` returns a `TransferToken`: wiped on drop, redacted `Debug`, no `Clone`.
let token = seed.export_transfer_token();
let seed_peer = MasterSeed::from_transfer_token(token.as_str()).unwrap();

// 3. Each side instantiates with its explicit role.
let mut alice = CryptoNugget::new(&seed,      Role::Initiator);
let mut bob   = CryptoNugget::new(&seed_peer, Role::Responder);

// 4. Send.
let pkt = alice.cifrar("hello bob").unwrap();

// 5. Receive — keys auto-ratchet on success.
assert_eq!(bob.descifrar(&pkt).unwrap(), "hello bob");
```

Run the bundled demo:

```bash
cargo run --example demo
```

---

## Post-quantum quickstart (`pq`)

The `pq` module needs **no shared secret**: the two sides run the PQXDH handshake of
[`docs/PROTOCOL.md`](./docs/PROTOCOL.md) §5, which mixes three X25519 Diffie-Hellman outputs
(four with a one-time prekey) with an ML-KEM-768 encapsulation into one hybrid session key, so
recovering it needs a break of both. On top of that key the Double Ratchet of §6 gives a fresh
key per message, forward secrecy, and post-compromise security — with the honest limit the
README states at the top and §8–§9 measure: healing runs **one direction at a time and takes a
full round trip**, and it is against a classical attacker only. A session survives a restart as
AES-256-GCM sealed state under a wrap key you supply (§7).

This is `examples/pq_quickstart.rs`; run it with `cargo run --example pq_quickstart`. Every
line below is from that file, and the indented statements are the body of its `main`:

```rust
use cripto_endevs_comunity::pq::{
    HEADER_BYTES, Header, IDENTITY_SEED_BYTES, Identity, PreKeyBundle, SessionState, SignedPreKey,
    X25519_KEY_BYTES, X25519SecretKey, accept_initial, initial_message, open, seal,
};

    // 1. Two long-term identities: each is an X25519 key, an ML-KEM-768 key and an Ed25519
    //    signing key (§3). The fingerprint is what a human compares out of band.
    let alice_identity = Identity::from_seed(&[0x11; IDENTITY_SEED_BYTES]);
    let bob_identity = Identity::from_seed(&[0x22; IDENTITY_SEED_BYTES]);

    // 2. Bob publishes a signed prekey: his X25519 prekey, signed by his identity key over
    //    `spk_id ‖ spk_dh` (§3.1), wrapped in the bundle a server would serve.
    const SIGNED_PREKEY_ID: u32 = 1;
    let bob_signed_prekey = X25519SecretKey::generate()?;
    let signed_prekey = SignedPreKey::sign(
        &bob_identity,
        SIGNED_PREKEY_ID,
        bob_signed_prekey.public_bytes(),
    );
    let bundle = PreKeyBundle::new(&bob_identity, &signed_prekey, None)?;

    // 3. The bundle travels to Alice as bytes, and Alice parses them back — the real wire path.
    //    Parsing verifies `spk_sig`, which proves the prekey belongs to whoever controls
    //    `ik_sig`; it does *not* authenticate that identity (§3.4). Only the fingerprint does,
    //    and only when someone actually compares it.
    let published = bundle.to_bytes();
    let parsed = PreKeyBundle::from_bytes(&published)?;

    // 4. The §5 PQXDH handshake. The ephemeral key must be fresh for this handshake and never
    //    reused; `initial_message` mixes three X25519 outputs (four with a one-time prekey) and
    //    an ML-KEM-768 encapsulation into one hybrid session key.
    let alice_ephemeral = X25519SecretKey::generate()?;
    let (message, alice_secrets) = initial_message(&alice_identity, &parsed, &alice_ephemeral)?;
    let message_bytes = message.to_bytes();
    let accepted = accept_initial(
        &bob_identity,
        SIGNED_PREKEY_ID,
        &bob_signed_prekey,
        None,
        &message_bytes,
    )?;
    let bob_secrets = accepted.into_session();

    // 5. The two §7 sessions. `for_responder` takes Bob's *local signed-prekey secret* — the
    //    secret half of the prekey the handshake was addressed to — not the peer's ratchet key.
    //    The session secrets carry Bob's own `spk_dh` as the initial ratchet key, so a peer key
    //    here is rejected rather than silently desynchronising the session (§5.3).
    let mut alice = SessionState::for_initiator(&alice_secrets)?;
    let mut bob = SessionState::for_responder(&bob_secrets, &bob_signed_prekey)?;

    // 6. Alice -> Bob. `seal` takes the next message key from the sending chain (§6.2) and
    //    frames the fixed 42-byte header followed by ciphertext and tag (§4).
    let packet = seal(&mut alice, b"hello bob, this is post-quantum", b"")?;
    let opened = open(&mut bob, &packet, b"")?;
    println!("bob opened: {}", String::from_utf8(opened)?);

    // 7. Bob -> Alice. Bob had no sending chain until he received a message (§5.3), so this is
    //    his first message, and it carries a fresh ratchet key of his own. Opening it moves
    //    Alice's ratchet one full step: receiving chain, new local key, new sending chain.
    let packet = seal(&mut bob, b"hello alice, the handshake completed", b"")?;
    let opened = open(&mut alice, &packet, b"")?;
    println!("alice opened: {}", String::from_utf8(opened)?);
```

The file goes on to the two-phase receive of §7.1 — a damaged copy is refused and every counter
stays where it was, which is why a forged header cannot desynchronise a session — and to §7
sealed state under a wrap key. It is **not** in the published crate: `pq` needs the git
dependency described under [Install](#install).

---

## Install

`0.3.0` is published, and it contains the whole post-quantum `pq` module — the PQXDH handshake,
the Double Ratchet, wire v4 and sealed ratchet state. The crates.io badge at the top of this file
reads the registry, so it always reports the newest published version:

```toml
[dependencies]
cripto_endevs_comunity = "0.3"
```

Coming from `0.2.x`? The wire format and several APIs changed, and three of the security fixes
need action on your side — a seed used by `ReplayWindowChannel` should be replaced, not migrated.
Read [`MIGRATION-0.3.md`](./MIGRATION-0.3.md) before upgrading.

Requirements:

- Rust **1.95+** stable (`Cargo.toml` sets `rust-version = "1.95"`; the edition is 2024).
- Standard library (`std`). This crate is **not** `no_std`-compatible.
- Two feature flags. `pq` is enabled by default and `--no-default-features` builds without it.
  `test-vectors` is conformance-only: it compiles deterministic twins of the RNG paths so the
  published vectors can pin bytes this crate would otherwise draw from the operating system, and
  enabling it outside a debug build is a hard `compile_error!`. Never enable it in an
  application.
  The modes documented below do not depend on either configuration. `pq` exposes a
  **self-contained** post-quantum Double Ratchet — identity and prekeys, the PQXDH
  handshake, the ratchet, wire v4 and sealed session state — specified in
  [`docs/PROTOCOL.md`](./docs/PROTOCOL.md) and reachable only through its own API, not
  through any `Mode` variant. The whole recorded `pq` session, ratchet included, is
  protected exactly as well as ML-KEM and no better: breaking X25519 alone or ML-KEM alone
  does not open it, and if ML-KEM falls every recorded message falls with it. Its `ml-kem`
  dependency has never been independently audited (see
  [Limitations](#limitations--non-goals)); `docs/PROTOCOL.md` §9 states the full set of
  non-guarantees.

---

## API at a glance

### Types

| Type           | Purpose                                             |
|----------------|-----------------------------------------------------|
| `MasterSeed`   | 256-bit root secret. `Zeroize`d on drop. Safe `Debug` (redacted). |
| `Role`         | `Initiator` or `Responder`. Replaces fragile booleans. |
| `CryptoNugget` | Per-peer state. `Zeroize`d on drop. Safe `Debug`.   |
| `Packet`       | Typed encrypted packet: parse/serialize bytes or base64 and inspect version/flags/sequence. |
| `Mode` / `Builder` | Explicitly select the channel mode: ordered, stateless envelope, replay window, or ChronoMesh. |
| `StatelessEnvelope` | Encrypt independent blobs without channel state or replay tracking. |
| `ReplayWindowChannel` | Accept out-of-order packets within a bounded anti-replay window. |
| `ChronoMeshNode` | Multi-node channel using wire-v3 packets (node id, epoch, millisecond timestamp) with checkpoint export/restore. Not a ratchet: see [Limitations](#limitations--non-goals). |
| `DualSlotContainer` / `ChronoWalJournal` | Crash-recovery persistence: a two-slot state file and a SHA-256-chained append-only log. |
| `Identity`     | `pq`: long-term post-quantum identity — X25519 DH key, ML-KEM-768 key and Ed25519 signing key (§3). `from_seed` is deterministic, `generate()` draws from the OS. |
| `PreKeyBundle` | `pq`: the bytes a client publishes so others can start a session — the three identity keys plus an Ed25519-signed X25519 prekey and optionally a one-time prekey. `from_bytes` verifies the signature, not the identity (§3.4). |
| `InitialMessage` | `pq`: the PQXDH handshake message, 2454 bytes (2458 with a one-time prekey). `initial_message` produces it, `accept_initial` verifies it and yields the session secrets. |
| `SessionState` | `pq`: one side of the Double Ratchet — root key, both chain keys, ratchet keypair and skipped-key cache (§7). `for_initiator`/`for_responder` build it, `export_sealed`/`import_sealed` persist it under a wrap key. |
| `Error`        | Typed errors: tampering, replay, version, format.   |

### Methods you'll actually use

| Call                                                      | What it does                                          |
|-----------------------------------------------------------|-------------------------------------------------------|
| `MasterSeed::generate()`                                  | New seed from `OsRng`.                                |
| `MasterSeed::from_transfer_token(&str)`                   | Import a seed shared via secure channel.              |
| `seed.export_transfer_token()`                            | Export the seed as a `TransferToken`: zeroized on drop, redacted `Debug`, not `Clone`. A root key in text form. |
| `seed.export_for_transfer()`                              | **Deprecated.** Same bytes as a `String`, which cannot be zeroized. |
| `CryptoNugget::new(&seed, role)`                          | Default context.                                      |
| `CryptoNugget::new_with_context(&seed, role, b"app/v1")`  | Domain-separated context (recommended in real apps).  |
| `nug.cifrar(&str)` / `nug.cifrar_bytes(&[u8])`            | Encrypt + ratchet TX. Returns base64 wire-v2 packet.  |
| `nug.descifrar(&str)` / `nug.descifrar_bytes(&str)`       | Decrypt + ratchet RX. Accepts wire v2 and legacy v1 inbound. |
| `nug.cifrar_bytes_with_aad(&[u8], &[u8])`                 | Encrypt binary data and bind external metadata as AAD. |
| `nug.descifrar_bytes_with_aad(&Packet, &[u8])`            | Decrypt a typed packet and verify the expected AAD.   |
| `nug.export_state(&[u8; 32])`                             | Export an encrypted ordered-channel snapshot (format v3). |
| `CryptoNugget::import_state_monotonic(&bytes, &key, ctx, min_epoch)` | Import a snapshot and reject a v3 snapshot at or below `min_epoch`. |
| `CryptoNugget::import_state(&bytes, &[u8; 32], context)`  | Import a snapshot, blocked until `mark_resumed()`.    |
| `nug.mark_resumed()`                                      | Explicitly acknowledge resumed snapshot state.        |
| `CryptoNugget::builder(&seed, role).mode(...)`            | Build a specific operation mode.                      |
| `StatelessEnvelope::new(&seed)`                           | Build a stateless envelope for independent messages.  |
| `ReplayWindowChannel::new(&seed, role, 64)`                | Build an out-of-order channel with replay rejection.  |

### Domain separation (do this in real apps)

Two unrelated apps that accidentally share a seed must not be able to read each other. Always pass an app-specific context:

```rust
let mut nug = CryptoNugget::new_with_context(&seed, Role::Initiator, b"my-app/chat/v1");
```

The context feeds the HKDF salt, so a wrong context yields a different key tree and packets fail authentication.

### Binary payloads

Use `cifrar_bytes` / `descifrar_bytes` when the payload is not UTF-8 (serialized structs, files, etc.). Same wire format and the same authentication properties.

### Authenticated metadata (AAD)

Use AAD when metadata lives outside the encrypted payload but MUST NOT be
tampered with: request IDs, room IDs, message types, tenant IDs, or protocol
version labels. The AAD bytes are authenticated by AES-GCM but are not stored in
the packet, so the receiver must supply the same bytes:

```rust
use cripto_endevs_comunity::{CryptoNugget, MasterSeed, Role};

let seed = MasterSeed::generate();
let mut alice = CryptoNugget::new(&seed, Role::Initiator);
let mut bob = CryptoNugget::new(&seed, Role::Responder);

let aad = b"room:general|message:42";
let packet = alice.cifrar_bytes_with_aad(b"hello", aad).unwrap();
let plaintext = bob.descifrar_bytes_with_aad(&packet, aad).unwrap();

assert_eq!(plaintext, b"hello");
```

If the receiver supplies different AAD, decryption fails with
`Error::Autenticacion` and the RX ratchet does not advance.

### Stateless envelopes

Use `StatelessEnvelope` for independent encrypted blobs where you do not want a
session ratchet: queued jobs, short files, cache entries, or events that may be
read in any order. Each seal uses a fresh nonce and derives a per-message key
with HKDF.

```rust
use cripto_endevs_comunity::{MasterSeed, StatelessEnvelope};

let seed = MasterSeed::generate();
let writer = StatelessEnvelope::new(&seed);
let reader = StatelessEnvelope::new(&seed);

let packet = writer.seal(b"detached payload", b"type:file").unwrap();
let plaintext = reader.open(&packet, b"type:file").unwrap();

assert_eq!(plaintext, b"detached payload");
```

This mode does **not** provide channel ratcheting, ordering, or replay tracking.
If you need those guarantees, use `CryptoNugget` ordered channels instead.

### Replay-window channels

Use `ReplayWindowChannel` only when your transport may reorder packets but you
still need bounded replay rejection. Packets inside the window can arrive out of
order once; repeated packets fail with `Error::Repetido`; packets older than the
window fail with `Error::FueraDeOrden`.

```rust
use cripto_endevs_comunity::{MasterSeed, ReplayWindowChannel, Role};

let seed = MasterSeed::generate();
let mut alice = ReplayWindowChannel::new(&seed, Role::Initiator, 64).unwrap();
let mut bob = ReplayWindowChannel::new(&seed, Role::Responder, 64).unwrap();

let first = alice.seal(b"first", b"").unwrap();
let second = alice.seal(b"second", b"").unwrap();

assert_eq!(bob.open(&second, b"").unwrap(), b"second");
assert_eq!(bob.open(&first, b"").unwrap(), b"first");
```

This mode intentionally does **not** ratchet per message. It trades forward
secrecy for out-of-order tolerance. Use the ordered channel when you need the
ratchet.

### Encrypted state snapshots

Use `export_state` only when you need to persist an ordered channel across a
controlled restart. Snapshots are AES-GCM encrypted and authenticated with a
caller-supplied 32-byte wrap key. After import, sending is blocked until you call
`mark_resumed()` so operators explicitly acknowledge that persisted state is
being reused.

```rust
use cripto_endevs_comunity::{CryptoNugget, MasterSeed, Role};

let seed = MasterSeed::generate();
let wrap_key = [7u8; 32]; // In production: random key from your KMS/secret store.

let mut alice = CryptoNugget::new_with_context(&seed, Role::Initiator, b"my-app/v1");
let snapshot = alice.export_state(&wrap_key).unwrap();

let mut restored = CryptoNugget::import_state(&snapshot, &wrap_key, b"my-app/v1").unwrap();
restored.mark_resumed();
```

Do **not** use a password directly as the wrap key. CryptoNugget intentionally
does not include a passphrase KDF; derive or fetch the 32-byte wrap key outside
the crate.

A snapshot is authenticated, not ordered. `import_state` accepts any snapshot
that decrypts, including one written long ago, so an attacker with write access
to your storage can put an old state back. Pass the last epoch you accepted to
`CryptoNugget::import_state_monotonic` and a v3 snapshot at or below that epoch
is rejected with `Error::Autenticacion`. Two limits of that check: legacy v1/v2
snapshots are restored verbatim with no check at all (that is what keeps a 0.2.x
peer from deadlocking), and the container around a snapshot is not covered by it
— `DualSlotContainer::recover_latest_valid` picks the newest slot by the
generation authenticated *inside* each slot, so falsifying the container header
changes nothing, but replacing the whole file with an older container,
corrupting the newest slot's generation prefix, or deleting the newest slot still
lands you on an older state. Keeping a monotonic anchor outside the file
remains your job.

---

## Security model

CryptoNugget is built around **one root secret and one symmetric HKDF chain per direction**.

### Construction

1. `MasterSeed` (32 bytes from `OsRng`) is fed into HKDF-SHA-256 with a salt that includes a stable label and the caller's `context`.
2. HKDF expands two 256-bit keys (`tx-key:a`, `tx-key:b`). The role decides which one is your TX and which is your RX.
3. Every successful `cifrar` advances the TX chain one step and every successful `descifrar` advances the RX chain one step: `k[n+1] = HKDF-SHA-256(salt = "CryptoNugget:ratchet:v1", ikm = k[n], info = "ratchet-key:v1")`. The superseded value is `zeroize`d.
4. The 32-byte chain value *is* the AES-256-GCM key for that message. There is no separate message key.
5. Every packet carries `version || flags || sequence || nonce || ciphertext+tag` in wire v2, with `version`, `flags`, `sequence`, the channel epoch (bound as AAD only while it is non-zero), and optional caller AAD authenticated as AEAD AAD.

### What kind of ratchet this is

It is a **symmetric ratchet**: one hash chain per direction, consumed in strict
lockstep (`packet.sequence` must equal the receiver's `rx_seq` before AES-GCM is
touched — `descifrar_bytes_with_aad` in `src/modes/ordered.rs`).

It is **not** a Double Ratchet, and this README does not call it one:

- No Diffie-Hellman ratchet, no root chain, no ratchet step driven by a received header.
- No header fields for a previous-chain length or a per-chain message counter, and no storage for skipped message keys.
- **No post-compromise security.** The next key is a pure function of the current chain key, so an attacker who obtains `tx_key` or `rx_key` can derive every later key in that direction. What the one-way step does buy you: a key already replaced cannot be recomputed from the current chain value, and the old value is wiped on advance.

### What that gives you

- **Confidentiality + integrity** of every packet (AES-256-GCM).
- **Replay resistance** within the channel — a delivered packet's RX key is rotated immediately, so the same bytes won't decrypt again.
- **Order enforcement** — the internal AAD includes the sequence, and the receiver compares `packet.sequence` to its expected `rx_seq` before touching AES-GCM; reordered packets fail.
- **Domain separation** — different `context` ⇒ different keys ⇒ no cross-talk even with the same seed.
- **Memory hygiene** — `Zeroize`/`ZeroizeOnDrop` and redacted `Debug` impls. `src/lib.rs` sets `#![deny(unsafe_code)]`; the only module that opts out is `src/ffi.rs`, which sets `#![allow(unsafe_code)]` to dereference C caller pointers. So the crate is **not** `unsafe`-free as a whole — the library core is.

### What that costs you

- **Permanent desynchronization on loss.** One lost, duplicated, or reordered packet kills the channel; there is no resynchronization protocol.
- **No compromise recovery.** Traffic after a chain-key compromise does not restore secrecy.

---

## Threat model

See [`SECURITY.md`](./SECURITY.md) for the full version. Summary:

| Threat                            | Mitigated? |
|-----------------------------------|------------|
| Passive eavesdropping             | Yes — AES-256-GCM |
| Tampering with payload or header  | Yes — AEAD + AAD over `version`, `flags` and `sequence` |
| Replay of a delivered packet, ordered and replay-window channels | Yes — the RX key rotates after success. `StatelessEnvelope` keeps no channel state, so it tracks no replay: store packet IDs yourself. |
| Wrong role / wrong context        | Yes — different derived keys |
| Master seed leakage               | **No — full break.** Seed = root authority. |
| Post-compromise security          | **No** — a leaked chain key yields every later key in that direction. |
| Key exchange / identity / groups  | **Out of scope.** |
| Out-of-order delivery             | **Not supported** by the ordered channel: strict in-order. `ReplayWindowChannel` trades the ratchet for bounded reordering. |
| Snapshot rollback                 | **Partly** — snapshots are authenticated but not ordered; see [Encrypted state snapshots](#encrypted-state-snapshots). |
| Metadata                          | **No** — packet lengths, sequence numbers, and traffic timing are visible to the transport. |
| Side-channel attacks              | Inherited from `aes-gcm` and `hkdf`. No additional countermeasures. |

---

## Limitations & non-goals

CryptoNugget is a symmetric channel over a shared secret, not a protocol like
Signal or Noise. It is **not** a Double Ratchet and does not claim those
properties.

### What this does not protect against

- **Identity.** The ordered, envelope, replay-window and ChronoMesh modes have no identity
  key, no signature, and no fingerprint. Anyone who holds the seed is the peer; deciding
  that this peer is the person you think it is happens entirely outside those modes, and
  without that decision a party who hands you a seed has not been authenticated at all.
- **Key exchange.** No Diffie-Hellman, no PAKE, no handshake. Seed distribution is your
  problem and must use a secure, ephemeral channel.
- **Seed compromise.** Total break of the session, and of any recorded traffic, at any
  point in the past or future. Seed = root authority.
- **Post-compromise security.** A leaked chain key yields every later key in that
  direction (see [Security model](#security-model)).
- **A compromised endpoint.** Malware, a hostile OS, or a memory dump on either side
  defeats any end-to-end protocol, including this one.
- **Metadata.** Payloads are hidden; traffic shape is not. Packet lengths, sequence
  numbers, timings, and who talks to whom are visible to the transport.
- **Group messaging.** Two parties only. Group use needs MLS (RFC 9420).
- **Multi-device sync.** One identity per install; there is no device-linking protocol.
- **Out-of-order or lossy delivery in the ordered channel.** One lost, duplicated, or
  reordered packet desynchronizes the receiver permanently. `ReplayWindowChannel`
  supports bounded reordering and gives up the ratchet to do it.
- **Replay tracking for `StatelessEnvelope`.** Each seal is independent; store packet IDs
  or hashes yourself if replay matters.
- **Post-quantum protection in the legacy modes.** The ordered, envelope, replay-window and
  ChronoMesh modes are symmetric and inherit whatever secrecy the seed has; none of them is
  post-quantum. The `pq` feature ships a separate session mode that is — PQXDH establishment
  plus a Double Ratchet, in its own API and not through `Mode` — and it is exactly as strong
  as ML-KEM: breaking X25519 alone does not open a recorded session and neither does
  breaking ML-KEM alone, but if ML-KEM falls every recorded message falls with it. The
  RustCrypto `ml-kem` crate has **never been independently audited** — a memory-safety bug in
  that implementation is outside any hybrid-composition argument — and nothing in this
  repository records an independent audit of this crate.
- **Formal verification.** The construction follows standard primitives and has been
  tested, but it has not been machine-checked.
- **Persistent snapshots.** Supported for the ordered channel, but only with a 32-byte
  wrap key and the explicit `mark_resumed()` acknowledgement after import, and see the
  rollback limits in [Encrypted state snapshots](#encrypted-state-snapshots).
- **Transport.** You bring TCP/HTTP/WebSocket/etc.

If you need any of the above, pair this with a real protocol or pick a different library.

---

## Performance & reliability

- Pure Rust dependencies: `aes-gcm`, `hkdf`, `hmac`, `sha2`, `zeroize`, `base64`. With the
  default `pq` feature, `x25519-dalek`, `ed25519-dalek`, `ml-kem` and `getrandom` are compiled in
  as well (see [Limitations](#limitations--non-goals) for the audit status of `ml-kem`).
- `#![deny(unsafe_code)]` on the library core; all `unsafe` is confined to `src/ffi.rs`, the C ABI, which opts out and dereferences caller-supplied raw pointers.
- Per-message overhead: 1 HKDF expand + 1 AES-GCM call + 1 base64 encode/decode + 1 small `Vec` allocation.
- Wire-v2 overhead per packet: 22 bytes header + 16 bytes tag = **38 bytes**, plus base64 expansion (~33%). Legacy inbound v1 has a 21-byte header.
- No background threads, no timers, no I/O.

Reliability properties:

- Strictly typed errors — every failure mode is enumerated in `Error`.
- Authenticated metadata: on a wire-v2 packet, tampering with `flags`, `sequence`, or the
  nonce fails as `Error::Autenticacion`; an unknown version byte returns
  `Error::VersionNoSoportada`.
- Sequence overflow returns `Error::Cifrado` rather than wrapping.
- All-zero seed is rejected (`Error::SemillaInvalida`).

---

## Testing & CI

- **Integration suites in `tests/`**: adversarial, packet/AAD, mode/envelope, replay-window,
  persistence, and regression suites for the nonce-reuse, snapshot-epoch, dual-slot and
  self-origin fixes.
- Adversarial coverage includes: per-field tampering (version, flags/sequence, nonce, tag), replay, future packets, role confusion, context isolation, binary and empty payloads, AAD mismatch, v1 inbound compatibility, typed packet codecs, and `Debug` redaction.
- **CI is configured, and this is exactly what it runs.** Every push and pull request runs
  [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) — workflow name `CI`, which is what the
  badge at the top of this file reports. Seven jobs, each enforcing one claim in this README:
  - `fmt` — `cargo fmt --all -- --check`.
  - `clippy` — `cargo clippy --all-targets --all-features --locked -- -D warnings` **and**
    `cargo clippy --all-targets --no-default-features --locked -- -D warnings`, on
    `ubuntu-latest` and `windows-latest`.
  - `test` — `cargo test --locked`, `cargo test --locked --features test-vectors` and
    `cargo test --locked --no-default-features`, each on both operating systems, with
    `fail-fast: false` so one failing configuration cannot cancel the other two.
  - `msrv` — `cargo check --all-targets --locked` on the compiler `Cargo.toml` advertises
    (`rust-version = "1.95"`, edition 2024), while every other job tracks current stable.
  - `vectors` — `cargo run --features test-vectors --example vectors --locked -- --check`, so the
    published conformance vectors of `docs/PROTOCOL.md` §10 cannot drift from the implementation —
    including a byte-level difference that a vector still parses and verifies despite.
  - `release-guard` — asserts that `cargo build --release --lib --features test-vectors --locked`
    **fails** with the decision-D8 `compile_error!`, and that `cargo build --release --lib
    --locked` succeeds. The refusal is checked by its message as well as its exit code, so a build
    that fails for an unrelated reason cannot pass the guard.
  - `doc` — `cargo doc --no-deps --locked`, with the three pre-existing rustdoc warnings tolerated
    by lint name (`rustdoc::private_intra_doc_links`, `rustdoc::bare_urls`) and every other rustdoc
    warning denied.
  - Every cargo command passes `--locked`, so a stale or hand-edited `Cargo.lock` fails the run
    instead of silently resolving newer dependencies than the ones anyone tested. `cargo fmt` is
    the single exception: cargo-fmt rejects the flag and reads no lockfile.
- **Fuzzing is not in CI, and is still run by hand.** The nine `cargo-fuzz` targets in `fuzz/`
  cannot be built on the Windows host this project is developed on — the MSVC toolset here has no
  `clang_rt.asan*` runtime for libFuzzer — so the deterministic mutation sweep described under
  [Fuzzing](#fuzzing) is run by hand. A Linux runner could run the real campaign; this workflow
  does not yet, and does not pretend to.

Run locally — the same commands, one at a time:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --locked                           # default features
cargo test --locked --features test-vectors   # every vector group, sending half included
cargo test --locked --no-default-features     # no PQ code at all
cargo run --features test-vectors --example vectors --locked -- --check
cargo doc --no-deps --locked                  # 3 pre-existing warnings; CI tolerates them by lint name
```

---

## Fuzzing

`fuzz/` is a **separate package** with nine `cargo-fuzz` targets, one for each parser that
consumes bytes this crate did not produce: the `§5.2` initial message, the `§4` 42-byte header,
`§3`'s prekey bundle, `§7`'s sealed state, `pq::packet::open` against a real session, the legacy
`Packet` codec (`from_bytes` and `from_base64`), the wire-v3 live and persisted-record paths,
the snapshot frame, and the `DualSlotContainer` header. It has an empty `[workspace]` table, so a
plain `cargo test` at the repository root neither builds nor runs it.

```bash
cd fuzz
cargo run --release --bin deterministic -- --seeds-only   # does every seed still parse?
cargo run --release --bin deterministic -- --seconds 60   # 60 s per target, one at a time
```

`fuzz/seeds/<target>/` holds a committed corpus built from the published conformance vectors of
`docs/PROTOCOL.md` §10 and from frames this crate sealed itself, plus one targeted edit of each
to reach the rejection paths — a parser that only sees random noise never gets past its length
gate. `tests/fuzz_regressions.rs` reads those same files, so a seed that stops parsing or stops
being accepted fails `cargo test`.

Two honest limits, both documented in `fuzz/README.md`:

- **No sanitizer run has happened.** `cargo +nightly fuzz build` cannot link on
  `x86_64-pc-windows-msvc` with the MSVC toolset installed here (no `clang_rt.asan*` runtime),
  and every coverage-instrumented variant either crashes rustc's LLVM or dies at startup. The
  targets are ordinary `cargo-fuzz` targets and run unchanged on a host where sanitizer
  coverage works; nothing in `fuzz/` is host-specific.
- **What did run is a deterministic mutation sweep, not coverage-guided fuzzing.** It executed
  681,188,603 **deterministically generated** inputs across the nine targets with **zero panics,
  aborts or hangs**, and its generator emits each parser's named rejection path on purpose. Read
  that number as what it is: how many inputs a mutation engine can produce, not how much of the
  code a coverage-guided search would have reached. It is a lower bound on robustness, never a
  coverage claim; a campaign that finds nothing is evidence, not proof.

---

## Safe-usage checklist

Before shipping anything that uses CryptoNugget, confirm:

- [ ] Seeds are generated with `MasterSeed::generate()` (or from a verified high-entropy source).
- [ ] Transfer tokens (`export_transfer_token`) are sent over a **secure, ephemeral** channel — never logs, URLs, analytics, screenshots, or persistent storage you don't control.
- [ ] You treat a token as a **root key**: anyone who reads it derives the whole session. A URL is **never** a secure channel, and the `nugget://` helpers (`generar_enlace_invitacion`, `extraer_semilla_de_enlace`) exist only behind the opt-in `insecure-invite-url` feature and should not be used.
- [ ] You call `new_with_context` with a stable, app-specific context (e.g., `b"myapp/chat/v1"`).
- [ ] The two sides agree on roles: exactly one `Initiator`, exactly one `Responder`.
- [ ] Your transport delivers packets **in order**. If it can't, `ReplayWindowChannel`
      tolerates bounded reordering but gives up the key chain to do it.
- [ ] You handle `Error::Autenticacion` as a channel-fatal event, not a retry signal. Out-of-order, replayed, or tampered packets all surface as `Autenticacion` and indicate the channel can no longer be trusted in its current state.
- [ ] If you persist state, the wrap key is a random 32-byte key from a KMS or
      equivalent secret store, not a raw passphrase.
- [ ] After `import_state`, you call `mark_resumed()` only after your operator or
      recovery workflow confirms this snapshot should continue the session.
- [ ] You never `Debug`-print or serialize `MasterSeed` or `CryptoNugget` to a sink you don't control. (The `Debug` impls are redacted, but the bytes still live in memory.)
- [ ] You do not depend on backwards compatibility for any wire format produced before 1.0.

---

## Versioning & wire format

Each packet starts with a single `version` byte. The ordered and replay-window
channels emit wire version `2` and accept wire version `1` inbound for one
release cycle to support gradual upgrades; `ChronoMeshNode` records and the WAL
use wire version `3`, which adds a 4-byte node id, an 8-byte epoch and an 8-byte
millisecond timestamp to the header. Unknown versions return
`Error::VersionNoSoportada`. Until 1.0, both the API and the wire format may
change in minor releases. See [`MIGRATION-0.3.md`](./MIGRATION-0.3.md).

Packet layout:

```
+---------+----------+----------------+-----------+----------------------+
| version | flags    | sequence (u64) | nonce(12) | ciphertext + tag(16) |
+---------+----------+----------------+-----------+----------------------+
   1 byte    1 byte      8 bytes        12 bytes        N + 16 bytes
   |--------- internal AAD ---------|    (AES-GCM authenticates the rest)
```

Flag bit 0 means caller-supplied AAD was bound into authentication. The AAD
bytes are **not** stored in the packet. Then the packet is base64-encoded for
text transports.

---

## License

Dual-licensed under either of:

- MIT license ([`LICENSE-MIT`](LICENSE-MIT))
- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option. Both texts ship in this repository, unmodified — `LICENSE-MIT` carries
`Copyright (c) 2026 ENRODMONTPAR` and `LICENSE-APACHE` is the Apache text as published at
<https://www.apache.org/licenses/LICENSE-2.0.txt>. `Cargo.toml` declares
`license = "MIT OR Apache-2.0"`.

## Author

* **Desarrollador:** ENRODMONTPAR
* **GitHub C#:** [@MASTER-RODRI](https://github.com/MASTER-RODRI/cripto_endevs_comunity_C-)
* **GitHub RUST:** [@MASTER-RODRI](https://github.com/MASTER-RODRI/cripto_endevs_comunity)
* **Crates.io:** [cripto_endevs_comunity](https://crates.io/crates/cripto_endevs_comunity)
* **nuget.org:** [@ENRODMONTPAR](https://www.nuget.org/packages/cripto_endevs_comunity)
* **npmjs.com:** [@ENRODMONTPAR](https://www.npmjs.com/package/cripto_endevs_comunity)

**ENRODMONTPAR** — [@MASTER-RODRI](https://github.com/MASTER-RODRI)
