# Using CryptoNugget

Practical usage for `cripto_endevs_comunity` 0.3.1. Every signature and every behaviour below is
read from the source in this repository; `path:line` citations point at the code, not at a release
note. The normative protocol reference is [`PROTOCOL.md`](./PROTOCOL.md); the incident register that
motivates several of these rules is [`ATTACK-CASES.md`](./ATTACK-CASES.md).

This document does not claim the crate is secure, audited or ready for a given threat model. It has
had no external audit. Section 7, "Before you ship", is the checklist.

---

## 1. Which product to use

This crate ships **two products with different guarantees**. Choosing the wrong one is the most
expensive mistake available here.

| | Legacy `Mode` channels | `pq` module |
| --- | --- | --- |
| Root secret | a shared 256-bit `MasterSeed` you distribute yourself | a PQXDH handshake; no shared secret (`src/pq/mod.rs:1-20`) |
| Key establishment | none | 3 X25519 DH outputs (4 with a one-time prekey) mixed with an ML-KEM-768 encapsulation into one root key (`docs/PROTOCOL.md` §5) |
| Per-message keys | one symmetric HKDF chain per direction | a Double Ratchet (`src/pq/ratchet.rs`) |
| Forward secrecy | yes, within the chain; no, if the seed leaks | yes |
| Post-compromise security | no | yes, one direction at a time, after a full round trip, against a classical attacker only (`docs/PROTOCOL.md` §8) |
| Identity / authentication | none; whoever holds the seed is the peer | Ed25519-signed prekeys; the identity itself is only authenticated by an out-of-band fingerprint comparison |
| Feature flag | always present | `pq`, enabled by default (`Cargo.toml`) |
| C ABI | yes | yes (26 symbols), but the C#, Java and TypeScript wrappers do not cover it |

Use the **`pq` module** when you can publish a signed prekey bundle and you need forward secrecy or
post-compromise security. Use a **legacy `Mode` channel** when you already share a seed over a
channel you trust and you need an authenticated ordered stream and nothing more.

### When not to use this crate at all

Taken from `README.md` ("Don't use it when" and "Limitations & non-goals"); these are not
soft edges:

- **Group messaging.** Two parties only. Groups need MLS (RFC 9420).
- **Multi-device sync.** One identity per install; there is no device-linking protocol.
- **A prekey server.** This crate is not one. A responder handed a message that names a one-time
  prekey, with no store of its own, fails rather than falling back.
- **Out-of-order or lossy delivery on the ordered channel.** One lost, duplicated or reordered
  packet desynchronizes the receiver permanently. `ReplayWindowChannel` tolerates bounded
  reordering and gives up the ratchet to do so.
- **Post-quantum protection in the legacy modes.** The ordered, envelope, replay-window and
  ChronoMesh modes are symmetric and inherit whatever secrecy the seed has. None of them is
  post-quantum.
- **A transport.** You bring TCP/HTTP/WebSocket, plus the seed distribution.
- **Formal verification.** Nothing here has been machine-checked.
- **A compromised endpoint.** Malware or a memory dump on either side defeats this, as it defeats
  any end-to-end protocol.

---

## 2. Moving a seed between nodes

A `TransferToken` is a **root key in text form**. Anyone who reads it derives the entire session, so
the transport is part of the security boundary. `SECURITY.md` says the same under "What it does NOT
protect against".

### The safe path

`MasterSeed::export_transfer_token` returns a `TransferToken` (`src/seed.rs:106`), which:

- wipes its buffer on drop — it is a `Zeroizing<String>` (`src/seed.rs:24`);
- has a redacted `Debug` that prints `TransferToken(<redacted>)` (`src/seed.rs:42-46`);
- is deliberately **not `Clone`**;
- compares in constant time via `subtle` (`src/seed.rs:48-52`);
- exposes the bytes only through `as_str`, so `grep -rn as_str` finds every place a token can leave
  the process.

```rust
use cripto_endevs_comunity::MasterSeed;

let seed = MasterSeed::generate();

// On the sending side: hand `as_str()` to a channel that is ephemeral and authenticated,
// then let the token drop and wipe itself.
let token = seed.export_transfer_token();
deliver_over_your_secure_channel(token.as_str());

// On the receiving side:
let received = receive_from_your_secure_channel();
let peer_seed = MasterSeed::from_transfer_token(&received).unwrap();
```

If a caller needs ownership rather than a borrow, `into_zeroizing_string` consumes the token and
returns the `Zeroizing<String>` (`src/seed.rs:47-49`). Do not copy `as_str()` into a plain `String`,
a `Vec<u8>` or a format string: none of those wipe themselves (`src/seed.rs:28-34`).

### What not to do

- **`export_for_transfer()` does not exist in a default build** (`src/seed.rs:130-145`). It returns a
  `String` that cannot be zeroized: once the root is in that allocation it stays in the allocator's
  memory until the block is reused. It sits behind the opt-in `insecure-string-export` feature
  (`src/seed.rs:139`), precisely so that no default build exposes an API that hands the root out in
  a type nobody can wipe.
- **Do not use the `nugget://` helpers.** `CryptoNugget::generar_enlace_invitacion` puts the root in
  a URL query string, and `extraer_semilla_de_enlace` parses it back (`src/modes/ordered.rs:388`,
  `src/modes/ordered.rs:395`). Both are behind the opt-in `insecure-invite-url` feature
  (`src/modes/ordered.rs:383`, `src/modes/ordered.rs:397`) and are deprecated on top of that gate —
  with default features neither function exists. A URL is not a secure channel: it is copied into
  browser and shell history, server access logs, the `Referer` header and any analytics SDK that
  records the view, and no memory hygiene in this crate reaches those copies
  (`src/modes/ordered.rs:372-382`; the incidents behind that paragraph are A5a–A5c in
  [`ATTACK-CASES.md`](./ATTACK-CASES.md)).
- Never log a token, put it in a screenshot, an error message, a crash report or a URL.

---

## 3. The four legacy modes

Selected explicitly through `Mode` and `Builder` (`src/modes/mod.rs:22-36`). Each line states what
the mode guarantees and what it does not.

| Mode | Guarantees | Does not |
| --- | --- | --- |
| `Mode::OrderedChannel` → `CryptoNugget` | AES-256-GCM confidentiality and integrity; strict in-order delivery; replay of a delivered packet refused because the RX key rotates on success; the key chain advances per message, so a replaced key cannot be recomputed | No key exchange, no identity, no post-compromise security, no out-of-order tolerance: one lost packet kills the direction permanently |
| `Mode::StatelessEnvelope` → `StatelessEnvelope` | Independent authenticated blobs; a fresh nonce and a HKDF-derived per-message key for each seal (`src/modes/envelope.rs:54`); no session state to desynchronize | No ratchet, no ordering, **no replay tracking at all** by construction — the mode holds no state. Use `SeenPackets` + `open_once` (`src/modes/envelope.rs:136`, `src/modes/envelope.rs:165`) if you need deduplication: it is bounded by capacity, records a nonce only after authentication so a forgery cannot block the real packet, and an evicted nonce is out of the window by design |
| `Mode::ReplayWindowChannel { window }` → `ReplayWindowChannel` | Bounded out-of-order delivery; repeats rejected as `Error::Repetido`, packets older than the window as `Error::FueraDeOrden`; a fresh 96-bit `OsRng` nonce per packet with a static direction key (`src/modes/replay.rs:169-171`); a hard cap of `MAX_MESSAGES_PER_KEY = 1 << 30` messages per direction — exported from the crate root as `cripto_endevs_comunity::MAX_MESSAGES_PER_KEY` — after which the channel refuses to seal and to open with `Error::LimiteMensajesPorClave` (`src/modes/replay.rs:46`, `src/modes/replay.rs:156-160`) | No per-message ratchet, so no forward secrecy from a leaked direction key; the static key still carries the 96-bit nonce birthday bound (`SECURITY.md:50`), and the cap is a definitive stop with no rekey — a channel at the cap needs a new seed |
| `Mode::ChronoMesh { node_id, boot_epoch, max_time_drift_ms }` → `ChronoMeshNode` | Per-packet key and nonce derived from `(node_id, epoch, sequence, timestamp_ms)` (`src/modes/chrono.rs:171-200`); a time-drift window; a replay window per `(node_id, epoch)`; checkpoint export/restore; a rejected packet from the caller's own `node_id` on the live path | Not a ratchet. A restore raises the epoch but cannot prove a tuple was never used: an old checkpoint, or a restart that restores nothing, re-emits `(node_id, epoch, sequence)` (`src/modes/chrono.rs:471-475`) |

Building one explicitly:

```rust
use cripto_endevs_comunity::{MasterSeed, Mode, Role};

let seed = MasterSeed::generate();
let mut chan = cripto_endevs_comunity::CryptoNugget::builder(&seed, Role::Initiator)
    .mode(Mode::ReplayWindowChannel { window: 64 })
    .build_replay_window()?;
```

`Builder` rejects a `Mode` that does not match the constructor you call with `Error::ModoInvalido`
(`src/modes/mod.rs:76`), so a mismatch cannot silently build the wrong channel.

Always pass an app-specific context in real applications:
`CryptoNugget::new_with_context(&seed, role, b"my-app/chat/v1")` (`src/modes/ordered.rs:79`). The
context feeds the HKDF salt, so a wrong context yields a different key tree and packets fail
authentication.

---

## 4. A `pq` session, end to end

Adapted from the runnable example `examples/pq_quickstart.rs` — run it with
`cargo run --example pq_quickstart`. The steps are the ones an application performs, in order.

```rust
use cripto_endevs_comunity::pq::{
    Identity, PreKeyBundle, SessionState, SignedPreKey, X25519SecretKey, accept_initial,
    initial_message, open, seal,
};

// 1. Long-term identities. A real application uses `Identity::generate()`, which draws from the
//    OS; `from_seed` is deterministic and exists for tests and vectors.
let alice_identity = Identity::generate()?;
let bob_identity = Identity::generate()?;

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

// 3. The bundle travels as bytes and Alice parses them back. Parsing verifies `spk_sig`, which
//    proves the prekey belongs to whoever controls `ik_sig`; it does NOT authenticate that
//    identity (§3.4). Only comparing `fingerprint()` out of band does.
let published = bundle.to_bytes();
let parsed = PreKeyBundle::from_bytes(&published)?;

// 4. The §5 PQXDH handshake. The ephemeral key must be fresh for this handshake, never reused.
let alice_ephemeral = X25519SecretKey::generate()?;
let (message, alice_secrets) = initial_message(&alice_identity, &parsed, &alice_ephemeral)?;
let accepted = accept_initial(
    &bob_identity,
    SIGNED_PREKEY_ID,
    &bob_signed_prekey,
    None,
    &message.to_bytes(),
)?;
let bob_secrets = accepted.into_session();

// 5. The two §7 sessions. `for_responder` takes Bob's LOCAL signed-prekey secret — the secret half
//    of the prekey the handshake was addressed to — not Alice's ratchet key.
let mut alice = SessionState::for_initiator(&alice_secrets)?;
let mut bob = SessionState::for_responder(&bob_secrets, &bob_signed_prekey)?;

// 6. Alice -> Bob. `seal` takes the next message key from the sending chain (§6.2).
let packet = seal(&mut alice, b"hello bob", b"")?;
let opened = open(&mut bob, &packet, b"")?;
assert_eq!(opened, b"hello bob");

// 7. Bob -> Alice. Bob had no sending chain until he received a message (§5.3), so this is his
//    first, and it carries a fresh ratchet key. Opening it moves Alice's ratchet one full step.
let packet = seal(&mut bob, b"hello alice", b"")?;
let opened = open(&mut alice, &packet, b"")?;
assert_eq!(opened, b"hello alice");
```

Points an application needs from that sequence:

- **`for_responder` rejects the wrong key.** It checks that the public half of the secret you pass is
  the one the handshake was addressed to, and returns `RatchetError::InitialRatchetKeyMismatch`
  otherwise (`src/pq/ratchet.rs:623-630`). Passing the initiator's ratchet key from the first v4
  header fails that check by design.
- **Receiving is two phase.** `receive` derives and authenticates without mutating the session;
  `commit` applies. `open` does all three, so a rejected packet leaves every counter, every chain key
  and every skipped key where it was (`examples/pq_quickstart.rs:118-143`, which asserts exactly
  this).
- **`seal` needs `&mut`.** Sending advances the chain, so a session is not shareable across threads
  without external exclusion — see §6.
- **Skipped keys are bounded.** One header may skip at most `MAX_SKIP = 1000` keys
  (`src/pq/ratchet.rs:87`) before the receive is refused with
  `RatchetError::TooManySkippedMessages` (`src/pq/ratchet.rs:875-880`), and the cache holds at most
  `MAX_SKIPPED_KEYS = 2000` entries (`src/pq/ratchet.rs:90`). A forged `n` far in the future is
  refused rather than expanded.

---

## 5. Sealed session state

A `pq` session survives a restart as AES-256-GCM sealed state under a wrap key **you** supply. The
module derives nothing from it and never stores it (`src/pq/state.rs:58-59`).

```rust
use cripto_endevs_comunity::pq::{SessionState, X25519_KEY_BYTES};

// The wrap key is yours: 32 random bytes from a KMS or equivalent secret store.
let wrap_key = [0x42u8; X25519_KEY_BYTES];

// `state_epoch` is the caller's monotonic counter, not a session field.
let sealed = bob.export_sealed(&wrap_key, 1)?;

// Import rejects anything at or below the floor you pass in.
let (restored, epoch) = SessionState::import_sealed(&sealed, &wrap_key, 0)?;
assert_eq!(epoch, 1);
assert_eq!(restored.sending_chain_length(), bob.sending_chain_length());
```

Signatures: `export_sealed(&self, wrap_key: &[u8; 32], state_epoch: u64) -> Result<Vec<u8>, StateError>`
(`src/pq/state.rs:259`) and `import_sealed(bytes, wrap_key, min_state_epoch)`
(`src/pq/state.rs:285`).

### The rollback floor

`import_sealed` takes the floor as an **argument** and rejects any state whose epoch is not strictly
greater than it — `StateError::StaleEpoch` (`src/pq/state.rs:274-278`). The floor is never read from
the blob, because an attacker who replays an old blob would also replay the only counter that could
have caught it (`src/pq/state.rs:43-48`).

What that means operationally:

- You must persist the last epoch you accepted **outside** the sealed blob, in storage the attacker
  cannot roll back with it. If your only record of the epoch is the file the attacker just replaced,
  the check cannot help you.
- Raise your stored floor to the returned `epoch` after every successful import.
- Equal sessions do not produce equal blobs: `export_sealed` draws a fresh random nonce every call
  (`src/pq/state.rs:16`, the encoding table). Compare sessions, not bytes.
- The receive generation is not persisted; a restored session starts its own count at zero, because
  a pending plan cannot outlive the process that derived it (`src/pq/state.rs:36-39`).

### The legacy equivalent, and why it is weaker

`CryptoNugget::export_state(&[u8; 32])` / `import_state(bytes, key, context)` /
`import_state_monotonic(bytes, key, context, min_epoch)` do the same job for the ordered channel
under a caller-supplied 32-byte wrap key. Two differences matter:

- An imported legacy state **cannot send** until `mark_resumed()` is called — an operator
  acknowledgement guard against accidental replay-on-restore workflows.
- The rollback check is weaker: only **v3** snapshots are subject to `import_state_monotonic`.
  Legacy **v1/v2** snapshots are restored verbatim with no check at all, which is what keeps a
  0.2.x peer from deadlocking (`SECURITY.md`, "State snapshot handling"). And the container around a
  snapshot is out of scope: replacing the whole file with an older container, corrupting the newest
  slot's generation prefix, or deleting the newest slot all still yield an older state, because
  falling back on corruption is what crash recovery is for.

Never pass a user password directly as a wrap key. This crate runs no password KDF. Derive the
32 bytes outside it.

---

## 6. Thread safety

**Rust API.** Anything that advances a chain takes `&mut self` (`CryptoNugget::cifrar`,
`ReplayWindowChannel::seal`, `pq::SessionState::seal`), so the borrow checker enforces one caller at
a time. `ChronoMeshNode` is the exception: it takes `&self`, keeps its epoch and sequence in
`AtomicU64`s and its per-peer replay state in a `Mutex` (`src/modes/chrono.rs:147-155`,
`src/modes/chrono.rs:216-224`), so concurrent sealing is safe but the ordering of sequence numbers
across threads is whatever the `fetch_add` gives. `StatelessEnvelope` holds only a derived root key
and is effectively immutable (`src/modes/envelope.rs:18-20`).

**C ABI (this is the honest part).** The FFI layer's thread contract is **prose in a `# Safety`
section**, not a type:

> "No other call on this handle may be in flight, on any thread, when it runs."

That sentence is at `src/ffi.rs:247-249` (with the same rule on other entry points, e.g.
`src/ffi.rs:1114`, `src/ffi.rs:1524`). It is **not compiler-enforced**. A C, C#, Java or TypeScript
caller that calls two functions on one handle concurrently reaches undefined behaviour — not an error
code — and two racing seal calls advancing one counter is exactly the nonce-reuse defect recorded as
A2 in [`ATTACK-CASES.md`](./ATTACK-CASES.md).

What a binding must do:

- Treat one handle as owned by one thread at a time. Serialize calls with a lock in the binding, or
  give each thread its own handle.
- Never call any function on a handle concurrently with `cn_mesh_free`.
- Do not treat a missing error code as permission: the failure mode of a violated thread contract is
  memory corruption, not a returned `-16`.

---

## 7. Before you ship

- [ ] **No external audit.** Nothing in this repository records an independent audit of this crate,
      and `SECURITY.md` says so.
- [ ] **`ml-kem` has never been independently audited.** The RustCrypto implementation says so
      itself. Every `pq` chain key descends from the hybrid session key, so a break of ML-KEM takes
      every recorded `pq` message with it — the whole recorded session is exactly as strong as
      ML-KEM and no stronger (`docs/PROTOCOL.md` §9).
- [ ] **PQXDH authentication is not quantum-secure** (Signal PQXDH §4.1), and without a one-time
      prekey the initial message may be replayed (§4.2). Compare fingerprints out of band; that is
      the only identity check this crate offers.
- [ ] **No group and no multi-device support.** Two parties, one identity per install.
- [ ] No claim of being "secure", "audited", "production-ready" or CVE-free is made anywhere in this
      repository, and a deployment should not introduce one.
- [ ] Seeds come from `MasterSeed::generate()`, tokens move only over an ephemeral authenticated
      channel, and no token reaches a log, URL, analytics event or screenshot.
- [ ] The `insecure-invite-url` feature is off. If it is on, someone has to justify why.
- [ ] If you persist state, the wrap key is 32 random bytes from a secret store, not a password, and
      your rollback floor lives outside the blob.
- [ ] If you call the C ABI, your binding serializes access to each handle.
- [ ] `cargo deny check` passes and your own dependency tree is reviewed — this crate's `deny.toml`
      does not cover your dependencies.

---

## 8. The Node, Java, C# and Go bindings

The first three load the shared library this crate builds; Go links its `staticlib` instead. All four
call into it; none is a header parser.

Build the library first, then point the binding at it — **neither guesses a path**, because loading an
unexpected `.so` into a process that handles keys is worse than failing loudly:

```bash
cargo build --release --lib          # target/release/libcripto_endevs_comunity.so
```

### Node / TypeScript

`bindings/typescript` uses [koffi](https://koffi.dev). It needs Node 22.6+ (type stripping) and the
library path in `CRYPTONUGGET_LIBRARY`:

```typescript
import { loadNative, MeshNode, V3_PACKET_OVERHEAD } from "./cryptonugget.ts";

const native = loadNative(); // reads CRYPTONUGGET_LIBRARY
const seed = native.generateMasterSeed();

using alice = MeshNode.open(native, seed, null, /* nodeId */ 1, 1n, 60_000n);
using bob = MeshNode.open(native, seed, null, /* nodeId */ 2, 1n, 60_000n);

const packet = alice.seal(new TextEncoder().encode("hello"), null, 1_000n);
console.log(packet.length === "hello".length + V3_PACKET_OVERHEAD); // true
console.log(new TextDecoder().decode(bob.open(packet, null, 1_000n))); // hello
```

Failures arrive as `CryptoNuggetError` carrying `code` (the ABI code), `operation`, and `nativeName`.
`loadNative(path)` takes an explicit path when you would rather not use the environment.

The post-quantum surface lives in its own module, `pq.ts`, and reuses the library `loadNative()`
already opened:

```typescript
import { loadNative } from "./cryptonugget.ts";
import { PqIdentity, PqPreKeyBundle, PqPreKeyStore, PqSession, loadPq } from "./pq.ts";

const pq = loadPq(loadNative().raw); // reads CRYPTONUGGET_LIBRARY, same as the mesh surface
const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Bob publishes a bundle. Its one-time prekey stays inside the store as a secret.
using bob = PqIdentity.generate(pq);
using bobStore = PqPreKeyStore.create(pq);
const opkPublic = bobStore.generate(1);
const spkSecret = crypto.getRandomValues(new Uint8Array(32));
using bundle = PqPreKeyBundle.create(pq, bob, 9, spkSecret, { publicKey: opkPublic, id: 1 });

// Alice sees the bundle as a wire would deliver it: bytes only, verified on parse.
using served = PqPreKeyBundle.fromBytes(pq, bundle.toBytes());
// Compare served.fingerprint() with Bob's out-of-band value HERE. A parsed bundle is not an
// authenticated bundle (docs/PROTOCOL.md §3.4).

using alice = PqIdentity.generate(pq);
const initiated = PqSession.initiate(pq, alice, served);
using aliceSession = initiated.session;
using bobSession = PqSession.accept(pq, {
  responder: bob,
  signedPreKeyId: 9,
  signedPreKeySecret: spkSecret,
  oneTimePreKeys: bobStore,
  message: initiated.message,
});

const packet = aliceSession.seal(encoder.encode("hello"), null);
// The responder has no sending chain until it receives one message, so this first receive is what
// turns the session into a two-way channel.
console.log(decoder.decode(bobSession.open(packet, null))); // hello
const reply = bobSession.seal(encoder.encode("hi back"), null);
console.log(decoder.decode(aliceSession.open(reply, null))); // hi back
```

`pq.conformance.test.ts` checks this wrapper against `tests/vectors/ratchet_v4.json` — byte for byte
where a vector pins bytes (`g1`), and by ABI code where it pins a refusal (`g5`) — and
`pq.roundtrip.test.ts` drives the parts no vector can pin. Every handle is
freed once with `free()` or `using`; a second `free()` is a no-op rather than a double free.

Test and type-check it:

```bash
cd bindings/typescript && npm ci && npx tsc --noEmit && node --test
```

### Java

`bindings/java` uses Project Panama (`java.lang.foreign`), so it needs **JDK 22+** and no JNI glue,
no `System.loadLibrary` and no C compilation step. It reads the same `CRYPTONUGGET_LIBRARY` variable.

```java
try (CryptoNuggetBridge bridge = CryptoNuggetBridge.loadFromEnvironment()) {
    byte[] seed = bridge.generateMasterSeed();
    long alice = bridge.meshNewEx(seed, null, 1, 1L, 60_000L);
    long bob   = bridge.meshNewEx(seed, null, 2, 1L, 60_000L);

    byte[] packet = bridge.sealRealtime(alice, CryptoNuggetBridge.utf8("hello"), null, 1_000L);
    byte[] opened = bridge.openRealtime(bob, packet, null, 1_000L);
    System.out.println(CryptoNuggetBridge.fromUtf8(opened)); // hello

    bridge.meshFree(alice);
    bridge.meshFree(bob);
}
```

A negative return becomes a `CryptoNuggetBridge.CryptoNuggetException` carrying `code()` and
`operation()`. `meshFree` must be called exactly once per handle. Run it with
`--enable-native-access=ALL-UNNAMED`:

```bash
cd bindings/java && javac -d . CryptoNuggetBridge.java CryptoNuggetTest.java \
  && CRYPTONUGGET_LIBRARY=../../target/release/libcripto_endevs_comunity.so \
     java --enable-native-access=ALL-UNNAMED -cp . com.endevs.cryptonugget.CryptoNuggetTest
```

### Go

`bindings/go` uses `cgo` over the same header, and it is the one binding that does **not** load a
library: the crate builds a `staticlib`, so the archive is linked at build time and the binary contains
it. There is no `LD_LIBRARY_PATH` and no search order to get wrong.

```bash
cargo build --release --lib
cd bindings/go && go test ./...
```

```go
seed, err := cryptonugget.GenerateMasterSeed()
if err != nil { log.Fatal(err) }

sender, err := cryptonugget.NewMeshNode(seed, "my-app", 1, 1, 60_000)
if err != nil { log.Fatal(err) }
defer sender.Free()

receiver, err := cryptonugget.NewMeshNode(seed, "my-app", 2, 1, 60_000)
if err != nil { log.Fatal(err) }
defer receiver.Free()

packet, err := sender.SealRealtime([]byte("hola"), nil, 1_000)
if err != nil { log.Fatal(err) }
opened, err := receiver.OpenRealtime(packet, nil, 1_000)
```

Every failure is a `*cryptonugget.Error` carrying `Code`, `Op` and the symbolic `Name` the library
reports, so `errors.Is(err, &cryptonugget.Error{Code: cryptonugget.ErrAuthFailed})` works. `Free` is
idempotent and every method on a freed value returns an error instead of reaching native code. The
post-quantum surface is `Identity`, `PreKeyStore`, `PreKeyBundle` and `Session` in the same package.

`bindings/go` also replays the published vectors — byte equality for `g1`, acceptance for `g2`, ABI
codes for `g5` — so the Go wrapper is checked against the same file the Rust suite pins.

### C#

`bindings/csharp` uses `P/Invoke` over the same ABI (`net8.0`, `SafeHandle` for deterministic
release, `Span<byte>` throughout). The harness resolves the `DllImport` name onto the exact file you
name, so nothing is searched:

```bash
cd bindings/csharp
CRYPTONUGGET_LIBRARY=../../target/release/libcripto_endevs_comunity.so \
  dotnet run --project CryptoNuggetTest.csproj
```

```csharp
using var alice = new ChronoMeshClient(seed, "my-app", nodeId: 1, bootEpoch: 1);
using var bob = new ChronoMeshClient(seed, "my-app", nodeId: 2, bootEpoch: 1);

byte[] packet = alice.SealRealtime(Encoding.UTF8.GetBytes("hello"), [], nowMs: 1_000);
string opened = Encoding.UTF8.GetString(bob.OpenRealtime(packet, [], nowMs: 1_000));
```

Every **native** failure throws `CryptoNuggetException` carrying `ErrorCode`; an argument the wrapper
can reject before the call — a seed that is not 32 bytes — throws `ArgumentException` instead, and
`bindings/csharp/CryptoNuggetTest.cs` pins that difference. `SaveStateAtomicallyToDisk` and
`RestoreStateFromDisk` write the dual-slot checkpoint with `FileOptions.WriteThrough`, which is what
makes it survive an abrupt power loss rather than merely a clean exit.

All three bindings run in CI against the library built from the same commit
(`.github/workflows/ci.yml`, jobs `bindings-node`, `bindings-java` and `bindings-csharp`), so a
binding that stops working breaks the build rather than the consumer.

### What these bindings do **not** cover

TypeScript and Go wrap both halves: `cryptonugget.ts` plus `pq.ts` for Node, and one `cryptonugget`
package for Go. **Java and C# wrap only the symmetric surface.** The post-quantum module — PQXDH,
the Double Ratchet, forward secrecy, post-compromise security, signed prekeys — has no typed wrapper
in either; those 26 `cn_pq_*` symbols are exported, so a caller can bind them by hand, but the
convenient layer does not exist yet. The full capability matrix, the platform caveats, what the vectors
can and cannot prove, and the pending work are in [`../bindings/README.md`](../bindings/README.md).

## See also

- [`ATTACK-CASES.md`](./ATTACK-CASES.md) — the dated incident register behind these rules.
- [`PROTOCOL.md`](./PROTOCOL.md) — the normative wire and ratchet specification.
- [`../SECURITY.md`](../SECURITY.md) — threat model, what is and is not protected, supported versions.
- [`../MIGRATION-0.3.md`](../MIGRATION-0.3.md) — the 0.2.x → 0.3 breaking changes and the 0.4
  transfer-token change.
