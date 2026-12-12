# Migration guide: CryptoNugget 0.2.x → 0.3.0

0.3.0 is not only a packet-format bump. It fixes three defects that could break the
confidentiality of traffic 0.2.x produced, adds operation modes and encrypted snapshots, and
introduces a self-contained post-quantum Double Ratchet module.

**If you have deployed 0.2.x, read [§1](#1-security-fixes-that-apply-regardless-of-your-api-usage)
first.** One of the fixes comes with an action: a seed used by `ReplayWindowChannel` should be
replaced, not migrated.

Normative protocol reference for the new module: [`docs/PROTOCOL.md`](./docs/PROTOCOL.md).

**`0.3.0` and `0.3.1` are published on crates.io** (both 2026-12-08, `0.3.1` the default), and
`0.3` contains the whole `pq` module. The oldest line still on the registry is `0.2.1`, the
symmetric-only library without `pq`. What follows describes `0.3.0` and applies unchanged to
`0.3.1`, which is a documentation-only release: same code, same API, same wire format. See the
install section of [`README.md`](./README.md#install) for the dependency line.

For the unreleased changes on `security/hardening-0.4` — the transfer token and the gated invite
URL — read [§9](#9-unreleased-04-the-transfer-token-and-the-gated-invite-url) before you upgrade a
codebase that calls `export_for_transfer` or the `nugget://` helpers.

---

## 1. Security fixes that apply regardless of your API usage

### 1.1 `ReplayWindowChannel` reused AES-GCM nonces — **action required**

0.2.x derived each packet's nonce deterministically from a static per-direction key with
`tx_seq` starting at `0`, and the key never rotated. Two channels created from the same
`MasterSeed` therefore produced the same `(key, nonce)` pair, and so did one channel across a
process restart. Repeating a GCM `(key, nonce)` repeats the keystream and makes the GHASH
authentication key recoverable, which is enough to forge packets.

Every packet now carries a fresh 96-bit nonce drawn from `OsRng`, and the receiver consumes it
from the wire (`src/modes/replay.rs`).

**What to do:** treat any traffic produced by a 0.2.x `ReplayWindowChannel` as compromised if
the attacker may have captured colliding packets — that is, two channels derived from the same
seed, or the same channel either side of a restart. Replace the seed rather than reusing it;
there is nothing to "re-key" in the old design.

**Residual limit:** the 96-bit birthday bound (~2^32 packets under one static key), the same
assumption NIST SP 800-38D accepts for static keys.

### 1.2 `export_state` desynchronized the peer, and the epoch rule is now versioned

0.2.x advanced `state_epoch` on export while `import_state` restored it verbatim, so two
exports without an intervening receive left the sender two epochs ahead of a peer that accepts
only `{E, E+1}`. Exporting is now a pure observation; resuming advances the epoch.

Snapshots are written as a new **v3** format whose version byte records that rule. Snapshots
written by 0.2.x (v1/v2) are restored **verbatim**, because 0.2.x already advanced the epoch on
export and adding another increment would leave the restored node an epoch ahead of a 0.2.x
peer.

`CryptoNugget::import_state_monotonic(bytes, wrap_key, context, min_epoch)` additionally rejects
a v3 snapshot whose restored epoch is not above `min_epoch`. v1/v2 snapshots keep 0.2.x
behaviour and get no rollback check.

### 1.3 Dual-slot recovery now ranks slots by an authenticated generation

`DualSlotContainer::recover_latest_valid` used to rank slots by the plaintext generation
counters in the container header, which sit outside the AEAD, so a writer with disk access could
falsify them and force fallback to an older slot. Recovery now compares the generation
authenticated inside each slot's own AEAD and ignores the header counters.

This is defence against a *tampered header*, not against the storage. Replacing the whole
container with an older file, corrupting the newest slot's own 8-byte generation prefix, or
deleting the newest slot all still yield an older state — falling back on corruption is what
crash recovery is for. Keeping a monotonic anchor outside the file remains your responsibility.

### 1.4 `ChronoMeshNode` accepted its own packets reflected back at it

Sender and receiver derived the same key and nonce from the same `node_id`, so a packet
reflected to its sender authenticated itself. `open_realtime` now rejects
`packet.node_id == self.node_id`. The rejection is deliberately limited to `open_realtime`:
`open_persisted_record` is how a restarted node re-reads records it wrote itself, and rejecting
there broke crash recovery.

### 1.5 The test suite never ran

0.2.x's tests lived in `test/` (singular), which Cargo does not auto-discover, so `cargo test`
reported zero tests. They now live in `tests/` and run. If you vendored or copied this crate's
tests, they were not being executed for you either.

### 1.6 The C ABI's error paths no longer destroy state (behaviour change)

Four FFI entry points used to report the required output length and *then* reject an undersized
buffer, after they had already moved state. The consequences, all fixed in 0.3.0:

- `cn_mesh_open_realtime` committed the anti-replay window before rejecting, so an undersized
  buffer **lost the message permanently** — retrying returned `-10` (`Repetido`), because the
  packet had already been accepted.
- `cn_mesh_seal_wal_frame` advanced the journal chain head against a frame the caller never
  received, so every later frame failed to chain against what reached storage.
- `cn_mesh_export_dualslot_state` committed the next slot generation, leaving the on-disk copy a
  generation behind.
- `cn_mesh_seal_realtime` burned one sequence number per rejected call.

All four now check capacity before touching anything, so **every `-16` is retryable** with the
size it reports. If your binding treated `-16` as fatal, or retried `open_realtime` and worked
around the `-10`, that workaround is unnecessary and can be removed — and a `-16` no longer needs
to be treated as data loss.

Four return-code precedence changes come with it, all on `cn_mesh_open_realtime`, because both
length decisions are now made before the packet is parsed, authenticated or replay-checked:

- a packet shorter than 58 bytes returns `-2` (packet too short) where 0.2.x returned `-3`
  (version). No buffer of 58 bytes or fewer can hold a v3 packet, so this one does not depend on
  the buffer at all and also happens with a correctly sized, empty one;
- with an undersized buffer, a packet of an unsupported version returns `-16` where 0.2.x
  returned `-3`;
- with an undersized buffer, a tampered packet returns `-16` where 0.2.x returned `-4`
  (authentication);
- with an undersized buffer, an already-seen packet returns `-16` where 0.2.x returned `-10`
  (`Repetido`).

**`-16` is now the first answer on that path, and it is always retryable.** The packet's own
verdict (the `-2`, `-3`, `-4` or `-10` above) still appears on the retry with a buffer of the size
the `-16` reported, so a caller that branches on `-3` or `-4` for a packet it also under-sized
will see `-16` on the first call and its usual code on the retry. No other entry point changed
precedence: `cn_mesh_seal_realtime`, `cn_mesh_seal_wal_frame` and
`cn_mesh_export_dualslot_state` derive the size from their own arguments, so they report `-16`
only for a real capacity or null-pointer failure and everything else exactly as before.

The Rust-side signatures gained `unsafe`, with a `# Safety` section per function; the exported C
symbols, parameter lists and return codes did not otherwise move. Nothing changes for a C, C#,
Java or TypeScript caller beyond the precedence points above and the fact that every `-16` is
now retryable.

One related error path is **not** repaired: an over-long AAD on `cn_mesh_seal_realtime` is still
rejected with `-14` inside `ChronoMeshNode::seal_realtime`, after it has incremented `tx_seq`, so
that call still burns one sequence. No capacity check can predict it, and fixing it would change
the sequence numbering of an existing error path — recorded rather than worked around.

### 1.7 Not fixed: the legacy ordered mode still deadlocks

Two limits survive in the ordered channel, both inherited from 0.2.x:

- **One lost packet kills the channel.** `descifrar` requires strict `rx_seq` equality, so a
  single dropped packet permanently blocks that direction. Use `ReplayWindowChannel` if your
  transport can drop or reorder.
- **Restore → re-export → restore desynchronizes the peer.** Each restore advances the epoch,
  so a second restore leaves the node at `epoch = 2` while a fresh peer accepts `{0, 1}`, and
  both directions deadlock.

Neither is a regression, and neither is fixed in the legacy mode. Both are the reason the v4
ratchet exists: it replaces lockstep with skipped-message keys, and makes a rollback a protocol
violation (`state_epoch` below the caller's floor is rejected) instead of caller discipline.

---

## 2. Packet format: v2 outbound, v1 inbound

- New outbound packets use `version = 2`.
- The header is `version || flags || sequence || nonce || ciphertext+tag`; flag bit `0` means
  caller AAD was authenticated.
- Wire-v1 packets remain accepted inbound by `CryptoNugget` for one release cycle.
- Unknown versions still fail with `Error::VersionNoSoportada`.

If you only use `cifrar`, `descifrar`, `cifrar_bytes` and `descifrar_bytes`, no source change is
required:

```rust
let packet_base64 = alice.cifrar("hello")?;
let plaintext = bob.descifrar(&packet_base64)?;
```

## 3. Typed packets

Use `Packet` when your transport or storage layer wants binary control instead of an opaque
base64 string:

```rust
let packet = alice.cifrar_bytes_with_aad(b"hello", b"")?;
let bytes = packet.to_bytes();
let decoded = cripto_endevs_comunity::Packet::from_bytes(&bytes)?;
let plaintext = bob.descifrar_bytes_with_aad(&decoded, b"")?;
```

## 4. Adding AAD

AAD is for metadata both sides already have and must see tamper-protected, but which should not
be encrypted inside the payload: a room or channel ID, a message type, a tenant ID, a request
ID, a protocol-version label.

Both sides must supply the exact same bytes:

```rust
let aad = b"room:general|type:chat-message";
let packet = alice.cifrar_bytes_with_aad(b"hello", aad)?;
let plaintext = bob.descifrar_bytes_with_aad(&packet, aad)?;
```

If the receiver supplies different AAD, decryption returns `Error::Autenticacion` and the
receiver state does not advance.

- AAD bytes are authenticated but not encrypted, and are not carried inside the packet: your
  application must transmit or reconstruct them separately.
- Changing your AAD format is a protocol change for your application. Version it deliberately.

## 5. Modes and encrypted snapshots

Channels are now selected explicitly instead of implied by which method you call: `Mode::OrderedChannel`,
`Mode::StatelessEnvelope`, `Mode::ReplayWindowChannel { window }` and
`Mode::ChronoMesh { node_id, boot_epoch, max_time_drift_ms }`, reached through `Builder`.
`StatelessEnvelope` encrypts independent blobs with per-message HKDF subkeys and keeps no state.

Ordered-channel state can be persisted under a caller-supplied 32-byte wrap key via
`export_state` / `import_state` / `mark_resumed`. An imported state cannot send until it is
explicitly acknowledged, and a wrong wrap key or context fails with `Error::Autenticacion`. See
§1.2 for the epoch rule and the v3/v1/v2 snapshot matrix, and §1.3 for what the dual slot does
and does not protect against.

## 6. New: the `pq` module — wire v4 Double Ratchet

This is the headline addition, and it is a **separate API**, not a new `Mode`. `CryptoNugget`
and the modes of §5 do not call into it; nothing you already do changes behaviour because of it.

It lives behind the `pq` cargo feature, which is **on by default**; `--no-default-features`
removes the module and the `x25519-dalek`, `ed25519-dalek` and `ml-kem` dependencies entirely.

What it is:

- a PQXDH hybrid handshake: four X25519 Diffie-Hellman operations (`docs/PROTOCOL.md` §5) mixed
  with an ML-KEM-768 encapsulation into one root key, so session establishment survives an
  adversary who records traffic now and later runs a quantum computer;
- a Double Ratchet (`src/pq/ratchet.rs`) with separate send and receive chains, a bounded
  skipped-message-key cache, and a fixed 42-byte header `{dh_pub, pn, n}`;
- a two-phase receive: `receive` derives and authenticates without mutating the session, and
  `commit` applies. A rejected packet leaves every counter where it was;
- sealed ratchet-state persistence (`export_sealed` / `import_sealed`) with the `state_epoch`
  rollback floor as an explicit import parameter.

Minimal flow:

```rust
use cripto_endevs_comunity::pq::{handshake, identity::{Identity, X25519SecretKey}, ratchet::SessionState};

// Responder publishes: Identity::public_keys() wrapped in a signed PreKeyBundle, and keeps the
// signed-prekey secret `spk_dh` it signed that bundle with.
// Initiator:
let ephemeral = X25519SecretKey::generate()?;
let (initial, secrets) = handshake::initial_message(&alice, &bundle, &ephemeral)?;
let mut alice_session = SessionState::for_initiator(&secrets)?;

// Responder:
let accepted = handshake::accept_initial(&bob, spk_id, &spk_dh, None, &initial.to_bytes())?;
let mut bob_session = SessionState::for_responder(
    accepted.session(),
    // The **local** signed-prekey secret this handshake was addressed to — the same `spk_dh`
    // passed to `accept_initial` above, not the initiator's ratchet key from the first header.
    &spk_dh,
)?;
```

`for_responder` checks that this key's public half is the one the handshake was addressed to and
returns `InitialRatchetKeyMismatch` for anything else, so the value it wants is always the local
signed-prekey secret. Passing the initiator's ratchet key from the v4 header fails that check.

What it does **not** give you, and what the spec says plainly in §9:

- **It is not authenticated by parsing.** `PreKeyBundle` verifies its signature over
  `spk_id ‖ spk_dh` only. An attacker who controls the bundle channel substitutes the whole
  identity, and the result verifies against *its own* signature. Only comparing the
  out-of-band `fingerprint` counters that.
- **The ratchet is X25519 only, and the whole recorded session is protected exactly as well
  as ML-KEM.** Every chain key is `HKDF(salt = RK, ikm = DH)` and the first root key is the
  hybrid session key of §5, so breaking X25519 alone does not open the session and breaking
  ML-KEM alone does not open it either — but **if ML-KEM falls, every recorded message falls**,
  because the classical ratchet adds no post-quantum secrecy of its own. The real gap is
  post-compromise healing against a quantum adversary: a captured state plus a quantum
  computer follows every later X25519 step indefinitely. A post-quantum ratchet is future work.
- **Post-compromise security heals directionally over one full round trip,** not in one step;
  §8 states the measured behaviour.
- No group, no multi-device, no identity server, no transport.
- `ml-kem` (RustCrypto) **has never been independently audited**. Its own documentation says
  so. Treat this module as a reference implementation pending audit.

Persistence note: `export_sealed` draws a fresh random nonce on every call, so equal sessions
never produce equal bytes. Compare sessions, not blobs — a test that asserts on stable sealed
bytes is asserting the wrong invariant.

## 7. Compatibility window

- Wire v1 inbound compatibility exists only to make rolling upgrades safer. Do not generate new
  v1 packets from 0.3 code, and plan for its removal before 1.0 unless a later release says
  otherwise.
- v1/v2 snapshots keep 0.2.x restore semantics (§1.2). They will not gain a rollback check.
- MSRV rises to **Rust 1.95** (edition 2024). 0.2.x advertised 1.85.

## 8. Known issues in 0.3.0

- `cargo clippy --all-targets -- -D warnings` is clean: 0 errors and 0 warnings. The 31
  `not_unsafe_ptr_arg_deref` errors that 0.2.x and the early 0.3.0 tree carried in `src/ffi.rs`
  are fixed by making the ten entry points `unsafe` with a `# Safety` section each, and the ABI
  was proven unchanged.
- The `pq` API now has a **C ABI**: 26 symbols, the four opaque handles, 14 error codes and a
  working usage sketch in `bindings/c/cryptonugget.h`. The C#, Java and TypeScript wrappers
  still cover the `CryptoNugget` API only, so a managed caller needs those extended before it can
  reach the Double Ratchet.
- **One-time prekeys are consumed before the handshake verifies.** A well-framed message that
  names a one-time prekey spends it even if its confirmation or transcript signature then fails,
  so an initiator can burn one prekey per message it sends. The cost is availability, never
  confidentiality. What this crate implements and tests is the **no-OPK handshake shape**: the
  §3.1 bundle without a one-time prekey, which keeps authentication and the PQ hybrid exchange
  and loses only one-time forward secrecy, and which completes a session carrying messages both
  ways. What it does **not** implement is a fallback: this crate is not a prekey server, so a
  responder handed a message that names a one-time prekey, with no store, returns `-25`
  (`CN_PQ_ERR_PREKEY_NOT_FOUND`) rather than quietly accepting the signed-prekey-only form.
  Signal accepts the same trade-off, and the fix — a reserve/commit split on the prekey store —
  is recorded as future work rather than patched late in this branch.
- Interoperability vectors for wire v4 **are** published: `tests/vectors/ratchet_v4.json`, 34
  vectors in five groups, 21 verified by the default suite and 13 sending-side ones behind
  `--features test-vectors`. `docs/PROTOCOL.md` §10 states what each group pins and which four
  g1 values remain crate-emitted rather than document-derived.
- No external security audit, and no coverage-guided fuzz run: the nine fuzz targets in `fuzz/`
  could not be linked against libFuzzer on Windows (no ASan runtime in the MSVC toolset), so what
  ran is a deterministic mutation sweep — 681M inputs, zero panics. `fuzz/README.md` records the
  six exact host failures. See `SECURITY.md`.

---

## 9. Unreleased (0.4): the transfer token and the gated invite URL

Two public-API changes land on `security/hardening-0.4`. They are breaking at the source level and
neither changes the wire format: no packet layout, no snapshot format, no `pq` wire v4 byte moves.
Both exist for one reason: the previous API could hand the root seed to a place that cannot wipe it.

### 9.1 `MasterSeed::export_for_transfer()` is no longer in a default build

`export_for_transfer()` returned a plain `String`. A `String` cannot be zeroized: once the base64
root key is in that allocation it stays in the allocator's memory until the block is reused, and
nothing in the type system says it was a secret.

The replacement is `MasterSeed::export_transfer_token()`, which returns a **`TransferToken`**:

| Property | Old (`String`) | New (`TransferToken`) |
| --- | --- | --- |
| Wiped on drop | no | yes — held in a `Zeroizing<String>` |
| `Debug` output | the key bytes | `TransferToken(<redacted>)` |
| `Clone` | yes | no, deliberately |
| Equality | `==` on bytes | constant time via `subtle::ConstantTimeEq` |
| Only way to read it | any `String` API | `as_str()`, or `into_zeroizing_string()` for ownership |

**What to change:**

```rust
// before
let token: String = seed.export_for_transfer();
let peer = MasterSeed::from_transfer_token(&token)?;

// after
let token = seed.export_transfer_token();
let peer = MasterSeed::from_transfer_token(token.as_str())?;
```

`export_for_transfer()` **does not compile in a default build** unless an earlier release is in
use: it sits behind the opt-in `insecure-string-export` feature, which is off by default, so an
upgrade is a hard error (`E0599: no method named export_for_transfer`) and not a warning. A
deprecation lint was never a gate — one `#[allow(deprecated)]` silences it. The feature exists so a
caller mid-migration has a door; turn it on deliberately, and expect it to be removed in 0.5. If
you can, skip it: the `export_transfer_token()` call in the block above is a one-line change.

**One rule survives the change and matters more than the type:** a token is the root key in text
form. `TransferToken` protects its own memory and nothing about where you send it. Do not copy
`as_str()` into a `String`, a `Vec<u8>` or a format string, because none of those wipe themselves,
and do not write the token to a log, a URL, an analytics event, a clipboard or a screenshot. See
[`docs/ATTACK-CASES.md`](./docs/ATTACK-CASES.md) entry A5 for three real cases of exactly that.

### 9.2 `generar_enlace_invitacion` and `extraer_semilla_de_enlace` are behind `insecure-invite-url`

Both helpers are now compiled only when the caller enables the `insecure-invite-url` feature, which
is **not** on by default:

```toml
cripto_endevs_comunity = { version = "0.3", features = ["insecure-invite-url"] }
```

They are also deprecated on top of the gate. A default build does not contain them at all, so code
that calls either function fails to compile until it either adds the feature or — the intended
migration — switches to a `TransferToken` over an ephemeral authenticated channel.

The reason is not stylistic. `generar_enlace_invitacion` put the base64 root seed in the query
string of a `nugget://` URL. A URL is copied into browser and shell history, server access logs, the
`Referer` header and any SDK that records the current view, and no memory hygiene in this crate
reaches those copies — the secret has already left. That is the same mechanism as the `salt-api`
eauth token in a query string, the Datadog RUM view URL that carried a live password-reset token,
and the OpenClaw gateway's `?token=` endpoints, all recorded in
[`docs/ATTACK-CASES.md`](./docs/ATTACK-CASES.md) A5a–A5c.

**What to change:** delete the invite-link flow. Provision the peer with a `TransferToken` delivered
by a channel that is ephemeral and authenticated, and compare nothing in the URL. If you must keep
calling the helpers, enabling the feature is an explicit statement that you accept the leak path;
the crate cannot clean up after it.

### 9.3 What this section does not change

- No wire-format change, in the legacy modes or in `pq` wire v4. Peers running `0.3.1` and peers
  built from `security/hardening-0.4` interoperate byte for byte.
- No snapshot or sealed-state format change. Existing v1/v2/v3 snapshots and sealed ratchet blobs
  keep their restore semantics (§1.2, §6).

### 9.4 FFI error codes that moved on this branch

Two error-code changes land with this work. Both are additive to the C ABI in the sense that no
*existing* Rust code changes behaviour, and both break a caller that hard-coded the old value.

- **`CN_ERR_IO` is `-31`, not `-17`, in the TypeScript and Java bindings.** `-17` is
  `CN_ERR_PQ_NO_SENDING_CHAIN`, the first code of the `pq` range (`-17..-30`). A TypeScript or Java
  caller that received "no sending chain yet" read it as an I/O failure and took the wrong recovery
  path. Rust (`src/error.rs`) and `bindings/c/cryptonugget.h` have always used `-31`; the two
  bindings now agree with them. Update any Java or TypeScript code that compared against `-17` for
  I/O — it was matching a `pq` code.
- **`-32` is new: `Error::LimiteMensajesPorClave`, `CN_ERR_MESSAGE_LIMIT`.** Raised by
  `ReplayWindowChannel` when a static key reaches `MAX_MESSAGES_PER_KEY` (2^30) messages, on send or
  on receive. It is a hard stop by design: the mode draws a random 96-bit nonce per packet, so the
  birthday bound would otherwise put an AES-GCM nonce collision in reach at roughly 2^32 packets,
  and a collision is a total break. The channel must be rebuilt from a fresh seed; there is no
  silent rekey. `SECURITY.md` describes the ceiling and `docs/ATTACK-CASES.md` A1 records the
  precedent.
