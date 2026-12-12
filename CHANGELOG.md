# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0, breaking changes may land in minor releases (per pre-1.0 SemVer).

## [Unreleased]

### Added

- **A Go binding at full parity, statically linked.** `bindings/go` covers the symmetric `cn_mesh_*`
  surface and the post-quantum half — identity, prekey store, signed prekey bundles, PQXDH, both ratchet
  directions and sealed state — through `cgo` over `bindings/c/cryptonugget.h`. It is the only binding in
  this repository that does not load a library: the crate builds a `staticlib`, so the test binary
  contains it and there is no `LD_LIBRARY_PATH`, no `dlopen` and no runtime search order to get wrong.
  Because it exposes both halves it requires a default-features build, which is a link failure rather
  than a runtime surprise. Two suites make it a verification: one drives the handshake, both ratchet
  directions, empty payloads, AAD, sealed-state restore and the `-28` rollback floor, and the other
  replays `tests/vectors/ratchet_v4.json` — byte equality for `g1`, the responder side of `g2`, and the
  ABI code of all nine `g5` refusals. A new `bindings-go` CI job builds the archive, checks `gofmt`,
  runs `go vet` and executes the tests.
- **The post-quantum surface is usable from TypeScript, and proven against the published vectors.**
  `bindings/typescript/pq.ts` wraps all 26 `cn_pq_*` symbols — identity, one-time-prekey store, signed
  prekey bundles, PQXDH, both ratchet directions and sealed session state — with typed classes, a
  documented ownership model and a `PqErrorCode` table for the `-17..-30` code space. Two new suites
  make that a verification rather than a promise: `pq.conformance.test.ts` replays vector groups `g1`,
  `g2` and `g5` from `tests/vectors/ratchet_v4.json` — byte equality for the `g1` outputs, acceptance
  of both published `g2` messages by the responder, and the ABI code of all nine `g5` refusals;
  `pq.roundtrip.test.ts` pins what no vector can — the initiator side (unpinnable, because
  `cn_pq_initial_message` draws its ephemeral key and ML-KEM seed from the OS), both ratchet
  directions, empty payloads, AAD, sealed-state restore and the `-28` rollback floor. Before this,
  `bindings/README.md` described the 25 pq operations as "Rust-only or C-only".
- **The C# binding is executed instead of described.** `bindings/csharp` carried a correct `P/Invoke`
  wrapper that nothing in this repository ever loaded, which the bindings README called "a promise, not
  a verification". `CryptoNuggetTest.csproj` plus `CryptoNuggetTest.cs` run eight checks against the
  real `cdylib` — seed generation, a sealed round trip, AAD and tamper refusals, the integrity digest,
  a dual-slot checkpoint restored through disk, and double disposal — and the new `bindings-csharp` CI
  job runs them on every push. The harness resolves the `DllImport` name onto exactly the file
  `CRYPTONUGGET_LIBRARY` names, so the runtime probe order is never consulted.
- **Working Node/TypeScript and Java bindings, exercised in CI.** `bindings/typescript` was an error
  enum plus a header parser and an `interface` describing exports that nothing loaded;
  `bindings/java` was a header parser with no `native` method and no loader. Neither could seal or
  open a packet. Both now load the `cdylib` this crate builds and call it for real: TypeScript
  through [koffi](https://koffi.dev) with a typed `MeshNode`, a typed `CryptoNuggetError` and
  `[Symbol.dispose]`; Java through Project Panama (`java.lang.foreign`, JDK 22+) with no JNI glue
  and no C compilation step. Two new CI jobs build the library and run each suite against it, so a
  binding that stops working breaks the build instead of the consumer. Neither guesses a library
  path: it comes from `CRYPTONUGGET_LIBRARY` or an explicit argument.
- **`SeenPackets`, a bounded replay guard for `StatelessEnvelope`.** The envelope mode is stateless
  by design and therefore cannot refuse a replay on its own: resending a packet yields the same
  plaintext because there is no state to remember it. The crate only warned about this. `SeenPackets`
  is the missing piece — opt-in, capacity-bounded, and it records a nonce **after** authentication so
  a forged packet cannot occupy the real one's slot. An evicted nonce is out of the window by
  design, which the type's docs state instead of implying a guarantee it does not give.
- **`AcceptedInitial::one_time_prekey_id()`.** `accept_initial` takes the one-time prekey by
  reference and so cannot burn one, but a caller had no way to learn *which* id the message consumed
  without re-parsing the initial message. That gap pushed integrators into deleting the prekey before
  the handshake was verified, where a forged message burns a real prekey per attempt — the OPK
  exhaustion `docs/PROTOCOL.md` §9 warns about. The accessor makes "delete only after `Ok`" possible.
- **`Error::UsoConcurrente` (`-34`): the handle's `&`/`&mut` contract is enforced at runtime.** The
  ABI already split the entry points into four shared ones (`cn_mesh_seal_realtime`,
  `cn_mesh_open_realtime`, `cn_mesh_open_persisted`, `cn_mesh_get_integrity_sha256`) and three
  exclusive ones (`cn_mesh_seal_wal_frame`, `cn_mesh_export_dualslot_state`,
  `cn_mesh_import_dualslot_state`) plus `cn_mesh_free`, and it documented that several shared calls
  may run at once. Nothing enforced it: mixing the two classes was a silent data race and freeing
  with a call in flight was a use-after-free. `CnMeshHandle` now carries a reader-writer state that
  is acquired **before** the reference is formed, so the shared entry points still run concurrently
  — that property is pinned by a four-thread test — and an incompatible access is refused with
  `-34` instead of corrupting memory. `cn_mesh_free` refuses to free under contention and leaks the
  handle deliberately: a leak is bounded and visible, a use-after-free in a library that holds keys
  is neither. Present on all five binding surfaces.
- **`Error::Panico` (`-33`) and `cn_mesh_new_ex`.** A panic caught at the FFI boundary used to be
  reported as `Error::FfiParametroInvalido` (`-16`), the same code as a null pointer, so a C, C#,
  Java or TypeScript caller could not tell its own mistake from a crate bug and would retry a panic.
  It now has its own code, present on all five binding surfaces. `cn_mesh_new` had the same collapse
  in its lone `NULL` return, so `cn_mesh_new_ex` reports `0` or a negative code instead.

### Changed

- **`MasterSeed::export_transfer_token()` replaces `export_for_transfer()`, which is now
  deprecated.** The old call returned a plain `String` that cannot be zeroized: once the base64 root
  key was in that allocation it stayed in the allocator's memory until the block was reused. The new
  return type is `TransferToken`, a zeroizing buffer that wipes on drop, redacts in `Debug`
  (`TransferToken(<redacted>)`), is deliberately not `Clone`, and compares in constant time via
  `subtle` (`src/seed.rs`). `as_str()` is the only way to read the bytes, so a grep finds every place
  a token can escape. `export_for_transfer()` is **no longer in a default build**: it lives behind
  the opt-in `insecure-string-export` feature, because a `String` cannot be zeroized and a
  deprecation lint is not a gate. A caller mid-migration turns the feature on deliberately; it is
  removed in 0.5.
- **The `nugget://` invite helpers now require the opt-in `insecure-invite-url` feature.**
  `CryptoNugget::generar_enlace_invitacion` embedded the root seed in a URL query string, where
  browser and shell history, server access logs, the `Referer` header and analytics SDKs copy it
  outside any memory hygiene this crate can perform; `extraer_semilla_de_enlace` parsed it back. Both
  are behind a non-default feature and deprecated on top of the gate, so a default build does not
  contain them at all. Transfer a `TransferToken` over an ephemeral authenticated channel instead.
  See [`docs/ATTACK-CASES.md`](./docs/ATTACK-CASES.md) entry A5.
- **Four acceptance comparisons are now constant-time.** The `chrono` modes compared the derived
  nonce against the wire nonce with `!=` in both `open_realtime` and `open_persisted_record`, and the
  X25519 low-order check in `src/pq/handshake.rs` and `src/pq/ratchet.rs` compared a shared secret
  against all-zero with `==`. Byte-slice comparison short-circuits at the first differing byte, which
  turns a stream of forged packets into a byte-at-a-time oracle on secret-derived material. All four
  now use `subtle::ConstantTimeEq`; `subtle` was already in the graph through `aes-gcm` and is now a
  direct dependency so the guarantee is not an accident of a transitive one.
- **`ReplayWindowChannel` now enforces the AES-GCM nonce ceiling, and that adds a new error code
  `-32`.** The mode draws a random 96-bit nonce per packet under a static per-direction key, so the
  birthday bound puts a nonce collision in reach at roughly 2^32 packets — and a collision is a total
  break, not a degradation (CVE-2026-26014 class). `MAX_MESSAGES_PER_KEY` (2^30, exported from the
  crate root) is now a hard stop on send and on receive. Reaching it returns
  `Error::LimiteMensajesPorClave`, which the C ABI reports as `-32` (`CN_ERR_MESSAGE_LIMIT` in
  `bindings/c/cryptonugget.h`). There is no silent rekey: the exit is a new channel from a fresh
  seed. `SECURITY.md` documents the correct behaviour and `docs/ATTACK-CASES.md` A1 records the
  precedent.
- **`CN_ERR_IO` moved from `-17` to `-31` in the TypeScript and Java bindings.** `-17` is
  `CN_ERR_PQ_NO_SENDING_CHAIN`, the first code of the `pq` range (`-17..-30`), so a TypeScript or
  Java caller that received "no sending chain yet" read it as an I/O failure and took the wrong
  recovery path. Rust (`src/error.rs`) and `bindings/c/cryptonugget.h` have always used `-31`; both
  bindings now agree with them. Any Java or TypeScript caller that hard-coded `-17` for I/O was
  already wrong and must update.

## [0.3.1] - 2026-12-08

Documentation only. No code, no API and no wire format changed; the crate is byte-identical to
`0.3.0` except in what the README says.

`0.3.0` published with an `## Install` section that said the `pq` module *was not* in the published
crate, because it was written when only `0.2.1` existed. The moment `0.3.0` went up, the front page
of both the repository and crates.io told a visitor to go and find a git branch instead of the
version they had just downloaded. crates.io renders the README from the published tarball, so the
only way to correct that page was a release that changes nothing else.

### Fixed

- **`bindings/c/cryptonugget.h` named the wrong code for a consumed one-time prekey.**
  `cn_pq_prekey_store_generate` documented `-28` (which is `CN_ERR_PQ_STALE_STATE`, the sealed-state
  rollback floor) where the implementation returns `-26` (`CN_ERR_PQ_PREKEY_ALREADY_USED`). A binding
  author following the header would have handled the wrong failure.
- **`bindings/README.md` undercounted the exported symbols.** It said 36 and described the `cn_pq_*`
  family as 25; the `cdylib` exports 37, because the family includes `cn_pq_error_name`. Verified
  against `nm -D --defined-only target/release/libcripto_endevs_comunity.so`.


- **README `## Install` now matches the registry**: `0.3` from crates.io contains the whole `pq`
  module, and the git-dependency detour is gone.
- A **`pq` quickstart** (`examples/pq_quickstart.rs`, quoted verbatim in the README) so the headline
  feature has a runnable entry point instead of only a specification: fixed-seed identities, a real
  `PreKeyBundle` bytes round trip, the PQXDH handshake, one message each way, a two-phase receive
  proof, and a sealed session surviving at 250 bytes. `cargo run --example pq_quickstart` exits 0.
- Four `pq` types in the API table (`Identity`, `PreKeyBundle`, `InitialMessage`, `SessionState`).

## [0.3.0] - 2026-12-08

### Changed

- **Wire format bumped to v2 for outbound packets.** Default `cifrar*` calls now
  emit `version=2` packets with an explicit `flags` byte. Wire v1 remains
  accepted inbound for the ordered channel for one release cycle.

### Added

- **Typed `Packet` API.** Callers can parse, inspect, serialize, and base64
  transport encrypted packets via `Packet::{from_bytes,to_bytes,from_base64,to_base64}`.
- **Configurable AAD.** `CryptoNugget::cifrar_bytes_with_aad` and
  `CryptoNugget::descifrar_bytes_with_aad` bind caller-supplied metadata into
  AES-GCM authentication without carrying that metadata in the wire packet.
- **Operation modes.** `Mode` and `Builder` make channel semantics explicit:
  `Mode::OrderedChannel`, `Mode::StatelessEnvelope`, `Mode::ReplayWindowChannel {
  window }` and `Mode::ChronoMesh { node_id, boot_epoch, max_time_drift_ms }`.
- **Stateless envelopes.** `StatelessEnvelope` encrypts independent blobs using
  per-message HKDF subkeys derived from the master seed and nonce.
- **Replay-window channel.** `ReplayWindowChannel` accepts out-of-order packets
  within a bounded sliding window and rejects repeats as `Error::Repetido` or
  stale packets as `Error::FueraDeOrden`.
- **Encrypted ordered-channel snapshots.** `CryptoNugget::export_state`,
  `CryptoNugget::import_state`, and `mark_resumed` persist ordered channel state
  under a caller-supplied 32-byte wrap key. Imported states cannot send until
  explicitly acknowledged and wrong wrap keys or contexts fail with
  `Error::Autenticacion`.
- **Post-quantum Double Ratchet module (`pq`, enabled by default).** A self-contained
  end-to-end protocol, separate from `CryptoNugget` and from every `Mode` variant:
  hybrid **PQXDH** session establishment (four X25519 Diffie-Hellman operations mixed with
  an ML-KEM-768 encapsulation), a Double Ratchet with separate send/receive chains and a
  bounded skipped-message-key cache, wire format **v4** with a fixed 42-byte header, and
  sealed ratchet-state persistence with a caller-supplied rollback floor. Normative
  reference: [`docs/PROTOCOL.md`](./docs/PROTOCOL.md).
- **Two-phase receive in `pq`.** `SessionState::receive` derives and authenticates without
  mutating the session and `commit` applies the result, so a rejected packet or a stale
  plan leaves every counter untouched. The v4 packet decoder parses, derives,
  authenticates and only then commits.
- **Migration guide.** See [`MIGRATION-0.3.md`](./MIGRATION-0.3.md) for the
  v1→v2 packet transition, the AAD adoption rules, the three 0.2.x security fixes that need
  action, the snapshot v3 rule and the `pq` module's actual guarantees.
- **Published wire-v4 conformance vectors.** `tests/vectors/ratchet_v4.json` ships: 34
  vectors in five groups, generated — not hand-written — by
  `cargo run --features test-vectors --example vectors`, so regenerating produces a
  byte-identical file. The default suite verifies the 21 deterministic vectors; the 13
  sending-side ones need `cargo test --features test-vectors --test pq_vectors`, because the
  crate draws its ML-KEM encapsulation seed and every ratchet keypair from `getrandom`
  otherwise. `docs/PROTOCOL.md` §10 states what each group pins, which four `g1` values
  remain crate-emitted rather than document-derived, and what the file does not cover.
- **A C ABI for the `pq` module.** 26 symbols behind the default-on `pq` feature: four opaque
  handles, 14 error codes, `cn_pq_error_name` for the real names, and a C99 usage sketch in
  `bindings/c/cryptonugget.h`. The same unit made the ten legacy entry points `unsafe` with a
  `# Safety` section each, which cleared the 31 `not_unsafe_ptr_arg_deref` errors
  `cargo clippy --all-targets` reported, and proved the existing ABI unchanged (identical PE
  export table, empty LLVM signature diff, identical code and data hashes). The C#, Java and
  TypeScript wrappers still cover `CryptoNugget` only.

### Fixed

- **The test suite is actually discovered by `cargo test`.** The tests lived in
  `test/` (singular), which Cargo does not auto-discover, so `cargo test` had
  been reporting zero tests. They now live in `tests/` and run.
- **Four C-ABI entry points destroyed state on a `-16`.** An undersized output buffer was
  rejected *after* state had moved, so the retry could not succeed. `cn_mesh_open_realtime`
  committed the anti-replay window first, which lost the message permanently and made the
  retry `-10` (`Repetido`); `cn_mesh_seal_wal_frame` advanced the journal chain head against a
  frame the caller never received; `cn_mesh_export_dualslot_state` assigned the next slot
  generation; `cn_mesh_seal_realtime` burned one sequence number per rejected call. All four
  now compute the required length and reject **before** anything mutates, so every `-16` is
  retryable with the size it reports. Four return-code precedences changed on
  `cn_mesh_open_realtime` as a consequence (documented in `MIGRATION-0.3.md` §1.6).

### Security

- **`ReplayWindowChannel` no longer reuses AES-GCM nonces.** The mode derived its
  nonce deterministically from a static per-direction key with `tx_seq`
  starting at 0, so two channels created from the same seed — or one process
  after a restart — produced the same `(key, nonce)` pair. That repeats the GCM
  keystream and makes the GHASH authentication key recoverable, which allows
  forging packets. Each packet now carries a fresh 96-bit nonce from `OsRng`,
  and the receiver consumes it from the wire (`src/modes/replay.rs`). Residual
  limit: the 96-bit birthday bound (~2^32 packets under one static key), the
  same assumption NIST SP 800-38D accepts for static keys.
- **`export_state` no longer desynchronizes the peer, and the epoch rule is now
  versioned.** Export used to advance `state_epoch` while import restored it
  verbatim, so two exports without an intervening receive left the sender two
  epochs ahead of a peer that accepts only `{E, E+1}`. Exporting is now a pure
  observation and resuming advances the epoch. Snapshots are written as a new
  **v3** format, whose version byte records that rule; v1/v2 snapshots written
  by 0.2.x are restored **verbatim**, because 0.2.x already advanced the epoch
  on export and adding another increment would leave the node an epoch ahead of
  a 0.2.x peer. `CryptoNugget::import_state_monotonic(bytes, wrap, context,
  min_epoch)` rejects a v3 snapshot whose restored epoch is not above
  `min_epoch`; v1/v2 keep 0.2.x behaviour and get no rollback check.
- **Dual-slot recovery selects the newest slot by its authenticated generation.**
  `DualSlotContainer::recover_latest_valid` used to rank slots by the plaintext
  generation counters in the container header, which sit outside the AEAD, so a
  writer with disk access could falsify them and force the fallback to an older
  slot. Recovery now compares the generation authenticated inside each slot's
  own AEAD and ignores the header counters; falsifying the header changes
  nothing.
- **`ChronoMeshNode` rejects packets reflected to their own sender on the live
  path.** Sender and receiver derive the same key and nonce from the same
  `node_id`, so a packet reflected back authenticated itself. `open_realtime`
  now rejects `packet.node_id == self.node_id`. The rejection is deliberately
  limited to `open_realtime`: `open_persisted_record` is how a restarted node
  re-reads records it wrote itself, and rejecting there broke crash recovery.

### Known limitations

- **Restore → re-export → restore still desynchronizes the legacy ordered mode.**
  Each restore advances the epoch, so a second restore leaves the node at
  `epoch = 2` while a fresh peer accepts `{0, 1}`, and both directions deadlock.
  The same sequence deadlocks on 0.2.x, so this is not a regression, and it is
  not fixed in the legacy mode. The v4 ratchet specified in
  [`docs/PROTOCOL.md`](./docs/PROTOCOL.md) replaces that mode and makes a
  rollback a protocol violation instead of caller discipline. It ships in this
  release behind the default `pq` feature, but it is **not** reachable through
  `Mode`, so migrating to it is a source change, not a configuration change.
- **The v4 ratchet is X25519 only, and it is not a second line of defence.** Every
  chain key is `HKDF(salt = RK, ikm = DH)` and the first root key is the hybrid
  session key of §5, so the recorded session is protected exactly as well as
  ML-KEM: breaking X25519 alone does not open it, breaking ML-KEM alone does not
  open it, and **if ML-KEM falls every recorded message falls with it**, because
  the classical ratchet adds no post-quantum secrecy to fall back on. §9 of the
  protocol states this in full.
- **No post-compromise healing against a quantum adversary.** §8's healing
  property is stated against a classical attacker and keeps working there. An
  attacker holding a captured state plus a quantum computer follows every later
  X25519 ratchet step indefinitely, so a captured session never heals from a
  quantum adversary.
- **Post-compromise healing is directional and takes one full round trip** against
  a classical attacker, as §8 of the protocol states: a state captured immediately
  before a ratchet step still reads the first message of that step in one
  direction, and neither direction after a second step.
- **Snapshots and the dual-slot container are not rollback-proof against
  storage-level attacks.** Replacing the whole container with an older file,
  corrupting the newest slot's 8-byte generation prefix, or deleting the newest
  slot all still yield an older state — falling back on corruption is the point
  of the design. Keeping a monotonic anchor outside the file stays the caller's
  responsibility.

### Internal

- **Module split (PR1 / Foundation).** `src/lib.rs` is now a thin facade that
  re-exports the public Spanish API (`MasterSeed`, `Role`, `CryptoNugget`,
  `Error`, `cifrar*` / `descifrar*`) from internal modules: `error`, `seed`,
  `modes::ordered` (current v0.2 channel), `modes::{envelope, replay}`,
  `packet`, `persistence`. The latter four started as scaffolds in that PR; the
  0.3.0 work listed above adds their behaviour. Public API and wire format were
  unchanged by the split itself; all existing tests continued to pass.
- **Removed unused `rand` direct dependency.** Random nonces are sourced
  exclusively through `aes_gcm::aead::OsRng`; the top-level `rand` crate was
  never imported. This is a cleanup with no behavioral effect.

### Tooling

- **MSRV bumped to Rust 1.95.** Aligns `rust-version` in `Cargo.toml` with the
  toolchain used to develop and verify v0.3 work. Older toolchains will be
  rejected by `cargo` with a clear error rather than failing later on
  edition-2024 syntax.
- **Nine `cargo-fuzz` targets, and a campaign that is not coverage-guided.** `fuzz/` is a
  separate package with one target per parser that consumes bytes this crate did not produce:
  the §5.2 initial message, the §4 header, the §3 prekey bundle, the §7 sealed state,
  `pq::packet::open` against a real session, the legacy `Packet` codec, the wire-v3 live and
  persisted-record paths, the snapshot frame and the `DualSlotContainer` header. The seeds are
  the published §10 vectors plus frames this crate sealed itself, each with one targeted edit,
  and `tests/fuzz_regressions.rs` reads them so a seed that stops parsing fails `cargo test`.
  **No sanitizer run happened**: `cargo +nightly fuzz build` cannot link on
  `x86_64-pc-windows-msvc` with the MSVC toolset installed (no `clang_rt.asan*` runtime), and
  every coverage-instrumented variant either crashes rustc's LLVM or dies at startup.
  What did run is a deterministic mutation sweep: 681,188,603 **deterministically generated**
  inputs across the nine targets, **zero panics, aborts or hangs**, with the generator emitting each
  parser's named rejection path on purpose. That number is how many inputs the mutation engine
  produced; it is not a coverage measurement, and it says nothing about what a coverage-guided
  search would have reached. `fuzz/README.md` records the six exact host failures and the
  per-target numbers.
- **Continuous integration.** `.github/workflows/ci.yml` runs, on every push and pull request:
  `cargo fmt --check`; `cargo clippy --all-targets --locked -- -D warnings` in both feature
  configurations on Ubuntu and Windows; the three test configurations on both operating systems
  with `fail-fast: false`; `cargo check --all-targets` on the pinned MSRV of 1.95.0; the published
  vector file's `--check`; a release guard that asserts `cargo build --release --lib --features
  test-vectors` fails with the D8 `compile_error!` while `cargo build --release --lib` succeeds;
  and `cargo doc --no-deps`. Every cargo command passes `--locked` except `cargo fmt`, which has no
  lockfile to read and rejects the flag. **Constraints this CI still does not enforce**: no
  coverage-guided fuzz campaign, no `cargo audit`, no macOS leg, no MSRV cross-check of the test
  suite itself (it is `cargo check`).
- **The licence texts now ship.** `LICENSE-MIT` (`Copyright (c) 2026 ENRODMONTPAR`) and
  `LICENSE-APACHE` (the Apache-2.0 text as published by the ASF) are now in the repository root.
  `Cargo.toml` has declared `license = "MIT OR Apache-2.0"` since before 0.1.0 and this repository
  shipped neither text until now, which for a crate that is already published is a packaging
  defect, not a tidiness one.

## [0.2.0] - 2026-05-14

### Breaking changes

- **Removed `Error::Desincronizacion`.** Out-of-order, replayed, and tampered
  packets now surface uniformly as `Error::Autenticacion`, matching the actual
  AEAD failure mode. The previous variant was unreachable in practice because
  the sequence is bound into the AEAD AAD against the receiver's expected
  `rx_seq`. Callers that pattern-matched `Error::Desincronizacion` must
  collapse that arm into the `Error::Autenticacion` arm.
- **Removed `impl Clone for MasterSeed`.** Duplicating the root secret outside
  of the explicit `export_for_transfer` / `from_transfer_token` round-trip
  silently increased the surface area for key leakage. Callers that need a
  second instance must go through the transfer token path explicitly. This is
  secure-by-default: copying root key material now requires an intentional act.
- **`CryptoNugget::obtener_estado_adn` no longer leaks raw key bytes.** It now
  returns a non-reversible HKDF-SHA-256 fingerprint of the current TX/RX keys
  plus the current sequence numbers. The output format is stable within 0.x
  but is **not** part of the wire-format contract.

### Security

- Diagnostics (`obtener_estado_adn`) no longer expose prefixes of derived key
  material. Even partial key bytes in logs were a needless side channel; they
  are now replaced by a one-way fingerprint derived with HKDF-SHA-256 under a
  fixed domain label (`CryptoNugget:fingerprint:v1`).
- `MasterSeed` can no longer be implicitly duplicated; root-secret copies now
  require an explicit transfer-token round-trip.

### API additions

- Binary payload API: `CryptoNugget::cifrar_bytes` / `descifrar_bytes` for
  non-UTF-8 plaintexts (serialized structs, files, opaque blobs). Same wire
  format and same authentication guarantees as the UTF-8 variants.

### Tests, CI, documentation

- Adversarial integration suite under `tests/adversarial.rs` covers per-field
  tampering (version, sequence, nonce, tag), replay, future packets, role
  confusion, context isolation, binary and empty payloads, and `Debug`
  redaction.
- CI runs `cargo fmt --check`, `cargo clippy -D warnings`, and `cargo test` on
  Linux/macOS/Windows. `cargo audit` runs on every push, every PR, and on a
  weekly schedule to catch newly disclosed advisories between releases.

  > **Correction (recorded when 0.3.0 was prepared): this was not true.** No workflow existed
  > in this repository before 0.3.0 added `.github/workflows/ci.yml`, so no CI ran `cargo fmt`,
  > `cargo clippy`, `cargo test` or `cargo audit` on any platform between 0.2.0 and that
  > commit. The entry above is kept as written, with the correction attached, because a
  > changelog that quietly edits its own history is worth less than one that admits it.
  > 0.3.0's workflow still does **not** run `cargo audit`.
- README updated with the explicit MSRV (Rust 1.85+), the explicit `std`
  requirement (the crate is **not** `no_std`-compatible), the binary payload
  API, and the `0.2.0` install snippet.
- `Cargo.toml` now pins `rust-version = "1.85"` so `cargo` rejects builds on
  older toolchains rather than failing later with edition-2024 syntax errors.

## [0.1.2] - prior

- Initial published baseline: `MasterSeed`, `Role`, `CryptoNugget` with
  AES-256-GCM + HKDF-SHA-256 symmetric ratchet, base64 wire format, version
  byte, sequence-bound AAD, and `Zeroize`/`ZeroizeOnDrop` on key material.
