# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0, breaking changes may land in minor releases (per pre-1.0 SemVer).

## [0.3.0] - Unreleased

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

### Fixed

- **The test suite is actually discovered by `cargo test`.** The tests lived in
  `test/` (singular), which Cargo does not auto-discover, so `cargo test` had
  been reporting zero tests. They now live in `tests/` and run.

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
- **The v4 ratchet is X25519 only.** ML-KEM protects session establishment;
  an adversary who records traffic now and later runs a quantum computer breaks
  keys derived from ratchet steps but not the hybrid session key. A
  post-compromise healing claim would also be too strong: it completes over one
  full round trip, directionally, as §8 of the protocol states.
- **Interoperability vectors for wire v4 are not published yet.** `docs/PROTOCOL.md`
  §10 says so explicitly: a second implementation cannot claim conformance until
  they exist.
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
- README updated with the explicit MSRV (Rust 1.85+), the explicit `std`
  requirement (the crate is **not** `no_std`-compatible), the binary payload
  API, and the `0.2.0` install snippet.
- `Cargo.toml` now pins `rust-version = "1.85"` so `cargo` rejects builds on
  older toolchains rather than failing later with edition-2024 syntax errors.

## [0.1.2] - prior

- Initial published baseline: `MasterSeed`, `Role`, `CryptoNugget` with
  AES-256-GCM + HKDF-SHA-256 symmetric ratchet, base64 wire format, version
  byte, sequence-bound AAD, and `Zeroize`/`ZeroizeOnDrop` on key material.
