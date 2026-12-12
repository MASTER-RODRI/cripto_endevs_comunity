# Security Policy

## Reporting a Vulnerability

If you discover a vulnerability in CryptoNugget, **please do not open a public GitHub issue**.

Instead, contact the maintainer privately:

- **GitHub**: open a private security advisory at <https://github.com/MASTER-RODRI/cripto_endevs_comunity/security/advisories/new>
- **Author**: ENRODMONTPAR ([@MASTER-RODRI](https://github.com/MASTER-RODRI))

We aim to acknowledge reports within 7 days and to publish a fix or mitigation within 30 days when feasible.

## Threat Model

CryptoNugget is a small symmetric, authenticated channel between **two parties** that already share a 256-bit master seed.

[`docs/ATTACK-CASES.md`](./docs/ATTACK-CASES.md) is the companion register: dated, sourced records of
real incidents elsewhere, each mapped to the mechanism in this crate that the incident would have
defeated or that already defends against it, with the exposure marked implemented, open or out of
scope. Read it next to this policy. It is a design-review input, not a compliance claim, and this
crate has had no external audit.

### What it protects against

- **Passive eavesdropping** of message contents (AES-256-GCM confidentiality).
- **Active tampering** of message contents, header version, sequence number, or nonce (AES-GCM tag + AAD).
- **Replay** of a previously delivered message on the same channel (the per-direction
  symmetric chain advances the receive key after each successful decryption, so the same
  bytes cannot decrypt twice).
- **Bounded replay** in `ReplayWindowChannel` (explicit opt-in): repeated packets inside
  the configured window are rejected, and packets older than the window are rejected as
  `Error::FueraDeOrden`. Packet nonces in this mode are random 96-bit values from `OsRng`,
  drawn per packet and carried on the wire, so the static direction key does not cause
  keystream reuse across instances or restarts.
- **Cross-domain confusion** between two applications that accidentally share a seed (HKDF salt is bound to a caller-supplied `context`).
- **Wrong-role pairing** (Initiator vs Responder use different derived keys; two Initiators cannot read each other).
- **Authenticated state snapshots** for the ordered channel when callers provide a high-entropy 32-byte wrap key.
- **Memory residue** of key material (`zeroize` on mutate and on drop). The library core
  sets `#![deny(unsafe_code)]`; `src/ffi.rs` opts out with `#![allow(unsafe_code)]` because
  the C ABI dereferences caller pointers, so raw-pointer handling in the FFI layer is a
  separate attack surface from the Rust API described here.

### What it does NOT protect against

- **Master seed leakage.** Anyone with the seed can derive the entire session. There is no forward secrecy if the seed is compromised. Treat the seed and any transfer token as a root secret.
- **Key exchange.** The `Mode` channels perform no Diffie-Hellman, PAKE, or handshake; seed distribution there is the caller's responsibility and must use a secure, ephemeral channel. The `pq` module is the exception: it runs the PQXDH handshake of `docs/PROTOCOL.md` §5, and the distribution of signed-prekey bundles is the caller's responsibility.
- **Identity / authentication of peers.** Anyone who holds the seed is, by definition, "the peer". None of the ordered, envelope, replay-window or ChronoMesh modes has an identity key, a signature, or a fingerprint.
- **Out-of-order delivery in the default ordered channel.** A lost or reordered packet desynchronizes the receiver permanently. `ReplayWindowChannel` supports bounded out-of-order delivery, but with weaker security properties.
- **Forward secrecy in `ReplayWindowChannel`.** Replay-window mode uses stable per-direction keys so it can decrypt packets out of order. It does **not** provide the per-message chain of the default ordered channel: if an in-memory replay-window key leaks, every packet protected by that direction key is compromised, past and future. The residual limit of static keys is the 96-bit nonce birthday bound (about 2^32 packets under one key), which NIST SP 800-38D accepts for this style of key.
- **Passphrase-based persistence.** `export_state` requires a raw 32-byte wrap key. CryptoNugget does not run Argon2, PBKDF2, scrypt, or any other password KDF in-crate. If humans type a password, derive the wrap key outside this crate before calling `export_state` or `import_state`.
- **Multi-device or transport security.**
- **Post-compromise security.** The ordered channel's key chain is purely symmetric: each
  key is a one-way function of the previous key, so an attacker who learns the current
  `tx_key` or `rx_key` derives every later key in that direction. Nothing in the protocol
  recovers from that.
- **Snapshot rollback under `import_state`.** Snapshot bytes are authenticated, but nothing
  in `import_state` says a snapshot is recent: an older snapshot still decrypts and still
  imports. Use `CryptoNugget::import_state_monotonic` with the last epoch you accepted to
  reject a v3 snapshot at or below it; legacy v1/v2 snapshots are restored verbatim for
  compatibility and get no rollback check at all. Container-level rollback is also out of
  scope: replacing the file with an older container, corrupting the newest slot's
  generation prefix, or deleting the newest slot all yield an older state, because
  falling back on corruption is the point of the dual-slot design. Keep a monotonic
  anchor outside the file if rollback matters.
- **Metadata.** Payloads are confidential; packet lengths, sequence numbers, timing, and
  traffic patterns are not hidden from the transport.
- **Side-channel attacks** beyond what `aes-gcm` and `hkdf` provide upstream.
- **Compromise of the host system** (memory dumps from a privileged attacker, malicious OS, etc.).

### Security boundary

The security of every **legacy** session — `CryptoNugget`, `StatelessEnvelope`,
`ReplayWindowChannel` and `ChronoMeshNode` — reduces to **the secrecy of the `MasterSeed`** plus
the soundness of `aes-gcm`, `hkdf-sha256`, `sha2`, and `OsRng`. If any of those break, the session
breaks.

A `pq` session does not use `MasterSeed` at all. Its root key comes from the PQXDH handshake
(`docs/PROTOCOL.md` §5), so its security reduces to **the secrecy of that handshake's X25519 and
ML-KEM-768 outputs** plus the soundness of the primitives listed below — which makes the whole
recorded session, ratchet included, exactly as strong as ML-KEM and no stronger (§9 of the
protocol).

### State snapshot handling

Snapshots exported with `CryptoNugget::export_state` contain live channel key
material encrypted with AES-256-GCM. Treat them as sensitive encrypted backups:

- The wrap key must be exactly 32 random bytes from a KMS or equivalent secret
  store.
- Do not pass user passwords directly as wrap keys. Use a memory-hard KDF outside
  this crate if a passphrase is unavoidable.
- `import_state` binds snapshots to the caller-supplied context and returns
  `Error::Autenticacion` for the wrong wrap key or wrong context.
- Imported states cannot send until `mark_resumed()` is called. This is an
  operator acknowledgement guard against accidental replay-on-restore workflows.
- Restoring a snapshot advances the epoch by one, and snapshots written by this version
  carry version byte `3` so that rule is explicit. Legacy v1/v2 snapshots are restored
  verbatim, because 0.2.x already advanced the epoch on export; adding another increment
  would leave the node an epoch ahead of a 0.2.x peer, which accepts only `{E, E+1}`.
- Known limitation: restore, re-export, restore again leaves the node at `epoch = 2`
  while a fresh peer accepts `{0, 1}`, deadlocking both directions. The same sequence
  deadlocks on 0.2.x. The v4 ratchet in `docs/PROTOCOL.md` replaces the legacy ordered
  mode and makes a rollback a protocol violation rather than caller discipline. It ships in
  this release behind the default `pq` feature, as its own API (`src/pq`) rather than a `Mode`
  variant, so adopting it is a source change and not a configuration change.

## Supported Versions

Only the latest published release receives security fixes. **The registry publishes `0.3.0` and
`0.3.1`, both on 2026-12-08, and `0.3.1` is the default version** (`0.3.1` was a documentation-only
release: same code, same API, same wire format as `0.3.0`). The crate is pre-1.0 and the wire format
may evolve in future minor versions. The on-the-wire `version` byte is reserved for explicit format
migrations.

**The `0.2.x` line does not contain the post-quantum `pq` module at all** — no PQXDH, no Double
Ratchet, no wire v4, no sealed ratchet state. The newest `0.2.x` on the registry is `0.2.1`, so
installing `cripto_endevs_comunity = "0.2"` gets the symmetric library described in the first half
of this policy, whose entire security boundary is the secrecy of `MasterSeed`. `0.3` from crates.io
contains the whole `pq` module, so everything this document says about `pq` applies to the default
version.

## Cryptographic Inventory

| Primitive             | Purpose                                     | Crate                                  |
|-----------------------|---------------------------------------------|----------------------------------------|
| AES-256-GCM           | Authenticated encryption of payloads        | `aes-gcm 0.10`                         |
| HKDF-SHA-256          | Key derivation and every chain step         | `hkdf 0.12`                            |
| SHA-256               | KDF hash, snapshot and WAL digests          | `sha2 0.10`                            |
| OS CSPRNG             | Seeds, nonces, `pq` key material and ML-KEM encapsulation seeds | `aes-gcm`'s `OsRng` for `MasterSeed` and every packet nonce; `getrandom 0.4` **directly** (a separate dependency, `pq` feature) for X25519/Ed25519 key generation and the ML-KEM encapsulation seed (`src/pq/identity.rs`, `src/pq/handshake.rs`) |
| `zeroize`             | Wipe key material on mutate / drop          | `zeroize 1.8`                          |
| X25519                | `pq`: identity, prekeys, every DH step      | `x25519-dalek 3` (`pq` feature)        |
| Ed25519               | `pq`: signed prekeys, handshake transcript  | `ed25519-dalek 3` (`pq` feature)       |
| ML-KEM-768 (FIPS 203) | `pq`: §5 handshake encapsulation only       | `ml-kem 0.3.4`* (`pq` feature)         |
| `base64`              | Text transport encoding                     | `base64 0.22`                          |

\* The RustCrypto `ml-kem` crate states that its implementation has **never been independently
audited**.

The `pq` layer **is** a session mode: PQXDH establishment plus a Double Ratchet whose ratchet
steps are X25519 and whose establishment is X25519 + ML-KEM-768. It lives in its own API
(`src/pq`), is specified in `docs/PROTOCOL.md`, and is reachable from C through 26 symbols of the
C ABI behind the default-on `pq` feature. It is deliberately **not** reachable through `Mode`:
the ordered channel, `StatelessEnvelope`, `ReplayWindowChannel` and `ChronoMeshNode` are
symmetric-only, use `MasterSeed`, and behave identically with `--no-default-features`.

The RustCrypto `ml-kem` crate states that its implementation has never been independently
audited. That is not a footnote for this crate: because every `pq` chain key descends from the
hybrid session key, a break of ML-KEM takes every recorded `pq` message with it, and a
memory-safety bug there would sit outside any hybrid-composition argument. See §9 of
`docs/PROTOCOL.md`.

## Key Material Across the FFI Boundary

Within the post-quantum surface, the C ABI returns exactly **one secret**: `cn_pq_identity_seed()`,
the 128-byte identity seed, exported because an application cannot persist or migrate an identity
without it — anyone holding those bytes *is* that identity. Everything else `cn_pq_*` returns is a
public key, a fingerprint, a signature, or sealed state, which is ciphertext.

The symmetric surface has one secret of its own: `cn_generate_master_seed()` returns 32 bytes from the
OS CSPRNG, and every `ChronoMeshNode` key descends from it. The limits below apply to it exactly as
they do to the identity seed, which is why this section names both rather than claiming one.

Zeroization is a guarantee **inside** the crate. `zeroize` wipes the root key, both chain keys, the
ratchet secret and every cached skipped key when a `CnPqSession` is dropped, and the same holds for
identities, bundles and the one-time-prekey store. That guarantee stops at the ABI boundary, and a
binding cannot extend it:

| Runtime | The 128-byte seed lands in | Can the caller zeroize it? |
| --- | --- | --- |
| Rust | a `Vec`/array the crate owns | yes, on drop |
| C | a caller-provided buffer | yes, the caller owns it |
| Java | a `byte[]` | best effort: `Arrays.fill` overwrites *this* copy, and the FFM layer may have produced others |
| Node / TypeScript | a `Uint8Array` | best effort: `fill(0)`, but V8 may move or copy the buffer and temporary copies can outlive the call |
| .NET / C# | a `byte[]` | `CryptographicOperations.ZeroMemory` clears this array; marshalling may have copied it |
| Go | a `[]byte` | yes, for this slice: overwrite it and stop referencing it. The cgo call copies nothing, so the caller's slice is the only copy — but Go's garbage collector may have moved it before you do |

So a binding that exports an identity seed should treat it as a value with a short life it cannot
fully control: import it, derive what you need, overwrite the array, and do not hold it in long-lived
state or log it. This is a limit of the host language, documented rather than glossed over. No other
`cn_pq_*` call returns key material, which is what keeps the exposure to one known call site.

The same asymmetry is why the `cn_pq_*` handles have **no runtime concurrency guard**. `CnMeshHandle`
can return `-34` when shared and exclusive calls overlap because its state is behind one mutex; the pq
handles encode that contract in `&` versus `&mut` and leave the enforcement to the caller's type
system, which a foreign runtime does not have. Keep one session per task.
