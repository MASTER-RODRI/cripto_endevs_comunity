# Attack cases

A dated, sourced register of real incidents, each mapped to the mechanism in this crate that the
incident would have defeated, or that already defends against it.

Register opened 2026-12-12 for CryptoNugget 0.3.1 (`Cargo.toml:3`).

## How to use this document

This is an input to design review and threat modelling, not a compliance claim.

- It records **published incidents**, not an audit of this crate. Each entry links a real failure
  in a published system to the specific code in this repository that either shares the failure
  mode or already contains it. Where the mapping says "open", the mitigation is not implemented and
  the exposure is live.
- **This crate has had no external security audit.** Nothing here substitutes for one, and nothing
  here is a statement that CryptoNugget is free of the defects listed. See `SECURITY.md` and the
  `Limitations` section of `README.md`.
- An entry marked **implemented** means a mechanism exists in the current tree and a test or a
  documented invariant covers it. An entry marked **open** means the exposure exists today and is
  tracked as a task in `odd/tasks/security-hardening-0.4.md`. An entry marked **out of scope**
  means this crate deliberately does not solve that problem and says so.
- Every claim about this repository carries a `path:line` citation. If a citation does not resolve,
  the claim is wrong and the entry needs fixing, not defending.
- The cited third-party reports are not reproduced here. The identifier and the source URL are
  given so a reader can check the primary record.

Status markers used below: **implemented**, **open**, **out of scope**.

---

## A1 — AES-GCM nonce collision from random nonces: CVE-2026-26014 (Pion DTLS)

- **Date:** 2026-02-11.
- **Identifier:** `CVE-2026-26014`.
- **Source:** <https://cvereports.com/reports/CVE-2026-26014>.
- **What broke:** Pion DTLS drew AES-GCM nonces from a random number generator instead of from a
  packet counter. Over a long session the birthday paradox makes a repeated nonce reachable, and a
  single AES-GCM nonce collision is a complete break of the AEAD: the keystream repeats, the GHASH
  authentication key becomes recoverable, and the attacker can both read and forge (the "Forbidden
  Attack").
- **Why it broke:** a 96-bit random nonce is safe only up to roughly `2^32` values under one key
  before collision probability stops being negligible. A counter never collides; a random draw
  can, and the failure is silent.
- **What it cost:** full confidentiality and integrity loss for the affected session, not a
  degraded margin.
- **Fixed by:** Pion DTLS v3.1.0, which derives the nonce from the record sequence number.
- **Mapping:** `ReplayWindowChannel` draws a random 96-bit nonce per packet and keeps a **static**
  per-direction key (`src/modes/replay.rs:169-171`). The same birthday bound would therefore apply
  at roughly `2^32` packets per key — which is why the mode enforces a hard, per-direction cap of
  `MAX_MESSAGES_PER_KEY = 1 << 30` messages, four times below that bound and with margin for the
  union bound of the two directions (`src/modes/replay.rs:40-46`). Reaching the cap is a definitive
  stop, not a warning: `seal` refuses before touching the AEAD and without advancing the counter
  (`src/modes/replay.rs:156-160`), `open` refuses before decrypting and after the replay-window
  check so error precedence is unchanged (`src/modes/replay.rs:204-210`), and both return
  `Error::LimiteMensajesPorClave` (`src/error.rs:45`, mapped to the C ABI code `-32` at
  `src/error.rs:75`). The only way out is a new channel from a new seed; there is no silent rekey,
  because changing the key without agreement with the peer desynchronizes the channel instead of
  protecting it. The budget is counted per message, so a repeated packet or one that fails
  authentication consumes nothing and an attacker cannot exhaust the channel by injecting garbage.
  The residual limit is documented rather than hidden: `SECURITY.md:50` states the birthday bound
  and the NIST SP 800-38D assumption it rests on, and `CHANGELOG.md:139` records it as the residual
  limit of the 0.3.0 nonce fix.
- **Status: implemented** (task T6). The bound is applied, not merely documented. What remains is
  that a channel at the cap is dead until it is replaced by a fresh seed: there is no rekey
  protocol, and that is deliberate.

## A2 — AEAD nonce reuse from a race in a public API: GHSA-73g8-5h73-26h4 (`@hpke/core`)

- **Date:** 2025-11-19.
- **Identifier:** `GHSA-73g8-5h73-26h4`, npm package `@hpke/core` `<= 1.7.4`, patched in `^1.7.5`.
- **What broke:** a race condition in the public `SenderContext.Seach()` API allowed the same AEAD
  nonce to be used across more than one `Seal()` call. The advisory describes the consequence as
  complete loss of confidentiality and integrity.
- **Why it broke:** the nonce state was mutable and reachable from a public entry point that had no
  exclusion rule. Two concurrent callers could observe the same "next nonce" value. The bug is not
  in the AEAD; it is in who may advance the counter and when.
- **What it cost:** every message sealed under a repeated nonce is exposed, and forgery follows from
  key recovery — the same failure shape as A1, reached by a different route.
- **Mapping:** this crate advances per-direction secrets through an `AtomicU64` sequence
  (`src/modes/chrono.rs:148`, advanced at `src/modes/chrono.rs:223`) and protects mutable receive
  state with a `Mutex` (`src/modes/chrono.rs:151-154`). The Rust API is therefore memory-safe
  against this race. The FFI
  layer is where the obligation becomes prose instead of a type: `src/ffi.rs:247-249` states that
  "no other call on this handle may be in flight, on any thread", and the same sentence appears in
  the `# Safety` section of other entry points (`src/ffi.rs:1114`, `src/ffi.rs:1524`). Nothing in
  the compiler enforces it: a C caller that calls two functions on one handle concurrently gets
  undefined behaviour, not an error code, and a nonce counter advanced by two racing callers is
  exactly the `@hpke/core` defect.
- **Status: open** (task T9). The prose contract is honest but unenforced. No runtime exclusion
  (mutex, lock guard, atomic claim on the handle) and no test raises the failure from the C side.

## A3 — Frozen and truncated counters producing nonce reuse: `fbeta ePA3-Service` and `golioth/pouch` #315

Two independent cases with the same root cause: a counter that was supposed to guarantee nonce
uniqueness did not.

### A3a — A counter that was initialised and never advanced

- **Date:** 2026-05-28.
- **Identifier:** `fbeta ePA3-Service`, advisory at
  <https://machinespirits.com/advisory/df27cd/>, CVSS 7.4.
- **What broke:** `request_counter` was initialised but never incremented, so every outgoing
  inner-VAU header carried `request_counter=0`. IV uniqueness collapsed to 32 random bits.
- **Why it broke:** the construction mixed a constant with too little randomness. With only 32
  random bits varying, the attacker reaches a Joux "forbidden attack" collision at roughly 77,000
  responses rather than at any impractical number.
- **What it cost:** recovery of the GHASH authentication key over the observed set, which allows
  packet forgery on the channel.
- **Mapping:** `ChronoMeshNode` derives its per-packet key and nonce deterministically from
  `(node_id, epoch, sequence, timestamp_ms)` (`src/modes/chrono.rs:171`, the `info` layout at
  `src/modes/chrono.rs:178-184`). All four fields enter the HKDF input, so no field is frozen by
  construction: `sequence` advances per seal (`src/modes/chrono.rs:222-223`), `epoch` advances on
  restore, and `timestamp_ms` is caller-supplied. `restore_checkpoint` raises the epoch to
  `max(current, checkpoint + 1)` precisely so a restore does not re-emit a tuple
  (`src/modes/chrono.rs:476`), and the doc paragraph immediately above it states the residual limit
  honestly — an old checkpoint or a restart that restores nothing re-emits `(node_id, epoch,
  sequence)` tuples already used (`src/modes/chrono.rs:471-475`).
- **Status: implemented for the live path, with a documented residual.** The tuple includes every
  field, and the epoch rule is enforced in code. The residual is that the crate cannot prove a
  tuple was never used before, because that history is the caller's.

### A3b — A counter truncated inside the nonce

- **Date:** merged 2026-09-15.
- **Identifier:** `golioth/pouch` pull request #315.
- **What broke:** a `uint32_t` block index was truncated to its low 16 bits inside a per-block AEAD
  nonce. Under one session key, block 0 and block 65536 produce the same nonce.
- **Why it broke:** the nonce field was narrower than the counter feeding it. The wrap was silent.
- **What it cost:** nonce reuse under one session key, which is the A1 failure again, reached by a
  width bug rather than by randomness.
- **Mapping:** this crate uses `u64` for every sequence and counter: the packet sequence is a
  `u64` (`src/packet.rs:41`) serialized big-endian into the header (`src/packet.rs:53`), and the
  chrono sequence is an `AtomicU64` (`src/modes/chrono.rs:148`, advanced at
  `src/modes/chrono.rs:223`). The chrono counter **does wrap**: `fetch_add` returns the previous
  value and a `u64::MAX` increment rolls it to `0`. The guard reads that returned value and returns
  `Error::Cifrado` at `seq == u64::MAX` (`src/modes/chrono.rs:223-226`), when the counter is already
  `0`: it stops that packet, it does not stop the counter. A later `seal_realtime` therefore seals
  `sequence == 0` in the same epoch, so the `(node_id, epoch, seq)` tuple *is* re-emitted. What keeps
  that harmless is that the per-message key and nonce both bind `timestamp_ms`
  (`src/modes/chrono.rs:171-196`), so the re-emitted tuple derives a different key and nonce, and the
  receiver's per-`(node_id, epoch)` replay window rejects the old sequence outright. The real defence
  is the 64-bit width, which makes the wrap unreachable in practice at roughly 2^64 sends. The
  ordered channel returns `Error::Cifrado` on sequence overflow instead of wrapping (`README.md`,
  "Reliability properties").
- **Status: accepted with the limit stated above.** The counter is 64-bit end to end and the terminal
  value is a hard error. It does not refuse to wrap; it refuses to seal, which is the property that
  matters.

## A4 — Rust ecosystem supply-chain compromises (four dated waves)

- **Mapping target:** `deny.toml` and the `supply-chain` job in `.github/workflows/ci.yml`
  (`.github/workflows/ci.yml:295-319`). The job installs `cargo-audit@0.22.1` and
  `cargo-deny@0.22.3` at pinned versions — an unpinned `cargo install` would make the gate's own
  toolchain a supply-chain hole — and runs `cargo audit` then `cargo deny check`.

### A4a — `arrayref 0.3.10`, `internment 0.8.7`, `append-only-vec 0.1.9` and the `proc-macro1` typosquat

- **Date:** detected 2026-08-20.
- **Sources:** <https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/>,
  <https://research.jfrog.com/post/arrayref-proc-macro1-crates-io/>.
- **What broke:** widely depended-on crates (`arrayref` alone at roughly 245 million downloads)
  silently gained a dependency on `proc-macro1`, a typosquat of `proc-macro2`. Its build script
  downloaded and ran a malicious payload at build time.
- **Why it broke:** a new transitive dependency was added to a trusted crate, arrived from the
  registry rather than from a fork, and a build script turned compilation into code execution. No
  advisory existed when it shipped, so an advisory-only check would not have caught the first
  hours.

### A4b — `faster_log` and `async_println` exfiltrated private keys

- **Date:** published to crates.io 2025-09-24.
- **Source:** <https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln/>.
- **What broke:** both crates searched file contents for Ethereum and Solana private keys and sent
  what they found to the attacker.
- **Why it broke:** the package was the attack. There was no vulnerability to patch; the source of a
  dependency ran with the application's file access.

### A4c — `evm-units` and `uniswap-utils` downloaded a theft payload

- **Date:** reported 2025-12-02.
- **Source:** <https://blog.rust-lang.org/2025/12/03/crates.io-malicious-crates-evm-units-and-uniswap-utils/>.
- **What broke:** both packages downloaded and executed a payload that attempted to steal
  cryptocurrency from the host.

### A4d — Five crates posing as time utilities

- **Date:** published late February to early March 2026.
- **Source:** <https://socket.dev/blog/5-malicious-rust-crates-posed-as-time-utilities-to-exfiltrate-env-files>.
- **What broke:** `chrono_anchor`, `dnp3times`, `time_calibrator`, `time_calibrators` and
  `time-sync` impersonated time-handling utilities and POSTed `.env` file contents to a lookalike
  domain. The names imitate a well-known crate (`chrono`), which is what a search-and-add workflow
  does not check.

**The lesson for this crate:** a crate whose product *is* key material is a prime target, because
compromising one dependency yields the seed or the session keys directly, and the A4b/A4c cases
show the payload does not need a vulnerability. The minimum response is:

- `--locked` on every cargo command in CI, so the lockfile cannot silently resolve something newer
  than what was reviewed (`.github/workflows/ci.yml`, header note).
- `cargo deny check` with all four sections configured: `[advisories]`, `[licenses]`, `[bans]` and
  `[sources]` (`deny.toml`).
- `[sources] unknown-git = "deny"` and `unknown-registry = "deny"` (`deny.toml`). This is what
  blocks the typosquat-and-fork route directly: a dependency from anywhere other than the crates.io
  index fails the check, so a package that arrives from a personal remote or a lookalike cannot
  reach a build.

**Status: implemented.** The policy lives in `deny.toml` and the CI job enforces it on every push
and pull request, so a dependency that arrives from anywhere other than the crates.io index, or one
with an open advisory, fails the run instead of reaching a build. What it still does not catch is
the A4a window: a freshly published typosquat has no advisory yet, so the check that actually stops
it is `[sources]` and the `--locked` lockfile review, not the advisory database.

## A5 — Secrets leaked through URLs and query strings (what T1 fixed)

Three cases, one mechanism: a secret in a URL is a secret handed to every layer that records URLs.

### A5a — `salt-api` accepted the eauth token in the query string

- **Date:** reported as <https://github.com/saltstack/salt/issues/69071>.
- **What broke:** the `/events` endpoint accepted the authentication token as a query parameter.
- **Why it broke:** the token then appears in the server's access log, in any proxy in the path, and
  in the `Referer` header of any page the URL is embedded in. None of those copies is under the
  application's control.
- **What it cost:** the token is a credential; once logged it is usable until rotated.

### A5b — A live password-reset token reached Datadog RUM

- **Date:** 2026-09-30.
- **Identifier:** HackerOne report #4071670, on `app.pullrequest.com`.
- **What broke:** a 64-character password-reset token was present in the page URL but unused, and
  the Datadog RUM SDK recorded `view.url` verbatim. No `beforeSend` redaction was configured, so the
  token was shipped to a third-party analytics service.
- **Why it broke:** the leak was in the observability SDK, not in the application: a URL was treated
  as data worth recording, and a credential was inside it.
- **What it cost:** a live reset token was exposed to a third party, where "unused" only means the
  token had not yet been spent at the moment it leaked.

### A5c — The OpenClaw gateway passed auth tokens as `?token=`

- **Date:** reported as <https://github.com/openclaw/openclaw/issues/9435>.
- **What broke:** dashboard, onboarding and hook endpoints carried the authentication token in a
  `token=` query parameter, exposed through access logs, the browser console and `Referer`.
- **Why it broke:** the token was in the URL, so every layer that records a URL recorded the
  credential: the same mechanism as A5a and A5b, in a different codebase.
- **What it cost:** the token is an authentication credential, and it was reachable from every place
  a URL is logged or echoed.

**Mapping:** `MasterSeed::export_for_transfer` returned a plain `String` that cannot be zeroized
(`src/seed.rs:143`), and `generar_enlace_invitacion` embedded that root in a `nugget://` URL's query
string (`src/modes/ordered.rs:388-393`). Both were changed by commit `c8eec2b`:

- The export path is now `MasterSeed::export_transfer_token`, returning a `TransferToken` that wipes
  on drop, redacts in `Debug`, refuses `Clone` and compares in constant time (`src/seed.rs:34`,
  `src/seed.rs:126`). `export_for_transfer` is **not** a plain deprecated alias: it sits behind the
  opt-in `insecure-string-export` feature (`src/seed.rs:139`), so a default build has no API that
  hands the root out in a type nobody can wipe, and the old call fails to compile rather than
  warning.
- The URL helpers are now behind the opt-in `insecure-invite-url` feature
  (`src/modes/ordered.rs:383`, `src/modes/ordered.rs:397`), and are deprecated on top of the gate
  (`src/modes/ordered.rs:384-387`). With default features neither function exists, which is what
  makes the fix structural rather than a warning.

**Status: implemented.** The residual is stated in the type's own doc: a token protects its own
memory and nothing about where the caller sends it — writing it to a log, a URL, an analytics event
or a clipboard defeats it (`src/seed.rs:21-23`).

---

## Standards backdrop

Not incidents. These are the published positions the design is measured against, recorded here
because every entry above is a failure of a mechanism that one of them describes.

### NIST IR 8547 (October 2026)

NIST IR 8547 (October 2026) deprecates quantum-vulnerable digital signatures and key
establishment after 2030 and **disallows** them after 2035, and it permits hybrid key establishment
expressed as the concatenation `Z || T` of the components of SP 800-56C.

Mapping: the `pq` module is a hybrid key establishment whose root key concatenates the X25519 DH
outputs and the ML-KEM-768 shared secret, per `docs/PROTOCOL.md` §5 — the composite form 8547
permits, not an either/or substitution. The legacy `Mode` channels perform no key establishment at
all and are therefore outside 8547's scope rather than compliant with it; they inherit the secrecy
of a pre-shared `MasterSeed` (`SECURITY.md`, "Security boundary"). **Status: implemented for `pq`,
out of scope for the legacy modes.**

### Signal PQXDH specification

- **§4.1** states that authentication is **not** quantum-secure. The X25519 and ML-KEM operations
  protect the session key, not the identity binding, so a quantum adversary can in principle
  impersonate a party to an unauthenticated handshake.
- **§4.2** states that without a one-time prekey the initial message may be replayed.

Mapping: this crate implements the no-OPK handshake shape and says so
(`MIGRATION-0.3.md:306-308`). Parsing a `PreKeyBundle` verifies the signature over `spk_id ‖ spk_dh` and
does **not** authenticate the identity; only an out-of-band fingerprint comparison does
(`examples/pq_quickstart.rs:44-48`; `README.md`, "Limitations & non-goals"). The §4.2 replay
exposure is therefore present in this crate for the same reason it is present in the specification:
the one-time prekey is the defence, and it is optional here. **Status: out of scope with the
limitation disclosed**; the missing attempt budget on `accept_initial` is tracked separately as task
T8 in `odd/tasks/security-hardening-0.4.md`.

---

## Cross-reference: open exposures named in this register

| Entry | Exposure | Tracked as |
| --- | --- | --- |
| A1 | None remaining: the per-key message cap is enforced | — (closed by T6) |
| A2 | FFI thread contract is prose, not enforced | T9 |
| A4 | `deny.toml` is enforced by the `supply-chain` CI job | — (closed by T3) |
| Standards | No attempt budget / OPK rate limit on `accept_initial` | T8 |

Every other exposure in this register is either implemented in the current tree with a citation
above, or out of scope and stated as such in `SECURITY.md` and `README.md`.
