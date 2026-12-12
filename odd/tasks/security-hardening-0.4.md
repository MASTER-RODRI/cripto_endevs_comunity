# Security hardening 0.4

Branch `security/hardening-0.4`. Findings from a read-only value/security assessment of 0.3.1,
prioritized by real, dated attack precedents collected in `docs/ATTACK-CASES.md`.

## Specs

**S1** — No public API may hand the root seed (`MasterSeed`) out as a type that cannot be wiped.
Today `export_for_transfer() -> String` (`src/seed.rs:60`) returns a non-`Zeroize` buffer, and
`generar_enlace_invitacion` (`src/modes/ordered.rs:370`) embeds that root in a `nugget://` URL.
Verbatim user requirement: «lo mas seguro posible». The replacement is a `TransferToken` that
zeroizes on drop and redacts in `Debug`.

**S2** — Every comparison whose result gates acceptance of cryptographic material must be
constant-time. Today these are `!=`/`==`: `chrono.rs:320`, `chrono.rs:383` (derived nonce vs wire
nonce), `handshake.rs:820` and `ratchet.rs:1227` (X25519 low-order check).

**S3** — CI must enforce supply chain: RustSec advisories, licenses, bans and sources, and must run
the committed fuzz corpus deterministically. Today `ci.yml` has seven jobs and none of them is
`cargo-audit`, `cargo-deny`, or a fuzz run, while `fuzz/fuzz_targets/` holds nine targets and
`fuzz/seeds/` a committed corpus.

**S4** — Every behaviour change ships with a test that fails before the change and passes after,
plus one test proving the previously-documented behaviour of the touched surface still holds.

**S5** — Documentation deliverables: a dated, sourced attack-case register mapping each real
incident to the mitigation in this crate; a usage document; and `SECURITY.md` corrected where it
disagrees with the registry.

**S6** — A breaking public-API change is only acceptable when it removes a secret-leak path, is
gated behind an opt-in feature when it must stay reachable, and is recorded in `MIGRATION-0.3.md`
and `CHANGELOG.md`.

**S7** — No wire-format break. `src/pq` wire v4 and the legacy v3 packet layout stay byte-identical;
any format change requires a version bump and a migration entry.

## Tasks

| ID | Specs | Route | State | Commit |
| --- | --- | --- | --- | --- |
| T1 | S1, S4, S6 | inline | done | `c8eec2b` |
| T2 | S2, S4 | inline | done | `d5c2b62` |
| T3 | S3 | inline | done | `e89c1fe` |
| T4 | S5 | delegated (gentle-ai-worker) | done | `01596f0` |
| T5 | S3 (fuzz corpus) | inline | done | `e89c1fe` |
| T6 | replay: hard message cap per key | delegated (gentle-ai-worker) | done | `a62eac9` |
| T7 | envelope: no replay defence at all | done — `SeenPackets` + `open_once` | `2c5f121` |
| T8 | `accept_initial`: no attempt budget / OPK rate limit | done — `one_time_prekey_id()` for Rust, `peek`-then-`take` for the FFI | `2c5f121`, `pending` |
| T9 | FFI: panic collapses into `-16`, `cn_mesh_new` returns bare NULL | done — `Error::Panico` `-33`, `cn_mesh_new_ex` | `389b4d1` |
| T10 | bindings: `Io = -17` drift, Java/TS have no native glue | drift fixed and `.class` removed; `-32` added; native glue still absent | `40dae3b`, `a62eac9` |
| T11 | close the verifier findings on S1, S2/S4, S4 and S6 | inline (the delegated worker failed with no edits) | `4e10d9f` |
| T12 | close verify round 2, including the CI break | inline | `39a8589`, `37cd56a` |
| T13 | close T7, T8 and T9 | inline | `389b4d1`, `2c5f121` |
| T14 | enforce the handle's shared/exclusive contract at runtime | inline | `1ac50f6` |
| T15 | close verify round 3: header declaration, OPK drain, error names, capacity bound | inline | pending |

### Slice boundary

Six commits before T11, plus T11's commit: the ~400 line slice is far exceeded and the delivery
shape for publishing must be chosen deliberately. The commit boundary is already the natural split,
and only some commits change a public API contract in a way that forces a caller edit:

| Commit | Scope | Contract impact |
| --- | --- | --- |
| `c8eec2b` | seed transfer token, gated invite URL | **breaking**: new `TransferToken`, `export_for_transfer` deprecated, URL helpers need a feature |
| `d5c2b62` | constant-time comparisons | none |
| `e89c1fe` | CI supply chain and fuzz job, `deny.toml` | none (CI only) |
| `40dae3b` | binding error-code drift, `.class` removal | **breaking** for a TS/Java caller that hard-coded `-17` as I/O |
| `a62eac9` | replay message ceiling | additive: new error, new C code, channels now fail closed at 2^30 |
| `01596f0` | documentation | none |

Publishing is the user's decision and is not part of this branch. A reviewer-friendly shape would be
one PR for `c8eec2b` + `d5c2b62` (the two security fixes), one for `e89c1fe` (CI), and one for
`a62eac9` + `40dae3b` + `01596f0` (the contract and docs delta).

## Log

**L1** (verbatim user request) — «requiero que analices lo que se tiene el valor que tiene la
aplicacion y en que se puede modificar busca documentacion de ciberseguridad»

**L2** (verbatim user request) — «arranca con todo pero busca documentacion actualizada casos de
ataques lo mas seguro posible no te olvides de los test de todo eso documentacion para su uso etc»

**L3** (evidence, assessment corrections) — The read-only exploration claimed `chrono` derives
message keys from public header fields only. Reading `src/modes/chrono.rs:119-153` disproves it:
`packet_prk` is derived from the seed via HKDF and is secret. The residual `chrono` exposures are
(a) no forward secrecy because `packet_prk` is static, (b) any seed holder can forge any `node_id`
because a symmetric mesh has no per-node authority, and (c) the module doc claims
"Lock-Free Multi-Producer" while the implementation uses `std::sync::Mutex`. (a) and (b) are
design-level and documented in `docs/PROTOCOL.md`; only (c) is a doc defect and is fixed in T4.

**L4** (decision) — `cargo-audit` and `cargo-deny` are not installed in this environment. T3 adds
the CI jobs and a `deny.toml`; local verification of the two binaries is attempted by installing
them. If installation fails, T3 ships unverified and that must be reported as such rather than
claimed as passing.

**L5** (evidence, T1 closed) — `cargo fmt --all` clean, `cargo clippy --all-targets
--all-features --locked -- -D warnings` clean, `cargo test --all-features --locked` 220 passed.
`cargo check --all-targets` passes with default features, `--all-features` and
`--no-default-features`, which is what proves the `nugget://` helpers are absent unless
`insecure-invite-url` is asked for. The pi-lens session cache kept reporting an `E0432 unresolved
import subtle` at `src/seed.rs:50` for the rest of the session; that record is from the intermediate
state before `subtle` was added to `Cargo.toml`, both findings were marked false-positive, and the
three `cargo check` runs above are the authoritative evidence.

**L6** (integrity correction) — the first version of the Tasks table in this document carried
invented commit hashes. They were removed; the `Commit` column is filled from `git log` only.

**L7** (evidence, branch verification) — final state on `security/hardening-0.4`:
`cargo fmt --all -- --check` clean; `cargo clippy --all-targets --all-features --locked -- -D
warnings` and `--no-default-features` both clean; `cargo doc --no-deps --locked` clean under the
same `RUSTDOCFLAGS` CI uses; `cargo test --all-features --locked` **227 passed, 0 failed**;
`cargo audit` 68 dependencies, no vulnerability; `cargo deny check` -> "advisories ok, bans ok,
licenses ok, sources ok". Plus `cargo check --all-targets` in all three feature configurations,
which is what proves the `nugget://` helpers do not compile unless `insecure-invite-url` is asked
for.

**L8** (independent verification of delegated work) — T6's claim that the receive counter advances
only on an authenticated accept was checked at `src/modes/replay.rs:231-232`: the increment sits
after the `?` on `cipher.decrypt`, so it is accurate, and a forged packet consumes no budget. T4's
claim of 0 bad `path:line` citations was spot-checked against the README quickstart, `SECURITY.md`
and the `MIGRATION` §9 headings. Neither worker claimed an observed RED: T6's tests cannot compile
against the base commit (new error variant, new seam) so its RED is a compile failure rather than
a failing run, and T4 is documentation with no executable behaviour. Both are recorded as such
instead of being dressed up as test-first.

**L9** (tool noise, persistent) — pi-lens kept re-reporting three `E0432`/`E0599` blockers
(`src/seed.rs:50,51` for `use subtle`, `src/pq/handshake.rs:823` for `ct_eq` on an array). All three
are from intermediate states captured before the import landed; all three were marked
false-positive with the reason recorded, and `CARGO_INCREMENTAL=0 cargo check --all-targets
--all-features --locked` exits 0. The Rust language server never answered in this workspace, so the
session-cache record cannot be retired by re-analysis. The cache is not evidence; the cargo runs are.

**L10** (scope, corrected by the verifier) — `ChronoMeshNode` has its own packet path and no
per-key message counter, but the reason recorded here first was wrong: `chrono` derives its nonce
deterministically from `(node_id, epoch, sequence, timestamp_ms)` under a static `packet_prk` and
requires the wire nonce to equal the derived one (`src/modes/chrono.rs:171-200`, `:325`), so it
never draws a random nonce and the 96-bit birthday bound does **not** apply to it. The real
residual is `(node_id, epoch, sequence)` tuple reuse after a restore: `restore_checkpoint` raises
the epoch, but an old checkpoint or a restart that restores nothing re-emits a tuple already used,
which the code discloses honestly at `src/modes/chrono.rs:471-475`. That stays open under T7/T8.

**L11** (independent verification round, T11) — `gentle-ai-verify` rejected four specs and found one
high-severity defect in work this branch had already self-verified:

- **S4 fail, and the important one:** `tests/pr14_constant_time_acceptance.rs` was a tautology. The
  verifier ran it against `origin/main` where the code still used `!=`/`==` and it passed 4/4, then
  reverted the sites by hand and it passed again. Outcome assertions cannot distinguish a
  short-circuit from a constant-time compare, so the file pinned nothing. Closed by
  `tests/pr15_source_invariants.rs`, which pins the invariant in the source text, plus a rewritten
  `pr14` header that no longer claims more than behaviour pinning.
- **S1 fail:** `export_for_transfer` was still reachable in the default build; `#[deprecated]` is a
  lint. Closed by the opt-in `insecure-string-export` feature, so a default build exposes no API
  that hands the root out as a non-wipeable type.
- **S6 fail:** `CN_ERR_IO` (-17 -> -31) and `-32` were in neither `CHANGELOG.md` nor
  `MIGRATION-0.3.md`. Closed by §9.4 in the migration guide, two CHANGELOG entries, and
  `tests/pr15_breaking_changes_are_documented.rs`.
- **High:** `new_with_message_limit` accepted `u64::MAX`, silently disabling the ceiling the same
  commit added. Closed by clamping to `MAX_MESSAGES_PER_KEY`; `tests/pr15_message_limit_is_clamped.rs`
  is a genuine RED against the previous commit.
- Also closed from the same round: `TransferToken`'s missing `compile_fail` pin, the false
  "refuses to wrap" sentence in `docs/ATTACK-CASES.md`, the variable-time seed check in
  `src/seed.rs`, the over-tight licence allowlist, the stale test counts in `ci.yml`, and the
  unreachable `MAX_MESSAGES_PER_KEY` (now re-exported).

The verifier also confirmed what was right: `tests/vectors/` byte-identical to `origin/main` (no
wire break), every `path:line` citation it sampled resolves, `cargo deny` really runs all four
sections, the fuzz job really fails on an injected panic (exit 1, 16602 findings), and the receive
counter advances only after authentication.

**L12** (supply chain, follow-up) — the workflow pinned every action to a mutable tag
(`actions/checkout@v4`, `dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2`,
`taiki-e/install-action@v2`). A tag is a pointer its owner can repoint at any commit, which is the
mechanism behind the August 2026 `arrayref` compromise and the `proc-macro1` typosquat recorded in
`docs/ATTACK-CASES.md` A4 — the very class this branch added a job to detect. All 28 `uses:` lines now
name a full commit SHA with the tag in a trailing comment, so an action upgrade is a reviewable diff
instead of an invisible one. Every checkout also sets `persist-credentials: false`: by default
`actions/checkout` writes the job's `GITHUB_TOKEN` into `.git/config` for the rest of the job, where
any build script, proc macro or test can read it. No job here pushes, so none needs it on disk.

**L13** (independent verification round 2, T12) — a second verify round, scoped to the delta
`57aae02..52cea38`, found one defect this branch introduced and several claims that were still false.

- **The workflow break was mine.** `dtolnay/rust-toolchain` selects the toolchain from the `@rev` it
  is invoked through, so pinning all nine steps to a SHA in `52cea38` removed the only thing it read.
  All nine now pass `with: toolchain: <tag>`, merged into the existing `with:` block where one
  existed. Confirmed against the action's own README, which states the default is to match `@rev` and
  that the `toolchain` input is the override — and which also warns that a pinned SHA must live in
  `master`'s history or it is eventually garbage-collected.
- **`export_for_transfer` was still documented as "deprecated, a warning not a hard error".** False
  since `4e10d9f`; a default build fails `E0599`. Fixed in `MIGRATION` §9.1, `docs/USAGE.md` and
  `docs/ATTACK-CASES.md`.
- **The counter sentence was wrong a second time, differently.** Round 1 fixed "refuses to wrap" but
  then claimed no tuple is re-emitted. Also false: after the guard returns at `seq == u64::MAX` the
  counter is already `0`, so the next seal emits `sequence == 0` in the same epoch. What keeps it
  harmless is that key and nonce bind `timestamp_ms` and the receiver's per-`(node_id, epoch)` window
  rejects the old sequence. The entry now states that instead of a guarantee the code does not give.
- **`pr14`'s header had never been rewritten** despite the T11 note claiming it; `git diff` showed
  the file unchanged. Rewritten now, and it says its assertions pass identically with `!=`.
- **`pr15`'s "genuine RED" was overstated**: the observed RED is a compile failure (`E0432`), because
  `MAX_MESSAGES_PER_KEY` was not exported at that commit. The header now says that.
- **The C# binding was a fifth surface still carrying `Io = -17`**, the same collision with
  `CN_ERR_PQ_NO_SENDING_CHAIN` already fixed in TypeScript and Java, and it lacked `-32`. Both
  corrected; all five surfaces now agree.
- Broken `path:line` citations shifted by T11's insertions were recomputed.

What round 2 verified as sound: the `pr15` mutation probes (reverting a site to `!=`, respelling the
seed check, and factoring the comparison into a helper all turn the tests red; `pr14` passes on the
same mutants, so the new pin is load-bearing and the old one never was); the S1 gate from outside the
crate (`E0599` by default, compiles with the feature, implication works); the ceiling clamp at
`u64::MAX`, `2^30+1`, `2^30+2`, `2^30`, `1` and `0`; and the rewritten `from_bytes` predicate against
the old one over **20,165 differential inputs with 0 mismatches**.

**L14** (T13, the last three findings) — T7, T8 and T9 closed additively, without changing either
mode's contract.

- **T7** was closed with `SeenPackets` rather than by adding state to `StatelessEnvelope`. The mode
  cannot refuse a replay *by design* — that is the property that makes it survive crashes and
  session-less microservices — so the honest fix is to ship the piece the docs kept telling callers
  to write themselves, bounded and opt-in. The guard records a nonce only after authentication, so a
  forgery cannot occupy the real packet's slot.
- **T8's real gap was narrower than the finding claimed.** `accept_initial` takes the one-time
  prekey by reference, so it *cannot* burn one: consumption is the caller's job. What was missing is
  the affordance to know *which* id to delete, without re-parsing the initial message — and that is
  precisely what pushed integrators into deleting before verification. `one_time_prekey_id()` closes
  it; no rate limiter was added, because a stateless function cannot hold a budget and inventing one
  would have been ceremony.
- **T9** separated a caught panic (`-33`, `Error::Panico`) from a caller error (`-16`), present on
  all five binding surfaces, and added `cn_mesh_new_ex` because `cn_mesh_new`'s lone `NULL` was the
  last place a caller could not tell its own mistake from a crate bug.
- Deliberately **not** done: making `CnMeshHandle` `!Sync` with `PhantomData<Cell<()>>`. The real
  consumers are C, C#, Java and TypeScript, none of which see a Rust type, so the bound would
  protect only this crate's own callers while breaking `UnwindSafe` in all nine `catch_unwind` sites
  and forcing `AssertUnwindSafe` everywhere. Considered, attempted, reverted, reasoning recorded on
  the struct.

**L15** (T14, correcting my own reasoning) — after closing T9 I recorded that making `CnMeshHandle`
`!Sync` had been correctly rejected. That justification was incomplete, and the better fix I then
proposed in its place — a plain "in use" flag — was **wrong**, which reading the contract showed:

- `src/ffi.rs:360-367` states explicitly that the four shared entry points **may run concurrently**
  on one handle. So `!Sync` was not merely invisible to C callers; it would have contradicted the
  documented design, and `Sync` is the accurate model. The rejection was right for a better reason
  than the one recorded.
- A single binary "busy" flag would have serialised those four functions and broken a documented
  feature. The correct shape is reader-writer, which is what `CnMeshHandle::enter` implements: `0`
  free, `1..=N` readers, `usize::MAX` writer. It is acquired **before** the caller forms the
  reference, which is what turns detection into prevention.
- `cn_mesh_free` refuses to free under contention and leaks on purpose. A leak is bounded and
  visible; a use-after-free in a library holding key material is neither.

`tests/pr18` pins both directions: 4 threads × 25 shared seals all succeed (the property that must
not regress, and the one a naive mutex would have broken), overlapping exclusive calls yield only
success or `-34` and leave the handle usable afterwards (proving the writer flag is released on every
path, including refusals), and all five surfaces know `-34`.

**L16** (T15, third verify round) — the third round found a blocker and a real vulnerability that this
document had already declared closed. Both are corrections, not new findings:

- **Blocker: `cn_mesh_new_ex` was exported and declared nowhere.** Present in `src/ffi.rs`, absent
  from `bindings/c/cryptonugget.h` — so T9's second half was reachable from the Rust API and from
  nothing else, while the CHANGELOG advertised it to C callers. Fixed with the prototype plus
  `tests/pr19`'s header-completeness test, which walks every `pub unsafe extern "C" fn cn_*` in the
  source and requires a declaration.
- **The OPK exhaustion was still open on the FFI path, and L14 said it was closed.** L14 claimed
  `one_time_prekey_id()` closed the gap that "pushed integrators into deleting before verification".
  That was true only for Rust callers. `cn_pq_accept_initial` called `store.take(id)` **before**
  running `accept_initial`, so a forged initial message consumed a real prekey (observed: forged →
  `-4`, then `public_key(opk)` → `-25`, then the genuine message → `-26`). Anyone who could send
  bytes could drain another party's one-time prekeys one attempt at a time, degrading forward
  secrecy — precisely the §4.9 warning. Fixed by `OneTimePreKeyStore::peek` (a `pub(crate)` borrow,
  deliberately not an ABI secret getter) with the `take` moved after acceptance.
- **`cn_pq_error_name` returned `CN_ERR_UNKNOWN` for `-31..-34`** while its own doc claimed every
  returnable code had a name. Table extended to 34 entries.
- **`SeenPackets::new(usize::MAX)` aborted the caller's process** inside `with_capacity` instead of
  returning `Err`. Now bounded by `MAX_SEEN_CAPACITY` (2^24).
- **The `CnMeshHandle` doc still said the contract was unenforced prose** and pointed at the internal
  `Mutex` as the protection. That sentence was written in `389b4d1` and was false then; `1ac50f6`
  made the contract enforced, and the doc now says so.
- Corrected the `docs/USAGE.md` envelope citation, which this branch had shifted itself.

Lesson recorded because it repeated: a fix that closes a finding at one layer (the Rust API) says
nothing about the layers that actually ship (the C ABI), and a document that declares a gap closed
must name the layer it closes it at.
