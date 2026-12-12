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
| T4 | S5 | delegated (gentle-ai-worker) | in progress | — |
| T5 | S3 (fuzz corpus) | inline | done | `e89c1fe` |
| T6 | replay: hard message cap per key | pending | — | — |
| T7 | envelope: no replay defence at all | pending (blocked on T6 owning `src/error.rs`) | — | — |
| T8 | `accept_initial`: no attempt budget / OPK rate limit | pending | — | — |
| T9 | FFI: panic collapses into `-16`, `cn_mesh_new` returns bare NULL | pending (blocked on T6 owning `src/error.rs`) | — | — |
| T10 | bindings: `Io = -17` drift, Java/TS have no native glue | **partially done**: drift fixed and `.class` artifacts removed | `40dae3b` |

### Slice boundary

Three commits, 555 authored changed lines since `origin/main` (lock files excluded), so the ~400
line slice is exceeded and the delivery shape for publishing must be chosen deliberately. The
natural split is already the commit boundary: `c8eec2b` is the only commit that changes a public
API contract, `d5c2b62` is self-contained crypto, and `e89c1fe` is CI and policy configuration
that touches no Rust. T4 adds documentation only. Publishing is the user's decision and is not
part of this branch.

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
