# Handoff — PQ Double Ratchet

Branch: `feat/pq-double-ratchet` (nothing pushed). Base: `cb7a361` on `main`.

Authoritative task record: `odd/tasks/pq-double-ratchet.md`. Read that file up to and
including `## Log` before doing anything; it holds the specs, the decisions (`D#`), the
evidence (`E#`) and every rule that was withdrawn and why. This file is a snapshot of where
that branch stands; the task table is authoritative for what is done and what is not.

Normative protocol document: `docs/PROTOCOL.md`.

---

## State at this handoff

Measured on this tree, one cargo unit at a time:

```bash
cargo test                                             # 210 passed
cargo test --features test-vectors                     # 211 passed
cargo test --no-default-features                       # 80 passed
cargo clippy --all-targets -- -D warnings              # 0 errors, 0 warnings
cargo fmt --all -- --check                             # exit 0
cargo doc --no-deps                                    # 3 warnings, all pre-existing
cargo run --features test-vectors --example vectors -- --check
                                                       # current, 131,766 bytes
cargo build --release --lib --features test-vectors    # fails on purpose: the D8 compile_error!
```

The three remaining `cargo doc` warnings are two public docs linking private items
(`pq::handshake::HandshakeMaterial`, `ratchet::Transition::ConsumeSkipped`) and one bare URL in
the `src/lib.rs` header. None was introduced by this branch's documentation pass and none is a
broken link into a missing item.

## What is done

Every task row in the feature log is closed. The commit that holds each one is in that table;
this is the map, not a second table.

| Area | Where |
| --- | --- |
| Three encryption-breaking bugs in the existing modes fixed | T1, E2, E8 |
| Test suite that had never run (was in `test/`, Cargo reads `tests/`) | T1, E5 |
| Normative protocol spec, wire v4 | `docs/PROTOCOL.md` (T3) |
| PQ hybrid identity, signed prekeys, fingerprint | `src/pq/identity.rs`, `src/pq/prekey.rs` (T4) |
| PQXDH handshake (X25519 × 4 + ML-KEM-768) | `src/pq/handshake.rs` (T5) |
| Double Ratchet core, fixed 42-byte header | `src/pq/ratchet.rs` (T6) |
| Wire v4 packet codec, two-phase open | `src/pq/packet.rs` (T7) |
| Published conformance vectors, 34 in five groups | `tests/vectors/ratchet_v4.json`, `examples/vectors.rs` (T8) |
| Nine `cargo-fuzz` targets plus a deterministic sweep harness | `fuzz/` (T9) |
| The ten legacy entry points made `unsafe` with `# Safety` docs; no ABI change | `src/ffi.rs` (T10a) |
| The `pq` C ABI: 26 symbols, four handles, 14 error codes | `src/ffi.rs`, `bindings/c/cryptonugget.h` (T10b) |
| Four state-destroying `-16` paths fixed, every `-16` retryable | `src/ffi.rs` (T15) |
| Ratchet session persistence with a rollback floor | `src/pq/state.rs` (T13/T19) |
| 0.2.x → 0.3.0 migration guide | `MIGRATION-0.3.md` (T14) |
| README/SECURITY/CHANGELOG honesty pass, twice | T11 and the final documentation unit (T12) |

`cargo clippy --all-targets` is clean — the 31 `not_unsafe_ptr_arg_deref` errors this branch
started with are gone, fixed by declaring the real contract, not by silencing the lint.

## What is NOT done

1. **External security audit.** Out of reach here, and a precondition for any "production ready"
   claim. Until it happens the honest description is "reference implementation pending audit".
2. **Coverage-guided fuzzing.** The nine targets exist and are ordinary `cargo-fuzz` targets,
   but no sanitizer campaign ran on this host: libFuzzer cannot link on
   `x86_64-pc-windows-msvc` with the MSVC toolset installed. What ran is a deterministic
   mutation sweep — 681,188,603 inputs, zero panics — and `fuzz/README.md` records the six exact
   host failures. A campaign that finds nothing is evidence, not proof.
3. **A post-quantum ratchet.** The ratchet steps are X25519; ML-KEM protects establishment
   only. Signal's SPQR line is the cited future work (`docs/PROTOCOL.md` §9).
4. **C#, Java and TypeScript wrappers for `pq`.** Those bindings still cover `CryptoNugget`
   only; the `pq` surface is reachable from C today.
5. **A reserve/commit split on `OneTimePrekeyStore`.** Forgery can burn one prekey per
   well-framed message. Availability only, never confidentiality, and now pinned as behaviour by
   `the_one_time_prekey_trade_off_costs_availability_never_confidentiality` in `tests/pq_ffi.rs`.
6. **C#, Java and TypeScript wrappers for `pq`.** Those bindings still cover `CryptoNugget`
   only; the `pq` surface is reachable from C today, and the managed wrappers need a marshalling
   shape (`CnPqX**` written only on `0`) that they do not have yet.
7. **Publishing 0.3.0.** `Cargo.toml` says `0.3.0` and the README install blockquote tells a
   visitor plainly that the published `0.2.1` contains no `pq` module at all. There is no git tag
   and no crates.io entry yet, which is why `CHANGELOG` still reads `0.3.0 - unreleased`. Tagging
   and publishing are the owner's decision, not this branch's.

## Known limitations that must not be quietly dropped

- The whole recorded session — establishment **and** ratchet — is protected exactly as well as
  ML-KEM and no better. Every chain key is `HKDF(salt = RK, ikm = DH)` with `RK₀ = SK`, so
  breaking X25519 alone does not open it, breaking ML-KEM alone does not open it, and if ML-KEM
  falls every recorded message falls with it. The classical ratchet adds no post-quantum
  secrecy. §9 states this.
- Post-compromise healing against a **quantum** adversary does not exist: a captured state plus a
  quantum computer follows every later X25519 step indefinitely. Against a **classical** attacker
  §8's healing works, directionally, over one full round trip — not in a single step.
- `ml-kem` (RustCrypto) has **never been independently audited**. Stated in README, SECURITY and
  §9.
- A parsed `PreKeyBundle` is **not an authenticated bundle**; only the out-of-band fingerprint
  counters identity substitution (§3.4).
- A one-time prekey is spent before the handshake verifies (§8 of `MIGRATION-0.3.md`). There is
  no fallback: a responder with no store returns `-25` for a message that names one.
- The legacy ordered mode still deadlocks after restore → re-export → restore, and one lost
  packet still kills it. Not a regression; the v4 ratchet replaces that mode.
- ChronoMesh can still re-derive a used `(node_id, epoch, sequence)` from an old checkpoint or a
  caller-chosen `boot_epoch`. Documented, not fixed.

## How to resume

```bash
cd C:/Users/enrod/cripto_endevs_community
git log --oneline main..feat/pq-double-ratchet
cargo test                                       # expect 210 passed
cargo test --features test-vectors               # expect 211 passed
cargo test --no-default-features                 # expect 80 passed
cargo run --example demo                         # expect exit 0
```

Then read `odd/tasks/pq-double-ratchet.md` and continue from the "What is NOT done" list above.
Nothing in the task table is outstanding.

**Process rules learned the hard way in this session — keep them:**

- Run **one** cargo-building unit at a time. Three concurrent units sharing one `target/`
  produced a flaky test count and a 30-minute verification timeout.
- Commit by **explicit path**, never `git add -A`, while a worker is running. A sweep once
  committed a worker's test file without its implementation, producing a commit that did not
  compile.
- Verify every unit that touches keys, signatures or the wire format with an **independent**
  subagent before calling it done. Every real defect in this branch except one was found that
  way, not by reading — including four in work its own author had reported as finished.
- When a worker says a spec rule cannot be implemented, believe it and re-read the rule. Three
  rules in `docs/PROTOCOL.md` were written by the parent, read well, and were impossible.
- Re-read user-facing documentation after the code lands. Every stale claim in this branch was
  written before the module existed and outlived it by months; each docs pass found more.
