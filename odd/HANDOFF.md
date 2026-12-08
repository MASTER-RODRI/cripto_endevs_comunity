# Handoff — PQ Double Ratchet

Branch: `feat/pq-double-ratchet` (nothing pushed). Base: `cb7a361` on `main`.
State at handoff: **165 tests pass** with the `pq` feature, **65** with `--no-default-features`.
Working tree clean.

Authoritative task record: `odd/tasks/pq-double-ratchet.md`. Read that file up to and
including `## Log` before doing anything; it holds the specs, the decisions (`D#`), the
evidence (`E#`) and every rule that was withdrawn and why.

Normative protocol document: `docs/PROTOCOL.md`.

---

## What is done

| Area | Where |
|---|---|
| Three encryption-breaking bugs in the existing modes fixed | `6041b82`, corrected in `2ee119a` |
| Test suite that had never run (was in `test/`, Cargo reads `tests/`) | `6041b82` |
| Normative protocol spec, wire v4 | `docs/PROTOCOL.md` |
| PQ hybrid identity, prekeys, fingerprint | `src/pq/identity.rs`, `src/pq/prekey.rs` |
| PQXDH handshake (X25519 × 4 + ML-KEM-768) | `src/pq/handshake.rs` |
| Double Ratchet core, 42-byte header | `src/pq/ratchet.rs` |
| Wire v4 packet codec, two-phase open | `src/pq/packet.rs` |
| Ratchet session persistence with rollback floor | `src/pq/state.rs` |
| Verdicts from independent verification | `E11`, `E19`, `E28` in the feature log |

Two units were verified by an independent subagent and remediated after it found real
defects. `T1`, `T4`, `T6` and `T7` are not self-certified.

---

## What is NOT done

Task IDs below are the ones in `odd/tasks/pq-double-ratchet.md` (§ E30 there records the
reconciliation: an earlier draft of this handoff numbered these T14-T17, which collided with
the table and is superseded).

1. **T8 — interop test vectors.** A worker was cancelled mid-flight; `examples/vectors.rs`
   was removed unverified. `tests/vectors/ratchet_v4.json` does not exist and
   `docs/PROTOCOL.md` §10 says so explicitly. This is the single most important remaining
   item for the "usable by a second implementation" goal.
2. **T9 — fuzzing.** No `cargo-fuzz` targets. The v4 packet parser is the primary untrusted
   surface and has had mutation sweeps but no coverage-guided run.
3. **T10 — FFI and bindings.** The new `pq` API has no FFI surface. `src/ffi.rs` still holds
   the **31 pre-existing `not_unsafe_ptr_arg_deref` clippy errors** (`cargo clippy` fails on
   that file only).
4. **T14 — migration guide.** Done: `MIGRATION-0.3.md` was rewritten from a packet-format note
   into a real 0.2.x -> 0.3.0 guide (the three security fixes that need action, the snapshot
   v3 rule, the deadlocks that are *not* fixed, and what `pq` does not give you). README's
   install note and CHANGELOG's `pq` entries were corrected with it.
5. **T12 — final verification** of the whole feature as one review unit.
6. **External audit.** Out of reach here. Until it happens the honest description is
   "reference implementation pending audit", not "production ready".

---

## Known limitations that must not be quietly dropped

- The ratchet is **X25519 only**; ML-KEM protects session establishment, not ratchet steps.
  §9 states this. A post-quantum ratchet is future work.
- Post-compromise security **heals directionally over one full round trip**, not in one step.
  §8 states the measured behaviour.
- `ml-kem` (RustCrypto) has **never been independently audited**. Stated in README and §9.
- A parsed `PreKeyBundle` is **not an authenticated bundle**; only the out-of-band fingerprint
  counters identity substitution. §3.4.
- The legacy ordered mode still deadlocks after restore → re-export → restore. Not a
  regression; the v4 ratchet replaces that mode.
- ChronoMesh can still re-derive a used `(node_id, epoch, sequence)` from an old checkpoint or
  a caller-chosen `boot_epoch`. Documented, not fixed.

---

## How to resume

```bash
cd C:/Users/enrod/cripto_endevs_community
git log --oneline main..feat/pq-double-ratchet   # 11 commits
cargo test                                       # expect 165 passed
cargo test --no-default-features                 # expect 65 passed
cargo run --example demo                         # expect exit 0
```

Then read `odd/tasks/pq-double-ratchet.md` and continue at T8, T9, T10 in that order, then
T12 (whole-feature verification). T14 is done.

**Process rules learned the hard way in this session — keep them:**

- Run **one** cargo-building unit at a time. Three concurrent units sharing one `target/`
  produced a flaky test count and a 30-minute verification timeout.
- Commit by **explicit path**, never `git add -A`, while a worker is running. A sweep once
  committed a worker's test file without its implementation, producing a commit that did not
  compile.
- Verify every unit that touches keys, signatures or the wire format with an **independent**
  subagent before calling it done. Every real defect in this branch except one was found that
  way, not by reading.
- When a worker says a spec rule cannot be implemented, believe it and re-read the rule. Three
  rules in `docs/PROTOCOL.md` were written by the parent, read well, and were impossible.
