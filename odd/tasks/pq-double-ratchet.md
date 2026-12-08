# Feature: PQ Double Ratchet (`feat/pq-double-ratchet`)

Convert `cripto_endevs_comunity` from a symmetric-only lockstep channel into a
two-party, post-quantum hybrid **Double Ratchet** (X25519 + ML-KEM-768) with real
forward secrecy, post-compromise security, and a published spec + test vectors.
Target: `0.3.0`. Wire format: **`v4`** (`CN4:` labels; `v2`/`v3` are already taken by `Packet`
and ChronoMesh, see E7, and remain readable inbound).

---

## Specs

**S1** — end-to-end, ratcheting, fast to integrate
> "sea un cifrado extremo a extremo de rapida integracion que funcione como trinquete"

**S2** — correct, and actually delivering what it claims
> "que funcione correctamente y cumpla con lo que debe de cumplir"

**S3** — post-quantum, efficient and agile
> "podemos usar la preparacion post cuantica?? pero que sea eficiente y agil??"

**S4** — tests and verification are authorized and expected
> "puedes realziar pruebas y todo lo que necesites"

**S5** — community-oriented, improves the security of real communications
> "quiero que el proyecto sea para la comunidad pero que ayude a la seguridad de comunicaciones"

**S6** — path toward becoming a standard
> "seria genialq eu pudiera os llegar a ser un estandar para cifrado, habria forma??"

**S7** — chosen scope: full redesign
> "C — Rediseño completo: Double Ratchet híbrido X25519+ML-KEM-768"

**S8** — full redesign description adopted verbatim
> "Todo lo anterior, más ratchet DH con PQXDH, forward secrecy real ante compromiso del seed y post-compromise security. Nueva API, wire format nuevo, spec escrita + vectores de prueba. Es trabajo de varias sesiones y una revisión grande."

---

## Tasks

| ID | Task | Spec | Route | Commit |
|----|------|------|-------|--------|
| T1 | Fase 0 correctness fixes on existing modes: random nonce in `ReplayWindowChannel`, epoch advance on import, generations inside AAD, TX/RX direction separation in chrono | S2 | inline | `6041b82`, corrected in `2ee119a` |
| T2 | Add PQ dependency stack (`x25519-dalek`, `ed25519-dalek`, `ml-kem`, `subtle`, `hmac`) behind a `pq` feature that is on by default; keep MSRV and no-`unsafe` | S3, S7 | inline | `9a89cd1` |
| T3 | Write `docs/PROTOCOL.md`: wire format **v4**, Double Ratchet construction, security model, threat model, explicit non-goals and non-guarantees | S6 | inline | `abd52e3` |
| T4 | Identity + prekeys module: X25519 identity key, ML-KEM-768 identity, Ed25519-signed prekeys, one-time prekey store with single-use semantics | S7 | worker | `9a89cd1`, remediated in `e0309fd` |
| T5 | PQXDH initial handshake: concatenate X25519 DHs with ML-KEM-768 shared secret, HKDF into root key; bind transcript hash | S7, S3 | worker | `6df1501`, rebuilt X25519-only in `1355722` |
| T6 | Double Ratchet core: `KDF_RK`, `KDF_CK`, separate TX/RX chains, bounded skipped-message-key cache, header `{dh_pub, pn, n}` | S1, S7 | worker | `8df48f3`, remediated in `f2f76e6` and `3e56cd3` |
| T7 | Wire format **v4** encode/decode with fuzz-safe parsing; every length checked before slicing; no attacker-reachable panic | S1, S7 | worker | `e892e78` |
| T8 | Published test vectors in JSON + conformance tests that a second implementation can run | S4, S6 | worker | `41facdb` (seam), `fab9aea` (vectors + suite) |
| T9 | `cargo-fuzz` targets for every parser entry point (`Packet`, snapshot, v4 header, prekey bundle) | S4 | worker | `71898f4` — nine targets; campaign ran as a deterministic sweep, libFuzzer blocked by host (E34) |
| T10 | FFI + bindings update (C, C#, Java, TypeScript) for the new API, keeping `catch_unwind` discipline; clears the 31 `not_unsafe_ptr_arg_deref` errors in `src/ffi.rs` | S1 | worker | pending |
| T11 | README/SECURITY/CHANGELOG honesty pass: remove claims the code does not meet | S6, S5 | inline | `8172c6d`, `7e674df` |
| T12 | Independent verification of the whole feature; split into reviewable work-unit commits, high-risk units alone | S2, S4 | verifier | pending |
| T13 | Ratchet session persistence: AES-256-GCM sealed state, `state_epoch` in the AAD, rollback floor, approved `pub(crate)` seam (was E20) | S7 | worker | `ab4be32`, floor proven in `e5baf4b` |
| T14 | Migration guide 0.2.x -> 0.3.0: real security fixes, snapshot v3 rule, the ordered-mode deadlock, the v4 replacement; correct README's stale `pq` claim and add the missing CHANGELOG entries | S6, S5 | inline | `abba914` |

**Alias note (E30).** `odd/HANDOFF.md` numbers the remaining work T14-T17. That scheme
collides with the row above: the handoff's **T14** is this file's **T8**, **T15** is **T9**,
**T16** is **T10**, and **T17** is **T14**. This table is authoritative; the handoff is a
snapshot of it. Do not open a third numbering.

---

## Log

**L1** — original request, verbatim:
> "quiero que revises este proyecto, la base de este proyecto y la idea es que sea un cifrado extremo a extremo de rapida integracion que funcione como trinquete, pero con lo ultimoque salio que RSA-2048 fue vulnerado, hay forma de mejorar este proyecto??? o esta bien encaminado?"

**L2** — verbatim:
> "puedes mejroarlo para que funcione correctamente y cumpla con lo que debe de cumplir? podemos usar la preparacion post cuantica?? pero que sea eficiente y agil?? y que mas me recominedas hacer, puedes realziar pruebas y todo lo que necesites. quiero que el proyecto sea para la comunidad pero que ayude a la seguridad de comunicaciones seria genialq eu pudiera os llegar a ser un estandar para cifrado, habria forma??"

**L3** — scope decision, user selected option C: full PQ Double Ratchet redesign.

**E1** — evidence, RSA premise: RSA-2048 is **not** broken. Public record is RSA-896 factored classically (Sept 2026). Gidney (arXiv 2505.15917, May 2025) is a *resource estimate* (<1M noisy qubits, <1 week), not a demonstration. The Nov/Dec 2026 "AI lab" claim published no factors and the associated papers concern lattice/PQC standards, a different problem. This crate performs **zero** public-key operations today, so no RSA claim applies to it. Recorded as a corrected premise, not as a requirement.

**E2** — audit findings (explorer `mxds4mds-1-719q`), confirmed by parent read of `replay.rs:93-100,141-146` and `persistence.rs:51,145-165`:
- C-1 `ReplayWindowChannel` derives the nonce deterministically from a static-keyed mask with `tx_seq` starting at 0 (`replay.rs:93-100`), key never rotates (`:75`) -> guaranteed GCM nonce reuse across instances/restarts. `open` trusts the peer-supplied nonce (`:141-146`).
- C-2 `export_state` bumps `epoch` on export (`persistence.rs:51`) while `decode_state` restores `epoch`/`tx_seq`/`rx_seq` verbatim (`:145-165`) -> snapshot rollback replays traffic.
- C-3 dual-slot generations are outside the AEAD; AAD covers only magic+generation (`persistence.rs:330-333`) -> forced rollback.
- Ordered mode: strict `rx_seq` equality (`ordered.rs:230`) means one lost packet kills the channel permanently.
- Chrono: no TX/RX direction separation (`chrono.rs:234,298,356`) -> self-reflection authenticates; `open_persisted_record` bypasses the replay window (`:337-390`).
- Confirmed good: no `unsafe` (`lib.rs:1`), keys redacted in `Debug`, no attacker-reachable panic, decrypt failure does not advance `rx_seq` (`ordered.rs:294-296`).

**E3** — dependency probe: `x25519-dalek 3.0.0`, `ed25519-dalek 3.0.0`, `ml-kem 0.3.4` (FIPS 203), `subtle 2.6.1` all available and compile together with the existing `aes-gcm 0.10` stack. ML-KEM-768 = NIST security category 3.

**E4** — risk accepted by the human: the `ml-kem` crate states "The implementation contained in this crate has never been independently audited! USE AT YOUR OWN RISK!". Mitigation recorded in T3 (non-guarantees section) and T11 (README disclosure); an external audit remains a precondition before any "production ready" claim.

**D1** — decision: AES-256-GCM stays the per-message AEAD (post-quantum acceptable at 128-bit Grover security; hardware-accelerated). PQ cost is paid only on ratchet steps, never per message, satisfying S3.

**E7** — wire numbering correction: `WIRE_VERSION_V3` is already assigned to ChronoMesh in `src/packet.rs`, so the ratchet wire format is **v4** (`CN4:` label prefix), not v3. `docs/PROTOCOL.md` is normative for the `pq` module and records the v4 layout, the `CN4:` HKDF label table, the PQXDH handshake, the Double Ratchet rules, and an explicit non-guarantees section (including that `ml-kem` is unaudited and that there is no identity verification, group, or multi-device support).

**D2** — design decisions locked in `docs/PROTOCOL.md`: a separate Ed25519 identity signing key instead of XEdDSA (smaller and auditable); `u32` for `n`/`pn`; per-message key derived from the chain key so a deterministic nonce is safe (the inverse of the rule for static-key channels); post-quantum cost paid only on ratchet steps; rollback defence expressed as a protocol rule on `state_epoch` rather than caller discipline.

**E5** — the crate's test suite lived in `test/` (singular); Cargo auto-discovers `tests/`, so `cargo test` had been reporting **0 tests**. Moved with `git mv` to `tests/`. On first real run the suite did not compile (`Packet` had gained `node_id`/`epoch`/`timestamp_ms`) and two tests asserted superseded formats (`VersionNoSoportada(3)` when v3 now exists; snapshot version byte 1 when v2 is emitted). Both corrected to the real invariant. 59 tests pass.

**E6** — `cargo clippy --all-targets` fails with 31 `not_unsafe_ptr_arg_deref` errors, all in `src/ffi.rs` (untouched by T1). Pre-existing; routed to T10, where 30 public FFI entry points dereference raw pointers from safe `pub fn` signatures.

**T1 evidence** — `tests/pr6_security_fixes.rs`. Against the previous commit, `replay_window_nonce_differs_across_instances_with_same_seed`, `snapshot_export_does_not_desynchronize_the_peer`, `dual_slot_ignores_tampered_header_generation` and `chrono_rejects_a_packet_reflected_to_its_own_sender` all FAIL; `snapshot_import_monotonic_blocks_replay_of_an_old_snapshot` does not compile because the API did not exist. All pass now; three guard tests confirm normal delivery still works.

**E8** — independent verification of `6041b82` (task `mxdst1ax-2-b3sn`) returned: nonce fix PASS, dual-slot selection PASS for its claim, snapshot epoch PARTIAL, chrono self-origin PARTIAL. It found three real problems, one of them a regression introduced by T1:

1. **Regression (fixed in this commit).** Rejecting `packet.node_id == self.node_id` inside `open_persisted_record` broke a node's ability to re-read its own persisted records and its own WAL after a restart, because a restarted node keeps its `node_id`. `examples/demo.rs:92` exercises that path and hides the failure behind `.flatten()`. The rejection now applies only to `open_realtime`, the path fed by the network. `tests/pr7_recovery_regressions.rs` pins it: the two recovery tests FAIL against `6041b82` and pass now, and the live-path guard passes in both trees.
2. **Snapshot compatibility deadlock (fixed in this commit).** Because 0.2.x bumped the epoch on export, a v2 snapshot already carries a post-export epoch. Restoring it with an extra `+1` put the node an epoch ahead of a 0.2.x peer, which accepts only `{E, E+1}`, deadlocking both directions. The epoch rule is now bound to the snapshot version: v1/v2 restore verbatim as 0.2.x did, and `export_state` writes a new **v3** that documents the resume-advances rule.
3. **Overclaim in `6041b82`'s message (corrected here).** "Eight regression tests fail against the previous commit" was imprecise: `pr6` does not compile at that commit (`E0599 import_state_monotonic`); four tests genuinely fail and one cannot build. Separately, the dual-slot message implied the rollback attack was closed. It is not: full-file replacement with an older container, a 1-bit corruption of the newest slot's own generation prefix, and deletion of the newest slot all still force an older state. That is inherent to crash-fallback and now documented on `recover_latest_valid`, with a monotonic anchor outside the file left as the caller's responsibility.

**E9** — known limitation, pre-existing and NOT fixed here: restoring a snapshot, re-exporting it, and restoring again leaves the node at `epoch=2` while a fresh peer accepts `{0, 1}`, deadlocking both directions. The verifier reproduced this in the baseline tree too, so T1 did not introduce it. The legacy ordered mode is replaced by the v4 ratchet, whose `state_epoch` rule (`docs/PROTOCOL.md` §7) makes rollback a protocol violation rather than caller discipline. Recorded for 0.2.x users and routed to T11 (migration guide).

**E10** — `examples/demo.rs:92` uses `.flatten()` on the persisted-record read, which converts the failure into a silent skip. Routed to T11.

**E11** — independent verification of T4 (`9a89cd1`, task `mxdtl4jq-4-rhq6`): 5 PASS (signature binding, single-use OPK, fingerprint, feature gating, panics/unsafe), 3 PARTIAL, 1 blocker. Fixed in `e0309fd`.

- **Blocker:** `from_bytes` canonical-checked `ik_kem` but not `spk_kem`, which §3.2 requires for both. A bundle signed with `spk_kem = [0xFF; 1184]` parsed `Ok`, and T5 would have encapsulated against it. The spec was right and the code was wrong.
- **Design flaw:** every `PreKeyBundle` field was `pub` and `from_parts` was public, so an unverified bundle was constructible by struct literal. Fields are now private with accessors; `SignedPreKey::from_parts` is crate-private and the only from-bytes path verifies.
- Secret hygiene: `secret_seed` did not zeroize the `dh` copy; `from_secret_bytes` bypassed zeroization through `?` on error paths.
- The disclosed upstream `expect` in `secret_seed()` was confirmed **truly unreachable** by reading the `ml-kem` source, not by trusting the comment.
- Codec robustness measured independently: 7673 byte mutations, 0 panics, 2970 accepted and all re-encode injectively; 858 truncations rejected.

**E12** — security property added as `docs/PROTOCOL.md` §3.4: `spk_sig` covers `spk_id ‖ spk_dh ‖ spk_kem` and deliberately not `ik_dh`/`ik_kem`/`ik_sig`, so **a parsed bundle is not an authenticated bundle**. An attacker controlling the bundle channel replaces the whole identity and the result verifies against its own signature. Only the out-of-band fingerprint counters it. This is the single most commonly misunderstood property in this protocol family and it is now normative text rather than an implication.

**E13** — known asymmetry, deliberate, routed to T5: `PreKeyBundle::new` does not canonical-check `spk_kem` on the producer side, so an owner can sign a bundle that its own parser then rejects. The parser is the trust boundary and keeping `new` permissive preserves the test that proves canonical checks run before signature verification. T5 should not accept a self-produced bundle without a canonical check of its own.

**E14 — correction to the parent's own audit language.** The parent told the T11 worker that the ordered mode has "no per-message key rotation". That was wrong, and the worker refused it: `mutar_clave` (`src/modes/ordered.rs:328-345`) is called after every successful `cifrar` (`:190`) and `descifrar` (`:293`) and replaces `tx_key`/`rx_key` with an HKDF output of the previous key. The ordered mode **is** a symmetric ratchet, and it does advance per message.

The precise statement, now reflected in README/SECURITY, is: it is a symmetric ratchet whose chain key doubles as the AEAD key, with no separate message key, no DH ratchet, no skipped-message keys, strict lockstep, and therefore **no post-compromise security**. What it lacks is the DH ratchet, not the ratchet. The parent's earlier phrasing overstated the defect; the architectural conclusion (a symmetric ratchet is not a Double Ratchet, and gives no forward secrecy against `MasterSeed` compromise and no PCS) stands unchanged.

**T11 evidence** — README/SECURITY/CHANGELOG rewritten so every remaining claim points at code: "symmetric ratchet" and "misuse-resistant" removed or scoped, absolutes about snapshot safety replaced with the real property and its limits, a blunt "what this does not protect against" section drawn from PROTOCOL §9, MSRV corrected 1.85 -> 1.95, "no optional features" corrected to `pq` default-on, `forbid(unsafe_code)` corrected to `deny` with the FFI opt-out, a nonexistent CI-workflow claim removed, and `SECURITY.md`'s 0.1.x support claim corrected to 0.2.x. The `ml-kem` unaudited status is now stated in user-facing docs, not only in the spec.

**E15 — architectural correction to §6.1, found by the T5 worker and confirmed by the parent.** §6.1 specified an ML-KEM encapsulation on every Double Ratchet step. That is not implementable: ML-KEM is a key-encapsulation mechanism, not Diffie-Hellman, so the responder has no way to encapsulate back without the initiator's encapsulation key, and §4's header does not carry it. Carrying it would add 1184 bytes to every header in both directions. The parent authored a spec that reads well and cannot be built; the worker's report is what surfaced it.

**D3 — decision: the Double Ratchet is X25519 only.** Post-quantum protection covers session establishment (§5, PQXDH), and the ratchet stays X25519 plus symmetric chains. This is the construction Signal uses, and §9 now states plainly that a post-quantum ratchet (Signal's SPQR line) is unimplemented future work. An adversary who records traffic now and later obtains a quantum computer can break keys derived from the ratchet steps, but not the hybrid session key from §5.

**D4 — decision: `spk_kem` removed.** With D3 it was signed but never used, and unused signed key material is an audit liability. `PreKeyBundle` drops from 2533 to **1349 bytes** without an one-time prekey and 1385 with one, a 47% reduction in what is published and served per client. The signing input becomes `spk_id ‖ spk_dh` (36 bytes, `spk_id` big-endian). Two pr8 tests were deleted because there is no field left to tamper with; they were made obsolete, not weakened.

**D5 — decision: the wire v4 header is fixed at 42 bytes.** `kem_ct_len` and `kem_ct` are gone; only flag bit 1 ("has user AAD") remains meaningful and any other set bit is rejected. This removes a variable-length field from the codec T7 has to parse.

**D6 — decision: the confirmation AEAD nonce is derived**, `HKDF-SHA-256(ikm = K_conf, info = "CN4:handshake:nonce", len = 12)` with the RFC 5869 default salt. A fixed all-zero nonce is correct only while `K_conf` is unique, and the RED test proved the old code accepted a confirmation sealed under it; deriving removes the fragility at no cost.

**E16 — §5 is now fully normative** (§5.2.1): initial-message field order, flags bit 0 for the one-time prekey with every other bit rejected, totals 2454/2458 bytes, 96-byte confirmation plaintext `a_ik_sig ‖ signature`, signed transcript = header bytes ‖ AD, and the derived nonce. These were four decisions the T5 worker had to make alone because the spec left them open.

**E17 — E13 is moot.** `PreKeyBundle::new` can only place `ik_kem`, which is always canonical because it comes from an `Identity`, so no self-produced bundle can now be rejected by its own parser. The producer/consumer asymmetry E13 recorded no longer exists.

**E18 — open spec/repo disagreement, routed to T8:** `docs/PROTOCOL.md` §10 stated that `tests/vectors/ratchet_v4.json` ships. That file does not exist yet; T8 creates it.

**E18 resolved** — `docs/PROTOCOL.md` §10 no longer claims `tests/vectors/ratchet_v4.json` ships. It states that the file does not exist yet, that T8 creates it, and that until then the section is a commitment rather than a description, so no implementation can claim conformance against something absent.

**E19 — independent verification of T6 (`mxdvkv5s-b-h400`): 4 PASS, 3 PARTIAL, 0 FAIL, and two real defects.** Remediated in the next commit.

1. **Reachable defect:** two `PendingReceive` plans for the same cached skipped key both committed. `commit` compared only `(nr, dh_r)`, and consuming a cached key changes neither, so the same message key was handed out and committed twice and the second `remove` was a silent no-op returning `Ok(())`. Fixed with a receive generation counter carried in the plan and checked at commit, which covers every plan kind rather than only the cached-key one.
2. **Defect plus an unimplementable rule of mine:** the worker had invented `step_sending_chain` to satisfy §6.1's demand to force a ratchet step at the counter bound. That step produces a chain the peer can never decrypt, because a sending chain comes from the second half of a two-call step, so a one-sided `rk` advance leaves the two roots one `KDF_RK` apart. Signal has no unilateral step for exactly this reason. The step and its error variant are withdrawn, `next_message` returns `ChainExhausted` at the bound, and §6.1 states the limit and that the session must be re-established. `n = u32::MAX` is refused everywhere as `MessageNumberOutOfRange`.
3. **Honesty defect in §8:** the post-compromise claim was too strong. Measurement at `nr=1, ns=1` shows a captured state **can** derive and open the peer-to-victim message that arrives immediately after the next completed step, because it holds `rk` and `dh_s_sk` and needs only the public header. It cannot open victim-to-peer in that step, and after a second step it opens neither. §8 and §9 now state that healing is directional and completes after one full round trip.

Two other findings were minor: the shadowed intermediate root key in `receive_ratchet_step` was not zeroized (now `Zeroizing`), and the receiving-side name for an exhausted chain was `Replay`, which misdescribes it (now `MessageNumberOutOfRange`).

**E20 — unowned gap, routed.** §7 describes ratchet-state persistence (AES-256-GCM sealing with `state_epoch` in the AAD and rejection of a non-increasing epoch) but no code implements it and **no task owned it**. Without it the ratchet cannot survive a process restart. Added as T13 in the task list.

**E21 — intentional caller-visible change.** Two plans derived from one state can no longer both commit, even for two *different* cached keys. §7.1 requires this ("committing a plan against a state that has moved since MUST be rejected"); a caller must re-derive after each commit. Pinned by tests so it is documented behaviour, not a surprise.

**E22 — §4 demanded an unimplementable framing check.** §4 required rejecting "trailing bytes after the ciphertext", but the v4 packet carries no length field. Appending bytes moves the 16-byte tag, so the message simply fails to authenticate; no implementation can distinguish an appended byte from a longer plaintext. A second implementation reading §4 would have written a framing check that cannot exist, or worse, reported a distinguishable error for a case it cannot actually detect. §4 now states that the packet is delimited only by its AEAD tag, that appended bytes MUST be reported as an authentication failure, and that a transport needing packet extents must frame before this protocol. This is the third rule in the document that had to be withdrawn after implementation proved it impossible.

**T7 evidence** — `e892e78`. 13 integration tests plus 2 unit tests: round trip both directions, empty / 1 MiB / binary payloads, AAD round trip and mismatch, bit flips in every header field plus ciphertext and tag, full truncation sweep, replay, out-of-order delivery through the skipped-key cache, a foreign session, and sealing before a sending chain exists. The two-phase guarantee is asserted behaviourally: after each rejection the original packet still opens and every counter is unchanged.

**E23 — §7 persistence corrected after a worker refused to widen the ratchet API.** The T12 worker stopped before writing and reported that §7 persistence needs to read and rebuild every private field of `SessionState`, which `src/pq/ratchet.rs` exposes nowhere, and that my task text contradicted §7 in three places. Stopping was the right call: widening a public API to satisfy a persistence task is how secret accessors leak into a security library.

The parent ruled, and §7 now says:

- **Insertion order MUST be persisted.** §7 previously said it was not part of the persisted state, which was wrong: age is the eviction rule of §6.3, so a restore that dropped the order keeps every key and silently changes which one is discarded first. No test over the sealed bytes would catch that.
- **The receive generation MUST NOT be persisted.** Here §7 was right and the task item was wrong. No `PendingReceive` can outlive the process, so after a restart nothing exists that the counter could invalidate; a restored session starts at zero. Task item 7 was withdrawn.
- **`state_epoch` is not a session field.** No §7 type carries one. It belongs to the persistence layer and is supplied by the caller on export and import, exactly as `DualSlotContainer` owns its generation.
- **The rollback floor is an explicit import parameter.** The monotonic anchor must live outside the sealed blob, or an attacker replaying an old blob replays the only counter that could have caught it.

An approved `pub(crate)`-only seam (`RawSessionState`, `to_raw`, `from_raw`) was authorised in `src/pq/ratchet.rs`; `from_raw` must rebuild the cache through the existing insert path so the 2000-entry bound and order invariants stay in the code that already owns them, must verify `dh_s_pub` matches `dh_s_sk`, and must set the generation to zero. No public accessor may be added, and no getter for `rk`, the chain keys or the skipped keys may ever appear.

**E24 — task-list drift corrected.** E20 said the persistence work was "added as T13", but T13 was already the FFI task and T12 was the final verification task. Persistence is now T19 in the table; the reader-facing numbering is reconciled here so no future worker is sent to the wrong row.

**E25 — T13 found a silent failure that had been hiding in the demo.** `examples/demo.rs` called `decrypt_recovered_wal(&node, &report, b"aad:1")`, but the second frame was sealed under `aad:2`, so the call could never open it and returned `Err(Autenticacion)`. `.flatten()` turned that into "zero records" with identical output and exit code 0. The demo's WAL leg had never actually decrypted anything. It now opens each frame with its own AAD, propagates errors from `main`, and asserts the recovered plaintexts; a deliberately wrong AAD makes it exit 1 with the error printed. This is the concrete cost of `.flatten()` on a fallible read: it does not degrade the demo, it makes the demo lie.

**E26 — remaining ChronoMesh epoch risk, documented not fixed.** `restore_checkpoint` uses `max(current, checkpoint + 1)`, which stops post-restore writes from reusing the checkpoint's epoch, but an old checkpoint or a caller-chosen `boot_epoch` can still re-derive a used `(node_id, epoch, sequence)` triple. The rustdoc now says so explicitly instead of claiming collision elimination. Closing it needs caller-side discipline or a persisted high-water mark; routed to the ChronoMesh follow-up rather than silently leaving the stronger claim in place.

**E27 — rustdoc absolutes purged.** `src/lib.rs` no longer claims "100 % Memory-Safe" (the FFI boundary is real `unsafe` and now says so); `src/modes/mod.rs` no longer describes the removed deterministic masked nonce; `src/persistence.rs` no longer claims the dual slot "rescata el 100 %" or "garantiza supervivencia", and states the whole-file-replacement limit; `src/modes/chrono.rs` now says what the multiset hash is (order-insensitive XOR of per-packet digests, no MAC, no chain) and what it cannot prove.

**E28 — T12 closed (E20 resolved).** `ab4be32`. §7 persistence exists: AES-256-GCM under a caller-supplied 32-byte wrap key, AAD binding magic, version, `state_epoch` and `dh_s_pub`, random 96-bit nonce, total parsing, and a `min_state_epoch` import floor. The approved `pub(crate)` seam is the only change in `ratchet.rs`; `to_raw` walks the insertion-order queue rather than the map, because exporting a sorted view would silently change which cached key is discarded first.

**D7 — three §7 points ruled and now normative.** (1) The wrap key is **caller-supplied and this module derives nothing**; an application deriving it from a longer storage secret must pin its own label, or two implementations produce blobs each other cannot open and the failure looks like an authentication error. (2) The blob framing is pinned: `CNPS ‖ version ‖ state_epoch ‖ nonce ‖ ciphertext ‖ tag`, nonce outside, sizes fixed so a reader rejects before decrypting. (3) An over-bound cache on import is **rejected, not trimmed**: evicting during a restore silently changes which keys the session still holds, the same invisible change as restoring without the insertion order.

**E29 — a transient `cargo test` failure diagnosed as tooling concurrency, not a defect.** One run reported 101 passing tests instead of 165, with no failure output, and did not reproduce across five subsequent full runs in both feature configurations. Cause: several workers were running `cargo` against the same `target/` directory at once. The mitigation is organisational rather than technical — either serialise builds or give each unit its own target directory. Recorded because a flaky green suite is the failure mode that lets a real defect through later.

**E30 — task-list reconciliation at resume.** `odd/HANDOFF.md` (written at session end)
invented a T14-T17 numbering for the remaining work while this table still ended at T12
and E20/E24 referred to a T13/T19 that had no rows. All three schemes collided: the
handoff's T14 is this file's T8, T15 is T9, T16 is T10 and T17 is T14. The table above is
now the single scheme: rows T1-T13 carry the commit that holds each one, `src/ffi.rs`
work stays under T10, T11 is split into the honesty pass (done) and the migration guide
(now T14), and the alias note maps the handoff onto it. Baseline re-confirmed at resume:
`cargo test` exits 0 on the clean tree.

**E31 — resume baseline.** `cargo test` at `0593180` exits 0, tree clean, nothing pushed.
Remaining order: T8 (vectors), T9 (fuzzing), T10 (FFI/bindings), T14 (migration guide),
then T12 (whole-feature verification). Audit stays external.

**E32 — T14 closed.** `abba914`. `MIGRATION-0.3.md` was a packet-format note that told a
0.2.x operator nothing about the three fixes that need action. It is now a real guide:
per-fix "what to do" for the nonce reuse (replace the seed), the snapshot v3 matrix, the
authenticated dual-slot generation and the ChronoMesh rejection; the two deadlocks that
are *not* fixed; the `pq` module with an honest non-guarantee list; MSRV 1.95; and a
known-issues section that names the 31 clippy errors, the absent FFI surface and the
absent vectors. Two stale claims were found while writing it and are corrected in the
same commit: README's install note still said `pq` exposed "only the post-quantum
identity/prekey layer — no session mode uses it yet", which stopped being true when the
ratchet landed, and CHANGELOG still said the v4 ratchet "is not implemented in this
release". Both were written before the modules existed and nobody re-read them. Writing
release documentation is, reliably, the cheapest way to find the claims the code
outgrew.

**D8 — ruling on T8: a feature-gated deterministic seam, never a hidden one.** The T8
worker stopped before writing and reported that three of item 1's four vector groups cannot
be produced by this crate at all: `initial_message` fills the ML-KEM encapsulation seed from
`getrandom` (`src/pq/handshake.rs:815`), `SessionState::for_initiator` generates its first
ratchet keypair (`src/pq/ratchet.rs:560-561`), and `receive_ratchet_step` generates the fresh
keypair of every step's sending half (`:879`), while `to_raw`/`from_raw` stay `pub(crate)` by
E23. So the only public path to a sending message key runs through an RNG, and any file
pinning those bytes is unregenerable by construction. Stopping was correct; silently shipping
the verifying half would have produced a file the crate cannot be shown to *emit*.

The worker's own first option — always-compiled `#[doc(hidden)]` twins — is **rejected**. A
caller that passes `[0u8; 32]` as the encapsulation seed, or a fixed ratchet key, breaks the
session outright: deterministic KEM encapsulation is a total break of the PQ half, and a
reused DH ratchet key is the same class of break as the 0.2.x nonce reuse this branch exists
to fix. `#[doc(hidden)]` is not private.

Ruled instead:

- The three twins live behind a **non-default** cargo feature `test-vectors` and
  `#[doc(hidden)]`. They are absent from every normal and release build, so no application
  can reach them by accident.
- Each public RNG path is a literal delegation to its twin — fill the seed, then call — so
  conformance exercises the same code, not a second copy of it.
- No secret getter is added anywhere. The twins *accept* key material; none of them returns
  it, and the E23 prohibition on `rk`/chain-key/skipped-key accessors still stands.
- Approved signatures: `handshake::initial_message_with_encapsulation_seed(initiator, bundle,
  ephemeral, kem_seed: &[u8; 32])`,
  `SessionState::for_initiator_with_ratchet_key(secrets, dh_s_sk: &X25519SecretKey)` and
  `SessionState::receive_with_ratchet_key(&self, header, fresh: &X25519SecretKey)`.
  `src/pq/handshake.rs`, `src/pq/ratchet.rs` and `Cargo.toml` (feature declaration and a
  `[[example]] required-features` row) join the T8 edit surfaces.
- The vector file ships every group. The default suite verifies the deterministic half; the
  feature run verifies the sending-side bytes in both directions. A group that cannot run
  must **fail loudly**, never skip: E5 exists in this log because a suite that never ran
  reported green for months, and a feature-gated suite reproduces exactly that failure mode.
- `docs/PROTOCOL.md` §10 must state which groups are pinned under the feature, which without
  it, and the two exact commands.

**E33 — T8 closed in two slices, and the independent verifier found four defects the worker's
own evidence could not.** `41facdb` (seam), `fab9aea` (vectors + suite). Verdicts on the ten
claims: 6 PASS, 4 PARTIAL, 0 FAIL — and every defect below was in the part the worker believed
was finished.

1. **A published value could go unverified.** An extra vector appended to a non-gated group was
   silently ignored: the suite stayed green with 35 vectors while §10 declares 34. A vector
   file whose volume is unchecked is a file where a typo removes coverage without a signal.
   Fixed by asserting the exact per-group counts (5/2/5/13/9 with the gated flag), proven by
   injecting a sixth g1 vector and watching the default suite fail.
2. **The hand-written JSON reader accepted duplicate object keys** and kept the first, so a
   contradictory second `"hex"` shipped in a file that still parsed as valid JSON and verified
   as green. It also recursed without a depth cap: 200 000 nested arrays aborted the harness
   with `STATUS_STACK_OVERFLOW` instead of failing as a test. Both now fail cleanly, with the
   byte offset.
3. **`packet-flipped-ciphertext-byte` did not flip a ciphertext byte.** The mutated offset was
   85, the last byte of the 16-byte tag; ciphertext spans 42..70 and the tag 70..86. The vector
   now flips `packet[42]`, so a second implementation reading its name reproduces the case it
   names rather than a different one. `expect_error` stayed `AuthenticationFailed`, which is the
   one place where a vector's name changed and its expectation legitimately did not.
4. **§10 overstated the generator.** `fingerprint` was emitted from an accessor while §3 defines
   it as HKDF, so the blanket "every value derived from the document's equations" was false. It
   is now re-derived with `hkdf32(None, ik_dh‖ik_kem‖ik_sig, "CN4:fingerprint")` and asserted
   against the crate, and §10 names the four g1 values that remain crate-emitted and pinned
   (`ik_kem`, `ik_sig`, `spk_sig`, the bundle encodings) instead of implying otherwise.

Also closed: the release-build policy is now a `compile_error!` on
`all(feature = "test-vectors", not(debug_assertions))` rather than a comment — the verifier had
shown `cargo build --release --lib --features test-vectors` succeeding with the twins in the
rlib; three dead-code tuples existed, not one; the D8 claim-3 regression test now compares the
committed state and the cache consumption, because equal message keys alone would not catch a
bypass that returns the right key through the wrong transition (the receiving-half key does not
depend on `fresh`); and the hoisted `fresh` closure was moved back to where the baseline drew
entropy, so no caller-visible error precedence moved.

Final state: **174 tests** default, **175** with `test-vectors`, **65** with
`--no-default-features`, `--check` current at 131,766 bytes, `cargo doc` back to its 3
pre-existing warnings. The seam is measured absent by symbol probe in a default build, not
argued from `Cargo.toml`.

**E35 — T10a closed (`491e0b8`), and it found a real FFI defect by documenting the contract.**
The premise in E6 ("about 30 public FFI entry points") was wrong: it is **10** entry points with
**31** dereferenced raw parameters. All 31 cleared with `unsafe` alone — no parameter, type or
return code moved. The ABI proof is mechanical rather than argued: identical PE export table (10
names, 10 ordinals), empty LLVM signature diff, and identical `.text`/`.data`/`.pdata`/`.reloc`
hashes; the only differing bytes in the cdylib are 85 in `.rdata`, the panic line/column tuples
that shifted because doc lines were inserted. `cargo clippy --all-targets -- -D warnings` is now
0 errors and 0 warnings, with test name sets identical at 183/184/69. The one lint that needed
judgement was the seam guard `assert!(!cfg!(feature = "test-vectors"))`, now an inline
`const { assert!(...) }`: still the same condition and message, verified to fail at compile time
with `E0080` if the gate is flipped, so it got louder rather than silenced.

**T15 — new task, opened from T10a's own `# Safety` work.** Writing down each function's real
obligations exposed that four entry points write the required length and *then* reject an
undersized buffer, after state has already moved. Evidence with call sites:

| Entry point | State moved before the `-16` | Consequence |
|---|---|---|
| `cn_mesh_open_realtime` (`src/ffi.rs:300`) | opens at `:320`, committing the anti-replay window (`chrono.rs:336`) | the plaintext is zeroized and lost; the retry is `-10 Repetido`. Unrecoverable. |
| `cn_mesh_seal_wal_frame` (`:415`) | seals at `:434` (a `tx_seq`) and appends at `:435`, setting `head_sha256` (`persistence.rs:510`) | the journal chain head points at a frame the caller never received, so later frames cannot chain. |
| `cn_mesh_export_dualslot_state` (`:468`) | commits at `:481`, assigning the next generation (`persistence.rs:283`,`:286`) | the on-disk copy is left a generation behind. |
| `cn_mesh_seal_realtime` (`:246`) | seals at `:265` (a `tx_seq`) | one sequence burned per rejected call. |

Three of the four are avoidable because the required size is a pure function of the arguments
(`58 + plaintext_len`, `packet_len - 58`, `130 + plaintext_len`). The fourth
(`export_dualslot_state`) grows 36 bytes per known peer, so it needs either a bound or a
genuinely side-effect-free export. `cn_mesh_open_persisted` (`:358`) is the one existing path
where a `-16` is already retryable, because `open_persisted_record` mutates no node state — that
is the shape the other four should have. This is a correctness defect in code that ships, not a
documentation gap, and the `# Safety` text that revealed it is the only reason it surfaced.

**E36 — T15 closed (`19a8945`), and it was a data-loss bug, not a usability wrinkle.** Four entry
points rejected an undersized buffer *after* moving state. `cn_mesh_open_realtime` committed the
anti-replay window first, so the message was **gone** and the retry returned `-10 Repetido`;
`cn_mesh_seal_wal_frame` advanced the journal chain head against a frame the caller never
received, so nothing later could chain against what reached storage. All four now check before
mutating, so every `-16` is retryable with the size it reports.

Test-first, and the RED is what proves the tests target the defect rather than the fix: eleven
tests fail at `491e0b8` with `-10` where a retry should succeed, `seq` 4 instead of 1, a moved
`head_sha256`, a `-16` loop after the export probe, and the same data loss reached through a
0-byte output buffer for an empty plaintext. The third assertion in each test — the retry — is the
one that catches a regression; the length and state assertions alone would pass on a broken fix.

Independent verification: 7 PASS, 1 PARTIAL, 0 FAIL, with the verifier's own probes reproducing
each claim and a 57-scenario matrix establishing that exactly four return codes changed, all on
`cn_mesh_open_realtime` and all inherent to checking capacity before parsing: `-3→-2` for a packet
shorter than 58 bytes, and `-4/-3/-10 → -16` when the caller also under-sized the buffer. The
PARTIAL was the parent's own migration text saying "two return-code changes" when there were four
— a report undercount, not a behaviour defect, corrected in the same commit.

`SEALED_SLOT_OVERHEAD` had silently come to mean two things (a slot header and a slot's total
overhead); it is now `SEALED_SLOT_HEADER_LEN` where a write ends in a ciphertext and the overhead
constant everywhere it means payload arithmetic. Not a bug — a capacity hint — but that is exactly
how the next arithmetic drift starts.

**T10 split.** T10a (the pointer contract, E35) and T10b (the `pq` C ABI) are separate review
units: the first changed no behaviour, the second adds a whole surface. T15 was opened from T10a
and closed before T10b, because a state-destroying error path in code that ships outranks new
surface area.

**E37 — T10b closed (`5a41e17`).** The `pq` Double Ratchet is reachable from C: 26 symbols behind
`#[cfg(feature = "pq")]`, four opaque handles, 14 error codes, `cn_pq_error_name` for real names,
and a C99 usage sketch in `bindings/c/cryptonugget.h`. The T15 ordering is inherited rather than
re-derived per function, and two tests pin it by removing the early capacity check: two rejected
seals then burn two message numbers, and the rejected open's retry fails. Existing ABI untouched
(ten symbols byte-identical, export table 10 → 36; with `--no-default-features` exactly the
original 10, so the gate is real).

Three translations are lossy and documented instead of hidden: the signed-prekey *private* half is
an argument because a C caller has no X25519 routine here; a forged header can surface as `-19`
(the §6.3 skip bound is checked before the AEAD) so `-19` must not be read as "authentic"; and a
one-time prekey is spent before the handshake verifies.

**Known limitation, accepted rather than patched (parent's ruling).** `accept_initial` needs the
OPK secret and the store's only secret-yielding accessor is `take`, which consumes the id as it
returns the key. So a forger can burn one prekey per well-framed message. The cost is
**availability, never confidentiality**: §5 supports the signed-prekey-only handshake, which keeps
authentication and the PQ hybrid exchange and loses only the one-time forward secrecy, and Signal
accepts the same trade-off. The fix — a reserve/commit split on `OneTimePrekeyStore`, matching the
two-phase discipline the receive path already uses — is recorded as future work rather than
squeezed in at the end of a branch that has already produced four defects found by verification
after the author believed the work finished. `docs/PROTOCOL.md` §9 should gain one line stating it;
that is part of T12's honesty pass.

**Deferred:** C#/Java/TypeScript wrappers for the `pq` surface. They need a new marshalling shape
(`CnPqX**` double pointers written only on `0`), `BigInt` for the `u64` epochs in TypeScript, and a
generated error-name table replaced by `cn_pq_error_name`. Recorded here so it is not rediscovered
as an omission: `MIGRATION-0.3.md` §8 now says the managed bindings cover `CryptoNugget` only.

**E38 — T13 closed (`be149b9`, `532a3fd`); the branch is public.** CI exists for the first time:
seven jobs, and two of them are worth reading before trusting them. `release-guard` proves the
negative build fails *with the D8 `compile_error!` text* rather than merely failing, so a network
error reports INCONCLUSIVE instead of green; the `doc` job tolerates exactly two pre-existing lints
by name rather than a warning count, and that tolerance is load-bearing (`RUSTDOCFLAGS="-D
warnings"` alone exits 101). Every cargo command takes `--locked` except `fmt`, which cannot.

Two things the CI work surfaced that were not on anyone's list. The repository declared
`MIT OR Apache-2.0` with **neither licence file**, on a crate that is already published — a real
defect, not tidiness; both texts now ship verbatim and `cargo package --list` shows them. And the
crate **is** published (0.2.1, 0.2.0 yanked), which the parent had asserted the opposite of: the
published crate contains no `pq` module at all, so the README now opens the Install section by
saying exactly that and pointing at the git dependency. A visitor who installed what the front page
implied would have received none of this work.

Four overstatements were fixed rather than softened, all the same failure mode this branch kept
producing: post-compromise security is one-directional, needs a full round trip and never holds
against a quantum adversary; the replay row applies to the ordered and replay-window channels
because `StatelessEnvelope` keeps no replay state; the CSPRNG inventory names both entropy sources;
and the 681M fuzz-input count says it is a deterministically generated count, not coverage.

**Where this leaves the feature.** Code: nothing outstanding — every behavioural probe passed, and
the four defects below were found by verification after the author believed the work finished:
a vector file whose volume nothing checked, a JSON reader that accepted duplicate keys and
overflowed its stack, a "ciphertext" vector that flipped a tag byte, and four FFI paths that
destroyed state on an undersized buffer (one of them losing the message permanently). Deliberately
open, each with its reason recorded: the C#/Java/TypeScript wrappers (E37), the reserve/commit split
on the one-time-prekey store (E37), a real coverage-guided fuzz campaign (host blocks libFuzzer,
`fuzz/README.md` has the six exact failures), an external audit (out of reach), and publishing
0.3.0 (the owner's decision — no tag, no registry entry, which is why `CHANGELOG` says
`unreleased`).

**E39 — main moved, and the merge had two collisions that compiled.** `4b42791`. main advanced to
`5db2942` while this branch was in verification: it activated the test suite, added crash-proof
file storage (`save_atomic`/`load_from_file`/`append_to_file`/`recover_from_file`), cached a
per-node `packet_prk`, and added `Error::Io`. Three files conflicted textually; two conflicts were
semantic and would have survived a naive resolution with a green build.

1. main's `replay.rs` added a receiver guard comparing the peer-supplied nonce against
   `compute_nonce(rx_nonce_mask, sequence)`. Neither the field nor the function exists here: the
   first fix on this branch removed exactly that deterministic `(key, nonce)` scheme, because it
   repeated the GCM keystream across instances and restarts. Removing the guard was the only sound
   resolution, and the comment left in its place records why the property it wanted is now carried
   by the AEAD instead — the nonce is an input to the GCM tag, so a caller-chosen nonce that was
   not the sender's fails authentication regardless.

2. `Error::Io` was mapped to **-17**, which this branch had already given to
   `CN_PQ_ERR_NO_SENDING_CHAIN`; the `pq` space is `-17..-30` and is documented in the C header.
   Two different meanings for one integer at the C boundary is precisely the kind of defect that
   surfaces months later in someone's error handling. I/O moved to `-31`, the first free legacy
   code, and the header follows.

The textual conflicts were both places where this branch is right by construction: the snapshot
version byte is 3 (the resume-advances-epoch rule of E8) and nothing above wire v3 exists for
`Packet`. main's new tests came with its code and pass unchanged.

Post-merge: **213** tests default, **214** with `test-vectors`, **83** without default features,
clippy 0/0, fmt clean, vectors current, and a release build with `test-vectors` still refused by
the D8 `compile_error!`. `origin/main` is now an ancestor of the branch, so the pull request
merges without conflicts.
