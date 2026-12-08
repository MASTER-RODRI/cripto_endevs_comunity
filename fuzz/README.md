# Fuzzing `cripto_endevs_comunity` (task T9, spec S4)

Nine libFuzzer targets, one per parser that consumes bytes this crate did not produce, plus a
deterministic fallback harness that runs the **same target bodies** from the **same seed
corpus** on a host where libFuzzer cannot be built. This file states exactly what ran, what the
numbers were, and what did not run and why.

```
fuzz/
├── Cargo.toml            separate package: empty `[workspace]`, so the parent never absorbs it
├── fuzz_targets/*.rs     nine two-line wrappers around the bodies in src/lib.rs
├── src/lib.rs            the target bodies, the shared fixtures, the target registry
├── src/bin/generate_seeds.rs   writes seeds/<target>/ (deterministic)
├── src/bin/deterministic.rs    the fallback campaign engine
└── seeds/<target>/*.bin  the committed corpus
```

`fuzz/` is a separate package, not a workspace member: a plain `cargo test` at the repository
root neither builds nor runs any of it (`cargo metadata` in the root does not list it).

> `cargo fuzz list` also prints `deterministic` and `generate_seeds`. They are ordinary
> binaries in this package, not libFuzzer targets — run them with `cargo run --release --bin`,
> as every command below does.

## The targets

| # | target | entry point under test | size the format declares |
|---|--------|------------------------|--------------------------|
| 1 | `initial_message` | `pq::handshake::InitialMessage::from_bytes` | 2454 / 2458 bytes |
| 2 | `ratchet_header` | `pq::ratchet::Header::from_bytes` | 42 bytes |
| 3 | `prekey_bundle` | `pq::prekey::PreKeyBundle::from_bytes` | 1349 / 1385 bytes |
| 4 | `sealed_state` | `pq::state::SessionState::import_sealed` | 41 … 2000 bytes, bounds checked first |
| 5 | `packet_open` | `pq::packet::open` against a session rebuilt from the published vectors | header + ≥16-byte tag |
| 6 | `legacy_packet` | `Packet::from_bytes` **and** `Packet::from_base64` | v1 21 / v2 22 / v3 42 + rest |
| 7 | `chrono_wire` | `ChronoMeshNode::open_realtime` **and** `open_persisted_record` | v3 42 + rest |
| 8 | `snapshot_import` | `persistence::import_state_monotonic` | ≥33 bytes |
| 9 | `dual_slot` | `DualSlotContainer::from_bytes` (+ `recover_latest_valid`) | ≥16 bytes |

Each body asserts the invariants the protocol states, because a violated invariant is a
finding: a parsed message re-encodes to the exact bytes it came from (`§3`, `§4`, `§5.2.1`), a
replay is refused (`§4`), an accepted `§7` sealed state is re-sealable at a higher epoch, an
accepted snapshot is re-exportable, a parsed `Packet` round-trips through base64, and a packet
the v3 live path accepted also decrypts out of the log.

Target 4 exercises `import_sealed`'s size bounds *before* any decryption, which is the part of
`§7` an attacker reaches without a key. Target 9 exercises the container header, which sits
outside the AEAD — the same code path that had a recovery bug in T1.

## Where the seeds come from

A parser that only ever sees random noise never gets past its length gate. Every seed below is a
real input.

| target | seeds | provenance |
|--------|-------|------------|
| `initial_message` | 8 | `§10` fixture `handshake_initial_message` (2454 B); a with-opk shape built by inserting `opk_id` per `§5.2.1` (2458 B); one-byte truncation, wrong version, reserved `flags` bit, flipped `kem_ct`, flipped confirmation tag |
| `ratchet_header` | 12 | the four `§10` g3 packet headers; version 3; `flags` `0x02` (valid AAD bit) and `0x01` (reserved); `n`/`pn` = `u32::MAX`; zero `dh_pub`; 41-byte truncation |
| `prekey_bundle` | 5 | bundles this crate signed, without and with an one-time prekey (1349 / 1385 B); one-byte truncation; flipped `spk_sig`; a replaced `ik_kem` that still parses (`§3.4`) |
| `sealed_state` | 7 | the vector responder session sealed at epoch 1 and 2; bad magic; version 2; edited epoch; flipped nonce; one-byte truncation |
| `packet_open` | 8 | the four `§10` g3 packets (86/86/86/100 B, including the skipped-message and cached-key ones); truncated inside the tag; version 3; flipped tag; empty |
| `legacy_packet` | 6 | a v3 packet this crate sealed; v2 and v1 layouts; 21-byte header only; version 9; empty |
| `chrono_wire` | 7 | four v3 packets sealed by node 9 for node 7: inside the drift window, exactly on its edge, 1 ms past it, and from an older epoch; header only; version 2; empty |
| `snapshot_import` | 6 | a v3 snapshot this crate exported; bad magic; version 9; flipped tag; one-byte truncation; empty |
| `dual_slot` | 6 | a container with two sealed generations; the container-level generation prefix rewritten; a slot's own prefix rewritten; slot B half written (truncated); bad magic; empty |

Regenerate with:

```
cd fuzz && cargo run --release --bin generate_seeds
```

The generator rewrites `seeds/` in place and is deterministic. It also asserts that every seed
it writes is actually accepted where it claims to be, so a corpus that stopped matching the code
fails there rather than in a campaign.

`tests/fuzz_regressions.rs` reads these same files, so a seed that stops parsing, or stops being
accepted where it was accepted, fails `cargo test`.

## Commands, on a host where libFuzzer can be built

```
cd fuzz
cargo +nightly fuzz build                       # build every target
cargo +nightly fuzz run initial_message corpus/initial_message seeds/initial_message \
    -- -max_total_time=60 -rss_limit_mb=2048
cargo +nightly fuzz tmin initial_message artifacts/initial_message/crash-<hash>
```

Run one target at a time. Two campaigns at once fight for the same cores and produce meaningless
`exec/s`, which is why every number below comes from a sequential run.

The first corpus argument is the write corpus (`corpus/`, ignored by git); the rest are read-only
seeds, so a campaign never dirties the committed files.

## What does **not** run on this host, and why

Host: `x86_64-pc-windows-msvc`, rustc `1.95.0` stable and `1.102.0-nightly`,
`cargo-fuzz 0.13.2`, Visual Studio 18 with MSVC toolsets `14.52.37025` (active) and
`14.29.30133`.

No campaign was fabricated. These are the exact commands and their exact failures, all of which
were run for this task:

1. **`cargo +nightly fuzz build ratchet_header`** (default AddressSanitizer):

   ```
   = note: LINK : fatal error LNK1104: no se puede abrir el archivo
           'clang_rt.asan_dynamic_runtime_thunk-x86_64.lib'
   error: could not compile `cripto_endevs_comunity` (lib) due to 1 previous error
   ```

   The ASan runtime is shipped with the MSVC toolset, and the **active** toolset
   (`14.52.37025`) contains no `clang_rt.asan*` libraries at all; only the older
   `14.29.30133` does.

2. **Pointing `LIB` at the older toolset's `lib/x64`** makes the link succeed, and then the
   binary cannot start. `demo.exe` built with `-Zsanitizer=address` and run with
   `clang_rt.asan_dynamic-x86_64.dll` on `PATH` exits with `EXIT=-1073741502`
   (`0xC0000142`, `STATUS_DLL_INIT_FAILED`). The only ASan runtime on this machine is
   incompatible with the linker's CRT.

3. **`--sanitizer none`** (coverage without a sanitizer runtime) fails because this crate builds
   a `cdylib` and a `staticlib` as well as an `rlib`:
   `error LNK2001: símbolo externo __sanitizer_cov_pcs_init sin resolver` while linking
   `cripto_endevs_comunity.dll`. Coverage instrumentation on a `cdylib` needs the sanitizer
   runtime that step 1 cannot provide. (Dropping the `/include:main` link argument to get past
   that only moves the failure: the fuzz binary then dies with
   `LNK1561: se debe definir el punto de entrada`, which is why `cargo build --bins` inside
   `fuzz/` cannot work here — the libFuzzer binaries only link when `cargo fuzz` adds those
   flags. `cargo build --bin deterministic --bin generate_seeds` does work and is what the
   fallback uses.)

4. **Any `-C llvm-args=-sanitizer-coverage-level=N` (N ≥ 1) without
   `-Ccodegen-units=1`** crashes rustc's LLVM on this target:

   ```
   rustc-LLVM ERROR: Associative COMDAT symbol '_RNvMNtNtCsjVfKoeNlVJK_4core4char7methodsc8to_digit'
   does not exist.
   error: could not compile `num-traits` (lib)
   ```

5. **With `-Ccodegen-units=1` the build succeeds** — and the instrumented binary dies before
   running a single input:

   ```
   INFO: Seed: 2316433439
   error: Fuzz target exited with exit code: 0xc0000005 (STATUS_ACCESS_VIOLATION)
   ```

   Reproduced with a target whose body is `|data: &[u8]| { let _ = data.len(); }`, so this is
   the instrumentation mode, not the crate under test.

6. **`-sanitizer-coverage-level=1`** (the only mode that survives both the build and the start)
   produces `trace-pc-guard`, which modern libFuzzer refuses outright
   (`-fsanitize-coverage=trace-pc-guard is no longer supported by libFuzzer`), and pinning
   `libfuzzer-sys = "=0.4.7"` does not help — that release already refuses it too.

The targets themselves are unaffected and are the deliverable for a Linux/macOS CI host; they
are ordinary `cargo-fuzz` targets with no host-specific code. What was delivered instead of an
unrun campaign is the harness below, and `cargo +nightly fuzz build <target>` remains one
command away on a host with working sanitizer coverage.

## The deterministic fallback harness

`src/bin/deterministic.rs` runs the same nine bodies, from the same committed seeds, under a
fixed PRNG (`splitmix64`, seed configurable). It is a **mutation sweep, not coverage-guided
fuzzing**, and nothing here claims otherwise.

```
cd fuzz
cargo run --release --bin deterministic -- --seeds-only      # each seed and its outcome
cargo run --release --bin deterministic -- --seconds 60      # 60 s per target, sequential
cargo run --release --bin deterministic -- --seconds 60 --seed 7 initial_message
cargo run --release --bin deterministic -- --iterations 100000 --print-every prekey_bundle
```

Mutation operators: bit flip, byte overwrite, interesting byte (`0x00 0x01 0x02 0x03 0x04 0x05
0x7f 0x80 0xfe 0xff 0x20 0x40`), a jump to a total length the format itself declares, deletion,
insertion, splice between two seeds, zero range, duplicated range, version byte from
`{1,2,3,4}`, `flags` byte from `{0,1,2,3,0xff}`, and every 512th iteration a seed replayed
verbatim. The length jump is what makes this more than a noise generator: without it the parsers
answer `HeaderTooShort` or `InvalidMessageLength` forever.

Each input's outcome is bucketed by error variant (payload stripped), so the report shows which
rejection paths were reached. Panics are caught, printed with the input's hex, and written to
`findings/<target>/panic-<iteration>.bin`. Exit code 1 means a finding; 0 means none.

Reproducible: the same `--seed` and `--iterations` replay the same inputs on any platform. Two
runs with `--iterations 300000 --seed 5` produced byte-identical reports.

### Results on this host — `--seconds 60`, one target at a time

`cargo run --release --bin deterministic -- --seconds 60`, nine targets, **681,188,603 inputs,
0 panics, 0 findings**:

| target | execs | exec/s | accepted | outcome classes |
|--------|-------|--------|----------|-----------------|
| `initial_message` | 37,760,997 | 629,350 | 4,099,054 | 5 |
| `ratchet_header` | 138,598,548 | 2,309,976 | 51,891,524 | 4 |
| `prekey_bundle` | 7,608,244 | 126,804 | 1,006,981 | 6 |
| `sealed_state` | 103,719,766 | 1,728,663 | 32,797 | 5 |
| `packet_open` | 62,713 | 1,045 | 622 | 7 |
| `legacy_packet` | 96,258,085 | 1,604,301 | 39,130,546 | 3 |
| `chrono_wire` | 50,321,944 | 838,699 | 413,908 | 5 |
| `snapshot_import` | 126,751,175 | 2,112,520 | 96,238 | 4 |
| `dual_slot` | 120,107,131 | 2,001,786 | 33,949,662 | 2 |

`packet_open` is slow by construction: every input rebuilds the `§5` responder session, which
costs one ML-KEM-768 decapsulation and one Ed25519 verification, and opens twice (once per AAD
shape). 62,713 inputs at ~1 ms each is the honest limit of a stateless body; the libFuzzer
target has the same property.

Every rejection class the tests care about was reached, including the ones a random byte stream
would never find: `UnsupportedFlags` and `InvalidEncapsulationKey` on the initial message,
`InvalidOneTimePreKeyTag` and `InvalidSigningKey` on the bundle, `HeaderTooShort` /
`PacketTooShort` / `Ratchet` on `§4`, `Truncated` / `BadMagic` / `Authentication` on the sealed
state, and both `ok` and `ok:persisted-only` on the wire-v3 pair (the second is the documented
difference: a packet outside the drift window is refused live and still decrypts from the log).

### What this proves and what it does not

Proves: none of these parsers panicked, aborted or hung on 681 million inputs drawn from real
frames plus targeted mutations of every length and flag the formats declare, and every rejection
path that has a name was reached.

Does not prove: anything about memory safety under a sanitizer (none could run here), anything
about inputs that a coverage-guided search would have found and a mutation sweep would not, or
anything about timing behaviour. A campaign that finds nothing is evidence, not a proof.

## Adding a target

1. Write `pub fn my_target(data: &[u8]) -> String` in `src/lib.rs`: run the entry point, assert
   the invariants, return `"ok"` or `variant_label(&format!("{error:?}"))`.
2. Add a `Target { name, body, interesting_lengths }` row to `TARGETS` in the same file — the
   harness picks it up automatically.
3. Add `fuzz_targets/my_target.rs` (copy any of the nine) and the matching `[[bin]]` row to
   `Cargo.toml`.
4. Add a seed group in `src/bin/generate_seeds.rs`, run it, and add a pin in
   `tests/fuzz_regressions.rs`.
