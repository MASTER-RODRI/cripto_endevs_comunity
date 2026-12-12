# Bindings — what each language can actually use

The crate is Rust. Every other language calls the **same `cdylib`** through the C ABI; nothing is
reimplemented. That makes "can I use this from X?" a question about the **binding layer**, not about
the crypto.

The library exports **37 symbols**:

| Family | Count | What it is |
| --- | --- | --- |
| `cn_generate_master_seed` | 1 | 32 bytes from the operating system CSPRNG |
| `cn_mesh_*` | 10 | The symmetric surface: `ChronoMeshNode` — AES-256-GCM, AAD, replay window, clock drift, WAL frames, dual-slot state |
| `cn_pq_*` | 26 | The post-quantum surface: identity, signed prekeys, one-time prekeys, PQXDH handshake, Double Ratchet, sealed state — plus `cn_pq_error_name` |

The `cn_pq_*` family is 25 **operations** plus one naming helper. It exists only in a build with the
default-on `pq` feature: `--no-default-features` exports none of it.

## Coverage matrix

`✅` covered and exercised · `⚠️` covered but not verified in CI · `❌` no wrapper (the symbols are
still exported, so a caller can bind them by hand)

| Language | Symmetric (`cn_mesh_*`) | Post-quantum (`cn_pq_*`) | Binding | Verified by |
| --- | --- | --- | --- | --- |
| **Rust** | ✅ | ✅ | native API | full suite in CI |
| **C / C++** | ✅ | ✅ | `c/cryptonugget.h` — all 37 prototypes | FFI tests in CI |
| **TypeScript / Node** | ✅ | ✅ | `typescript/cryptonugget.ts` + `typescript/pq.ts` (koffi, Node 22.6+) | CI job `bindings-node`, **and conformance to the published vectors** |
| **Java** | ✅ | ❌ | `java/CryptoNuggetBridge.java` (Panama FFM, JDK 22+) | CI job `bindings-java` |
| **.NET / C#** | ✅ | ❌ | `csharp/CryptoNuggetInterop.cs` (P/Invoke) | CI job `bindings-csharp` |
| **Go** | ✅ | ✅ | `go/` — cgo over `c/cryptonugget.h`, **statically linked** against the crate's `staticlib` | CI job `bindings-go` |
| **Python** | ❌ | ❌ | none — every prototype is `ctypes`/`cffi`-describable | **nothing** |

### What this means in practice

- **TypeScript is now at full parity.** `pq.ts` wraps identity, the one-time-prekey store, bundles,
  PQXDH, both ratchet directions and sealed state. It is not "covered": it is checked against the
  bytes this crate publishes. `pq.conformance.test.ts` replays vector groups `g1`, `g2` and `g5` from
  `tests/vectors/ratchet_v4.json` — the same file the Rust suite pins and the `vectors` CI job refuses
  to let drift. It asserts **byte equality** for the `g1` outputs (identities, fingerprints, the
  signed-prekey signature and both bundle shapes), acceptance of both published `g2` initial messages
  by the responder, and the **ABI code** of all nine `g5` refusals. Two of the three are not byte
  comparisons and this file does not claim they are: `g2` pins that the published message is accepted
  and that the resulting session is live, `g5` pins which code each malformed input produces.
  `pq.roundtrip.test.ts` drives what no vector can:
  the initiator side, both directions of the ratchet, empty payloads, AAD, sealed-state restore and the
  rollback floor.
- **Java and C#** give you a working authenticated channel: generate a seed, create a node, seal and
  open packets. That is the crate's original product, and it is tested against the real shared library.
- **The post-quantum module still has no typed wrapper in Java or C#.** The 26 `cn_pq_*` symbols *are*
  exported, so a caller can bind them by hand — the gap is the convenient layer, not the capability.
- **Go is at full parity, and it is the one binding that does not load a library.** The crate builds a
  `staticlib` next to the `cdylib`, so `bindings/go` links `libcripto_endevs_comunity.a` at build time
  and the resulting binary contains the library: no `LD_LIBRARY_PATH`, no `dlopen`, no search order.
  It replays the published vectors from Go — `g1` byte for byte, `g2` from the responder side, `g5` by
  ABI code — and drives the initiator side, both ratchet directions and sealed state in a second suite.
  Because it covers both halves it needs a **default-features** build; `--no-default-features` exports
  no `cn_pq_*` symbols and the package does not link.
- **Python is where Java and TypeScript were before their wrappers existed.** The first line of
  `c/cryptonugget.h` says the header is compatible with Go (cgo) and Python (cffi/ctypes), and that is
  true of the *ABI*: every prototype is `cffi`-describable. It is not a claim that a binding exists.
  There is no Python module, example or test in this repository, and the matrix says `❌` for both halves
  rather than implying otherwise. A language is only `✅` here when a CI job executes it.
- **CI exercises the bindings on Linux only.** The crate builds `.dylib` and `.dll` (the test matrix
  runs on Windows), but the three binding jobs run on `ubuntu-latest`, so the binding code paths on
  macOS and Windows are untested.

### What a binding cannot prove from the vectors

Being precise about this is the difference between a verified claim and a comfortable one:

- **`g2` is replayed from the responder side only.** `cn_pq_initial_message` draws its ephemeral X25519
  key and its ML-KEM encapsulation seed from the operating system, and no exported symbol accepts
  either as an input. The published `initial_message` bytes are therefore fed to
  `cn_pq_accept_initial`; reproducing the initiator's bytes is impossible from outside Rust.
- **`g3` is not replayed.** Its vectors pin intermediate chain values, and no `cn_pq_*` call exposes a
  message key. Replaying it would mean reimplementing the ratchet in the consumer's language, which
  would test the reimplementation.
- **`g4` cannot be replayed without `cargo test --features test-vectors`**, because its sending half
  needs the deterministic seam that the release guard forbids in a release build.

`pq.conformance.test.ts` asserts the group set and its feature gates, so it cannot quietly start
claiming coverage it does not have.

### A contract the `cn_pq_*` surface does not enforce

`CnMeshHandle` carries a runtime reader-writer guard: mixing shared and exclusive calls on one handle
returns `-34` instead of racing. **The `cn_pq_*` handles have no such guard.** The distinction there is
`const` versus mutable in the signature, and violating it is undefined behaviour, not an error code.
A binding must keep one session per task rather than share a handle between concurrent calls.

## Building and testing

```bash
cargo build --release --lib          # → target/release/libcripto_endevs_comunity.{so,dylib,dll}
```

**Java** (JDK 22+, no JNI, no C compilation):

```bash
cd bindings/java
javac -Xlint:all -d . CryptoNuggetBridge.java CryptoNuggetTest.java
CRYPTONUGGET_LIBRARY=../../target/release/libcripto_endevs_comunity.so \
  java --enable-native-access=ALL-UNNAMED -cp . com.endevs.cryptonugget.CryptoNuggetTest
```

**TypeScript / Node** (Node 22.6+ for type stripping):

```bash
cd bindings/typescript
npm ci && npx tsc --noEmit && node --test
```

**Go** (`cgo`; the archive must exist first, and there is nothing to point at at runtime):

```bash
cargo build --release --lib          # -> target/release/libcripto_endevs_comunity.a
cd bindings/go
gofmt -l . && go vet ./... && go test -count=1 ./...
```

The package links the archive by path with `${SRCDIR}`, so a vendored consumer overrides it with
`CGO_LDFLAGS`. It requires a default-features build, because it exposes both halves.

**C#** (the .NET 8 SDK; the project targets `net8.0`):

```bash
cd bindings/csharp
CRYPTONUGGET_LIBRARY=../../target/release/libcripto_endevs_comunity.so \
  dotnet run --project CryptoNuggetTest.csproj
```

None of the three guesses a library path: it comes from `CRYPTONUGGET_LIBRARY` or an explicit
argument, and the C# harness resolves the `DllImport` name onto exactly that file rather than letting
the runtime search. Loading an unexpected library into a process that handles keys is worse than
failing loudly.

## Pending work, in the order that reduces risk fastest

1. **Extend Java to `cn_pq_*`** — identity, prekey bundle, `initial_message`, `accept_initial`,
   session `seal`/`open`, sealed state. TypeScript is the template: the same surface, the same vectors,
   the same round trip. Panama FFM needs `MemorySegment` mapping for the out-parameters, which is the
   only part that is more work than koffi.
2. **Extend C# to `cn_pq_*`** — now the cheapest of the two, because `bindings-csharp` exists and the
   wrapper is a `P/Invoke` declaration per symbol.
3. **A Python binding (`cffi`)** — the lowest-effort of the remaining surfaces, because `cffi` reads the
   prototypes from the header itself. Worth it for scripting and test harnesses rather than products.
4. **Run the binding jobs on Windows and macOS** so the `.dll` and `.dylib` paths stop being theory. The
   Go job is the one that will need real work there: the static archive's companion libraries
   (`-lpthread -ldl -lm`) are Linux spellings.

## See also

- [`../docs/USAGE.md`](../docs/USAGE.md) §8 — usage examples for the Node, Java and C# bindings.
- [`../docs/PROTOCOL.md`](../docs/PROTOCOL.md) — the normative wire and ratchet specification behind
  the `cn_pq_*` symbols.
- [`../tests/vectors/ratchet_v4.json`](../tests/vectors/ratchet_v4.json) — the conformance vectors the
  TypeScript binding is checked against.
- [`../SECURITY.md`](../SECURITY.md) — threat model, the FFI boundary where zeroization stops, and the
  limits the `pq` module documents about itself.
