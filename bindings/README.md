# Bindings — what each language can actually use

The crate is Rust. Every other language calls the **same `cdylib`** through the C ABI; nothing is
reimplemented. That makes "can I use this from X?" a question about the **binding layer**, not about
the crypto.

The library exports **36 symbols**:

| Family | Count | What it is |
| --- | --- | --- |
| `cn_generate_master_seed` | 1 | 32 bytes from the operating system CSPRNG |
| `cn_mesh_*` | 10 | The symmetric surface: `ChronoMeshNode` — AES-256-GCM, AAD, replay window, clock drift, WAL frames, dual-slot state |
| `cn_pq_*` | 25 | The post-quantum surface: identity, signed prekeys, one-time prekeys, PQXDH handshake, Double Ratchet, sealed state |

## Coverage matrix

`✅` covered and exercised · `⚠️` covered but not verified in CI · `❌` no wrapper (the symbols are
still exported, so a caller can bind them by hand)

| Language | Symmetric (`cn_mesh_*`) | Post-quantum (`cn_pq_*`) | Binding | Verified by |
| --- | --- | --- | --- | --- |
| **Rust** | ✅ | ✅ | native API | full suite in CI |
| **C / C++** | ✅ | ✅ | `c/cryptonugget.h` — all 36 prototypes | FFI tests in CI |
| **Java** | ✅ | ❌ | `java/CryptoNuggetBridge.java` (Panama FFM, JDK 22+) | CI job `bindings-java` |
| **TypeScript / Node** | ✅ | ❌ | `typescript/cryptonugget.ts` (koffi, Node 22.6+) | CI job `bindings-node` **and locally** |
| **.NET / C#** | ⚠️ | ❌ | `csharp/CryptoNuggetInterop.cs` (P/Invoke) | **nothing** — no CI job |

### What this means in practice

- **Java and Node today** give you a working authenticated channel: generate a seed, create a node,
  seal and open packets. That is the crate's original product, and it is tested against the real
  shared library.
- **The post-quantum module is Rust-only or C-only.** PQXDH, the Double Ratchet, forward secrecy,
  post-compromise security and signed prekeys have **no typed wrapper** in Java, TypeScript or C#.
  The 25 `cn_pq_*` symbols *are* exported, so a caller can bind them by hand — the gap is the
  convenient layer, not the capability.
- **C# is the weakest link.** The wrapper targets the correct ABI but nothing executes it: there is
  no .NET CI job. Treat it exactly as Java and TypeScript were before their jobs existed — a promise,
  not a verification.
- **CI exercises the bindings on Linux only.** The crate builds `.dylib` and `.dll` (the test matrix
  runs on Windows), but `bindings-node` and `bindings-java` run on `ubuntu-latest`, so the binding
  code paths on macOS and Windows are untested.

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

**C#**: `bindings/csharp/CryptoNuggetInterop.cs` is a `P/Invoke` wrapper; there is no build or test
target in this repository yet.

Neither the Java nor the TypeScript binding guesses a library path: it comes from the
`CRYPTONUGGET_LIBRARY` environment variable or an explicit argument. Loading an unexpected library
into a process that handles keys is worse than failing loudly.

## Pending work, in the order that reduces risk fastest

1. **A `bindings-csharp` CI job** (`actions/setup-dotnet`). Cheapest item, and it turns the one
   unverified binding into a checked one.
2. **Extend the bindings to `cn_pq_*`** — identity, prekey bundle, `initial_message`,
   `accept_initial`, session `seal`/`open`, sealed state. Start with TypeScript: it is the only one of
   the three whose toolchain is available locally, so it can be proven before it is pushed.
3. **Run the binding jobs on Windows and macOS** so the `.dll` and `.dylib` paths stop being theory.

## See also

- [`../docs/USAGE.md`](../docs/USAGE.md) §8 — usage examples for the Java and Node bindings.
- [`../docs/PROTOCOL.md`](../docs/PROTOCOL.md) — the normative wire and ratchet specification behind
  the `cn_pq_*` symbols.
- [`../SECURITY.md`](../SECURITY.md) — threat model, and the limits the `pq` module documents about
  itself.
