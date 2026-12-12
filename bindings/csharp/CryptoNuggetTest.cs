// ============================================================================
// CryptoNugget - the C# binding, executed against the real `cdylib`.
// ============================================================================
//
// Why this file exists: `CryptoNuggetInterop.cs` describes the ABI correctly and nothing in this
// repository ever loaded it. `bindings/README.md` said so in as many words - "Treat it exactly as
// Java and TypeScript were before their jobs existed - a promise, not a verification." A wrapper
// no process runs cannot fail, and a binding that cannot fail is a comment.
//
// No test framework on purpose: the verdict is this program's exit code, the same convention
// `bindings/java` uses. The assertions below name the behaviour they pin, so a red run reads as
// "this rule is not what the code does" rather than "test 7 failed".
//
// Run after `cargo build --release --lib`, from this directory:
//
//   CRYPTONUGGET_LIBRARY=../../target/release/libcripto_endevs_comunity.so \
//     dotnet run --project CryptoNuggetTest.csproj
//
// The library path is never guessed (`CRYPTONUGGET_LIBRARY`, same variable the Java and Node
// bindings read). Loading an unexpected native library into a process that handles keys is worse
// than failing loudly, so a missing variable is a hard failure, not a search.

namespace CryptoNugget;

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using CryptoNugget.Interop;

/// <summary>One assertion: a name, and whether it held. Kept as data so the summary can list them.</summary>
internal readonly record struct Check(string Name, bool Passed, string? Detail);

internal static class Program
{
    /// <summary>The variable the Java and Node bindings read. Kept identical in all three.</summary>
    private const string LibraryPathVariable = "CRYPTONUGGET_LIBRARY";

    /// <summary>The name `CryptoNuggetInterop.cs` imports; the resolver maps it onto the real file.</summary>
    private const string NativeDllName = "cripto_endevs_comunity";

    private const int WireV3Overhead = 58; // 42-byte header + 16-byte GCM tag

    private static readonly List<Check> Checks = [];
    private static readonly byte[] Context = Encoding.UTF8.GetBytes("csharp-binding-test");

    private static int Main()
    {
        string? libraryPath = Environment.GetEnvironmentVariable(LibraryPathVariable);
        if (string.IsNullOrEmpty(libraryPath))
        {
            Console.Error.WriteLine(
                $"{LibraryPathVariable} is not set; point it at the cripto_endevs_comunity shared " +
                "library (target/release/libcripto_endevs_comunity.so on Linux). The binding never " +
                "guesses a path.");
            return 2;
        }

        if (!File.Exists(libraryPath))
        {
            Console.Error.WriteLine($"{LibraryPathVariable} points at {libraryPath}, which does not exist.");
            return 2;
        }

        // Resolve the DllImport name onto exactly the file the caller named. Without this, the
        // runtime searches the default probe paths, which is the guessing this binding refuses.
        IntPtr library = NativeLibrary.Load(libraryPath);
        NativeLibrary.SetDllImportResolver(
            typeof(ChronoMeshClient).Assembly,
            (name, _, _) => name == NativeDllName ? library : IntPtr.Zero);

        Run("the seed comes from the operating system source", TheSeedComesFromTheOs);
        Run("a sealed packet opens on the peer", () => AsealedPacketOpensOnThePeer());
        Run("associated data is authenticated, not ignored", AssociatedDataIsAuthenticated);
        Run("a tampered packet is refused", ATamperedPacketIsRefused);
        Run("a seed of the wrong length is refused before anything native happens", ShortSeedIsRefused);
        Run("the integrity digest is 32 bytes and deterministic", TheIntegrityDigestIsStable);
        Run("a dual-slot checkpoint survives a round trip through disk", ADualSlotCheckpointRoundTrips);
        Run("releasing twice is safe", ReleasingTwiceIsSafe);

        int failed = 0;
        foreach (Check check in Checks)
        {
            if (check.Passed)
            {
                Console.WriteLine($"  ok   {check.Name}");
            }
            else
            {
                failed++;
                Console.WriteLine($"  FAIL {check.Name}: {check.Detail}");
            }
        }

        Console.WriteLine();
        Console.WriteLine(failed == 0
            ? $"{Checks.Count} checks passed against {libraryPath}"
            : $"{failed} of {Checks.Count} checks failed against {libraryPath}");

        return failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action check)
    {
        try
        {
            check();
            Checks.Add(new Check(name, true, null));
        }
        catch (Exception error)
        {
            Checks.Add(new Check(name, false, error.Message));
        }
    }

    /// <summary>Asserts a condition with a message that names the rule, not the variable.</summary>
    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    /// <summary>A fresh seed the crate will accept (it rejects all-zero and all-identical seeds).</summary>
    private static byte[] FreshSeed()
    {
        byte[] seed = ChronoMeshClient.GenerateMasterSeed();
        seed[^1] ^= 0x01; // never hand the crate a trivially constant buffer
        return seed;
    }

    /// <summary>Asserts that <paramref name="action"/> throws the given native code.</summary>
    private static void AssertCode(CryptoNuggetErrorCode expected, Action action)
    {
        try
        {
            action();
        }
        catch (CryptoNuggetException error)
        {
            Assert(
                error.ErrorCode == expected,
                $"expected {expected} ({(int)expected}), got {error.ErrorCode} ({(int)error.ErrorCode})");
            return;
        }

        throw new InvalidOperationException($"expected {expected} ({(int)expected}) and nothing was thrown");
    }

    private static void TheSeedComesFromTheOs()
    {
        byte[] seed = ChronoMeshClient.GenerateMasterSeed();
        Assert(seed.Length == 32, $"a master seed is 32 bytes, got {seed.Length}");

        bool allIdentical = true;
        foreach (byte b in seed)
        {
            if (b != seed[0]) { allIdentical = false; break; }
        }

        Assert(!allIdentical, "an all-identical seed would be rejected by the crate, so this must never be one");

        byte[] other = ChronoMeshClient.GenerateMasterSeed();
        Assert(!CryptographicOperations.FixedTimeEquals(seed, other), "two draws must not repeat");
    }

    private static void AsealedPacketOpensOnThePeer()
    {
        byte[] seed = FreshSeed();
        using var sender = new ChronoMeshClient(seed, "csharp-test", nodeId: 1, bootEpoch: 1);
        using var receiver = new ChronoMeshClient(seed, "csharp-test", nodeId: 2, bootEpoch: 1);

        byte[] plaintext = Encoding.UTF8.GetBytes("hola desde .NET");
        byte[] packet = sender.SealRealtime(plaintext, [], nowMs: 1_000);

        Assert(
            packet.Length == plaintext.Length + WireV3Overhead,
            $"a v3 packet is exactly header + plaintext + tag: expected {plaintext.Length + WireV3Overhead}, got {packet.Length}");

        byte[] opened = receiver.OpenRealtime(packet, [], nowMs: 1_000);
        Assert(
            Encoding.UTF8.GetString(opened) == "hola desde .NET",
            $"the peer must recover the plaintext, got {Encoding.UTF8.GetString(opened)}");
    }

    private static void AssociatedDataIsAuthenticated()
    {
        byte[] seed = FreshSeed();
        using var sender = new ChronoMeshClient(seed, "csharp-test", nodeId: 1, bootEpoch: 1);
        using var receiver = new ChronoMeshClient(seed, "csharp-test", nodeId: 2, bootEpoch: 1);

        byte[] packet = sender.SealRealtime(
            Encoding.UTF8.GetBytes("secret"),
            Encoding.UTF8.GetBytes("tenant:acme"),
            nowMs: 1_000);

        // Same packet, different AAD: authentication must fail rather than decrypt under a lie.
        AssertCode(
            CryptoNuggetErrorCode.Autenticacion,
            () => receiver.OpenRealtime(packet, Encoding.UTF8.GetBytes("tenant:globex"), nowMs: 1_000));
    }

    private static void ATamperedPacketIsRefused()
    {
        byte[] seed = FreshSeed();
        using var sender = new ChronoMeshClient(seed, "csharp-test", nodeId: 1, bootEpoch: 1);
        using var receiver = new ChronoMeshClient(seed, "csharp-test", nodeId: 2, bootEpoch: 1);

        byte[] packet = sender.SealRealtime(Encoding.UTF8.GetBytes("payload"), [], nowMs: 1_000);
        packet[^1] ^= 0xff;

        AssertCode(
            CryptoNuggetErrorCode.Autenticacion,
            () => receiver.OpenRealtime(packet, [], nowMs: 1_000));
    }

    private static void ShortSeedIsRefused()
    {
        try
        {
            using var client = new ChronoMeshClient(new byte[31], "csharp-test", nodeId: 1, bootEpoch: 1);
        }
        catch (ArgumentException)
        {
            return;
        }

        throw new InvalidOperationException("a 31-byte seed must be refused before any native call");
    }

    private static void TheIntegrityDigestIsStable()
    {
        byte[] seed = FreshSeed();
        using var client = new ChronoMeshClient(seed, "csharp-test", nodeId: 1, bootEpoch: 1);

        byte[] first = client.GetIntegritySha256();
        byte[] second = client.GetIntegritySha256();

        Assert(first.Length == 32, $"the integrity digest is 32 bytes, got {first.Length}");
        Assert(CryptographicOperations.FixedTimeEquals(first, second), "two reads of an unchanged state must agree");
    }

    private static void ADualSlotCheckpointRoundTrips()
    {
        byte[] seed = FreshSeed();
        string path = Path.Combine(Path.GetTempPath(), $"cryptonugget-csharp-{Guid.NewGuid():N}.state");

        try
        {
            using (var client = new ChronoMeshClient(seed, "csharp-test", nodeId: 3, bootEpoch: 1))
            {
                client.SealRealtime(Encoding.UTF8.GetBytes("before checkpoint"), [], nowMs: 1_000);
                byte[] digestBefore = client.GetIntegritySha256();
                client.SaveStateAtomicallyToDisk(path);

                Assert(File.Exists(path), "the checkpoint file must exist after a save");

                using var restored = new ChronoMeshClient(seed, "csharp-test", nodeId: 3, bootEpoch: 1);
                restored.RestoreStateFromDisk(path);

                Assert(
                    CryptographicOperations.FixedTimeEquals(digestBefore, restored.GetIntegritySha256()),
                    "a restored state must report the digest it was saved with");

                // The restored node is usable: sealing after a restore must produce a packet.
                byte[] packet = restored.SealRealtime(Encoding.UTF8.GetBytes("after restore"), [], nowMs: 2_000);
                Assert(packet.Length > WireV3Overhead, "a restored node must still seal");
            }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + ".bak")) File.Delete(path + ".bak");
        }
    }

    private static void ReleasingTwiceIsSafe()
    {
        byte[] seed = FreshSeed();
        var client = new ChronoMeshClient(seed, "csharp-test", nodeId: 1, bootEpoch: 1);
        client.Dispose();
        client.Dispose(); // SafeHandle makes this a no-op; a double free would be a use-after-free in C
    }
}
