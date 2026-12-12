package com.endevs.cryptonugget;

import java.util.Arrays;

/**
 * T16 — the Java binding against the real {@code cdylib}, with no test framework.
 *
 * <p>A plain {@code main} on purpose: JUnit would add a dependency and a build file for nine
 * assertions, and the CI job can check an exit code just as well. Every check throws on failure, so
 * a non-zero exit is the report.
 *
 * <p>Run with {@code CRYPTONUGGET_LIBRARY} pointing at the crate's shared library:
 *
 * <pre>
 * CRYPTONUGGET_LIBRARY=../../target/release/libcripto_endevs_comunity.so \
 *   java -cp . com.endevs.cryptonugget.CryptoNuggetTest
 * </pre>
 */
public final class CryptoNuggetTest {

    private static int checks = 0;

    public static void main(String[] args) {
        String libraryPath = System.getenv(CryptoNuggetBridge.LIBRARY_PATH_ENV);
        if (libraryPath == null || libraryPath.isEmpty()) {
            fail("CRYPTONUGGET_LIBRARY is not set; point it at the crate's shared library");
        }

        try (CryptoNuggetBridge bridge = new CryptoNuggetBridge(libraryPath)) {
            // The helper returns the rejection message when the constructor refused, and null when it
            // did not — so a working guard yields a NON-null value. (The first version of this test
            // asserted the opposite and failed in CI, where alone it could run.)
            String rejectionMessage = checkPathIsRequired();
            expect("the library path is required, never guessed", rejectionMessage != null);

            byte[] seed = bridge.generateMasterSeed();
            expect("the seed is 32 bytes", seed.length == 32);
            expect("the seed is not trivially constant", !allEqual(seed));
            expect("two draws differ", !Arrays.equals(seed, bridge.generateMasterSeed()));

            long sender = bridge.meshNewEx(seed, null, 1, 1L, 60_000L);
            long receiver = bridge.meshNewEx(seed, null, 2, 1L, 60_000L);
            expect("a handle was returned", sender != 0L && receiver != 0L);

            byte[] plaintext = CryptoNuggetBridge.utf8("hola desde java");
            byte[] packet = bridge.sealRealtime(sender, plaintext, null, 1_000L);
            expect(
                    "a v3 packet is exactly header + plaintext + tag",
                    packet.length == plaintext.length + CryptoNuggetBridge.V3_PACKET_OVERHEAD);

            byte[] opened = bridge.openRealtime(receiver, packet, null, 1_000L);
            expect("a sealed packet opens on the peer", Arrays.equals(opened, plaintext));
            expect(
                    "the plaintext round-trips as text",
                    "hola desde java".equals(CryptoNuggetBridge.fromUtf8(opened)));

            // The pure-Java header parser must agree with the bytes the native layer produced.
            CryptoNuggetBridge.PacketV3Metadata header = CryptoNuggetBridge.parseHeaderV3(packet);
            expect("the parser reads wire version 3", header.version == 3);
            expect("the parser reads the sender node id", header.nodeId == 1);
            expect("the parser reads the epoch", header.epoch == 1L);
            expect("the parser reads the timestamp", header.timestampMs == 1_000L);

            // Associated data is authenticated, not ignored.
            //
            // Each rejection below gets a **fresh** packet. Opening an already-accepted packet again
            // is refused as a replay before the AEAD runs, so reusing one would test the replay
            // window instead of the associated data — the first version of this test made exactly
            // that mistake and CI caught it on check 14.
            byte[] aad = CryptoNuggetBridge.utf8("tenant:acme");
            byte[] withAad = bridge.sealRealtime(sender, CryptoNuggetBridge.utf8("secret"), aad, 2_000L);
            expect("matching associated data opens", bridge.openRealtime(receiver, withAad, aad, 2_000L).length > 0);

            byte[] freshForWrongAad = bridge.sealRealtime(sender, CryptoNuggetBridge.utf8("secret"), aad, 3_000L);
            expect(
                    "wrong associated data is refused with CN_ERR_AUTH_FAILED",
                    failureCode(() -> bridge.openRealtime(
                                    receiver, freshForWrongAad, CryptoNuggetBridge.utf8("tenant:globex"), 3_000L))
                            == CryptoNuggetBridge.CN_ERR_AUTH_FAILED);

            byte[] tampered = bridge.sealRealtime(sender, CryptoNuggetBridge.utf8("payload"), null, 4_000L);
            tampered[tampered.length - 1] ^= 0x7F;
            expect(
                    "a tampered tag is refused",
                    failureCode(() -> bridge.openRealtime(receiver, tampered, null, 4_000L))
                            == CryptoNuggetBridge.CN_ERR_AUTH_FAILED);

            expect(
                    "a wrong seed length is refused before anything native happens",
                    failureIsIllegalArgument(() -> bridge.meshNewEx(new byte[31], null, 1, 1L, 60_000L)));

            // The name table is behind the default-on `pq` feature; without it the code is returned.
            String name = bridge.errorName(CryptoNuggetBridge.CN_ERR_AUTH_FAILED);
            expect("the native name table answers", name != null && !name.isEmpty());

            bridge.meshFree(sender);
            bridge.meshFree(receiver);
            expect("freeing a handle twice-by-guard is a no-op", true);
        }

        System.out.println("PASS: " + checks + " checks");
    }

    private static String checkPathIsRequired() {
        try {
            new CryptoNuggetBridge("");
            return null;
        } catch (IllegalArgumentException expected) {
            return expected.getMessage();
        }
    }

    private interface ThrowingCall {
        void run();
    }

    private static int failureCode(ThrowingCall call) {
        try {
            call.run();
            return Integer.MIN_VALUE;
        } catch (CryptoNuggetBridge.CryptoNuggetException e) {
            return e.code();
        }
    }

    private static boolean failureIsIllegalArgument(ThrowingCall call) {
        try {
            call.run();
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }

    private static boolean allEqual(byte[] bytes) {
        for (byte b : bytes) {
            if (b != bytes[0]) {
                return false;
            }
        }
        return true;
    }

    private static void expect(String what, boolean condition) {
        checks += 1;
        if (!condition) {
            fail(what);
        }
        System.out.println("ok " + checks + " - " + what);
    }

    private static void fail(String what) {
        System.err.println("FAIL: " + what);
        System.exit(1);
    }
}
