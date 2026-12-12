package com.endevs.cryptonugget;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * CryptoNugget — native Java binding via the Foreign Function &amp; Memory API (Project Panama).
 *
 * <p>Requires JDK 22 or newer: {@code java.lang.foreign} was finalised there, so this file needs no
 * JNI glue, no {@code System.loadLibrary}, and no C compilation step. It calls the {@code cdylib}
 * this crate builds directly.
 *
 * <h2>What was here before</h2>
 *
 * <p>This class was a header parser and a list of error-code constants. It called into the library
 * not once, and had no {@code native} method and no loader: a Java consumer could inspect the
 * 42-byte Wire v3 header and nothing else. An {@code interface} describing native exports was never
 * anything but a promise.
 *
 * <h2>Ownership and lifetime</h2>
 *
 * <p>A mesh handle is a raw native pointer. {@link #meshFree(long)} releases it and must be called
 * exactly once. The handle's contract, enforced natively with code {@link #CN_ERR_CONCURRENT_USE}:
 * {@link #sealRealtime} and {@link #openRealtime} take <em>shared</em> access and may run
 * concurrently on one handle, while the WAL and state operations take <em>exclusive</em> access and
 * must not overlap anything.
 */
public final class CryptoNuggetBridge implements AutoCloseable {

    // ------------------------------------------------------------------ error codes

    public static final int CN_OK = 0;
    public static final int CN_ERR_BASE64 = -1;
    public static final int CN_ERR_CORRUPT_PACKET = -2;
    public static final int CN_ERR_UNSUPPORTED_VERSION = -3;
    public static final int CN_ERR_AUTH_FAILED = -4;
    public static final int CN_ERR_UTF8 = -5;
    public static final int CN_ERR_CIPHER_OVERFLOW = -6;
    public static final int CN_ERR_INVALID_SEED = -7;
    public static final int CN_ERR_INVALID_LINK = -8;
    public static final int CN_ERR_INVALID_MODE = -9;
    public static final int CN_ERR_REPLAY_DETECTED = -10;
    public static final int CN_ERR_OUT_OF_WINDOW = -11;
    public static final int CN_ERR_UNRESUMED_STATE = -12;
    public static final int CN_ERR_TIME_EXPIRED = -13;
    public static final int CN_ERR_AAD_TOO_LONG = -14;
    public static final int CN_ERR_INTEGRITY_CORRUPTED = -15;

    /** Pointer/length misuse at the FFI boundary: a caller error. */
    public static final int CN_ERR_FFI_INVALID_PARAM = -16;

    /**
     * I/O failure. This used to be {@code -17}, which the C header assigns to
     * {@code CN_ERR_PQ_NO_SENDING_CHAIN}: a Java caller saw "no sending chain yet" and reported it as
     * an I/O failure. {@code -17..-30} belong to the pq module; the first free legacy code is
     * {@code -31}, which is what Rust and the C header use.
     */
    public static final int CN_ERR_IO = -31;

    /** The per-key message ceiling is reached: rebuild the channel from a fresh seed. */
    public static final int CN_ERR_MESSAGE_LIMIT = -32;

    /** A panic was caught at the FFI boundary: a crate bug, not a caller error. Do not retry. */
    public static final int CN_ERR_PANIC = -33;

    /** Exclusive and shared calls overlapped on one handle. */
    public static final int CN_ERR_CONCURRENT_USE = -34;

    // ------------------------------------------------------------------ wire constants

    public static final int V3_HEADER_LEN = 42;
    public static final int TAG_LEN = 16;

    /** A Wire v3 packet is exactly this many bytes larger than its plaintext. */
    public static final int V3_PACKET_OVERHEAD = V3_HEADER_LEN + TAG_LEN;

    /** Env var used by {@link #loadFromEnvironment()} when no path is given. */
    public static final String LIBRARY_PATH_ENV = "CRYPTONUGGET_LIBRARY";

    private static final ValueLayout.OfInt I32 = ValueLayout.JAVA_INT;
    private static final ValueLayout.OfLong I64 = ValueLayout.JAVA_LONG;
    private static final java.lang.foreign.AddressLayout PTR = ValueLayout.ADDRESS;

    private final Arena arena;
    private final MethodHandle generateMasterSeed;
    private final MethodHandle meshNewEx;
    private final MethodHandle meshFree;
    private final MethodHandle sealRealtime;
    private final MethodHandle openRealtime;
    private final MethodHandle errorName;
    private final boolean errorNamesAvailable;

    /** Raised when the native layer answers a negative code. Carries the code and the operation. */
    public static final class CryptoNuggetException extends RuntimeException {
        private final int code;
        private final String operation;

        CryptoNuggetException(String operation, int code, String nativeName) {
            super(operation + " failed with " + (nativeName == null ? "code" : nativeName) + " " + code);
            this.code = code;
            this.operation = operation;
        }

        public int code() {
            return code;
        }

        public String operation() {
            return operation;
        }
    }

    /** Opens the native library. {@code libraryPath} must point at the crate's shared library. */
    public CryptoNuggetBridge(String libraryPath) {
        if (libraryPath == null || libraryPath.isEmpty()) {
            throw new IllegalArgumentException(
                LIBRARY_PATH_ENV + " is not set; point it at the cripto_endevs_comunity shared library");
        }
        // Arena.ofShared so the linker's lookups stay valid for the life of this object.
        this.arena = Arena.ofShared();
        Linker linker = Linker.nativeLinker();
        SymbolLookup lookup = SymbolLookup.libraryLookup(libraryPath, arena);

        this.generateMasterSeed = linker.downcallHandle(
                symbol(lookup, "cn_generate_master_seed"),
                FunctionDescriptor.of(I32, PTR));
        this.meshNewEx = linker.downcallHandle(
                symbol(lookup, "cn_mesh_new_ex"),
                FunctionDescriptor.of(I32, PTR, I64, PTR, I64, I32, I64, I64, PTR));
        this.meshFree = linker.downcallHandle(
                symbol(lookup, "cn_mesh_free"),
                FunctionDescriptor.ofVoid(PTR));
        this.sealRealtime = linker.downcallHandle(
                symbol(lookup, "cn_mesh_seal_realtime"),
                FunctionDescriptor.of(I32, PTR, PTR, I64, PTR, I64, I64, PTR, I64, PTR));
        this.openRealtime = linker.downcallHandle(
                symbol(lookup, "cn_mesh_open_realtime"),
                FunctionDescriptor.of(I32, PTR, PTR, I64, PTR, I64, I64, PTR, I64, PTR));
        MethodHandle names = null;
        try {
            names = linker.downcallHandle(
                    symbol(lookup, "cn_pq_error_name"),
                    FunctionDescriptor.of(PTR, I32));
        } catch (RuntimeException missingPq) {
            // The name table lives behind the default-on `pq` feature; codes still work without it.
            names = null;
        }
        this.errorName = names;
        this.errorNamesAvailable = names != null;
    }

    /** Convenience constructor reading {@value #LIBRARY_PATH_ENV}. */
    public static CryptoNuggetBridge loadFromEnvironment() {
        return new CryptoNuggetBridge(System.getenv(LIBRARY_PATH_ENV));
    }

    private static MemorySegment symbol(SymbolLookup lookup, String name) {
        Optional<MemorySegment> found = lookup.find(name);
        if (found.isEmpty()) {
            throw new IllegalStateException("the native library does not export " + name);
        }
        return found.get();
    }

    // ------------------------------------------------------------------ operations

    /** Draws a fresh 32-byte seed from the operating system entropy source. */
    public byte[] generateMasterSeed() {
        MemorySegment out = arena.allocate(32);
        try {
            int rc = (int) generateMasterSeed.invokeExact(out);
            if (rc != CN_OK) {
                throw failure("cn_generate_master_seed", rc);
            }
            return out.toArray(ValueLayout.JAVA_BYTE);
        } catch (RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException(t);
        }
    }

    /**
     * Builds a mesh node and returns its handle.
     *
     * <p>Uses {@code cn_mesh_new_ex} rather than {@code cn_mesh_new} precisely because the latter
     * collapses a bad pointer, a rejected seed and a caught panic into one {@code NULL}.
     */
    public long meshNewEx(byte[] seed, byte[] context, int nodeId, long bootEpoch, long maxTimeDriftMs) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("seed must be exactly 32 bytes");
        }
        MemorySegment seedSeg = arena.allocate(seed.length);
        seedSeg.copyFrom(MemorySegment.ofArray(seed));
        MemorySegment ctxSeg = MemorySegment.NULL;
        long ctxLen = 0;
        if (context != null && context.length > 0) {
            ctxSeg = arena.allocate(context.length);
            ctxSeg.copyFrom(MemorySegment.ofArray(context));
            ctxLen = context.length;
        }
        MemorySegment outHandle = arena.allocate(PTR);
        try {
            int rc = (int) meshNewEx.invokeExact(
                    seedSeg, (long) seed.length, ctxSeg, ctxLen, nodeId, bootEpoch, maxTimeDriftMs, outHandle);
            if (rc != CN_OK) {
                throw failure("cn_mesh_new_ex", rc);
            }
            return outHandle.get(PTR, 0).address();
        } catch (RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new IllegalStateException(t);
        }
    }

    /** Releases a handle. A second call on the same pointer is a caller bug: do not do it. */
    public void meshFree(long handle) {
        if (handle == 0L) {
            return;
        }
        try {
            meshFree.invokeExact(MemorySegment.ofAddress(handle));
        } catch (Throwable t) {
            throw new IllegalStateException(t);
        }
    }

    /** Seals one packet. Takes shared access: several may run concurrently on one handle. */
    public byte[] sealRealtime(long handle, byte[] plaintext, byte[] aad, long nowMs) {
        byte[] payload = plaintext == null ? new byte[0] : plaintext;
        MemorySegment ptSeg = arena.allocate(Math.max(payload.length, 1));
        if (payload.length > 0) {
            ptSeg.copyFrom(MemorySegment.ofArray(payload));
        }
        MemorySegment aadSeg = MemorySegment.NULL;
        long aadLen = 0;
        if (aad != null && aad.length > 0) {
            aadSeg = arena.allocate(aad.length);
            aadSeg.copyFrom(MemorySegment.ofArray(aad));
            aadLen = aad.length;
        }
        int capacity = payload.length + V3_PACKET_OVERHEAD;
        for (int attempt = 0; attempt < 3; attempt++) {
            MemorySegment out = arena.allocate(capacity);
            MemorySegment outLen = arena.allocate(I64);
            try {
                int rc = (int) sealRealtime.invokeExact(
                        MemorySegment.ofAddress(handle),
                        ptSeg,
                        (long) payload.length,
                        aadSeg,
                        aadLen,
                        nowMs,
                        out,
                        (long) capacity,
                        outLen);
                if (rc > 0) {
                    int written = (int) outLen.get(I64, 0);
                    byte[] packet = new byte[written];
                    MemorySegment.copy(out, ValueLayout.JAVA_BYTE, 0, packet, 0, written);
                    return packet;
                }
                long required = outLen.get(I64, 0);
                if (rc == CN_ERR_FFI_INVALID_PARAM && required > capacity) {
                    capacity = (int) required;
                    continue;
                }
                throw failure("cn_mesh_seal_realtime", rc);
            } catch (RuntimeException e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            }
        }
        throw new IllegalStateException("cn_mesh_seal_realtime: capacity did not settle");
    }

    /** Opens one packet. Takes shared access: several may run concurrently on one handle. */
    public byte[] openRealtime(long handle, byte[] packet, byte[] aad, long nowMs) {
        if (packet == null || packet.length == 0) {
            throw new IllegalArgumentException("packet must not be empty");
        }
        MemorySegment pktSeg = arena.allocate(packet.length);
        pktSeg.copyFrom(MemorySegment.ofArray(packet));
        MemorySegment aadSeg = MemorySegment.NULL;
        long aadLen = 0;
        if (aad != null && aad.length > 0) {
            aadSeg = arena.allocate(aad.length);
            aadSeg.copyFrom(MemorySegment.ofArray(aad));
            aadLen = aad.length;
        }
        // The plaintext length is not knowable in advance, so the documented `-16` path — which
        // writes the required length — is the sizing mechanism, not an error to swallow.
        int capacity = Math.max(packet.length, 64);
        for (int attempt = 0; attempt < 3; attempt++) {
            MemorySegment out = arena.allocate(capacity);
            MemorySegment outLen = arena.allocate(I64);
            try {
                int rc = (int) openRealtime.invokeExact(
                        MemorySegment.ofAddress(handle),
                        pktSeg,
                        (long) packet.length,
                        aadSeg,
                        aadLen,
                        nowMs,
                        out,
                        (long) capacity,
                        outLen);
                if (rc > 0) {
                    int written = (int) outLen.get(I64, 0);
                    byte[] plaintext = new byte[written];
                    MemorySegment.copy(out, ValueLayout.JAVA_BYTE, 0, plaintext, 0, written);
                    return plaintext;
                }
                long required = outLen.get(I64, 0);
                if (rc == CN_ERR_FFI_INVALID_PARAM && required > capacity) {
                    capacity = (int) required;
                    continue;
                }
                throw failure("cn_mesh_open_realtime", rc);
            } catch (RuntimeException e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            }
        }
        throw new IllegalStateException("cn_mesh_open_realtime: capacity did not settle");
    }

    /** Symbolic name of an ABI code, or the number itself when the {@code pq} table is absent. */
    public String errorName(int code) {
        if (!errorNamesAvailable) {
            return Integer.toString(code);
        }
        try {
            MemorySegment text = (MemorySegment) errorName.invokeExact(code);
            if (text.address() == 0L) {
                return Integer.toString(code);
            }
            return text.reinterpret(Long.MAX_VALUE).getString(0);
        } catch (Throwable t) {
            return Integer.toString(code);
        }
    }

    private CryptoNuggetException failure(String operation, int code) {
        return new CryptoNuggetException(operation, code, errorName(code));
    }

    @Override
    public void close() {
        arena.close();
    }

    // ------------------------------------------------------------------ pure-Java helpers

    /** Metadata read from the Wire v3 header without decrypting. */
    public static final class PacketV3Metadata {
        public final byte version;
        public final byte flags;
        public final int nodeId;
        public final long epoch;
        public final long sequence;
        public final long timestampMs;

        PacketV3Metadata(byte version, byte flags, int nodeId, long epoch, long sequence, long timestampMs) {
            this.version = version;
            this.flags = flags;
            this.nodeId = nodeId;
            this.epoch = epoch;
            this.sequence = sequence;
            this.timestampMs = timestampMs;
        }
    }

    /** Reads the header without a native call, for routers and queues that only forward packets. */
    public static PacketV3Metadata parseHeaderV3(byte[] wireBytes) {
        if (wireBytes == null || wireBytes.length < V3_HEADER_LEN + TAG_LEN) {
            throw new IllegalArgumentException("Paquete demasiado corto o corrupto.");
        }
        ByteBuffer buf = ByteBuffer.wrap(wireBytes).order(ByteOrder.BIG_ENDIAN);
        byte version = buf.get();
        if (version != 3) {
            throw new IllegalArgumentException("Versión no soportada: " + version);
        }
        byte flags = buf.get();
        int nodeId = buf.getInt();
        long epoch = buf.getLong();
        long sequence = buf.getLong();
        long timestampMs = buf.getLong();
        return new PacketV3Metadata(version, flags, nodeId, epoch, sequence, timestampMs);
    }

    /** UTF-8 helper so callers do not repeat the charset at every call site. */
    public static byte[] utf8(String text) {
        return text == null ? new byte[0] : text.getBytes(StandardCharsets.UTF_8);
    }

    /** UTF-8 helper for the opposite direction. */
    public static String fromUtf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
