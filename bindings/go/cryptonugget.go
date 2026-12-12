// Package cryptonugget binds cripto_endevs_comunity through cgo: the symmetric ChronoMesh node and
// the post-quantum Double Ratchet, the same 37 symbols every other binding calls.
//
// # Why this is linked instead of loaded
//
// The crate builds a `staticlib` as well as a `cdylib`, so this package links
// `libcripto_endevs_comunity.a` at build time. A resulting Go binary contains the library and needs no
// `LD_LIBRARY_PATH`, no `dlopen`, and no runtime search order at all — the only way to reach a
// different library is to change what the build linked. That is a stronger guarantee than the
// `CRYPTONUGGET_LIBRARY` environment variable the other bindings use, and it is why this one has no
// equivalent of it.
//
// Build the archive first:
//
//	cargo build --release --lib          # -> target/release/libcripto_endevs_comunity.a
//	cd bindings/go && go test ./...
//
// A vendored consumer can override the archive with `CGO_LDFLAGS`, since cgo merges environment flags
// with the directive below.
//
// # Requirement: a default-features build
//
// This package exposes both halves, so the library it links must be built with the default-on `pq`
// feature. A `--no-default-features` build exports none of the 26 `cn_pq_*` symbols and this package
// will not link, which is a build-time failure rather than a runtime one.
//
// # Ownership
//
// Every type owns a native handle and must be released exactly once with `Free`. Unlike a Rust `Drop`
// or a TypeScript `using`, Go has no deterministic scope-bound release here on purpose: a finalizer
// would free key material at a time nobody can name. `Free` is idempotent — a second call does nothing
// — and every method on a freed value returns an error instead of reaching native code.
//
// # Concurrency
//
// A `MeshNode` follows the ABI's own contract: `SealRealtime`, `OpenRealtime`, `OpenPersisted` and
// `IntegritySHA256` are shared and may run concurrently, while `SealWALFrame`,
// `ExportDualSlotState` and `ImportDualSlotState` are exclusive and return `ErrConcurrentUse` if a
// shared call is in flight. The post-quantum handles have **no runtime guard**: one `Session` per
// goroutine, always.
package cryptonugget

/*
#cgo CFLAGS: -I${SRCDIR}/../c
#cgo LDFLAGS: ${SRCDIR}/../../target/release/libcripto_endevs_comunity.a -lpthread -ldl -lm
#include <stdlib.h>
#include "cryptonugget.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// Wire and protocol sizes. Every one of these is part of the wire format, so a caller can size a
// buffer exactly instead of probing. TestSizesMatchTheHeader asserts they equal the C macros.
const (
	// IdentitySeedBytes is ik_dh(32) | ik_kem_seed(64) | ik_sig(32).
	IdentitySeedBytes = 128
	// X25519KeyBytes is the width of every X25519 key and private half in this ABI.
	X25519KeyBytes = 32
	// KEMPublicKeyBytes is the ML-KEM-768 encapsulation key.
	KEMPublicKeyBytes = 1184
	// IdentityPublicBytes is ik_dh(32) | ik_kem(1184) | ik_sig(32).
	IdentityPublicBytes = 1248
	// FingerprintBytes is the value a human compares out of band.
	FingerprintBytes = 32
	// SignatureBytes is the Ed25519 signature width.
	SignatureBytes = 64
	// PreKeyBundleBytes is a signed prekey bundle with no one-time prekey.
	PreKeyBundleBytes = 1349
	// PreKeyBundleWithOneTimeBytes adds a one-time prekey's id (4) and public half (32).
	PreKeyBundleWithOneTimeBytes = 1385
	// InitialMessageBytes is a PQXDH initial message without a one-time prekey.
	InitialMessageBytes = 2454
	// InitialMessageWithOneTimeBytes is a PQXDH initial message naming a one-time prekey.
	InitialMessageWithOneTimeBytes = 2458
	// PacketOverhead is 42-byte header plus 16-byte tag: a sealed packet is exactly this much larger
	// than its plaintext.
	PacketOverhead = 58
	// MinSealedStateBytes is the smallest sealed session blob.
	MinSealedStateBytes = 154
	// MaxSealedStateBytes is the largest, which the skipped-key cache can approach.
	MaxSealedStateBytes = 136250
)

// ABI error codes, mirroring bindings/c/cryptonugget.h. Negative values are errors; zero and positive
// values are success, and for the output calls the positive value is a byte count.
const (
	OK = 0

	ErrBase64             = -1
	ErrCorruptPacket      = -2
	ErrUnsupportedVersion = -3
	ErrAuthFailed         = -4
	ErrUTF8               = -5
	ErrCipherOverflow     = -6
	ErrInvalidSeed        = -7
	ErrInvalidLink        = -8
	ErrInvalidMode        = -9
	ErrReplayDetected     = -10
	ErrOutOfWindow        = -11
	ErrUnresumedState     = -12
	ErrTimeExpired        = -13
	ErrAADTooLong         = -14
	ErrIntegrityCorrupted = -15
	ErrFFIParamInvalid    = -16
	ErrNoSendingChain     = -17
	ErrNoReceivingChain   = -18
	ErrSkipLimitExceeded  = -19
	ErrChainExhausted     = -20
	ErrMessageNumberRange = -21
	ErrNonContributoryKey = -22
	ErrInvalidKey         = -23
	ErrInvalidSignature   = -24
	ErrPreKeyNotFound     = -25
	ErrPreKeyAlreadyUsed  = -26
	ErrPreKeyDuplicate    = -27
	ErrStaleState         = -28
	ErrEntropyUnavailable = -29
	ErrPublicKeyMismatch  = -30
	ErrIO                 = -31
	ErrMessageLimit       = -32
	ErrPanic              = -33
	ErrConcurrentUse      = -34
	maxRetries            = 3
)

// Error is a negative code returned by the native layer, with the operation that produced it and the
// symbolic name the library reports for it.
//
// The name comes from `cn_pq_error_name`, so it cannot drift from the library: there is no second
// table to keep in step.
type Error struct {
	Code int32
	Op   string
	Name string
}

func (e *Error) Error() string {
	return fmt.Sprintf("cryptonugget: %s failed: %s (%d)", e.Op, e.Name, e.Code)
}

// Is reports whether this error carries the given ABI code, so callers can write
// `errors.Is(err, &cryptonugget.Error{Code: cryptonugget.ErrPreKeyAlreadyUsed})`.
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && other.Code == e.Code
}

// newError builds an *Error for a negative return code.
func newError(op string, code C.int32_t) *Error {
	name := C.GoString(C.cn_pq_error_name(code))
	if name == "" {
		name = fmt.Sprintf("code %d", int32(code))
	}
	return &Error{Code: int32(code), Op: op, Name: name}
}

// bytePtr returns a pointer to the first byte of b, or nil when b is empty: the ABI reads a zero length
// as "no input", and passing a pointer to a zero-length Go slice is not portable.
func bytePtr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// sized drives one (out_buf, out_cap, out_len) call to completion.
//
// The ABI's sizing protocol is a `-16` that writes the exact required size into out_len, and a `-16` is
// documented to consume nothing, so the retry is safe. `initialCap` is the documented size when the
// protocol fixes one, or 0 to ask the native layer for it.
func sized(op string, initialCap int, call func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t) ([]byte, error) {
	capacity := initialCap
	for attempt := 0; attempt < maxRetries; attempt++ {
		var buffer []byte
		var bufPtr *C.uint8_t
		if capacity > 0 {
			buffer = make([]byte, capacity)
			bufPtr = bytePtr(buffer)
		}

		var outLen C.size_t
		code := call(bufPtr, C.size_t(capacity), &outLen)
		if code >= 0 {
			if buffer == nil {
				return []byte{}, nil
			}
			// The native layer reports the bytes written, which can be zero for an empty plaintext.
			return buffer[:int(outLen)], nil
		}
		if code == C.int32_t(ErrFFIParamInvalid) && int(outLen) != capacity {
			capacity = int(outLen)
			continue
		}
		return nil, newError(op, code)
	}
	return nil, fmt.Errorf("cryptonugget: %s: capacity did not settle", op)
}

// requireLength refuses a fixed-width input before it reaches the ABI.
//
// The native side reads a constant number of bytes from these pointers and cannot know how long the
// caller's slice really was, so a short slice is not "a small key": it is a pointer whose following
// bytes belong to somebody else. Every fixed-width argument is checked here for that reason.
func requireLength(what string, value []byte, want int) error {
	if len(value) != want {
		return fmt.Errorf("cryptonugget: %s must be exactly %d bytes, got %d", what, want, len(value))
	}
	return nil
}

// GenerateMasterSeed draws 32 bytes from the operating system CSPRNG.
//
// The crate rejects an all-zero or all-identical seed, and it cannot make that judgement for you: a seed
// from anywhere other than this function is only as strong as its source.
func GenerateMasterSeed() ([]byte, error) {
	seed := make([]byte, 32)
	if code := C.cn_generate_master_seed(bytePtr(seed)); code != 0 {
		return nil, newError("cn_generate_master_seed", code)
	}
	return seed, nil
}
