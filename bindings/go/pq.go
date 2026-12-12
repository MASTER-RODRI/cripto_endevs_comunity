package cryptonugget

/*
#include <stdlib.h>
#include "cryptonugget.h"
*/
import "C"

import (
	"fmt"
)

// Identity is the long-term post-quantum identity (§3): X25519 + ML-KEM-768 + Ed25519, derived from a
// 128-byte seed.
type Identity struct {
	handle *C.CnPqIdentity
}

// IdentityFromSeed rebuilds an identity from its exact 128-byte seed.
//
// The seed is used verbatim and is **not** checked for entropy: an identity built from a passphrase is
// only as strong as the passphrase.
func IdentityFromSeed(seed []byte) (*Identity, error) {
	if err := requireLength("identity seed", seed, IdentitySeedBytes); err != nil {
		return nil, err
	}
	var handle *C.CnPqIdentity
	if code := C.cn_pq_identity_from_seed(bytePtr(seed), C.size_t(len(seed)), &handle); code != 0 {
		return nil, newError("cn_pq_identity_from_seed", code)
	}
	return &Identity{handle: handle}, nil
}

// GenerateIdentity draws a new identity from the operating system CSPRNG.
func GenerateIdentity() (*Identity, error) {
	var handle *C.CnPqIdentity
	if code := C.cn_pq_identity_generate(&handle); code != 0 {
		return nil, newError("cn_pq_identity_generate", code)
	}
	return &Identity{handle: handle}, nil
}

// Free releases the identity and zeroizes its key material. Idempotent.
func (i *Identity) Free() {
	if i == nil || i.handle == nil {
		return
	}
	C.cn_pq_identity_free(i.handle)
	i.handle = nil
}

func (i *Identity) live(op string) (*C.CnPqIdentity, error) {
	if i == nil || i.handle == nil {
		return nil, fmt.Errorf("cryptonugget: %s: identity was already freed", op)
	}
	return i.handle, nil
}

// PublicKeys returns ik_dh(32) | ik_kem(1184) | ik_sig(32): the 1248 bytes a peer needs to reach this
// identity.
func (i *Identity) PublicKeys() ([]byte, error) {
	handle, err := i.live("public keys")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_identity_public_keys", IdentityPublicBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_identity_public_keys(handle, buf, capacity, outLen)
	})
}

// Fingerprint returns the 32 bytes a human compares **out of band**. A bundle that parses proves
// nothing about its publisher; only this value does.
func (i *Identity) Fingerprint() ([]byte, error) {
	handle, err := i.live("fingerprint")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_identity_fingerprint", FingerprintBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_identity_fingerprint(handle, buf, capacity, outLen)
	})
}

// ExportSeed returns the 128-byte private seed.
//
// This is the only secret the post-quantum ABI returns, because an application cannot persist or
// migrate an identity without it. Anyone holding these bytes **is** this identity: store it under your
// own protection, and overwrite the slice when you are done with it.
func (i *Identity) ExportSeed() ([]byte, error) {
	handle, err := i.live("export seed")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_identity_seed", IdentitySeedBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_identity_seed(handle, buf, capacity, outLen)
	})
}

// Sign produces the Ed25519 signature over message, exactly 64 bytes.
func (i *Identity) Sign(message []byte) ([]byte, error) {
	handle, err := i.live("sign")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_identity_sign", SignatureBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_identity_sign(handle, bytePtr(message), C.size_t(len(message)), buf, capacity, outLen)
	})
}

// PreKeyStore holds one-time prekeys. A key's secret never leaves it: `Generate` returns the public half
// and the store keeps the rest.
type PreKeyStore struct {
	handle *C.CnPqPreKeyStore
}

// NewPreKeyStore creates an empty store.
func NewPreKeyStore() (*PreKeyStore, error) {
	var handle *C.CnPqPreKeyStore
	if code := C.cn_pq_prekey_store_new(&handle); code != 0 {
		return nil, newError("cn_pq_prekey_store_new", code)
	}
	return &PreKeyStore{handle: handle}, nil
}

// Free releases the store and zeroizes every key it still holds. Idempotent.
func (s *PreKeyStore) Free() {
	if s == nil || s.handle == nil {
		return
	}
	C.cn_pq_prekey_store_free(s.handle)
	s.handle = nil
}

func (s *PreKeyStore) live(op string) (*C.CnPqPreKeyStore, error) {
	if s == nil || s.handle == nil {
		return nil, fmt.Errorf("cryptonugget: %s: prekey store was already freed", op)
	}
	return s.handle, nil
}

// Generate creates a one-time prekey under id and returns its 32-byte public half.
//
// An id already held is `ErrPreKeyDuplicate`; an id that was consumed is `ErrPreKeyAlreadyUsed`.
func (s *PreKeyStore) Generate(id uint32) ([]byte, error) {
	handle, err := s.live("generate prekey")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_prekey_store_generate", X25519KeyBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_prekey_store_generate(handle, C.uint32_t(id), buf, capacity, outLen)
	})
}

// Insert imports a one-time prekey secret you generated or persisted yourself.
func (s *PreKeyStore) Insert(id uint32, secret []byte) error {
	handle, err := s.live("insert prekey")
	if err != nil {
		return err
	}
	if err := requireLength("one-time prekey secret", secret, X25519KeyBytes); err != nil {
		return err
	}
	if code := C.cn_pq_prekey_store_insert(handle, C.uint32_t(id), bytePtr(secret)); code != 0 {
		return newError("cn_pq_prekey_store_insert", code)
	}
	return nil
}

// PublicKey returns the 32-byte public half of the key held under id.
func (s *PreKeyStore) PublicKey(id uint32) ([]byte, error) {
	handle, err := s.live("prekey public")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_prekey_store_public_key", X25519KeyBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_prekey_store_public_key(handle, C.uint32_t(id), buf, capacity, outLen)
	})
}

// OneTimePreKey is the public half of a one-time prekey, as a bundle carries it.
type OneTimePreKey struct {
	ID     uint32
	Public []byte
}

// PreKeyBundle is a published prekey bundle (§3.1).
type PreKeyBundle struct {
	handle *C.CnPqPreKeyBundle
}

// NewPreKeyBundle builds and signs a bundle. `signedPreKeySecret` is the 32-byte private half of the
// signed prekey; keep it, because `AcceptInitial` needs it. `oneTime` may be nil when the bundle carries
// no one-time prekey, which is the difference between a 1349-byte and a 1385-byte bundle.
func NewPreKeyBundle(identity *Identity, signedPreKeyID uint32, signedPreKeySecret []byte, oneTime *OneTimePreKey) (*PreKeyBundle, error) {
	handle, err := identity.live("create bundle")
	if err != nil {
		return nil, err
	}
	if err := requireLength("signed prekey secret", signedPreKeySecret, X25519KeyBytes); err != nil {
		return nil, err
	}

	var opkPtr *C.uint8_t
	var opkID C.uint32_t
	if oneTime != nil {
		// The ABI copies 32 bytes from this pointer unconditionally, so a short slice would hand it
		// whatever follows in memory — and that residue would be signed into a bundle peers fetch.
		if err := requireLength("one-time prekey public", oneTime.Public, X25519KeyBytes); err != nil {
			return nil, err
		}
		opkPtr = bytePtr(oneTime.Public)
		opkID = C.uint32_t(oneTime.ID)
	}

	var bundle *C.CnPqPreKeyBundle
	if code := C.cn_pq_prekey_bundle_new(handle, C.uint32_t(signedPreKeyID), bytePtr(signedPreKeySecret), opkPtr, opkID, &bundle); code != 0 {
		return nil, newError("cn_pq_prekey_bundle_new", code)
	}
	return &PreKeyBundle{handle: bundle}, nil
}

// ParsePreKeyBundle parses and **verifies** the signed prekey before the bundle is usable.
//
// A rejected signature is `ErrInvalidSignature`, a bad key `ErrInvalidKey`, a wrong length
// `ErrCorruptPacket`. Verifying is not authenticating: compare `Fingerprint` with the publisher's
// out-of-band value before you trust the keys inside.
func ParsePreKeyBundle(encoded []byte) (*PreKeyBundle, error) {
	var bundle *C.CnPqPreKeyBundle
	if code := C.cn_pq_prekey_bundle_from_bytes(bytePtr(encoded), C.size_t(len(encoded)), &bundle); code != 0 {
		return nil, newError("cn_pq_prekey_bundle_from_bytes", code)
	}
	return &PreKeyBundle{handle: bundle}, nil
}

// Free releases the bundle. Idempotent.
func (b *PreKeyBundle) Free() {
	if b == nil || b.handle == nil {
		return
	}
	C.cn_pq_prekey_bundle_free(b.handle)
	b.handle = nil
}

func (b *PreKeyBundle) live(op string) (*C.CnPqPreKeyBundle, error) {
	if b == nil || b.handle == nil {
		return nil, fmt.Errorf("cryptonugget: %s: prekey bundle was already freed", op)
	}
	return b.handle, nil
}

// Bytes serialises the bundle: 1349 bytes without a one-time prekey, 1385 with one.
func (b *PreKeyBundle) Bytes() ([]byte, error) {
	handle, err := b.live("bundle bytes")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_prekey_bundle_to_bytes", PreKeyBundleWithOneTimeBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_prekey_bundle_to_bytes(handle, buf, capacity, outLen)
	})
}

// Verify re-checks the signed prekey's signature.
func (b *PreKeyBundle) Verify() error {
	handle, err := b.live("verify")
	if err != nil {
		return err
	}
	if code := C.cn_pq_prekey_bundle_verify(handle); code != 0 {
		return newError("cn_pq_prekey_bundle_verify", code)
	}
	return nil
}

// Fingerprint returns the 32 bytes to compare out of band with the publisher's identity fingerprint.
func (b *PreKeyBundle) Fingerprint() ([]byte, error) {
	handle, err := b.live("bundle fingerprint")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_prekey_bundle_fingerprint", FingerprintBytes, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_prekey_bundle_fingerprint(handle, buf, capacity, outLen)
	})
}

// Session is a Double Ratchet session (§4, §6, §7).
//
// There is no runtime concurrency guard on these handles: keep one session per goroutine. Violating
// that is undefined behaviour in the library, not an error code this package can return.
type Session struct {
	handle *C.CnPqSession
}

func (s *Session) live(op string) (*C.CnPqSession, error) {
	if s == nil || s.handle == nil {
		return nil, fmt.Errorf("cryptonugget: %s: session was already freed", op)
	}
	return s.handle, nil
}

// Free zeroizes the root key, both chain keys, the ratchet secret and every cached skipped key.
// Idempotent.
func (s *Session) Free() {
	if s == nil || s.handle == nil {
		return
	}
	C.cn_pq_session_free(s.handle)
	s.handle = nil
}

// InitiateSession is the initiator's side of PQXDH: it builds the initial message (2454 or 2458 bytes,
// decided by whether the bundle carries a one-time prekey) and the matching session.
func InitiateSession(initiator *Identity, bundle *PreKeyBundle) ([]byte, *Session, error) {
	identityHandle, err := initiator.live("initiate")
	if err != nil {
		return nil, nil, err
	}
	bundleHandle, err := bundle.live("initiate")
	if err != nil {
		return nil, nil, err
	}

	capacity := InitialMessageWithOneTimeBytes
	for attempt := 0; attempt < maxRetries; attempt++ {
		buffer := make([]byte, capacity)
		var outLen C.size_t
		var session *C.CnPqSession
		code := C.cn_pq_initial_message(identityHandle, bundleHandle, bytePtr(buffer), C.size_t(capacity), &outLen, &session)
		if code >= 0 {
			return buffer[:int(outLen)], &Session{handle: session}, nil
		}
		// A `-16` settles the capacity before any entropy is drawn, so the retry is the same handshake.
		if code == C.int32_t(ErrFFIParamInvalid) && int(outLen) != capacity {
			capacity = int(outLen)
			continue
		}
		return nil, nil, newError("cn_pq_initial_message", code)
	}
	return nil, nil, fmt.Errorf("cryptonugget: cn_pq_initial_message: capacity did not settle")
}

// AcceptInitial is the responder's side: it verifies the initial message and builds the session.
//
// When `store` is supplied the named one-time prekey is **consumed**, even if a later step fails — the
// store's only key-yielding accessor spends it. Pass nil to refuse messages that name one
// (`ErrPreKeyNotFound`), which is the safe default while an initial message is still untrusted.
func AcceptInitial(responder *Identity, signedPreKeyID uint32, signedPreKeySecret []byte, store *PreKeyStore, message []byte) (*Session, error) {
	identityHandle, err := responder.live("accept")
	if err != nil {
		return nil, err
	}
	// Same reasoning as the bundle's inputs: the ABI reads exactly 32 bytes from this pointer.
	if err := requireLength("signed prekey secret", signedPreKeySecret, X25519KeyBytes); err != nil {
		return nil, err
	}

	var storeHandle *C.CnPqPreKeyStore
	if store != nil {
		storeHandle, err = store.live("accept")
		if err != nil {
			return nil, err
		}
	}

	var session *C.CnPqSession
	code := C.cn_pq_accept_initial(identityHandle, C.uint32_t(signedPreKeyID), bytePtr(signedPreKeySecret), storeHandle, bytePtr(message), C.size_t(len(message)), &session)
	if code != 0 {
		return nil, newError("cn_pq_accept_initial", code)
	}
	return &Session{handle: session}, nil
}

// Seal encrypts one message: the packet is exactly `len(plaintext) + PacketOverhead` bytes.
//
// A rejected call (for instance a capacity the native layer refuses) consumes no message number, so the
// retry sends the number you expected.
func (s *Session) Seal(plaintext, aad []byte) ([]byte, error) {
	handle, err := s.live("seal")
	if err != nil {
		return nil, err
	}
	return sized("cn_pq_session_seal", len(plaintext)+PacketOverhead, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_session_seal(handle, bytePtr(plaintext), C.size_t(len(plaintext)), bytePtr(aad), C.size_t(len(aad)), buf, capacity, outLen)
	})
}

// Open decrypts one packet: the plaintext is exactly `len(packet) - PacketOverhead` bytes, and an empty
// result is a success, not a failure.
//
// A rejected open commits nothing, so the same packet opens on the retry instead of coming back as a
// replay. A packet shorter than the 42-byte header is refused by the native layer with
// `ErrCorruptPacket`; this method does not pre-empt that verdict with one of its own.
func (s *Session) Open(packet, aad []byte) ([]byte, error) {
	handle, err := s.live("open")
	if err != nil {
		return nil, err
	}
	// The floor of one byte is load-bearing: a zero capacity would be read as a size probe, and an
	// empty plaintext is a legitimate success.
	capacity := len(packet) - PacketOverhead
	if capacity < 1 {
		capacity = 1
	}
	return sized("cn_pq_session_open", capacity, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_session_open(handle, bytePtr(packet), C.size_t(len(packet)), bytePtr(aad), C.size_t(len(aad)), buf, capacity, outLen)
	})
}

// ExportSealed serialises the session so it survives a restart (§7).
//
// `wrapKey` is 32 bytes you supply and keep: this package derives nothing from it and never returns it.
// `stateEpoch` is your monotonic storage counter and is authenticated inside the blob. Exporting does
// not mutate the session.
func (s *Session) ExportSealed(wrapKey []byte, stateEpoch uint64) ([]byte, error) {
	handle, err := s.live("export sealed")
	if err != nil {
		return nil, err
	}
	if err := requireLength("wrap key", wrapKey, 32); err != nil {
		return nil, err
	}
	// The blob grows with the skipped-key cache, so 0 asks the native layer for the size.
	return sized("cn_pq_session_export_sealed", 0, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_pq_session_export_sealed(handle, bytePtr(wrapKey), C.uint64_t(stateEpoch), buf, capacity, outLen)
	})
}

// ImportSealedSession restores a session from a blob produced by `ExportSealed`.
//
// `minStateEpoch` is the rollback floor: a genuine blob whose epoch is not strictly greater is refused
// with `ErrStaleState`. Keep that floor in your own storage and raise it to the epoch you just
// accepted — reading it back out of the blob would let an attacker replay both.
func ImportSealedSession(state, wrapKey []byte, minStateEpoch uint64) (*Session, error) {
	if err := requireLength("wrap key", wrapKey, 32); err != nil {
		return nil, err
	}
	var session *C.CnPqSession
	code := C.cn_pq_session_import_sealed(bytePtr(state), C.size_t(len(state)), bytePtr(wrapKey), C.uint64_t(minStateEpoch), &session)
	if code != 0 {
		return nil, newError("cn_pq_session_import_sealed", code)
	}
	return &Session{handle: session}, nil
}
