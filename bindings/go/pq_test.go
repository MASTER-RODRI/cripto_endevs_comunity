package cryptonugget

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

// newSecret returns a 32-byte X25519 secret. Any 32 bytes are a valid clamped secret for this API.
func newSecret(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, X25519KeyBytes)
	if _, err := rand.Read(secret); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return secret
}

// handshake is the two-party setup every PQ test starts from: Bob publishes a bundle carrying a
// one-time prekey from his store, Alice parses it as bytes and initiates, Bob accepts.
func handshake(t *testing.T) (aliceSession, bobSession *Session, bobStore *PreKeyStore, identities []*Identity) {
	t.Helper()

	alice, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(alice): %v", err)
	}
	bob, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(bob): %v", err)
	}

	store, err := NewPreKeyStore()
	if err != nil {
		t.Fatalf("NewPreKeyStore: %v", err)
	}
	oneTimePublic, err := store.Generate(1)
	if err != nil {
		t.Fatalf("store.Generate: %v", err)
	}

	const signedPreKeyID = uint32(9)
	signedPreKeySecret := newSecret(t)

	bundle, err := NewPreKeyBundle(bob, signedPreKeyID, signedPreKeySecret, &OneTimePreKey{ID: 1, Public: oneTimePublic})
	if err != nil {
		t.Fatalf("NewPreKeyBundle: %v", err)
	}
	defer bundle.Free()

	encoded, err := bundle.Bytes()
	if err != nil {
		t.Fatalf("bundle.Bytes: %v", err)
	}
	if len(encoded) != PreKeyBundleWithOneTimeBytes {
		t.Fatalf("a bundle carrying a one-time prekey is %d bytes, got %d", PreKeyBundleWithOneTimeBytes, len(encoded))
	}

	// Alice sees the bundle as a wire would deliver it: bytes only.
	served, err := ParsePreKeyBundle(encoded)
	if err != nil {
		t.Fatalf("ParsePreKeyBundle: %v", err)
	}
	defer served.Free()

	fingerprint, err := bundle.Fingerprint()
	if err != nil {
		t.Fatalf("bundle.Fingerprint: %v", err)
	}
	servedFingerprint, err := served.Fingerprint()
	if err != nil {
		t.Fatalf("served.Fingerprint: %v", err)
	}
	if !bytes.Equal(fingerprint, servedFingerprint) {
		t.Fatal("a bundle that crossed a wire must fingerprint identically")
	}

	message, aliceSession, err := InitiateSession(alice, served)
	if err != nil {
		t.Fatalf("InitiateSession: %v", err)
	}
	if len(message) != InitialMessageWithOneTimeBytes {
		t.Fatalf("an initial message naming a one-time prekey is %d bytes, got %d", InitialMessageWithOneTimeBytes, len(message))
	}

	bobSession, err = AcceptInitial(bob, signedPreKeyID, signedPreKeySecret, store, message)
	if err != nil {
		t.Fatalf("AcceptInitial: %v", err)
	}

	return aliceSession, bobSession, store, []*Identity{alice, bob}
}

func TestPQConversationInBothDirections(t *testing.T) {
	aliceSession, bobSession, store, identities := handshake(t)
	defer func() {
		for _, identity := range identities {
			identity.Free()
		}
		store.Free()
	}()
	defer aliceSession.Free()
	defer bobSession.Free()

	// A -> B. This first receive is also what gives the responder a sending chain.
	first, err := aliceSession.Seal([]byte("hola desde Alice"), nil)
	if err != nil {
		t.Fatalf("alice.Seal: %v", err)
	}
	opened, err := bobSession.Open(first, nil)
	if err != nil {
		t.Fatalf("bob.Open: %v", err)
	}
	if string(opened) != "hola desde Alice" {
		t.Fatalf("bob recovered %q", opened)
	}

	// B -> A, after the ratchet step the first message caused.
	reply, err := bobSession.Seal([]byte("hola desde Bob"), nil)
	if err != nil {
		t.Fatalf("bob.Seal: %v", err)
	}
	replied, err := aliceSession.Open(reply, nil)
	if err != nil {
		t.Fatalf("alice.Open: %v", err)
	}
	if string(replied) != "hola desde Bob" {
		t.Fatalf("alice recovered %q", replied)
	}
}

func TestPQResponderCannotSealBeforeItsFirstReceive(t *testing.T) {
	_, bobSession, store, identities := handshake(t)
	defer store.Free()
	defer bobSession.Free()
	for _, identity := range identities {
		identity.Free()
	}

	// The responder has no sending chain until it receives one message, so this is -17 and not a
	// failure of the binding: it is the protocol's own ordering.
	if _, err := bobSession.Seal([]byte("too early"), nil); !errors.Is(err, &Error{Code: ErrNoSendingChain}) {
		t.Fatalf("a responder sealing before its first receive must return ErrNoSendingChain, got %v", err)
	}
}

func TestPQEmptyPlaintextIsASuccess(t *testing.T) {
	aliceSession, bobSession, store, identities := handshake(t)
	defer aliceSession.Free()
	defer bobSession.Free()
	defer store.Free()
	for _, identity := range identities {
		identity.Free()
	}

	// The ABI returns 0 for an empty plaintext. A binding that read 0 as failure would break every
	// keepalive frame.
	packet, err := aliceSession.Seal(nil, nil)
	if err != nil {
		t.Fatalf("Seal(empty): %v", err)
	}
	if len(packet) != PacketOverhead {
		t.Fatalf("an empty plaintext still produces a %d-byte packet, got %d", PacketOverhead, len(packet))
	}

	opened, err := bobSession.Open(packet, nil)
	if err != nil {
		t.Fatalf("Open(empty): %v", err)
	}
	if len(opened) != 0 {
		t.Fatalf("the peer must recover an empty plaintext, got %d bytes", len(opened))
	}
}

func TestPQSealedStateAndRollbackFloor(t *testing.T) {
	aliceSession, bobSession, store, identities := handshake(t)
	defer aliceSession.Free()
	defer bobSession.Free()
	defer store.Free()
	for _, identity := range identities {
		identity.Free()
	}

	// Get both sides past the first ratchet step so the exported state carries two chains.
	first, err := aliceSession.Seal([]byte("uno"), nil)
	if err != nil {
		t.Fatalf("alice.Seal: %v", err)
	}
	if _, err := bobSession.Open(first, nil); err != nil {
		t.Fatalf("bob.Open: %v", err)
	}
	reply, err := bobSession.Seal([]byte("dos"), nil)
	if err != nil {
		t.Fatalf("bob.Seal: %v", err)
	}
	if _, err := aliceSession.Open(reply, nil); err != nil {
		t.Fatalf("alice.Open: %v", err)
	}

	wrapKey := newSecret(t)
	blob, err := bobSession.ExportSealed(wrapKey, 1)
	if err != nil {
		t.Fatalf("ExportSealed: %v", err)
	}
	if len(blob) < MinSealedStateBytes || len(blob) > MaxSealedStateBytes {
		t.Fatalf("a sealed blob is within its documented bounds, got %d", len(blob))
	}

	restored, err := ImportSealedSession(blob, wrapKey, 0)
	if err != nil {
		t.Fatalf("ImportSealedSession: %v", err)
	}
	defer restored.Free()

	// The restored session continues the same conversation: the ratchet state survived, not just the
	// ciphertext that wrapped it.
	next, err := aliceSession.Seal([]byte("tres"), nil)
	if err != nil {
		t.Fatalf("alice.Seal: %v", err)
	}
	opened, err := restored.Open(next, nil)
	if err != nil {
		t.Fatalf("restored.Open: %v", err)
	}
	if string(opened) != "tres" {
		t.Fatalf("the restored session recovered %q", opened)
	}

	// A genuine blob whose epoch is not strictly greater than the caller's floor is stale, not corrupt.
	if _, err := ImportSealedSession(blob, wrapKey, 1); !errors.Is(err, &Error{Code: ErrStaleState}) {
		t.Fatalf("the rollback floor must return ErrStaleState, got %v", err)
	}

	// The wrong wrap key is an authentication failure, not a parse error.
	if _, err := ImportSealedSession(blob, newSecret(t), 0); !errors.Is(err, &Error{Code: ErrAuthFailed}) {
		t.Fatalf("a wrong wrap key must return ErrAuthFailed, got %v", err)
	}
}

func TestPQIdentitySurvivesARestartThroughItsSeed(t *testing.T) {
	identity, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	defer identity.Free()

	seed, err := identity.ExportSeed()
	if err != nil {
		t.Fatalf("ExportSeed: %v", err)
	}
	if len(seed) != IdentitySeedBytes {
		t.Fatalf("an identity seed is %d bytes, got %d", IdentitySeedBytes, len(seed))
	}

	restored, err := IdentityFromSeed(seed)
	if err != nil {
		t.Fatalf("IdentityFromSeed: %v", err)
	}
	defer restored.Free()

	originalFingerprint, err := identity.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	restoredFingerprint, err := restored.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint(restored): %v", err)
	}
	if !bytes.Equal(originalFingerprint, restoredFingerprint) {
		t.Fatal("the restored identity must be the same identity")
	}
}

// TestPQRefusesShortFixedWidthInputs is the Go half of the guard that matters most in this ABI.
//
// `cn_pq_prekey_bundle_new` and `cn_pq_accept_initial` copy 32 bytes from their key pointers without
// being able to measure them, so a short slice is a pointer whose following bytes belong to somebody
// else — and for the bundle that residue is signed and handed to peers. Refusing here is the only
// behaviour consistent with the rest of the package.
func TestPQRefusesShortFixedWidthInputs(t *testing.T) {
	identity, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	defer identity.Free()

	validSecret := newSecret(t)
	for _, length := range []int{0, 1, 5, 31, 33, 64} {
		short := make([]byte, length)

		if _, err := NewPreKeyBundle(identity, 9, validSecret, &OneTimePreKey{ID: 1, Public: short}); err == nil {
			t.Errorf("a %d-byte one-time prekey public must be refused", length)
		}
		if _, err := NewPreKeyBundle(identity, 9, short, nil); err == nil {
			t.Errorf("a %d-byte signed prekey secret must be refused", length)
		}
		if _, err := AcceptInitial(identity, 9, short, nil, make([]byte, InitialMessageBytes)); err == nil {
			t.Errorf("a %d-byte signed prekey secret must be refused by AcceptInitial", length)
		}
		if err := requireLength("wrap key", short, 32); (err == nil) != (length == 32) {
			t.Errorf("requireLength disagreed for %d bytes", length)
		}
	}

	if _, err := IdentityFromSeed(make([]byte, 127)); err == nil {
		t.Error("a 127-byte identity seed must be refused")
	}
}

func TestPQPreKeyStoreRefusesDuplicates(t *testing.T) {
	store, err := NewPreKeyStore()
	if err != nil {
		t.Fatalf("NewPreKeyStore: %v", err)
	}
	defer store.Free()

	public, err := store.Generate(7)
	if err != nil {
		t.Fatalf("store.Generate: %v", err)
	}
	if len(public) != X25519KeyBytes {
		t.Fatalf("a one-time prekey public is %d bytes, got %d", X25519KeyBytes, len(public))
	}

	if _, err := store.Generate(7); !errors.Is(err, &Error{Code: ErrPreKeyDuplicate}) {
		t.Fatalf("generating an id twice must return ErrPreKeyDuplicate, got %v", err)
	}

	if err := store.Insert(8, newSecret(t)); err != nil {
		t.Fatalf("store.Insert: %v", err)
	}
	if err := store.Insert(8, newSecret(t)); !errors.Is(err, &Error{Code: ErrPreKeyDuplicate}) {
		t.Fatalf("inserting an id twice must return ErrPreKeyDuplicate, got %v", err)
	}
}

func TestPQFreedHandlesRefuseUse(t *testing.T) {
	identity, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	identity.Free()
	identity.Free() // idempotent: the wrapper drops its handle, so no double free reaches native

	if _, err := identity.Fingerprint(); err == nil || !strings.Contains(err.Error(), "already freed") {
		t.Fatalf("a freed identity must refuse to fingerprint, got %v", err)
	}
}
