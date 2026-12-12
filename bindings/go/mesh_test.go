package cryptonugget

import (
	"bytes"
	"errors"
	"testing"
)

// The size constants are checked where they are used, against what the library actually produces:
// `TestMeshRoundTrip` pins the 58-byte packet overhead, `TestPQConversationInBothDirections` pins the
// 1385-byte bundle and the 2458-byte initial message, `TestPQSealedStateAndRollbackFloor` pins the sealed
// blob bounds, and `TestPQIdentitySurvivesARestartThroughItsSeed` pins the 128-byte seed.
//
// That is deliberate. A table that compares the Go constants with the C macros proves the two copies
// agree; a call that measures the output proves the buffer was big enough — which is the failure this
// package can actually have.

func TestGenerateMasterSeed(t *testing.T) {
	first, err := GenerateMasterSeed()
	if err != nil {
		t.Fatalf("GenerateMasterSeed: %v", err)
	}
	if len(first) != 32 {
		t.Fatalf("a master seed is 32 bytes, got %d", len(first))
	}

	identical := true
	for _, b := range first {
		if b != first[0] {
			identical = false
			break
		}
	}
	if identical {
		t.Error("an all-identical seed would be rejected by the crate, so this must never be one")
	}

	second, err := GenerateMasterSeed()
	if err != nil {
		t.Fatalf("GenerateMasterSeed: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Error("two draws must not repeat")
	}
}

func TestMeshRoundTrip(t *testing.T) {
	seed, err := GenerateMasterSeed()
	if err != nil {
		t.Fatalf("GenerateMasterSeed: %v", err)
	}

	sender, err := NewMeshNode(seed, "go-binding-test", 1, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode(sender): %v", err)
	}
	defer sender.Free()

	receiver, err := NewMeshNode(seed, "go-binding-test", 2, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode(receiver): %v", err)
	}
	defer receiver.Free()

	plaintext := []byte("hola desde Go")
	packet, err := sender.SealRealtime(plaintext, nil, 1_000)
	if err != nil {
		t.Fatalf("SealRealtime: %v", err)
	}
	if want := len(plaintext) + PacketOverhead; len(packet) != want {
		t.Fatalf("a v3 packet is exactly header + plaintext + tag: want %d, got %d", want, len(packet))
	}

	opened, err := receiver.OpenRealtime(packet, nil, 1_000)
	if err != nil {
		t.Fatalf("OpenRealtime: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("the peer must recover the plaintext, got %q", opened)
	}
}

func TestMeshAssociatedDataIsAuthenticated(t *testing.T) {
	seed, _ := GenerateMasterSeed()
	sender, err := NewMeshNode(seed, "go-binding-test", 1, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode: %v", err)
	}
	defer sender.Free()
	receiver, err := NewMeshNode(seed, "go-binding-test", 2, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode: %v", err)
	}
	defer receiver.Free()

	packet, err := sender.SealRealtime([]byte("secret"), []byte("tenant:acme"), 1_000)
	if err != nil {
		t.Fatalf("SealRealtime: %v", err)
	}

	// Same packet, different AAD: authentication must fail rather than decrypt under a lie.
	if _, err := receiver.OpenRealtime(packet, []byte("tenant:globex"), 1_000); !errors.Is(err, &Error{Code: ErrAuthFailed}) {
		t.Fatalf("a different AAD must be refused with ErrAuthFailed, got %v", err)
	}
}

func TestMeshTamperedPacketIsRefused(t *testing.T) {
	seed, _ := GenerateMasterSeed()
	sender, _ := NewMeshNode(seed, "go-binding-test", 1, 1, 60_000)
	defer sender.Free()
	receiver, _ := NewMeshNode(seed, "go-binding-test", 2, 1, 60_000)
	defer receiver.Free()

	packet, err := sender.SealRealtime([]byte("payload"), nil, 1_000)
	if err != nil {
		t.Fatalf("SealRealtime: %v", err)
	}
	packet[len(packet)-1] ^= 0xff

	if _, err := receiver.OpenRealtime(packet, nil, 1_000); !errors.Is(err, &Error{Code: ErrAuthFailed}) {
		t.Fatalf("a tampered packet must be refused with ErrAuthFailed, got %v", err)
	}
}

func TestMeshStateSurvivesACheckpoint(t *testing.T) {
	seed, _ := GenerateMasterSeed()
	node, err := NewMeshNode(seed, "go-binding-test", 3, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode: %v", err)
	}
	defer node.Free()

	if _, err := node.SealRealtime([]byte("before checkpoint"), nil, 1_000); err != nil {
		t.Fatalf("SealRealtime: %v", err)
	}
	digest, err := node.IntegritySHA256()
	if err != nil {
		t.Fatalf("IntegritySHA256: %v", err)
	}
	if len(digest) != 32 {
		t.Fatalf("the integrity digest is 32 bytes, got %d", len(digest))
	}

	state, err := node.ExportDualSlotState()
	if err != nil {
		t.Fatalf("ExportDualSlotState: %v", err)
	}

	restored, err := NewMeshNode(seed, "go-binding-test", 3, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode(restored): %v", err)
	}
	defer restored.Free()
	if err := restored.ImportDualSlotState(state); err != nil {
		t.Fatalf("ImportDualSlotState: %v", err)
	}

	restoredDigest, err := restored.IntegritySHA256()
	if err != nil {
		t.Fatalf("IntegritySHA256(restored): %v", err)
	}
	if !bytes.Equal(digest, restoredDigest) {
		t.Fatal("a restored state must report the digest it was saved with")
	}
}

func TestMeshRefusesAShortSeedAndAFreedNode(t *testing.T) {
	if _, err := NewMeshNode(make([]byte, 31), "go-binding-test", 1, 1, 60_000); err == nil {
		t.Fatal("a 31-byte seed must be refused before any native call")
	}

	seed, _ := GenerateMasterSeed()
	node, err := NewMeshNode(seed, "go-binding-test", 1, 1, 60_000)
	if err != nil {
		t.Fatalf("NewMeshNode: %v", err)
	}
	node.Free()
	node.Free() // idempotent: a second Free must not reach native code
	if _, err := node.SealRealtime([]byte("x"), nil, 1_000); err == nil {
		t.Fatal("a freed node must refuse to seal")
	}
}
