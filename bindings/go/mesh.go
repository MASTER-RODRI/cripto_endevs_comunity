package cryptonugget

/*
#include <stdlib.h>
#include "cryptonugget.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// MeshNode is a `ChronoMeshNode` handle: the symmetric surface — AES-256-GCM, associated data, replay
// window, clock drift, WAL frames and dual-slot state.
//
// Two nodes built from the same seed and different ids form a mesh: what one seals, the other opens.
//
// `SealRealtime`, `OpenRealtime`, `OpenPersisted` and `IntegritySHA256` are shared and may run
// concurrently. `SealWALFrame`, `ExportDualSlotState` and `ImportDualSlotState` are exclusive and
// return an error with code `ErrConcurrentUse` if a shared call is in flight; mixing the two classes is
// refused rather than raced, and freeing with a call in flight leaks the handle on purpose instead of
// risking a use-after-free.
type MeshNode struct {
	handle *C.CnMeshHandle
}

// NewMeshNode builds a node from a 32-byte master seed.
//
// `context` is a domain separator: two applications that share a seed but not a context cannot open
// each other's packets. `bootEpoch` starts the node's epoch, and `maxTimeDriftMs` is how far a peer's
// timestamp may differ before a packet is refused.
func NewMeshNode(seed []byte, context string, nodeID uint32, bootEpoch, maxTimeDriftMs uint64) (*MeshNode, error) {
	if err := requireLength("master seed", seed, 32); err != nil {
		return nil, err
	}

	var contextPtr *C.uint8_t
	contextLen := C.size_t(0)
	if context != "" {
		encoded := []byte(context)
		contextPtr = (*C.uint8_t)(C.CBytes(encoded))
		defer C.free(unsafe.Pointer(contextPtr))
		contextLen = C.size_t(len(encoded))
	}

	var handle *C.CnMeshHandle
	// `_ex` reports why construction failed; `cn_mesh_new` collapses every cause into a nil handle.
	code := C.cn_mesh_new_ex(bytePtr(seed), C.size_t(len(seed)), contextPtr, contextLen, C.uint32_t(nodeID), C.uint64_t(bootEpoch), C.uint64_t(maxTimeDriftMs), &handle)
	if code != 0 {
		return nil, newError("cn_mesh_new_ex", code)
	}
	if handle == nil {
		return nil, fmt.Errorf("cryptonugget: cn_mesh_new_ex returned 0 without a handle")
	}
	return &MeshNode{handle: handle}, nil
}

// Free releases the native handle. It is idempotent: a second call does nothing, and every method on a
// freed node returns an error instead of reaching native code.
func (m *MeshNode) Free() {
	if m == nil || m.handle == nil {
		return
	}
	C.cn_mesh_free(m.handle)
	m.handle = nil
}

// Close is `Free` under the standard library name, so a node can be closed with `defer`.
func (m *MeshNode) Close() error {
	m.Free()
	return nil
}

func (m *MeshNode) live(op string) (*C.CnMeshHandle, error) {
	if m == nil || m.handle == nil {
		return nil, fmt.Errorf("cryptonugget: %s: mesh node was already freed", op)
	}
	return m.handle, nil
}

// SealRealtime encrypts one packet for real-time delivery. The packet is exactly `len(plaintext) +
// PacketOverhead` bytes.
func (m *MeshNode) SealRealtime(plaintext, aad []byte, nowMs uint64) ([]byte, error) {
	handle, err := m.live("seal")
	if err != nil {
		return nil, err
	}
	return sized("cn_mesh_seal_realtime", len(plaintext)+PacketOverhead, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_mesh_seal_realtime(handle, bytePtr(plaintext), C.size_t(len(plaintext)), bytePtr(aad), C.size_t(len(aad)), C.uint64_t(nowMs), buf, capacity, outLen)
	})
}

// OpenRealtime decrypts a packet that arrived over a real-time transport.
//
// The plaintext length is not knowable in advance, so this uses the documented `-16` path — which
// writes the required length — as the sizing mechanism.
func (m *MeshNode) OpenRealtime(packet, aad []byte, nowMs uint64) ([]byte, error) {
	handle, err := m.live("open")
	if err != nil {
		return nil, err
	}
	initial := len(packet)
	if initial < 64 {
		initial = 64
	}
	return sized("cn_mesh_open_realtime", initial, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_mesh_open_realtime(handle, bytePtr(packet), C.size_t(len(packet)), bytePtr(aad), C.size_t(len(aad)), C.uint64_t(nowMs), buf, capacity, outLen)
	})
}

// OpenPersisted decrypts a packet read back from storage, where the timestamp is not checked against
// the clock: the record was valid when it was written.
func (m *MeshNode) OpenPersisted(packet, aad []byte) ([]byte, error) {
	handle, err := m.live("open persisted")
	if err != nil {
		return nil, err
	}
	initial := len(packet)
	if initial < 64 {
		initial = 64
	}
	return sized("cn_mesh_open_persisted", initial, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_mesh_open_persisted(handle, bytePtr(packet), C.size_t(len(packet)), bytePtr(aad), C.size_t(len(aad)), buf, capacity, outLen)
	})
}

// SealWALFrame seals one write-ahead-log frame: a packet plus the frame header the journal needs.
func (m *MeshNode) SealWALFrame(plaintext, aad []byte, nowMs uint64) ([]byte, error) {
	handle, err := m.live("seal wal frame")
	if err != nil {
		return nil, err
	}
	// The frame header is 72 bytes plus the packet overhead; a `-16` corrects the estimate if the
	// format ever grows.
	return sized("cn_mesh_seal_wal_frame", len(plaintext)+72+PacketOverhead, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_mesh_seal_wal_frame(handle, bytePtr(plaintext), C.size_t(len(plaintext)), bytePtr(aad), C.size_t(len(aad)), C.uint64_t(nowMs), buf, capacity, outLen)
	})
}

// ExportDualSlotState serialises the dual-slot A/B container, so a checkpoint survives a crash.
//
// The size is not fixed, so this asks the native layer for it: a `0` capacity is the documented probe
// and exports nothing.
func (m *MeshNode) ExportDualSlotState() ([]byte, error) {
	handle, err := m.live("export state")
	if err != nil {
		return nil, err
	}
	return sized("cn_mesh_export_dualslot_state", 0, func(buf *C.uint8_t, capacity C.size_t, outLen *C.size_t) C.int32_t {
		return C.cn_mesh_export_dualslot_state(handle, buf, capacity, outLen)
	})
}

// ImportDualSlotState restores a container produced by `ExportDualSlotState`.
func (m *MeshNode) ImportDualSlotState(state []byte) error {
	handle, err := m.live("import state")
	if err != nil {
		return err
	}
	if code := C.cn_mesh_import_dualslot_state(handle, bytePtr(state), C.size_t(len(state))); code != 0 {
		return newError("cn_mesh_import_dualslot_state", code)
	}
	return nil
}

// IntegritySHA256 returns the 32-byte digest of the current state, which is what a checkpoint can be
// compared against after a restore.
func (m *MeshNode) IntegritySHA256() ([]byte, error) {
	handle, err := m.live("integrity")
	if err != nil {
		return nil, err
	}
	digest := make([]byte, 32)
	if code := C.cn_mesh_get_integrity_sha256(handle, bytePtr(digest)); code != 0 {
		return nil, newError("cn_mesh_get_integrity_sha256", code)
	}
	return digest, nil
}
