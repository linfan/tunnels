package file

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/wire"
)

func newRequiredTargetManager(t *testing.T) (*Manager, *identity.Identity, string) {
	t.Helper()
	id, _, err := identity.Generate("db-host")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := New(Config{
		Self: id,
		Mesh: &stubMesh{self: id.NodeID, target: id.NodeID},
		Policy: Policy{
			Exports: []Rule{{Prefix: dir, Write: true}},
		},
		MaxTransfers: 2,
		History:      8,
		E2E:          "required",
	})
	t.Cleanup(m.Close)
	return m, id, dir
}

// A target that requires end to end encryption must refuse a plaintext file
// request instead of silently accepting it.
func TestServeTargetRefusesPlaintextWhenE2EIsRequired(t *testing.T) {
	m, dst, dir := newRequiredTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	dst1 := filepath.Join(dir, "in.bin")
	stream, wait := serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePush,
		Path:        dst1,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{1},
	}), src.Name)
	requireRefused(t, stream, wait, wire.CodeE2EUnsupported, "a plaintext push")
	if _, err := os.Stat(dst1); err == nil {
		t.Fatal("a refused push must not create the destination")
	}

	// A plaintext pull must be refused as well.
	real := filepath.Join(dir, "real.bin")
	if err := os.WriteFile(real, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	stream, wait = serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePull,
		Path:        real,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{2},
	}), src.Name)
	requireRefused(t, stream, wait, wire.CodeE2EUnsupported, "a plaintext pull")
}

// With end to end encryption off the same plaintext request is accepted.
func TestServeTargetAcceptsPlaintextWhenE2EIsOff(t *testing.T) {
	m, dst, dir := newPlainTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	real := filepath.Join(dir, "real.bin")
	if err := os.WriteFile(real, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	stream, _ := serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePull,
		Path:        real,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{3},
	}), src.Name)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ack := stream.lastAck(); ack != nil {
			if ack.Code != wire.CodeOK {
				t.Fatalf("a plaintext pull must be accepted, got %+v", ack)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the target never answered the OPEN")
}

// A sealed request still works when end to end encryption is required.
func TestServeTargetAcceptsSealedRequestWhenE2EIsRequired(t *testing.T) {
	m, dst, dir := newRequiredTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	real := filepath.Join(dir, "real.bin")
	if err := os.WriteFile(real, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	open := sealedOpenReq(t, src, dst, []wire.NodeID{src.NodeID, dst.NodeID}, &wire.FileReq{
		Mode:        wire.FileModePull,
		Path:        real,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{4},
	})
	stream, _ := serveTarget(t, m, open, src.Name)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ack := stream.lastAck(); ack != nil {
			if ack.Code != wire.CodeOK {
				t.Fatalf("a sealed pull must be accepted, got %+v", ack)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the target never answered the OPEN")
}
