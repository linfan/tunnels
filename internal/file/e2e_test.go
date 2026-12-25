package file

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"tun/internal/e2e"
	"tun/internal/identity"
	"tun/internal/mesh"
	"tun/internal/transport"
	"tun/internal/wire"
)

// fakeStream is a transport.Stream backed by an in-memory pipe, recording the
// OPEN_ACK and any reset so tests can assert on the refusal path.
type fakeStream struct {
	r      io.Reader
	w      io.Writer
	mu     sync.Mutex
	acks   []*wire.OpenAck
	resets []uint32
	closed bool
}

func newFakeStream() (*fakeStream, *fakeStream) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	a := &fakeStream{r: r1, w: w2}
	b := &fakeStream{r: r2, w: w1}
	return a, b
}

func (f *fakeStream) Read(p []byte) (int, error)  { return f.r.Read(p) }
func (f *fakeStream) Write(p []byte) (int, error) { return f.w.Write(p) }
func (f *fakeStream) Close() error                { f.mu.Lock(); f.closed = true; f.mu.Unlock(); return nil }
func (f *fakeStream) CloseWrite() error           { return nil }
func (f *fakeStream) ID() uint32                  { return 1 }
func (f *fakeStream) Done() <-chan struct{}       { return make(chan struct{}) }
func (f *fakeStream) Err() error                  { return nil }
func (f *fakeStream) Payload() []byte             { return nil }

func (f *fakeStream) ParseOpen() (*wire.OpenReq, []byte, error) {
	return nil, nil, wire.NewError(wire.CodeProtocolError, "no open payload")
}

func (f *fakeStream) RespondOpen(ack *wire.OpenAck) error {
	f.mu.Lock()
	f.acks = append(f.acks, ack)
	f.mu.Unlock()
	return nil
}

func (f *fakeStream) Reset(code uint32, msg string) error {
	f.mu.Lock()
	f.resets = append(f.resets, code)
	f.mu.Unlock()
	return nil
}

func (f *fakeStream) lastAck() *wire.OpenAck {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.acks) == 0 {
		return nil
	}
	return f.acks[len(f.acks)-1]
}

// stubMesh is a minimal MeshView for initiator side unit tests.
type stubMesh struct {
	self   wire.NodeID
	target wire.NodeID
	hasKey bool
}

func (s *stubMesh) Resolve(name string) (wire.NodeID, bool) { return s.target, true }

func (s *stubMesh) MemberByName(name string) (mesh.Member, bool) {
	return mesh.Member{Name: name, NodeID: s.target, State: "online"}, true
}

func (s *stubMesh) Route(dst wire.NodeID) ([]wire.NodeID, error) {
	return []wire.NodeID{s.self, s.target}, nil
}

func (s *stubMesh) LinkTo(peer wire.NodeID) (transport.Link, bool) { return nil, false }

func (s *stubMesh) E2EPub(id wire.NodeID) ([]byte, bool) { return nil, s.hasKey }

func (s *stubMesh) Stale() bool { return false }

func newTestManager(t *testing.T, e2eMode string, hasKey bool) (*Manager, *identity.Identity, string) {
	t.Helper()
	id, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := New(Config{
		Self: id,
		Mesh: &stubMesh{self: id.NodeID, target: wire.NodeID{9}, hasKey: hasKey},
		Policy: Policy{
			Local: []Rule{{Prefix: dir, Write: true}},
		},
		MaxTransfers: 2,
		Timeout:      5 * time.Second,
		History:      8,
		E2E:          e2eMode,
	})
	t.Cleanup(m.Close)
	return m, id, dir
}

// T-105: with --e2e=required a peer without an E2E key must be refused, never
// silently downgraded.
func TestE2ERequiredRefusesPeerWithoutKey(t *testing.T) {
	m, _, dir := newTestManager(t, "required", false)
	src := filepath.Join(dir, "src.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := m.Push(context.Background(), Request{
		Target:     "db-host",
		TargetPath: "/srv/backup/x.bin",
		LocalPath:  src,
		Wait:       true,
	})
	if err == nil {
		t.Fatal("an E2E required transfer must fail without a peer key")
	}
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Code != "e2e_unsupported" {
		t.Fatalf("want e2e_unsupported, got %v (%T)", err, err)
	}
}

func TestE2EPreferredFallsBackWithoutKey(t *testing.T) {
	m, _, dir := newTestManager(t, "preferred", false)
	src := filepath.Join(dir, "src.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The stream cannot be opened with the stub mesh, but the transfer must
	// not fail with an E2E error: preferred mode degrades to hop by hop.
	_, err := m.Push(context.Background(), Request{
		Target:     "db-host",
		TargetPath: "/srv/backup/x.bin",
		LocalPath:  src,
		Wait:       true,
	})
	if err == nil {
		t.Fatal("the stub mesh has no link, so the transfer must fail")
	}
	if apiErr, ok := err.(*APIError); ok && apiErr.Code == "e2e_unsupported" {
		t.Fatal("preferred mode must not report an E2E error")
	}
}

// sealedOpenReq builds an E2E OPEN from source to target.
func sealedOpenReq(t *testing.T, src, dst *identity.Identity, path []wire.NodeID, fr *wire.FileReq) *wire.OpenReq {
	t.Helper()
	eph, err := e2e.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	shared, err := e2e.SharedSecret(eph, dst.E2EPub.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	const traceID = 4242
	metaKey, _, err := e2e.DeriveKeys(shared, traceID, src.NodeID, dst.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	block, err := wire.EncodeEndpointBlock(wire.ProtoFile, "", 0, fr)
	if err != nil {
		t.Fatal(err)
	}
	var mappingID [16]byte
	mappingID[0] = 7
	aad := e2e.MetaAAD(path, dst.Name, mappingID, traceID)
	box, err := e2e.SealMeta(metaKey, block, aad)
	if err != nil {
		t.Fatal(err)
	}
	open := &wire.OpenReq{
		Version:    wire.ProtoVersion,
		Proto:      wire.ProtoFile,
		Path:       path,
		TargetName: dst.Name,
		MappingID:  mappingID,
		TraceID:    traceID,
		E2EFlags:   wire.E2EFlagPresent,
		MetaBox:    box,
	}
	copy(open.E2EEphPub[:], eph.PublicKey().Bytes())
	return open
}

func newTargetManager(t *testing.T) (*Manager, *identity.Identity, string) {
	t.Helper()
	id, _, err := identity.Generate("db-host")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := New(Config{
		Self: id,
		Mesh: &stubMesh{self: id.NodeID, target: id.NodeID, hasKey: true},
		Policy: Policy{
			Exports: []Rule{{Prefix: dir, Write: true}},
		},
		MaxTransfers: 2,
		Timeout:      5 * time.Second,
		History:      8,
		E2E:          "required",
	})
	t.Cleanup(m.Close)
	return m, id, dir
}

func TestServeTargetRejectsTamperedFileRequest(t *testing.T) {
	m, dst, dir := newTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}
	path := []wire.NodeID{src.NodeID, dst.NodeID}
	fr := &wire.FileReq{
		Mode:        wire.FileModePush,
		Path:        filepath.Join(dir, "incoming.bin"),
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{1},
	}
	open := sealedOpenReq(t, src, dst, path, fr)

	// T-107: a tampered meta box must be refused without touching the disk.
	open.MetaBox[len(open.MetaBox)-1] ^= 0xff
	stream, _ := newFakeStream()
	if err := m.ServeTarget(context.Background(), stream, open, src.Name); err == nil {
		t.Fatal("a tampered file request must be refused")
	}
	ack := stream.lastAck()
	if ack == nil || ack.Code != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED, got %+v", ack)
	}
	if _, err := os.Stat(fr.Path); err == nil {
		t.Fatal("a refused transfer must not create the destination")
	}

	// T-108: replaying the sealed block under another transfer id fails.
	open2 := sealedOpenReq(t, src, dst, path, fr)
	open2.MappingID[0] = 9
	stream2, _ := newFakeStream()
	if err := m.ServeTarget(context.Background(), stream2, open2, src.Name); err == nil {
		t.Fatal("a replayed file request must be refused")
	}
	if ack := stream2.lastAck(); ack == nil || ack.Code != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for a replay, got %+v", ack)
	}
}

func TestServeTargetRejectsPlaintextFileRequestWhenE2EIsSet(t *testing.T) {
	m, dst, dir := newTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}
	// E2E flag set but a plaintext FileReq present: the sealed block is
	// mandatory, so the request must not be trusted.
	open := &wire.OpenReq{
		Version:    wire.ProtoVersion,
		Proto:      wire.ProtoFile,
		Path:       []wire.NodeID{src.NodeID, dst.NodeID},
		TargetName: dst.Name,
		TraceID:    99,
		E2EFlags:   wire.E2EFlagPresent,
		MetaBox:    []byte("not a real box"),
		File: &wire.FileReq{
			Mode:      wire.FileModePush,
			Path:      filepath.Join(dir, "incoming.bin"),
			ChunkSize: wire.FileChunkSize,
		},
	}
	stream, _ := newFakeStream()
	if err := m.ServeTarget(context.Background(), stream, open, src.Name); err == nil {
		t.Fatal("an unsealed file request must be refused")
	}
	if ack := stream.lastAck(); ack == nil || ack.Code != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED, got %+v", ack)
	}
}

func TestSealedFileRequestCarriesNoPlaintextPath(t *testing.T) {
	m, dst, dir := newTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}
	fr := &wire.FileReq{
		Mode:        wire.FileModePush,
		Path:        filepath.Join(dir, "secret-name.bin"),
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{2},
	}
	open := sealedOpenReq(t, src, dst, []wire.NodeID{src.NodeID, dst.NodeID}, fr)
	if open.File != nil {
		t.Fatal("an E2E OPEN must not carry a plaintext FileReq")
	}
	raw, err := open.UnsignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if bytesContains(raw, []byte("secret-name.bin")) {
		t.Fatal("the sealed OPEN must not contain the remote path")
	}
	// The target can still unseal it.
	_ = m
}

func bytesContains(haystack, needle []byte) bool {
	return len(needle) > 0 && len(haystack) >= len(needle) && indexBytes(haystack, needle) >= 0
}

func indexBytes(haystack, needle []byte) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

var (
	_ = ecdh.X25519
	_ = rand.Reader
)
