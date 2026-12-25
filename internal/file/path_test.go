package file

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/wire"
)

// errNotRefused reports that the target accepted the request instead of
// refusing it, and is still serving the transfer.
var errNotRefused = errors.New("the target did not refuse the request")

// newPlainTargetManager builds a target side manager with end to end
// encryption off and a single read write export prefix.
func newPlainTargetManager(t *testing.T) (*Manager, *identity.Identity, string) {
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
	})
	t.Cleanup(m.Close)
	return m, id, dir
}

func plainFileOpen(src, dst *identity.Identity, fr *wire.FileReq) *wire.OpenReq {
	return &wire.OpenReq{
		Version:    wire.ProtoVersion,
		Proto:      wire.ProtoFile,
		Path:       []wire.NodeID{src.NodeID, dst.NodeID},
		TargetName: dst.Name,
		File:       fr,
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
}

// serveTarget runs ServeTarget against a draining peer, so a target that
// wrongly accepts a request can never block the test on an unread pipe. The
// returned function waits for the target to finish and reports errNotRefused
// when it keeps serving instead.
func serveTarget(t *testing.T, m *Manager, open *wire.OpenReq, source string) (*fakeStream, func() error) {
	t.Helper()
	stream, peer := newFakeStream()
	done := make(chan error, 1)
	go func() { done <- m.ServeTarget(context.Background(), stream, open, source) }()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	return stream, func() error {
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			return errNotRefused
		}
	}
}

// requireRefused asserts that the target answered the OPEN with a refusal.
func requireRefused(t *testing.T, stream *fakeStream, wait func() error, want uint32, what string) {
	t.Helper()
	err := wait()
	if err == nil || errors.Is(err, errNotRefused) {
		t.Fatalf("%s: the target accepted the request", what)
	}
	if ack := stream.lastAck(); ack == nil || ack.Code != want {
		t.Fatalf("%s: want code %d, got %+v (err %v)", what, want, ack, err)
	}
}

// A pull must not be able to read outside the exported prefix through a
// symlinked file.
func TestServeSendRefusesSymlinkOutsideExport(t *testing.T) {
	m, dst, dir := newPlainTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "escape.txt")
	symlink(t, outside, link)

	stream, wait := serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePull,
		Path:        link,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{1},
	}), src.Name)
	requireRefused(t, stream, wait, wire.CodeFileNotExported, "a symlinked file outside the export")
}

// A pull must not be able to read outside the exported prefix through a
// symlinked parent directory.
func TestServeSendRefusesSymlinkedParentOutsideExport(t *testing.T) {
	m, dst, dir := newPlainTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, outsideDir, filepath.Join(dir, "escape-dir"))

	stream, wait := serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePull,
		Path:        filepath.Join(dir, "escape-dir", "secret.txt"),
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{2},
	}), src.Name)
	requireRefused(t, stream, wait, wire.CodeFileNotExported, "a symlinked parent outside the export")
}

// A symlink that stays inside the exported prefix stays readable.
func TestServeSendAllowsSymlinkInsideExport(t *testing.T) {
	m, dst, dir := newPlainTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	real := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(real, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	symlink(t, real, link)

	stream, _ := serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePull,
		Path:        link,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{3},
	}), src.Name)
	// The peer never acknowledges the header, so the transfer stays in flight:
	// the assertion is that the OPEN was accepted.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ack := stream.lastAck(); ack != nil {
			if ack.Code != wire.CodeOK {
				t.Fatalf("a symlink inside the export must be accepted, got %+v", ack)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the target never answered the OPEN")
}

// A push must not be able to write outside the exported prefix through a
// symlinked parent directory.
func TestServeReceiveRefusesSymlinkedParentOutsideExport(t *testing.T) {
	m, dst, dir := newPlainTargetManager(t)
	src, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}

	outsideDir := t.TempDir()
	symlink(t, outsideDir, filepath.Join(dir, "escape-dir"))

	target := filepath.Join(dir, "escape-dir", "planted.bin")
	stream, wait := serveTarget(t, m, plainFileOpen(src, dst, &wire.FileReq{
		Mode:        wire.FileModePush,
		Path:        target,
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{4},
	}), src.Name)
	requireRefused(t, stream, wait, wire.CodeFileNotExported, "a symlinked parent outside the export")
	if _, err := os.Stat(target); err == nil {
		t.Fatal("a refused push must not create the destination")
	}
}

// A push must not be able to read outside the local rules through a symlink.
func TestPushRefusesSymlinkedSourceOutsideLocalRoot(t *testing.T) {
	m, _, dir := newTestManager(t, "off", false)

	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "escape.txt")
	symlink(t, outside, link)

	_, err := m.Push(context.Background(), Request{
		Target:     "db-host",
		TargetPath: "/srv/backup/x.bin",
		LocalPath:  link,
		Wait:       true,
	})
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Code != "file_local_not_allowed" {
		t.Fatalf("want file_local_not_allowed, got %v (%T)", err, err)
	}
	if list := m.List(Filter{}); len(list) != 0 {
		t.Fatalf("a refused push must not register a transfer: %+v", list)
	}
}

// A pull must not be able to write outside the local rules through a
// symlinked parent directory.
func TestPullRefusesSymlinkedParentOutsideLocalRoot(t *testing.T) {
	m, _, dir := newTestManager(t, "off", false)

	outsideDir := t.TempDir()
	symlink(t, outsideDir, filepath.Join(dir, "escape-dir"))

	_, err := m.Pull(context.Background(), Request{
		Target:     "db-host",
		TargetPath: "/srv/backup/x.bin",
		LocalPath:  filepath.Join(dir, "escape-dir", "landed.bin"),
		Wait:       true,
	})
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Code != "file_local_not_allowed" {
		t.Fatalf("want file_local_not_allowed, got %v (%T)", err, err)
	}
	if list := m.List(Filter{}); len(list) != 0 {
		t.Fatalf("a refused pull must not register a transfer: %+v", list)
	}
}
