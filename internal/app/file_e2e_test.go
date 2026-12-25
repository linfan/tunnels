package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"tun/internal/file"
	"tun/internal/testutil"
)

// capture collects everything a relay forwards.
type capture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *capture) add(p []byte) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
}

func (c *capture) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func (c *capture) reset() {
	c.mu.Lock()
	c.buf.Reset()
	c.mu.Unlock()
}

// e2eCluster builds node-a -> node-b (relay) -> node-c.
func e2eCluster(t *testing.T, e2eMode string) (*testutil.Node, *testutil.Node, *testutil.Node, string, string, *capture) {
	t.Helper()
	dirA := t.TempDir()
	dirC := t.TempDir()

	c := testutil.NewTrustCluster(t, "node-a", "node-b", "node-c")
	a := c.Node("node-a", testutil.NodeOptions{
		E2E:       e2eMode,
		FileLocal: []string{dirA + ":rw"},
	})
	b := c.Node("node-b", testutil.NodeOptions{E2E: e2eMode})
	cc := c.Node("node-c", testutil.NodeOptions{
		E2E:         e2eMode,
		FileExports: []string{dirC + ":rw"},
	})

	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	cc.Connect(t, addr)
	testutil.WaitFor(t, "a reaches c through b", func() bool {
		mem, ok := a.App.Mesh.MemberByName("node-c")
		return ok && mem.State == "online" && mem.Hop == 2
	})

	cap := &capture{}
	b.App.Proxy.SetRelayTap(func(_ string, _ bool, p []byte) { cap.add(p) })
	return a, b, cc, dirA, dirC, cap
}

const fileMarker = "SECRET-FILE-CONTENT-MARKER-9f3a7c"
const pathMarker = "secret-remote-path-marker.bin"

func writeMarkedFile(t *testing.T, path string) []byte {
	t.Helper()
	data := []byte(strings.Repeat(fileMarker, 4096))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFileTransferE2EThroughRelayHidesPathAndContent(t *testing.T) {
	a, _, _, dirA, dirC, cap := e2eCluster(t, "required")

	src := filepath.Join(dirA, "source.bin")
	data := writeMarkedFile(t, src)
	dst := filepath.Join(dirC, pathMarker)

	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "node-c",
		TargetPath: dst,
		LocalPath:  src,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if tr.State != file.StateDone {
		t.Fatalf("state = %s (%+v)", tr.State, tr.Error)
	}
	if !tr.E2E {
		t.Fatal("the transfer must report end to end encryption")
	}
	landed, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(landed)
	if hex.EncodeToString(sum[:]) != tr.SHA256 {
		t.Fatal("landed file does not match the reported checksum")
	}
	if !bytes.Equal(landed, data) {
		t.Fatal("landed content mismatch")
	}

	// T-198: the relay must not see the path or the content.
	forwarded := cap.bytes()
	if len(forwarded) == 0 {
		t.Fatal("the relay tap captured nothing")
	}
	if bytes.Contains(forwarded, []byte(pathMarker)) {
		t.Fatal("the relay saw the remote file path")
	}
	if bytes.Contains(forwarded, []byte(filepath.Base(src))) {
		t.Fatal("the relay saw the local file name")
	}
	if bytes.Contains(forwarded, []byte(fileMarker)) {
		t.Fatal("the relay saw file content")
	}

	// Pull must be encrypted as well.
	cap.reset()
	back := filepath.Join(dirA, "pulled.bin")
	tr2, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "node-c",
		TargetPath: dst,
		LocalPath:  back,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if tr2.State != file.StateDone || !tr2.E2E {
		t.Fatalf("pull transfer = %+v", tr2)
	}
	pulled, err := os.ReadFile(back)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pulled, data) {
		t.Fatal("pulled content mismatch")
	}
	forwarded = cap.bytes()
	if bytes.Contains(forwarded, []byte(fileMarker)) || bytes.Contains(forwarded, []byte(pathMarker)) {
		t.Fatal("the relay saw plaintext during an encrypted pull")
	}
}

// Control case: with E2E off the relay does see the path and the content,
// which proves the capture assertions above are meaningful.
func TestFileTransferWithoutE2EIsVisibleToRelay(t *testing.T) {
	a, _, _, dirA, dirC, cap := e2eCluster(t, "off")

	src := filepath.Join(dirA, "source.bin")
	writeMarkedFile(t, src)
	dst := filepath.Join(dirC, pathMarker)

	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "node-c",
		TargetPath: dst,
		LocalPath:  src,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if tr.State != file.StateDone {
		t.Fatalf("state = %s (%+v)", tr.State, tr.Error)
	}
	if tr.E2E {
		t.Fatal("the transfer must not report end to end encryption")
	}

	forwarded := cap.bytes()
	if !bytes.Contains(forwarded, []byte(pathMarker)) {
		t.Fatal("without E2E the relay is expected to see the remote path")
	}
	if !bytes.Contains(forwarded, []byte(fileMarker)) {
		t.Fatal("without E2E the relay is expected to see file content")
	}
}

// Direct (single hop) transfers must work with E2E too.
func TestFileTransferE2EDirect(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	c := testutil.NewTrustCluster(t, "node-a", "node-b")
	a := c.Node("node-a", testutil.NodeOptions{
		E2E:       "required",
		FileLocal: []string{dirA + ":rw"},
	})
	b := c.Node("node-b", testutil.NodeOptions{
		E2E:         "required",
		FileExports: []string{dirB + ":rw"},
	})
	addr := b.Listen(t, "udp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "a sees b", func() bool {
		mem, ok := a.App.Mesh.MemberByName("node-b")
		return ok && mem.State == "online"
	})

	src := filepath.Join(dirA, "src.bin")
	data := writeMarkedFile(t, src)
	dst := filepath.Join(dirB, "dst.bin")

	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "node-b",
		TargetPath: dst,
		LocalPath:  src,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("push over QUIC: %v", err)
	}
	if tr.State != file.StateDone || !tr.E2E {
		t.Fatalf("transfer = %+v", tr)
	}
	landed, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(landed, data) {
		t.Fatal("content mismatch")
	}
}
