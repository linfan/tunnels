package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tun/internal/file"
	"tun/internal/mapping"
	"tun/internal/testutil"
)

// --e2e=required must be enforced by the target as well as by the initiator:
// a peer that sends a plaintext OPEN must be refused.
func TestE2ERequiredIsEnforcedByTheTarget(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	dirA := t.TempDir()
	dirB := t.TempDir()

	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{
		E2E:       "off",
		FileLocal: []string{dirA + ":rw"},
	})
	b := c.Node("db-host", testutil.NodeOptions{
		E2E:         "required",
		Exports:     []string{"127.0.0.1:" + echo.PortString()},
		FileExports: []string{dirB + ":rw"},
	})
	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})

	// The validation probe must be refused by the target.
	_, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  testutil.FreePort(t),
		TargetPort: echo.Port,
	})
	var mErr *mapping.APIError
	if !errors.As(err, &mErr) || mErr.Code != "validate_failed" {
		t.Fatalf("want validate_failed, got %v (%T)", err, err)
	}
	if mErr.Details["target_code"] != "e2e_unsupported" {
		t.Fatalf("want target_code e2e_unsupported, got %v", mErr.Details)
	}

	// Without validation the mapping exists, but every connection is refused.
	local := testutil.FreePort(t)
	validate := false
	mp, created, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: echo.Port,
		Validate:   &validate,
	})
	if err != nil || !created {
		t.Fatalf("create without validation: %v %v", created, err)
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(int(local)), 5*time.Second)
	if err != nil {
		t.Fatalf("dial mapping: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, _ := io.ReadAll(conn)
	conn.Close()
	if len(got) != 0 {
		t.Fatalf("the target must refuse a plaintext stream, got %q", got)
	}
	testutil.WaitFor(t, "the refusal is recorded", func() bool {
		snap, ok := a.App.Mappings.Get(mp.ID)
		return ok && snap.Stats.RejectedConnections > 0 &&
			snap.Stats.LastError != nil && snap.Stats.LastError.Code == "e2e_unsupported"
	})

	// A file push must be refused as well.
	src := filepath.Join(dirA, "src.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dirB, "x.bin")
	_, err = a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src,
		Wait:       true,
	})
	var fErr *file.APIError
	if !errors.As(err, &fErr) || fErr.Code != "e2e_unsupported" {
		t.Fatalf("want e2e_unsupported, got %v (%T)", err, err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("a refused push must not create the destination")
	}
}
