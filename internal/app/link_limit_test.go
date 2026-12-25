package app_test

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"tun/internal/app"
	"tun/internal/mapping"
	"tun/internal/testutil"
)

// The per link stream limit must be enforced: a pooled link carries several
// sessions, so the multiplexer alone cannot bound it.
func TestLinkStreamLimitIsEnforced(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("db-host", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
		Extra:   func(cfg *app.Config) { cfg.MaxStreamsPerLink = 1 },
	})
	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})

	validate := false
	local := testutil.FreePort(t)
	mp, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: echo.Port,
		Validate:   &validate,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(local)), 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		return conn
	}

	// The first connection takes the only slot and must work.
	first := dial()
	defer first.Close()
	if _, err := first.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(first, buf); err != nil {
		t.Fatalf("the first connection must be served: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}

	// The second one must be refused while the first is open.
	second := dial()
	if _, err := second.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if tc, ok := second.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, _ := io.ReadAll(second)
	second.Close()
	if len(got) != 0 {
		t.Fatalf("the second connection must be refused, got %q", got)
	}
	testutil.WaitFor(t, "the refusal is recorded", func() bool {
		snap, ok := a.App.Mappings.Get(mp.ID)
		return ok && snap.Stats.RejectedConnections > 0 &&
			snap.Stats.LastError != nil && snap.Stats.LastError.Code == "too_many_streams"
	})

	// Once the first connection is gone the slot is free again.
	first.Close()
	var third net.Conn
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		third = dial()
		if _, err := third.Write([]byte("pong")); err == nil {
			reply := make([]byte, 4)
			if _, err := io.ReadFull(third, reply); err == nil && string(reply) == "pong" {
				third.Close()
				return
			}
		}
		third.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the slot was never released")
}
