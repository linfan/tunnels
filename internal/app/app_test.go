package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"tun/internal/app"
	"tun/internal/mapping"
	"tun/internal/testutil"
	"tun/internal/wire"
)

func echoRoundTrip(t *testing.T, port uint16, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(int(port)), 5*time.Second)
	if err != nil {
		t.Fatalf("dial local mapping port: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return got
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestMappingThroughTunnel(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("db-host", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
	})

	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})

	local := testutil.FreePort(t)
	mp, created, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: echo.Port,
	})
	if err != nil {
		t.Fatalf("create: %v (%T %+v)", err, err, err)
	}
	if !created || !mp.Validated || mp.State != mapping.StateReady {
		t.Fatalf("unexpected mapping: %+v", mp)
	}

	payload := make([]byte, 128<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	got := echoRoundTrip(t, local, payload)
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	// The bridge is still closing after the client read its last byte, so the
	// counters are only final once the connection is gone.
	testutil.WaitFor(t, "the connection finished", func() bool {
		snap, ok := a.App.Mappings.Get(mp.ID)
		return ok && snap.Stats.ActiveConnections == 0 &&
			snap.Stats.BytesFromLocal > 0 && snap.Stats.BytesToLocal > 0
	})
	snap, _ := a.App.Mappings.Get(mp.ID)
	if snap.Stats.TotalConnections != 1 {
		t.Fatalf("total connections = %d", snap.Stats.TotalConnections)
	}

	// The mapping record must be visible on the target instance.
	testutil.WaitFor(t, "map record propagated", func() bool {
		for _, m := range b.App.Mesh.Maps() {
			if m.ID == mp.ID {
				return true
			}
		}
		return false
	})

	res, err := a.App.Mappings.Delete(context.Background(), mp.ID)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !res.Deleted {
		t.Fatalf("delete result: %+v", res)
	}
	// The port must be released immediately.
	ln, err := net.Listen("tcp", "127.0.0.1:"+itoa(int(local)))
	if err != nil {
		t.Fatalf("port was not released: %v", err)
	}
	ln.Close()
}

func TestMappingOverQUIC(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("db-host", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
	})

	addr := b.Listen(t, "udp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B over QUIC", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})

	local := testutil.FreePort(t)
	if _, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: echo.Port,
	}); err != nil {
		if apiErr, ok := err.(*mapping.APIError); ok {
			t.Fatalf("create: %v details=%v", err, apiErr.Details)
		}
		t.Fatalf("create: %v (%T)", err, err)
	}
	payload := []byte("quic payload")
	if got := echoRoundTrip(t, local, payload); !bytes.Equal(got, payload) {
		t.Fatalf("got %q", got)
	}
}

func TestMappingThroughRelay(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "relay-b", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("relay-b", testutil.NodeOptions{})
	cc := c.Node("db-host", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
	})

	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	cc.Connect(t, addr)
	testutil.WaitFor(t, "A reaches C in two hops", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online" && mem.Hop == 2
	})

	local := testutil.FreePort(t)
	if _, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: echo.Port,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	payload := bytes.Repeat([]byte("relayed"), 4096)
	if got := echoRoundTrip(t, local, payload); !bytes.Equal(got, payload) {
		t.Fatalf("relayed payload mismatch (%d bytes)", len(got))
	}
}

// T-73: an unexported target port is refused at validation time.
func TestMappingTargetNotExported(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("db-host", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:1"},
	})
	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})

	_, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  testutil.FreePort(t),
		TargetPort: echo.Port,
	})
	if err == nil {
		t.Fatal("an unexported port must be refused")
	}
	apiErr, ok := err.(*mapping.APIError)
	if !ok || apiErr.Code != "validate_failed" {
		t.Fatalf("want validate_failed, got %v", err)
	}
	if apiErr.Details["target_code"] != "port_not_exported" {
		t.Fatalf("target code = %v", apiErr.Details["target_code"])
	}
	// No mapping may have been created.
	if len(a.App.Mappings.List(mapping.ScopeLocal, mapping.Filter{})) != 0 {
		t.Fatal("a failed validation must not leave a mapping behind")
	}
}

// T-84: a mapping may point at this instance and bypasses the tunnel.
func TestMappingSelfTarget(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a")
	a := c.Node("client-a", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
	})

	local := testutil.FreePort(t)
	mp, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "client-a",
		LocalPort:  local,
		TargetPort: echo.Port,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if mp.State != mapping.StateReady {
		t.Fatalf("state = %s", mp.State)
	}
	payload := []byte("self mapped")
	if got := echoRoundTrip(t, local, payload); !bytes.Equal(got, payload) {
		t.Fatalf("got %q", got)
	}
}

// T-85 / T-68 / T-69: self loop, idempotency and port conflicts.
func TestMappingValidationRules(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a")
	a := c.Node("client-a", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
	})

	local := testutil.FreePort(t)
	if _, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "client-a",
		LocalPort:  local,
		TargetPort: local,
	}); err == nil {
		t.Fatal("a self loop must be refused")
	}

	first, created, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "client-a",
		LocalPort:  local,
		TargetPort: echo.Port,
	})
	if err != nil || !created {
		t.Fatalf("create: %v", err)
	}
	again, created, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "client-a",
		LocalPort:  local,
		TargetPort: echo.Port,
	})
	if err != nil {
		t.Fatalf("idempotent create failed: %v", err)
	}
	if created || again.ID != first.ID {
		t.Fatalf("idempotent create must return the same mapping: %+v", again)
	}

	// A different target on the same local port must conflict.
	if _, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "client-a",
		LocalPort:  local,
		TargetPort: echo.Port + 1,
	}); err == nil {
		t.Fatal("a conflicting mapping must be refused")
	}

	// Invalid inputs.
	for _, bad := range []mapping.CreateRequest{
		{Target: "bad name", LocalPort: 1, TargetPort: 1},
		{Target: "client-a", LocalPort: 0, TargetPort: 1},
		{Target: "client-a", LocalPort: 1, TargetPort: 0},
		{Target: "client-a", LocalPort: 1, TargetPort: 1, BindAddr: "not-an-ip"},
		{Target: "client-a", LocalPort: 1, TargetPort: 1, TargetHost: "bad host"},
	} {
		if _, _, err := a.App.Mappings.Create(context.Background(), bad); err == nil {
			t.Fatalf("invalid request must be refused: %+v", bad)
		}
	}
}

// T-78: with validate=false the mapping is created and connections fail fast.
func TestMappingWithoutValidation(t *testing.T) {
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("db-host", testutil.NodeOptions{Exports: []string{"127.0.0.1:1-65535"}})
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
		TargetPort: 1,
		Validate:   &validate,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if mp.Validated {
		t.Fatal("validated must be false")
	}

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(int(local)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("x"))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("a connection to a dead target must fail")
	}
	conn.Close()

	testutil.WaitFor(t, "last error recorded", func() bool {
		snap, ok := a.App.Mappings.Get(mp.ID)
		return ok && snap.Stats.LastError != nil && snap.Stats.RejectedConnections > 0
	})
}

// T-92: deleting a mapping releases the port immediately and drains live
// connections instead of cutting them.
func TestMappingDeleteDrainsConnections(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a")
	a := c.Node("client-a", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
		Extra: func(cfg *app.Config) {
			cfg.DrainTimeout = 5 * time.Second
		},
	})

	local := testutil.FreePort(t)
	mp, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "client-a",
		LocalPort:  local,
		TargetPort: echo.Port,
	})
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", "127.0.0.1:"+itoa(int(local)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}

	type deleteResult struct {
		res *mapping.DeleteResult
		err error
	}
	done := make(chan deleteResult, 1)
	go func() {
		res, err := a.App.Mappings.Delete(context.Background(), mp.ID)
		done <- deleteResult{res, err}
	}()

	// The listener is closed immediately: new connections are refused.
	testutil.WaitFor(t, "listener closed", func() bool {
		c2, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(int(local)), 200*time.Millisecond)
		if err == nil {
			c2.Close()
			return false
		}
		return true
	})

	// The existing connection keeps working while the mapping drains.
	if _, err := conn.Write([]byte("still here")); err != nil {
		t.Fatalf("existing connection must survive the delete: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 10)); err != nil {
		t.Fatalf("existing connection must survive the delete: %v", err)
	}

	conn.Close()
	select {
	case out := <-done:
		if out.err != nil {
			t.Fatalf("delete: %v", out.err)
		}
		if !out.res.Deleted || out.res.Forced != 0 {
			t.Fatalf("delete result = %+v", out.res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("delete did not finish after the connection drained")
	}

	if _, ok := a.App.Mappings.Get(mp.ID); ok {
		t.Fatal("the mapping must be gone")
	}
}

func TestMappingListScopes(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{})
	b := c.Node("db-host", testutil.NodeOptions{
		Exports: []string{"127.0.0.1:" + echo.PortString()},
	})
	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})

	if _, _, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
		Target:     "db-host",
		LocalPort:  testutil.FreePort(t),
		TargetPort: echo.Port,
	}); err != nil {
		t.Fatal(err)
	}

	local := a.App.Mappings.List(mapping.ScopeLocal, mapping.Filter{})
	if len(local) != 1 {
		t.Fatalf("local scope = %d mappings", len(local))
	}
	testutil.WaitFor(t, "network scope sees the mapping", func() bool {
		return len(b.App.Mappings.List(mapping.ScopeNetwork, mapping.Filter{})) == 1
	})
	filtered := a.App.Mappings.List(mapping.ScopeLocal, mapping.Filter{Target: "nobody"})
	if len(filtered) != 0 {
		t.Fatalf("filter must narrow the result: %+v", filtered)
	}
}

func TestDeleteUnknownMapping(t *testing.T) {
	c := testutil.NewTrustCluster(t, "client-a")
	a := c.Node("client-a", testutil.NodeOptions{})
	_, err := a.App.Mappings.Delete(context.Background(), "m_00000000000000000000000000000000")
	if err == nil {
		t.Fatal("deleting an unknown mapping must fail")
	}
	var apiErr *mapping.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "mapping_not_found" {
		t.Fatalf("want mapping_not_found, got %v", err)
	}
}

var _ = wire.CodeOK
