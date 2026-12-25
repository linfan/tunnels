package mapping

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/mesh"
	"tun/internal/proxy"
	"tun/internal/wire"
)

// fakeMesh is the mesh surface a mapping manager needs, with hooks to block
// and to change the answer while a create is in flight.
type fakeMesh struct {
	mu        sync.Mutex
	member    mesh.Member
	hasMember bool
	route     []wire.NodeID
	routeErr  error
	stale     bool
	added     []mesh.MapRecord
	deleted   []string

	blockMember chan struct{}
}

func (f *fakeMesh) Resolve(name string) (wire.NodeID, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.hasMember || f.member.Name != name {
		return wire.NodeID{}, false
	}
	return f.member.NodeID, true
}

func (f *fakeMesh) MemberByName(name string) (mesh.Member, bool) {
	if f.blockMember != nil {
		<-f.blockMember
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.hasMember || f.member.Name != name {
		return mesh.Member{}, false
	}
	return f.member, true
}

func (f *fakeMesh) Route(dst wire.NodeID) ([]wire.NodeID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.route, f.routeErr
}

func (f *fakeMesh) Stale() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stale
}

func (f *fakeMesh) PublishMapAdd(rec mesh.MapRecord) {
	f.mu.Lock()
	f.added = append(f.added, rec)
	f.mu.Unlock()
}

func (f *fakeMesh) PublishMapDel(id string) {
	f.mu.Lock()
	f.deleted = append(f.deleted, id)
	f.mu.Unlock()
}

func (f *fakeMesh) MapsWithOwner() []mesh.OwnedMap { return nil }

func (f *fakeMesh) setMember(m mesh.Member, has bool) {
	f.mu.Lock()
	f.member, f.hasMember = m, has
	f.mu.Unlock()
}

func (f *fakeMesh) published() []mesh.MapRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mesh.MapRecord(nil), f.added...)
}

// fakeEndpoint is the data plane a mapping manager talks to.
type fakeEndpoint struct {
	mu       sync.Mutex
	validate func(ctx context.Context, req proxy.EndpointRequest) error
	handle   func(ctx context.Context, conn net.Conn, req proxy.EndpointRequest) (int64, int64, error)

	validations atomic.Int64
	handled     atomic.Int64
}

func (e *fakeEndpoint) Validate(ctx context.Context, req proxy.EndpointRequest) error {
	e.validations.Add(1)
	e.mu.Lock()
	fn := e.validate
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return nil
}

func (e *fakeEndpoint) HandleEndpoint(ctx context.Context, conn net.Conn, req proxy.EndpointRequest) (int64, int64, error) {
	e.handled.Add(1)
	e.mu.Lock()
	fn := e.handle
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, conn, req)
	}
	n, err := io.Copy(conn, conn)
	return n, n, err
}

func newTestManager(t *testing.T, mutate func(*Config)) (*Manager, *fakeMesh, *fakeEndpoint, *identity.Identity) {
	t.Helper()
	id, _, err := identity.Generate("node-a")
	if err != nil {
		t.Fatal(err)
	}
	target := wire.NodeID{9}
	fm := &fakeMesh{
		hasMember: true,
		member:    mesh.Member{Name: "db-host", NodeID: target, State: "online"},
		route:     []wire.NodeID{id.NodeID, target},
	}
	ep := &fakeEndpoint{}
	cfg := Config{
		Self:               id,
		Mesh:               fm,
		Endpoint:           ep,
		MaxMappings:        8,
		MaxConnsPerMapping: 8,
		MaxConnections:     32,
		DrainTimeout:       200 * time.Millisecond,
		ReservedPorts:      map[uint16]string{9: "the api"},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	m := New(cfg)
	t.Cleanup(m.Stop)
	return m, fm, ep, id
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	return port
}

func portBusy(t *testing.T, port uint16) bool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(int(port)))
	if err != nil {
		return true
	}
	ln.Close()
	return false
}

func requireAPIError(t *testing.T, err error, status int, code string) *APIError {
	t.Helper()
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want an API error, got %v (%T)", err, err)
	}
	if apiErr.Status != status || apiErr.Code != code {
		t.Fatalf("want %d %s, got %d %s (%v)", status, code, apiErr.Status, apiErr.Code, apiErr)
	}
	return apiErr
}

func TestCreateValidatesPublishesAndReleases(t *testing.T) {
	m, fm, ep, _ := newTestManager(t, nil)
	local := freePort(t)

	mp, created, err := m.Create(context.Background(), CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: 5432,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !created || !mp.Validated || mp.State != StateReady {
		t.Fatalf("mapping = %+v (created %v)", mp, created)
	}
	if ep.validations.Load() != 1 {
		t.Fatalf("validations = %d, want 1", ep.validations.Load())
	}
	if !portBusy(t, local) {
		t.Fatal("the mapping must hold its local port")
	}
	if got := fm.published(); len(got) != 1 || got[0].ID != mp.ID {
		t.Fatalf("published = %+v", got)
	}

	res, err := m.Delete(context.Background(), mp.ID)
	if err != nil || !res.Deleted {
		t.Fatalf("delete: %v %+v", err, res)
	}
	if portBusy(t, local) {
		t.Fatal("the local port must be released immediately")
	}
	if _, ok := m.Get(mp.ID); ok {
		t.Fatal("the mapping must be gone")
	}
	if len(fm.deleted) != 1 || fm.deleted[0] != mp.ID {
		t.Fatalf("withdrawals = %v", fm.deleted)
	}
}

func TestCreateRejectsInvalidRequests(t *testing.T) {
	m, _, ep, _ := newTestManager(t, nil)
	local := freePort(t)

	cases := []struct {
		name   string
		req    CreateRequest
		status int
		code   string
	}{
		{"invalid target name", CreateRequest{Target: "bad name", LocalPort: local, TargetPort: 1}, 400, "invalid_name"},
		{"bind addr is not an IP", CreateRequest{Target: "db-host", LocalPort: local, TargetPort: 1, BindAddr: "localhost"}, 400, "invalid_host"},
		{"target host is invalid", CreateRequest{Target: "db-host", LocalPort: local, TargetPort: 1, TargetHost: "bad host"}, 400, "invalid_host"},
		{"zero local port", CreateRequest{Target: "db-host", LocalPort: 0, TargetPort: 1}, 400, "invalid_port"},
		{"zero target port", CreateRequest{Target: "db-host", LocalPort: local, TargetPort: 0}, 400, "invalid_port"},
		{"self loop", CreateRequest{Target: "node-a", LocalPort: local, TargetPort: local}, 409, "self_loop"},
		{"public bind without the flag", CreateRequest{Target: "db-host", LocalPort: local, TargetPort: 1, BindAddr: "0.0.0.0"}, 403, "bind_not_allowed"},
		{"reserved port", CreateRequest{Target: "db-host", LocalPort: 9, TargetPort: 1}, 409, "local_port_in_use"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := m.Create(context.Background(), tc.req)
			requireAPIError(t, err, tc.status, tc.code)
			if len(m.List(ScopeLocal, Filter{})) != 0 {
				t.Fatal("a refused create must not leave a mapping behind")
			}
		})
	}
	if ep.validations.Load() != 0 {
		t.Fatalf("a refused create must not probe the target: %d", ep.validations.Load())
	}
}

func TestCreateRefusesUnavailableTargets(t *testing.T) {
	m, fm, _, _ := newTestManager(t, nil)

	fm.setMember(mesh.Member{}, false)
	_, _, err := m.Create(context.Background(), CreateRequest{Target: "db-host", LocalPort: freePort(t), TargetPort: 1})
	requireAPIError(t, err, 404, "target_not_found")

	fm.setMember(mesh.Member{Name: "db-host", NodeID: wire.NodeID{9}, State: "unreachable"}, true)
	_, _, err = m.Create(context.Background(), CreateRequest{Target: "db-host", LocalPort: freePort(t), TargetPort: 1})
	requireAPIError(t, err, 409, "target_offline")

	fm.setMember(mesh.Member{Name: "db-host", NodeID: wire.NodeID{9}, State: "online"}, true)
	fm.mu.Lock()
	fm.stale = true
	fm.mu.Unlock()
	_, _, err = m.Create(context.Background(), CreateRequest{Target: "db-host", LocalPort: freePort(t), TargetPort: 1})
	requireAPIError(t, err, 503, "directory_unavailable")

	fm.mu.Lock()
	fm.stale = false
	fm.routeErr = wire.NewError(wire.CodeTooManyHops, "too many hops")
	fm.mu.Unlock()
	_, _, err = m.Create(context.Background(), CreateRequest{Target: "db-host", LocalPort: freePort(t), TargetPort: 1})
	requireAPIError(t, err, 409, "too_many_hops")

	fm.mu.Lock()
	fm.routeErr = wire.NewError(wire.CodeTargetUnreachable, "no route")
	fm.mu.Unlock()
	local := freePort(t)
	_, _, err = m.Create(context.Background(), CreateRequest{Target: "db-host", LocalPort: local, TargetPort: 1})
	requireAPIError(t, err, 409, "target_unreachable")

	if portBusy(t, local) {
		t.Fatal("a refused create must not hold the local port")
	}
	if len(m.List(ScopeLocal, Filter{})) != 0 {
		t.Fatal("a refused create must not leave a mapping behind")
	}
}

func TestCreateRollsBackWhenValidationFails(t *testing.T) {
	m, fm, ep, _ := newTestManager(t, nil)
	ep.validate = func(context.Context, proxy.EndpointRequest) error {
		return wire.NewError(wire.CodePortNotExported, "not exported")
	}
	local := freePort(t)

	_, _, err := m.Create(context.Background(), CreateRequest{
		Target:     "db-host",
		LocalPort:  local,
		TargetPort: 5432,
	})
	apiErr := requireAPIError(t, err, 409, "validate_failed")
	if apiErr.Details["target_code"] != "port_not_exported" {
		t.Fatalf("details = %v", apiErr.Details)
	}
	if portBusy(t, local) {
		t.Fatal("a failed validation must release the local port")
	}
	if len(m.List(ScopeLocal, Filter{})) != 0 {
		t.Fatal("a failed validation must not leave a mapping behind")
	}
	if len(fm.published()) != 0 {
		t.Fatalf("a failed validation must not publish: %+v", fm.published())
	}
}

func TestCreateIsIdempotentAndRejectsConflicts(t *testing.T) {
	m, _, _, _ := newTestManager(t, nil)
	local := freePort(t)
	req := CreateRequest{Target: "db-host", LocalPort: local, TargetPort: 5432}

	first, created, err := m.Create(context.Background(), req)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	again, created, err := m.Create(context.Background(), req)
	if err != nil {
		t.Fatalf("idempotent repeat: %v", err)
	}
	if created || again.ID != first.ID {
		t.Fatalf("repeat = %+v (created %v)", again, created)
	}

	other := req
	other.TargetPort = 5433
	_, _, err = m.Create(context.Background(), other)
	requireAPIError(t, err, 409, "local_port_in_use")

	// A wildcard bind overlaps a loopback bind on the same port.
	m2, _, _, _ := newTestManager(t, func(cfg *Config) { cfg.AllowPublicBind = true })
	loopback := freePort(t)
	if _, _, err := m2.Create(context.Background(), CreateRequest{Target: "db-host", LocalPort: loopback, TargetPort: 1}); err != nil {
		t.Fatalf("loopback create: %v", err)
	}
	_, _, err = m2.Create(context.Background(), CreateRequest{
		Target: "db-host", LocalPort: loopback, TargetPort: 2, BindAddr: "0.0.0.0",
	})
	requireAPIError(t, err, 409, "local_port_in_use")
}

func TestCreateRespectsMaxMappings(t *testing.T) {
	m, _, _, _ := newTestManager(t, func(cfg *Config) { cfg.MaxMappings = 2 })
	for i := 0; i < 2; i++ {
		if _, _, err := m.Create(context.Background(), CreateRequest{
			Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
		}); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	_, _, err := m.Create(context.Background(), CreateRequest{
		Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
	})
	requireAPIError(t, err, 409, "mapping_limit")
}

func TestDeleteUnknownMapping(t *testing.T) {
	m, _, _, _ := newTestManager(t, nil)
	_, err := m.Delete(context.Background(), "m_00000000000000000000000000000000")
	requireAPIError(t, err, 404, "mapping_not_found")
}

// Connections that finish on their own are drained; connections that outlive
// the drain timeout are forced.
func TestDeleteDrainsThenForcesConnections(t *testing.T) {
	t.Run("drained", func(t *testing.T) {
		m, _, ep, _ := newTestManager(t, nil)
		ep.handle = func(ctx context.Context, conn net.Conn, req proxy.EndpointRequest) (int64, int64, error) {
			n, err := io.Copy(conn, conn)
			return n, n, err
		}
		mp, _, err := m.Create(context.Background(), CreateRequest{
			Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
		})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(mp.LocalPort)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			conn.Close()
		}()
		res, err := m.Delete(context.Background(), mp.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Deleted || res.Forced != 0 {
			t.Fatalf("result = %+v, want a clean drain", res)
		}
	})

	t.Run("forced", func(t *testing.T) {
		m, _, ep, _ := newTestManager(t, nil)
		release := make(chan struct{})
		defer close(release)
		ep.handle = func(ctx context.Context, conn net.Conn, req proxy.EndpointRequest) (int64, int64, error) {
			<-release
			return 0, 0, nil
		}
		mp, _, err := m.Create(context.Background(), CreateRequest{
			Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
		})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(mp.LocalPort)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// Wait until the connection is being served.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if snap, ok := m.Get(mp.ID); ok && snap.Stats.ActiveConnections == 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		res, err := m.Delete(context.Background(), mp.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Deleted || res.Forced != 1 {
			t.Fatalf("result = %+v, want one forced connection", res)
		}
	})
}

// Neither the per mapping nor the instance wide connection limit may ever be
// exceeded, however many connections arrive at once.
func TestConnectionLimitsAreNeverExceeded(t *testing.T) {
	m, _, ep, _ := newTestManager(t, func(cfg *Config) {
		cfg.MaxConnsPerMapping = 2
		cfg.MaxConnections = 3
	})
	release := make(chan struct{})
	defer close(release)
	ep.handle = func(ctx context.Context, conn net.Conn, req proxy.EndpointRequest) (int64, int64, error) {
		<-release
		return 0, 0, nil
	}

	var mappings []Mapping
	for i := 0; i < 2; i++ {
		mp, _, err := m.Create(context.Background(), CreateRequest{
			Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
		})
		if err != nil {
			t.Fatal(err)
		}
		mappings = append(mappings, mp)
	}

	var peak atomic.Int64
	stop := make(chan struct{})
	var watcher sync.WaitGroup
	watcher.Add(1)
	go func() {
		defer watcher.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if cur := m.globalActive.Load(); cur > peak.Load() {
				peak.Store(cur)
			}
			time.Sleep(time.Millisecond)
		}
	}()

	var wg sync.WaitGroup
	for _, mp := range mappings {
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func(port uint16) {
				defer wg.Done()
				conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(port)))
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.ReadAll(conn)
			}(mp.LocalPort)
		}
	}
	wg.Wait()
	close(stop)
	watcher.Wait()

	if peak.Load() > 3 {
		t.Fatalf("instance connections peaked at %d, limit is 3", peak.Load())
	}
	for _, mp := range mappings {
		snap, ok := m.Get(mp.ID)
		if !ok {
			t.Fatalf("mapping %s disappeared", mp.ID)
		}
		if snap.Stats.ActiveConnections > 2 {
			t.Fatalf("mapping %s has %d active connections, limit is 2", mp.ID, snap.Stats.ActiveConnections)
		}
		if snap.Stats.RejectedConnections == 0 {
			t.Fatalf("mapping %s rejected nothing", mp.ID)
		}
	}
}

// A mapping deleted while it is still being created must not leave a listener
// behind and must not be published.
func TestDeleteDuringCreateReleasesThePortAndPublishesNothing(t *testing.T) {
	t.Run("before the listener exists", func(t *testing.T) {
		m, fm, _, _ := newTestManager(t, nil)
		release := make(chan struct{})
		fm.blockMember = release
		local := freePort(t)

		type result struct {
			mp      Mapping
			created bool
			err     error
		}
		done := make(chan result, 1)
		go func() {
			mp, created, err := m.Create(context.Background(), CreateRequest{
				Target: "db-host", LocalPort: local, TargetPort: 5432,
			})
			done <- result{mp, created, err}
		}()

		id := waitForMapping(t, m)
		if _, err := m.Delete(context.Background(), id); err != nil {
			t.Fatalf("delete: %v", err)
		}
		close(release)

		out := <-done
		if out.err == nil {
			t.Fatal("create must fail when the mapping was deleted while it was being created")
		}
		if portBusy(t, local) {
			t.Fatal("the local port leaked")
		}
		if len(fm.published()) != 0 {
			t.Fatalf("a deleted mapping must not be published: %+v", fm.published())
		}
		if _, ok := m.Get(id); ok {
			t.Fatal("the mapping must not come back")
		}
	})

	t.Run("during validation", func(t *testing.T) {
		m, fm, ep, _ := newTestManager(t, nil)
		release := make(chan struct{})
		ep.validate = func(context.Context, proxy.EndpointRequest) error {
			<-release
			return nil
		}
		local := freePort(t)

		type result struct {
			mp      Mapping
			created bool
			err     error
		}
		done := make(chan result, 1)
		go func() {
			mp, created, err := m.Create(context.Background(), CreateRequest{
				Target: "db-host", LocalPort: local, TargetPort: 5432,
			})
			done <- result{mp, created, err}
		}()

		id := waitForMapping(t, m)
		if _, err := m.Delete(context.Background(), id); err != nil {
			t.Fatalf("delete: %v", err)
		}
		close(release)

		out := <-done
		if out.err == nil {
			t.Fatal("create must fail when the mapping was deleted while it was being created")
		}
		if portBusy(t, local) {
			t.Fatal("the local port leaked")
		}
		if len(fm.published()) != 0 {
			t.Fatalf("a deleted mapping must not be published: %+v", fm.published())
		}
	})
}

func waitForMapping(t *testing.T, m *Manager) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if list := m.List(ScopeLocal, Filter{}); len(list) == 1 {
			return list[0].ID
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the mapping never appeared")
	return ""
}

func TestEvaluateStatesTracksTargetAvailability(t *testing.T) {
	m, fm, _, _ := newTestManager(t, nil)
	mp, _, err := m.Create(context.Background(), CreateRequest{
		Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
	})
	if err != nil {
		t.Fatal(err)
	}

	fm.setMember(mesh.Member{Name: "db-host", NodeID: wire.NodeID{9}, State: "unreachable"}, true)
	m.evaluateStates()
	snap, _ := m.Get(mp.ID)
	if snap.State != StateTargetUnavailable {
		t.Fatalf("state = %s, want target_unavailable", snap.State)
	}

	fm.setMember(mesh.Member{Name: "db-host", NodeID: wire.NodeID{9}, State: "online"}, true)
	m.evaluateStates()
	snap, _ = m.Get(mp.ID)
	if snap.State != StateReady {
		t.Fatalf("state = %s, want ready", snap.State)
	}

	fm.setMember(mesh.Member{}, false)
	m.evaluateStates()
	snap, _ = m.Get(mp.ID)
	if snap.State != StateTargetUnavailable {
		t.Fatalf("state = %s, want target_unavailable", snap.State)
	}
}

// While the target is unavailable every connection is refused without
// reaching the data plane.
func TestConnectionsAreRejectedWhileTargetUnavailable(t *testing.T) {
	m, fm, ep, _ := newTestManager(t, nil)
	mp, _, err := m.Create(context.Background(), CreateRequest{
		Target: "db-host", LocalPort: freePort(t), TargetPort: 5432,
	})
	if err != nil {
		t.Fatal(err)
	}
	fm.setMember(mesh.Member{Name: "db-host", NodeID: wire.NodeID{9}, State: "unreachable"}, true)
	m.evaluateStates()

	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(mp.LocalPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	// A refused connection is reset on purpose, so the client fails at once
	// instead of waiting for a silent end of stream.
	if data, err := io.ReadAll(conn); err == nil && len(data) != 0 {
		t.Fatalf("a refused connection must not carry data: %q", data)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap, ok := m.Get(mp.ID)
		if ok && snap.Stats.RejectedConnections == 1 {
			if ep.handled.Load() != 0 {
				t.Fatalf("the data plane must not be reached: %d", ep.handled.Load())
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the refusal was never recorded")
}

func TestLocalRecordsAreSortedAndComplete(t *testing.T) {
	m, _, _, _ := newTestManager(t, nil)
	var ids []string
	for i := 0; i < 3; i++ {
		mp, _, err := m.Create(context.Background(), CreateRequest{
			Target: "db-host", LocalPort: freePort(t), TargetPort: uint16(5000 + i),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, mp.ID)
	}
	records := m.LocalRecords()
	if len(records) != 3 {
		t.Fatalf("records = %+v", records)
	}
	for i := 1; i < len(records); i++ {
		if records[i-1].ID >= records[i].ID {
			t.Fatalf("records are not sorted: %+v", records)
		}
	}
	for _, r := range records {
		if r.BindAddr != "127.0.0.1" || r.TargetName != "db-host" || r.LocalPort == 0 {
			t.Fatalf("incomplete record: %+v", r)
		}
	}
}
