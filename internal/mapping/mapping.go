// Package mapping implements port mappings: local listeners, export rules,
// the mapping state machine, statistics and draining.
package mapping

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/identity"
	"tun/internal/mesh"
	"tun/internal/obs"
	"tun/internal/proxy"
	"tun/internal/target"
	"tun/internal/wire"
)

// State is the mapping lifecycle state (05 §1.1).
type State string

// Mapping states.
const (
	StateCreating          State = "creating"
	StateReady             State = "ready"
	StateTargetUnavailable State = "target_unavailable"
	StateListenerError     State = "listener_error"
	StateFailed            State = "failed"
	StateDraining          State = "draining"
)

// LastError records the most recent connection failure.
type LastError struct {
	Code    string    `json:"code"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// Stats holds mapping counters.
type Stats struct {
	ActiveConnections   int64      `json:"active_connections"`
	TotalConnections    uint64     `json:"total_connections"`
	RejectedConnections uint64     `json:"rejected_connections"`
	BytesFromLocal      uint64     `json:"bytes_from_local"`
	BytesToLocal        uint64     `json:"bytes_to_local"`
	LastError           *LastError `json:"last_error"`
}

// Mapping is the read only view of one local listener.
type Mapping struct {
	ID          string    `json:"id"`
	Owner       string    `json:"owner"`
	OwnerNodeID string    `json:"owner_node_id"`
	BindAddr    string    `json:"bind_addr"`
	LocalPort   uint16    `json:"local_port"`
	TargetName  string    `json:"target_name"`
	TargetHost  string    `json:"target_host"`
	TargetPort  uint16    `json:"target_port"`
	E2E         bool      `json:"e2e"`
	Validated   bool      `json:"validated"`
	State       State     `json:"state"`
	CreatedAt   time.Time `json:"created_at"`
	Stats       Stats     `json:"stats"`
}

// entry is the mutable runtime state of a mapping.
type entry struct {
	id          string
	owner       string
	ownerNodeID string
	bindAddr    string
	localPort   uint16
	targetName  string
	targetHost  string
	targetPort  uint16
	createdAt   time.Time

	mgr      *Manager
	listener net.Listener

	active   atomic.Int64
	total    atomic.Uint64
	rejected atomic.Uint64
	fromL    atomic.Uint64
	toL      atomic.Uint64

	mu        sync.Mutex
	state     State
	lastErr   *LastError
	conns     map[net.Conn]struct{}
	closing   bool
	e2e       bool
	validated bool
}

// snapshot returns a race free copy of the mapping.
func (e *entry) snapshot() Mapping {
	e.mu.Lock()
	state := e.state
	lastErr := e.lastErr
	e2e := e.e2e
	validated := e.validated
	e.mu.Unlock()

	return Mapping{
		ID:          e.id,
		Owner:       e.owner,
		OwnerNodeID: e.ownerNodeID,
		BindAddr:    e.bindAddr,
		LocalPort:   e.localPort,
		TargetName:  e.targetName,
		TargetHost:  e.targetHost,
		TargetPort:  e.targetPort,
		E2E:         e2e,
		Validated:   validated,
		State:       state,
		CreatedAt:   e.createdAt,
		Stats: Stats{
			ActiveConnections:   e.active.Load(),
			TotalConnections:    e.total.Load(),
			RejectedConnections: e.rejected.Load(),
			BytesFromLocal:      e.fromL.Load(),
			BytesToLocal:        e.toL.Load(),
			LastError:           lastErr,
		},
	}
}

func (e *entry) setListener(ln net.Listener) {
	e.mu.Lock()
	e.listener = ln
	e.mu.Unlock()
}

func (e *entry) closeListener() {
	e.mu.Lock()
	ln := e.listener
	e.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (e *entry) isClosing() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closing
}

func (e *entry) currentState() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

func (e *entry) setState(s State) {
	e.mu.Lock()
	e.state = s
	e.mu.Unlock()
}

func (e *entry) setLastError(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	e.lastErr = &LastError{Code: wire.APICode(wire.CodeOf(err)), Message: err.Error(), At: time.Now()}
	e.mu.Unlock()
}

func (e *entry) setValidated(v bool) {
	e.mu.Lock()
	e.validated = v
	e.mu.Unlock()
}

func (e *entry) e2eRequested() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.e2e
}

// APIError is an error with an HTTP status and a stable API code.
type APIError struct {
	Status  int
	Code    string
	Message string
	Details map[string]any
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

func apiErr(status int, code, format string, args ...any) *APIError {
	return &APIError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// CreateRequest is the create payload.
type CreateRequest struct {
	Target     string
	LocalPort  uint16
	TargetPort uint16
	BindAddr   string
	TargetHost string
	Validate   *bool
}

// DeleteResult reports the outcome of a delete.
type DeleteResult struct {
	Deleted bool
	State   State
	Drained int
	Forced  int
}

// Scope selects local or network wide queries.
type Scope string

// Query scopes.
const (
	ScopeLocal   Scope = "local"
	ScopeNetwork Scope = "network"
)

// Filter narrows a listing.
type Filter struct {
	Target string
	State  State
}

// Endpoint is the data plane entry point used by mappings.
type Endpoint interface {
	HandleEndpoint(ctx context.Context, conn net.Conn, req proxy.EndpointRequest) (fromLocal, toLocal int64, err error)
	Validate(ctx context.Context, req proxy.EndpointRequest) error
}

// MeshView is the read only mesh surface the manager needs.
type MeshView interface {
	Resolve(name string) (wire.NodeID, bool)
	MemberByName(name string) (mesh.Member, bool)
	Route(dst wire.NodeID) ([]wire.NodeID, error)
	Stale() bool
	PublishMapAdd(rec mesh.MapRecord)
	PublishMapDel(id string)
	MapsWithOwner() []mesh.OwnedMap
}

// Config configures the manager.
type Config struct {
	Self     *identity.Identity
	Mesh     MeshView
	Endpoint Endpoint

	MaxMappings        int
	MaxConnsPerMapping int
	MaxConnections     int
	AllowPublicBind    bool
	DrainTimeout       time.Duration
	ReservedPorts      map[uint16]string
	RequestE2E         bool

	Logger  *slog.Logger
	Metrics *obs.Registry
}

// Manager owns the mapping table and the local listeners.
type Manager struct {
	cfg Config

	mu       sync.Mutex
	mappings map[string]*entry
	byPort   map[string]*entry

	globalActive atomic.Int64
	openID       atomic.Uint64

	stopOnce sync.Once
	done     chan struct{}
}

// New builds a manager.
func New(cfg Config) *Manager {
	if cfg.MaxMappings <= 0 {
		cfg.MaxMappings = 128
	}
	if cfg.MaxConnsPerMapping <= 0 {
		cfg.MaxConnsPerMapping = 1024
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 16384
	}
	if cfg.DrainTimeout < 0 {
		cfg.DrainTimeout = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = obs.NewRegistry()
	}
	return &Manager{
		cfg:      cfg,
		mappings: map[string]*entry{},
		byPort:   map[string]*entry{},
		done:     make(chan struct{}),
	}
}

// Start launches the state evaluation loop.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.done:
				return
			case <-t.C:
				m.evaluateStates()
			}
		}
	}()
}

// Stop shuts every mapping down.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.done) })
	m.mu.Lock()
	ids := make([]string, 0, len(m.mappings))
	for id := range m.mappings {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_, _ = m.Delete(context.Background(), id)
	}
}

// Get returns a snapshot of a local mapping.
func (m *Manager) Get(id string) (Mapping, bool) {
	m.mu.Lock()
	mp, ok := m.mappings[id]
	m.mu.Unlock()
	if !ok {
		return Mapping{}, false
	}
	return mp.snapshot(), true
}

// List returns mappings for the requested scope.
func (m *Manager) List(scope Scope, f Filter) []Mapping {
	var out []Mapping
	if scope == ScopeLocal || scope == "" {
		m.mu.Lock()
		for _, mp := range m.mappings {
			out = append(out, mp.snapshot())
		}
		m.mu.Unlock()
	} else {
		for _, owned := range m.cfg.Mesh.MapsWithOwner() {
			rec := owned.Record
			out = append(out, Mapping{
				ID:          rec.ID,
				Owner:       owned.OwnerName,
				OwnerNodeID: owned.OwnerNodeID.String(),
				BindAddr:    rec.BindAddr,
				LocalPort:   rec.LocalPort,
				TargetName:  rec.TargetName,
				TargetHost:  rec.TargetHost,
				TargetPort:  rec.TargetPort,
				E2E:         rec.E2E,
				State:       StateReady,
				CreatedAt:   rec.CreatedAt,
			})
		}
	}
	filtered := out[:0]
	for _, mp := range out {
		if f.Target != "" && mp.TargetName != f.Target {
			continue
		}
		if f.State != "" && mp.State != f.State {
			continue
		}
		filtered = append(filtered, mp)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].ID < filtered[j].ID })
	return filtered
}

// Create validates and installs a mapping (05 §2).
func (m *Manager) Create(ctx context.Context, req CreateRequest) (Mapping, bool, error) {
	if !wire.ValidName(req.Target) {
		return Mapping{}, false, apiErr(400, "invalid_name", "target must be a valid instance name")
	}
	bindAddr := req.BindAddr
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	if err := target.ValidateBindAddr(bindAddr); err != nil {
		return Mapping{}, false, apiErr(400, "invalid_host", "bind_addr must be an IP literal")
	}
	targetHost := req.TargetHost
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	if err := target.ValidateHost(targetHost); err != nil {
		return Mapping{}, false, apiErr(400, "invalid_host", "target_host is invalid: %v", err)
	}
	if req.LocalPort == 0 || req.TargetPort == 0 {
		return Mapping{}, false, apiErr(400, "invalid_port", "ports must be between 1 and 65535")
	}

	self := m.cfg.Self
	if req.Target == self.Name && req.TargetPort == req.LocalPort && targetHost == "127.0.0.1" {
		return Mapping{}, false, apiErr(409, "self_loop", "a mapping cannot point at its own local port")
	}

	addr, err := netip.ParseAddr(bindAddr)
	if err != nil {
		return Mapping{}, false, apiErr(400, "invalid_host", "bind_addr must be an IP literal")
	}
	if !addr.IsLoopback() && !m.cfg.AllowPublicBind {
		return Mapping{}, false, apiErr(403, "bind_not_allowed", "binding a non loopback address requires --allow-public-bind")
	}
	if reason, reserved := m.cfg.ReservedPorts[req.LocalPort]; reserved {
		return Mapping{}, false, apiErr(409, "local_port_in_use", "local port %d is used by %s", req.LocalPort, reason)
	}

	validate := true
	if req.Validate != nil {
		validate = *req.Validate
	}

	// Placeholder under the lock: no network I/O while holding it.
	m.mu.Lock()
	if len(m.mappings) >= m.cfg.MaxMappings {
		m.mu.Unlock()
		return Mapping{}, false, apiErr(409, "mapping_limit", "this instance already has %d mappings", m.cfg.MaxMappings)
	}
	for _, existing := range m.mappings {
		if existing.localPort != req.LocalPort {
			continue
		}
		if existing.bindAddr == bindAddr {
			same := existing.targetName == req.Target && existing.targetHost == targetHost && existing.targetPort == req.TargetPort
			snapshot := existing.snapshot()
			m.mu.Unlock()
			if same {
				return snapshot, false, nil
			}
			return Mapping{}, false, apiErr(409, "local_port_in_use", "local port %d is already mapped", req.LocalPort)
		}
		if portsOverlap(existing.bindAddr, bindAddr) {
			m.mu.Unlock()
			return Mapping{}, false, apiErr(409, "local_port_in_use", "local port %d overlaps an existing mapping", req.LocalPort)
		}
	}
	mp := &entry{
		id:          newMappingID(),
		owner:       self.Name,
		ownerNodeID: self.NodeID.String(),
		bindAddr:    bindAddr,
		localPort:   req.LocalPort,
		targetName:  req.Target,
		targetHost:  targetHost,
		targetPort:  req.TargetPort,
		state:       StateCreating,
		createdAt:   time.Now().UTC().Truncate(time.Millisecond),
		mgr:         m,
		conns:       map[net.Conn]struct{}{},
		e2e:         m.cfg.RequestE2E,
	}
	m.mappings[mp.id] = mp
	m.byPort[portKey(bindAddr, req.LocalPort)] = mp
	m.mu.Unlock()

	rollback := func() {
		m.mu.Lock()
		delete(m.mappings, mp.id)
		delete(m.byPort, portKey(bindAddr, req.LocalPort))
		m.mu.Unlock()
		mp.closeListener()
	}
	// A delete that arrives while the mapping is still being created must win:
	// nothing may be bound, published or reported as created afterwards.
	abort := func() (Mapping, bool, error) {
		rollback()
		return Mapping{}, false, apiErr(409, "mapping_deleted", "the mapping was deleted while it was being created")
	}

	// Target availability.
	if req.Target != self.Name {
		mem, ok := m.cfg.Mesh.MemberByName(req.Target)
		if !ok {
			rollback()
			return Mapping{}, false, apiErr(404, "target_not_found", "target %q is not a member of the network", req.Target)
		}
		if mem.State != "online" {
			rollback()
			return Mapping{}, false, apiErr(409, "target_offline", "target %q is %s", req.Target, mem.State)
		}
		if m.cfg.Mesh.Stale() {
			rollback()
			return Mapping{}, false, apiErr(503, "directory_unavailable", "the network view is still synchronising")
		}
		if _, err := m.cfg.Mesh.Route(mem.NodeID); err != nil {
			rollback()
			code := "target_unreachable"
			if wire.CodeOf(err) == wire.CodeTooManyHops {
				code = "too_many_hops"
			}
			return Mapping{}, false, apiErr(409, code, "no route to %q", req.Target)
		}
	}

	if mp.isClosing() {
		return abort()
	}

	// Bind outside the lock.
	ln, err := net.Listen("tcp", net.JoinHostPort(bindAddr, strconv.Itoa(int(req.LocalPort))))
	if err != nil {
		rollback()
		if isPermissionDenied(err) {
			return Mapping{}, false, apiErr(403, "local_bind_permission_denied", "cannot bind %s:%d: permission denied", bindAddr, req.LocalPort)
		}
		if isAddrInUse(err) {
			return Mapping{}, false, apiErr(409, "local_port_unavailable", "local port %d is already in use by another process", req.LocalPort)
		}
		return Mapping{}, false, apiErr(409, "local_bind_failed", "cannot bind %s:%d", bindAddr, req.LocalPort)
	}
	mp.setListener(ln)
	if mp.isClosing() {
		return abort()
	}

	// Optional validation probe.
	if validate {
		preq := proxy.EndpointRequest{
			TargetName: req.Target,
			TargetHost: targetHost,
			TargetPort: req.TargetPort,
			MappingID:  mappingIDBytes(mp.id),
			OpenID:     m.openID.Add(1),
			TraceID:    proxy.NewTraceID(),
			E2E:        m.cfg.RequestE2E,
		}
		if err := m.cfg.Endpoint.Validate(ctx, preq); err != nil {
			rollback()
			e := apiErr(409, "validate_failed", "the target refused the mapping")
			e.Details = map[string]any{
				"target_code":    wire.APICode(wire.CodeOf(err)),
				"target_message": err.Error(),
			}
			return Mapping{}, false, e
		}
		mp.setValidated(true)
	}
	if mp.isClosing() {
		return abort()
	}

	mp.setState(StateReady)
	go m.serve(mp)
	m.publish(mp)
	return mp.snapshot(), true, nil
}

func portsOverlap(a, b string) bool {
	aa, err1 := netip.ParseAddr(a)
	bb, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return aa.IsUnspecified() || bb.IsUnspecified()
}

func portKey(addr string, port uint16) string {
	return addr + ":" + strconv.Itoa(int(port))
}

func newMappingID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "m_" + hex.EncodeToString([]byte(time.Now().String()))[:32]
	}
	return "m_" + hex.EncodeToString(b[:])
}

func mappingIDBytes(id string) [16]byte {
	var out [16]byte
	if len(id) < 34 {
		return out
	}
	raw, err := hex.DecodeString(id[2:])
	if err != nil || len(raw) != 16 {
		return out
	}
	copy(out[:], raw)
	return out
}

func isPermissionDenied(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "permission denied")
}

func isAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
}

// publish floods the mapping record for a local mapping.
func (m *Manager) publish(mp *entry) {
	m.cfg.Mesh.PublishMapAdd(mesh.MapRecord{
		ID:         mp.id,
		BindAddr:   mp.bindAddr,
		LocalPort:  mp.localPort,
		TargetName: mp.targetName,
		TargetHost: mp.targetHost,
		TargetPort: mp.targetPort,
		E2E:        mp.e2eRequested(),
		CreatedAt:  mp.createdAt,
	})
}

// serve accepts local connections for a mapping.
func (m *Manager) serve(mp *entry) {
	mp.mu.Lock()
	ln := mp.listener
	mp.mu.Unlock()
	if ln == nil {
		return
	}
	var errSince time.Time
	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			mp.mu.Lock()
			closing := mp.closing
			mp.mu.Unlock()
			if closing {
				return
			}
			if errors.Is(err, net.ErrClosed) {
				mp.setState(StateFailed)
				m.closeConns(mp)
				return
			}
			if errSince.IsZero() {
				errSince = time.Now()
			}
			if time.Since(errSince) >= 5*time.Second {
				mp.setState(StateListenerError)
			}
			time.Sleep(backoff)
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		errSince = time.Time{}
		backoff = 5 * time.Millisecond
		if mp.currentState() == StateListenerError {
			mp.setState(StateReady)
		}

		if mp.currentState() == StateTargetUnavailable {
			m.rejectConn(mp, conn, wire.NewError(wire.CodeTargetUnreachable, "target is unavailable"))
			continue
		}
		if !m.acquireSlot(mp) {
			m.rejectConn(mp, conn, wire.NewError(wire.CodeConnLimit, "connection limit reached"))
			continue
		}
		mp.mu.Lock()
		mp.conns[conn] = struct{}{}
		mp.mu.Unlock()
		mp.total.Add(1)

		go m.handleConn(mp, conn)
	}
}

// acquireSlot reserves one connection slot. Both counters are claimed with a
// compare and swap, so several accept loops can never push a limit over its
// configured value.
func (m *Manager) acquireSlot(mp *entry) bool {
	perMapping := int64(m.cfg.MaxConnsPerMapping)
	for {
		cur := mp.active.Load()
		if cur >= perMapping {
			return false
		}
		if mp.active.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	global := int64(m.cfg.MaxConnections)
	for {
		cur := m.globalActive.Load()
		if cur >= global {
			mp.active.Add(-1)
			return false
		}
		if m.globalActive.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (m *Manager) releaseSlot(mp *entry) {
	mp.active.Add(-1)
	m.globalActive.Add(-1)
}

func (m *Manager) handleConn(mp *entry, conn net.Conn) {
	defer func() {
		mp.mu.Lock()
		delete(mp.conns, conn)
		mp.mu.Unlock()
		m.releaseSlot(mp)
		conn.Close()
	}()

	req := proxy.EndpointRequest{
		TargetName: mp.targetName,
		TargetHost: mp.targetHost,
		TargetPort: mp.targetPort,
		MappingID:  mappingIDBytes(mp.id),
		OpenID:     m.openID.Add(1),
		TraceID:    proxy.NewTraceID(),
		E2E:        mp.e2eRequested(),
	}
	fromLocal, toLocal, err := m.cfg.Endpoint.HandleEndpoint(context.Background(), conn, req)
	mp.fromL.Add(uint64(fromLocal))
	mp.toL.Add(uint64(toLocal))
	if err != nil {
		mp.setLastError(err)
		mp.rejected.Add(1)
		m.cfg.Metrics.Counter("tun_mapping_conns_total", "result", wire.APICode(wire.CodeOf(err))).Inc()
		resetConn(conn)
		return
	}
	m.cfg.Metrics.Counter("tun_mapping_conns_total", "result", "ok").Inc()
}

func (m *Manager) rejectConn(mp *entry, conn net.Conn, err error) {
	mp.rejected.Add(1)
	mp.setLastError(err)
	m.cfg.Metrics.Counter("tun_mapping_conns_total", "result", wire.APICode(wire.CodeOf(err))).Inc()
	resetConn(conn)
}

func resetConn(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	conn.Close()
}

func (m *Manager) closeConns(mp *entry) int {
	mp.mu.Lock()
	conns := make([]net.Conn, 0, len(mp.conns))
	for c := range mp.conns {
		conns = append(conns, c)
	}
	mp.mu.Unlock()
	for _, c := range conns {
		resetConn(c)
	}
	return len(conns)
}

// Delete removes a mapping, releasing the port immediately and draining the
// remaining connections (05 §3).
func (m *Manager) Delete(ctx context.Context, id string) (*DeleteResult, error) {
	m.mu.Lock()
	mp, ok := m.mappings[id]
	m.mu.Unlock()
	if !ok {
		return nil, apiErr(404, "mapping_not_found", "no such mapping")
	}
	if mp.currentState() == StateDraining {
		return &DeleteResult{Deleted: false, State: StateDraining}, nil
	}

	mp.mu.Lock()
	mp.closing = true
	mp.state = StateDraining
	mp.mu.Unlock()
	mp.closeListener()
	m.cfg.Mesh.PublishMapDel(mp.id)

	drained := 0
	forced := 0
	deadline := time.Now().Add(m.cfg.DrainTimeout)
	for {
		if mp.active.Load() <= 0 {
			drained = int(mp.total.Load())
			break
		}
		if m.cfg.DrainTimeout == 0 || time.Now().After(deadline) || ctx.Err() != nil {
			forced = m.closeConns(mp)
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}

	m.mu.Lock()
	delete(m.mappings, mp.id)
	delete(m.byPort, portKey(mp.bindAddr, mp.localPort))
	m.mu.Unlock()

	m.cfg.Logger.Info("mapping deleted", "id", mp.id, "drained", drained, "forced", forced)
	return &DeleteResult{Deleted: true, State: StateDraining, Drained: drained, Forced: forced}, nil
}

// evaluateStates refreshes target availability for display.
func (m *Manager) evaluateStates() {
	m.mu.Lock()
	list := make([]*entry, 0, len(m.mappings))
	for _, mp := range m.mappings {
		list = append(list, mp)
	}
	m.mu.Unlock()

	for _, mp := range list {
		state := mp.currentState()
		if state == StateDraining || state == StateFailed || state == StateCreating {
			continue
		}
		if mp.targetName == m.cfg.Self.Name {
			mp.setState(StateReady)
			continue
		}
		mem, ok := m.cfg.Mesh.MemberByName(mp.targetName)
		if !ok || mem.State != "online" {
			mp.setState(StateTargetUnavailable)
			continue
		}
		if _, err := m.cfg.Mesh.Route(mem.NodeID); err != nil {
			mp.setState(StateTargetUnavailable)
			continue
		}
		mp.setState(StateReady)
	}
}

// LocalRecords returns the mapping records for maps_digest computation.
func (m *Manager) LocalRecords() []mesh.MapRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]mesh.MapRecord, 0, len(m.mappings))
	for _, mp := range m.mappings {
		out = append(out, mesh.MapRecord{
			ID:         mp.id,
			BindAddr:   mp.bindAddr,
			LocalPort:  mp.localPort,
			TargetName: mp.targetName,
			TargetHost: mp.targetHost,
			TargetPort: mp.targetPort,
			E2E:        mp.e2eRequested(),
			CreatedAt:  mp.createdAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
