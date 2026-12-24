// Package testutil provides in-process instance harnesses for tests.
package testutil

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"tun/internal/app"
	"tun/internal/file"
	"tun/internal/identity"
	"tun/internal/obs"
	"tun/internal/target"
)

// NodeOptions configures one test instance.
type NodeOptions struct {
	Name            string
	NoForward       bool
	Exports         []string
	ExportFrom      []string
	E2E             string
	Policy          string
	AllowPublicBind bool
	MaxMappings     int
	Identity        *identity.Identity
	OwnCertDER      []byte
	Extra           func(*app.Config)

	FileExports    []string
	FileExportFrom []string
	FileLocal      []string
	FileMaxRate    uint64
}

// Node is a running test instance.
type Node struct {
	Name     string
	App      *app.App
	Identity *identity.Identity
}

// Cluster creates instances that trust each other.
type Cluster struct {
	T     *testing.T
	auth  *identity.Auth
	ids   map[string]*identity.Identity
	nodes map[string]*Node
	ca    *identity.NetworkCA
}

// NewTrustCluster builds a trust-list cluster.
func NewTrustCluster(t *testing.T, names ...string) *Cluster {
	t.Helper()
	c := &Cluster{T: t, ids: map[string]*identity.Identity{}, nodes: map[string]*Node{}}
	tl := &identity.TrustList{Version: 1}
	for _, name := range names {
		id, _, err := identity.Generate(name)
		if err != nil {
			t.Fatal(err)
		}
		c.ids[name] = id
		tl.Peers = append(tl.Peers, identity.Peer{
			Name:      name,
			PublicKey: base64.StdEncoding.EncodeToString(id.Pub),
			NodeID:    id.NodeID.String(),
		})
	}
	if err := tl.Validate(); err != nil {
		t.Fatal(err)
	}
	c.auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
	return c
}

// NewNetworkCluster builds a network-key cluster.
func NewNetworkCluster(t *testing.T, names ...string) *Cluster {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	ca, err := identity.DeriveNetworkCA(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &Cluster{T: t, ids: map[string]*identity.Identity{}, nodes: map[string]*Node{}, ca: ca}
	c.auth = &identity.Auth{Mode: identity.ModeNetworkKey, CA: ca}
	for _, name := range names {
		id, _, err := identity.Generate(name)
		if err != nil {
			t.Fatal(err)
		}
		c.ids[name] = id
	}
	return c
}

// Identity returns a cluster identity by name.
func (c *Cluster) Identity(name string) *identity.Identity { return c.ids[name] }

// Node starts an instance.
func (c *Cluster) Node(name string, opts NodeOptions) *Node {
	c.T.Helper()
	id := c.ids[name]
	if opts.Identity != nil {
		id = opts.Identity
	}
	forward := !opts.NoForward

	rules, err := target.ParseExportRules(opts.Exports, exportFromPerRule(opts.Exports, opts.ExportFrom))
	if err != nil {
		c.T.Fatal(err)
	}

	filePolicy := file.Policy{}
	for i, spec := range opts.FileExports {
		var from []string
		if i < len(opts.FileExportFrom) {
			from = []string{opts.FileExportFrom[i]}
		}
		rule, err := file.ParseRule(spec, from)
		if err != nil {
			c.T.Fatal(err)
		}
		filePolicy.Exports = append(filePolicy.Exports, rule)
	}
	for _, spec := range opts.FileLocal {
		rule, err := file.ParseRule(spec, nil)
		if err != nil {
			c.T.Fatal(err)
		}
		filePolicy.Local = append(filePolicy.Local, rule)
	}

	cfg := app.Config{
		Identity:           id,
		Auth:               c.auth,
		Mode:               "relay",
		Agent:              "tun/test",
		Logger:             logger(),
		Metrics:            obs.NewRegistry(),
		Forward:            forward,
		E2E:                opts.E2E,
		NameConflictPolicy: opts.Policy,
		Exports:            rules,
		AllowPublicBind:    opts.AllowPublicBind,
		MaxMappings:        opts.MaxMappings,
		PoolSize:           1,
		Keepalive:          200 * time.Millisecond,
		DeadTimeout:        3 * time.Second,
		DrainTimeout:       300 * time.Millisecond,
		HandshakeTimeout:   5 * time.Second,
		LSARefresh:         time.Second,
		LSATTL:             5 * time.Second,
		OwnCertDER:         opts.OwnCertDER,
		FilePolicy:         filePolicy,
		FileMaxRate:        opts.FileMaxRate,
		FileMaxTransfers:   4,
		FileTimeout:        10 * time.Second,
		FileHistory:        16,
	}
	if c.ca != nil && cfg.OwnCertDER == nil {
		der, err := c.ca.IssueLeaf(id)
		if err != nil {
			c.T.Fatal(err)
		}
		cfg.OwnCertDER = der
	}
	if opts.Extra != nil {
		opts.Extra(&cfg)
	}

	a, err := app.New(cfg)
	if err != nil {
		c.T.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		c.T.Fatal(err)
	}
	c.T.Cleanup(a.Close)

	n := &Node{Name: id.Name, App: a, Identity: id}
	c.nodes[name] = n
	return n
}

func exportFromPerRule(specs []string, from []string) [][]string {
	out := make([][]string, len(specs))
	for i := range specs {
		if i < len(from) {
			out[i] = []string{from[i]}
		}
	}
	return out
}

func logger() *slog.Logger {
	if os.Getenv("TUN_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

// Listen binds a tunnel endpoint and returns its address.
func (n *Node) Listen(t *testing.T, scheme string) string {
	t.Helper()
	addr, err := n.App.Listen(context.Background(), scheme+"://127.0.0.1:0")
	if err != nil {
		t.Fatalf("%s listen: %v", n.Name, err)
	}
	return addr
}

// Connect dials a tunnel endpoint.
func (n *Node) Connect(t *testing.T, endpoint string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := n.App.Connect(ctx, endpoint); err != nil {
		t.Fatalf("%s connect %s: %v", n.Name, endpoint, err)
	}
}

// WaitFor blocks until cond returns true.
func WaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// EchoServer is a TCP echo service used as a mapping target.
type EchoServer struct {
	Addr string
	Port uint16

	ln     net.Listener
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// NewEchoServer starts an echo server on loopback.
func NewEchoServer(t *testing.T) *EchoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &EchoServer{
		Addr:  ln.Addr().String(),
		Port:  uint16(ln.Addr().(*net.TCPAddr).Port),
		ln:    ln,
		conns: map[net.Conn]struct{}{},
	}
	go s.serve()
	t.Cleanup(s.Close)
	return s
}

func (s *EchoServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go func(c net.Conn) {
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				c.Close()
			}()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}

// Close stops the server and its connections.
func (s *EchoServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	s.ln.Close()
	for _, c := range conns {
		c.Close()
	}
}

// ActiveConnections returns the number of open echo connections.
func (s *EchoServer) ActiveConnections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// PortString renders the echo port.
func (s *EchoServer) PortString() string { return strconv.Itoa(int(s.Port)) }

// FreePort returns a currently free TCP port.
func FreePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	return port
}
