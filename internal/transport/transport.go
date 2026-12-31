// Package transport provides the carrier independent link and stream
// abstraction, the link handshake sequence, keepalive and GOAWAY draining,
// plus the TCP (TLS + frame mux) and UDP (QUIC) carriers.
package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"time"

	"tun/internal/identity"
	"tun/internal/obs"
	"tun/internal/wire"
)

// LinkState is the lifecycle of a link.
type LinkState int32

// Link states.
const (
	StateNew LinkState = iota
	StateHandshaking
	StateSyncing
	StateEstablished
	StateDraining
	StateClosed
)

// String renders the state.
func (s LinkState) String() string {
	switch s {
	case StateNew:
		return "new"
	case StateHandshaking:
		return "handshaking"
	case StateSyncing:
		return "syncing"
	case StateEstablished:
		return "established"
	case StateDraining:
		return "draining"
	default:
		return "closed"
	}
}

// PeerInfo describes the authenticated peer of a link.
type PeerInfo struct {
	Name                string
	Pub                 ed25519.PublicKey
	NodeID              wire.NodeID
	Fingerprint         string
	Epoch               string
	Addr                string
	Carrier             string
	Features            []string
	MaxStreams          uint32
	InitialStreamWindow uint32
	ControlWindow       uint32
	ConnWindow          uint32
	Agent               string
	StartedAt           time.Time
	Isolated            bool
	Direct              bool
	P2PPort             uint16
}

// HasFeature reports whether the peer declared a feature.
func (p PeerInfo) HasFeature(name string) bool {
	for _, f := range p.Features {
		if f == name {
			return true
		}
	}
	return false
}

// LinkStats reports link counters.
type LinkStats struct {
	State       LinkState
	BytesIn     uint64
	BytesOut    uint64
	StreamsOpen int
	Sessions    int
	RTTMicros   int64
	Since       time.Time
}

// Stream is one multiplexed stream on a link.
type Stream interface {
	io.ReadWriteCloser
	ID() uint32
	CloseWrite() error
	Reset(code uint32, msg string) error
	// Payload returns the raw OPEN payload of an accepted stream.
	Payload() []byte
	// ParseOpen decodes the OPEN payload and returns the bytes covered by the
	// source signature.
	ParseOpen() (*wire.OpenReq, []byte, error)
	// RespondOpen answers an accepted stream exactly once.
	RespondOpen(ack *wire.OpenAck) error
	Done() <-chan struct{}
	Err() error
}

// Link is one authenticated, encrypted connection between two instances. A TCP
// link may consist of several pooled sessions.
type Link interface {
	Peer() PeerInfo
	// Open sends an OPEN frame and waits for OPEN_ACK. The payload is an
	// encoded and signed OpenReq.
	Open(ctx context.Context, payload []byte) (Stream, error)
	// Accept returns the next incoming stream.
	Accept(ctx context.Context) (Stream, error)
	SendControl(env *wire.Envelope) error
	Control() <-chan *wire.Envelope
	// Close sends GOAWAY, drains and closes.
	Close(code uint32, msg string) error
	// SetEstablished marks the link ready for streams; the mesh calls it once
	// the synchronisation phases succeeded.
	SetEstablished()
	State() LinkState
	Stats() LinkStats
	Done() <-chan struct{}
	Err() error
	Carrier() string
}

// Handshaker is implemented by the mesh: it supplies this instance's HELLO,
// applies mode specific admission and takes ownership of established links.
type Handshaker interface {
	Hello() *wire.Hello
	// Admit validates a peer HELLO. Returning an error rejects the link; the
	// error's status is sent to the peer in hello_ack.
	Admit(peer *wire.Hello, id *identity.PeerIdentity) (status string, err error)
	// OnLink is called once the handshake completed and the link is ready for
	// the synchronisation phases.
	OnLink(l Link)
	// OnLinkClosed is called when a link dies.
	OnLinkClosed(l Link, err error)
}

// LinkListener accepts inbound links.
type LinkListener interface {
	Accept(ctx context.Context) (Link, error)
	Addr() string
	Close() error
}

// Carrier dials and listens for links of one transport type.
type Carrier interface {
	Name() string
	Dial(ctx context.Context, addr string) (Link, error)
	Listen(ctx context.Context, addr string) (LinkListener, error)
}

// Config configures both carriers.
type Config struct {
	Identity   *identity.Identity
	Auth       *identity.Auth
	Handshaker Handshaker
	Mode       string
	Endpoints  []string
	Agent      string
	P2PPort    uint16

	MaxStreams          uint32
	InitialStreamWindow uint32
	ControlWindow       uint32
	ConnWindow          uint32
	PoolSize            int

	HandshakeTimeout time.Duration
	Keepalive        time.Duration
	DeadTimeout      time.Duration
	DrainTimeout     time.Duration
	MaxHandshakes    int

	Logger  *slog.Logger
	Metrics *obs.Registry
	Now     func() time.Time
}

// Defaults fills unset fields with the spec values.
func (c *Config) Defaults() {
	if c.MaxStreams == 0 {
		c.MaxStreams = 8192
	}
	if c.InitialStreamWindow == 0 {
		c.InitialStreamWindow = 512 << 10
	}
	if c.ControlWindow == 0 {
		c.ControlWindow = 2 << 20
	}
	if c.ConnWindow == 0 {
		c.ConnWindow = 16 << 20
	}
	if c.PoolSize <= 0 {
		c.PoolSize = 4
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.Keepalive <= 0 {
		c.Keepalive = 15 * time.Second
	}
	if c.DeadTimeout <= 0 {
		c.DeadTimeout = 45 * time.Second
	}
	if c.DrainTimeout < 0 {
		c.DrainTimeout = 30 * time.Second
	}
	if c.MaxHandshakes <= 0 {
		c.MaxHandshakes = 64
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Metrics == nil {
		c.Metrics = obs.NewRegistry()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Agent == "" {
		c.Agent = "tun/1"
	}
}

// ErrLinkClosed is returned once a link is gone.
var ErrLinkClosed = errors.New("transport: link closed")

// ParseAddr splits a "tcp://host:port" or "udp://host:port" endpoint.
func ParseAddr(endpoint string) (scheme, addr string, err error) {
	for _, prefix := range []string{"tcp://", "udp://"} {
		if len(endpoint) > len(prefix) && endpoint[:len(prefix)] == prefix {
			return prefix[:len(prefix)-3], endpoint[len(prefix):], nil
		}
	}
	return "", "", errors.New("endpoint must start with tcp:// or udp://")
}
