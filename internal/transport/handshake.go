package transport

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"tun/internal/identity"
	"tun/internal/wire"
)

// controlIO is the minimal control plane used during the handshake.
type controlIO interface {
	send(env *wire.Envelope) error
	recv(timeout time.Duration) (*wire.Envelope, error)
}

// handshakeResult carries what the handshake learned about the peer.
type handshakeResult struct {
	hello  *wire.Hello
	ack    *wire.HelloAck
	peerID *identity.PeerIdentity
}

// handshake performs the HELLO / HELLO_ACK exchange (03 §2). Both sides send
// their HELLO first, validate the peer, then exchange acknowledgements.
func handshake(io controlIO, cfg *Config, peerID *identity.PeerIdentity, isolated bool, directOpt ...bool) (*handshakeResult, error) {
	hello := cfg.Handshaker.Hello()
	if hello == nil {
		return nil, errors.New("transport: handshaker returned no HELLO")
	}
	if len(directOpt) > 0 && directOpt[0] {
		hello.Direct = true
	}
	if hello.P2PPort == 0 {
		hello.P2PPort = cfg.P2PPort
	}
	if hello.Proto == 0 {
		hello.Proto = int(wire.ProtoVersion)
	}
	if hello.Agent == "" {
		hello.Agent = cfg.Agent
	}
	if hello.Mode == "" {
		hello.Mode = cfg.Mode
	}
	if len(hello.Endpoints) == 0 {
		hello.Endpoints = cfg.Endpoints
	}
	hello.Isolated = isolated

	body, err := wire.MarshalBody(hello)
	if err != nil {
		return nil, err
	}
	if err := io.send(wire.NewLinkLocalEnvelope(wire.KindHello, body)); err != nil {
		return nil, err
	}

	peerHello, err := recvKind(io, wire.KindHello, cfg.HandshakeTimeout)
	if err != nil {
		return nil, err
	}
	var peer wire.Hello
	if err := wire.UnmarshalBody(peerHello.Body, &peer); err != nil {
		_ = sendAck(io, cfg, wire.StatusBadHello, wire.CodeBadHello, "malformed hello")
		return nil, wire.NewError(wire.CodeBadHello, "malformed peer hello")
	}

	status, code, msg, err := validateHello(cfg, &peer, peerID)
	if err != nil {
		_ = sendAck(io, cfg, status, code, msg)
		return nil, wire.NewError(code, "%s", msg)
	}
	if err := sendAck(io, cfg, wire.StatusOK, wire.CodeOK, ""); err != nil {
		return nil, err
	}

	peerAckEnv, err := recvKind(io, wire.KindHelloAck, cfg.HandshakeTimeout)
	if err != nil {
		return nil, err
	}
	var peerAck wire.HelloAck
	if err := wire.UnmarshalBody(peerAckEnv.Body, &peerAck); err != nil {
		return nil, wire.NewError(wire.CodeBadHello, "malformed peer hello_ack")
	}
	if peerAck.Status != wire.StatusOK {
		return nil, wire.NewError(wire.CodeAuthFailed, "peer rejected the link: %s", peerAck.Status)
	}
	if peerAck.NodeID != peer.NodeID || peerAck.Fingerprint != peer.Fingerprint {
		return nil, wire.NewError(wire.CodeBadHello, "hello_ack identity does not match the certificate")
	}
	if !ackHasFeatures(peerAck.Features) {
		return nil, wire.NewError(wire.CodeBadHello, "peer hello_ack lacks required features")
	}
	return &handshakeResult{hello: &peer, ack: &peerAck, peerID: peerID}, nil
}

func ackHasFeatures(features []string) bool {
	var srcroute, signOpen bool
	for _, f := range features {
		switch f {
		case wire.FeatureSrcRoute:
			srcroute = true
		case wire.FeatureSignOpen:
			signOpen = true
		}
	}
	return srcroute && signOpen
}

// validateHello applies the mandatory admission checks that do not depend on
// the admission mode, then defers to the handshaker.
func validateHello(cfg *Config, peer *wire.Hello, id *identity.PeerIdentity) (status string, code uint32, msg string, err error) {
	if peer.Proto != int(wire.ProtoVersion) {
		return wire.StatusUnsupportedVersion, wire.CodeUnsupportedVersion, "unsupported protocol version", errors.New("unsupported proto")
	}
	if !wire.ValidName(peer.Name) {
		return wire.StatusBadHello, wire.CodeBadHello, "invalid instance name", errors.New("invalid name")
	}
	if peer.NodeID != id.NodeID.String() {
		return wire.StatusBadHello, wire.CodeBadHello, "node id does not match the certificate", errors.New("node id mismatch")
	}
	if peer.Fingerprint != id.Fingerprint {
		return wire.StatusBadHello, wire.CodeBadHello, "fingerprint does not match the certificate", errors.New("fingerprint mismatch")
	}
	if wire.NameHash(peer.Name) != id.NameHash {
		return wire.StatusUnauthorized, wire.CodeAuthFailed, "name does not match the certificate commitment", errors.New("name hash mismatch")
	}
	if len(peer.Epoch) == 0 {
		return wire.StatusBadHello, wire.CodeBadHello, "missing epoch", errors.New("missing epoch")
	}
	if !ackHasFeatures(peer.Features) {
		// srcroute and sign-open are mandatory; there is no downgrade.
		return wire.StatusBadHello, wire.CodeBadHello, "missing required features", errors.New("missing features")
	}
	if peer.MaxStreams == 0 || peer.InitialStreamWindow == 0 || peer.ConnWindow == 0 {
		return wire.StatusBadHello, wire.CodeBadHello, "invalid window advertisement", errors.New("invalid windows")
	}
	st, err := cfg.Handshaker.Admit(peer, id)
	if err != nil {
		if st == "" {
			st = wire.StatusUnauthorized
		}
		return st, wire.CodeAuthFailed, "not admitted", err
	}
	return wire.StatusOK, wire.CodeOK, "", nil
}

func sendAck(io controlIO, cfg *Config, status string, code uint32, msg string) error {
	hello := cfg.Handshaker.Hello()
	ack := wire.HelloAck{
		Status:              status,
		Code:                code,
		Message:             msg,
		Proto:               int(wire.ProtoVersion),
		Name:                cfg.Identity.Name,
		NodeID:              cfg.Identity.NodeID.String(),
		Fingerprint:         cfg.Identity.Fingerprint,
		Epoch:               cfg.Identity.Epoch,
		MaxStreams:          cfg.MaxStreams,
		InitialStreamWindow: cfg.InitialStreamWindow,
		ControlWindow:       cfg.ControlWindow,
		ConnWindow:          cfg.ConnWindow,
	}
	if hello != nil {
		ack.Features = hello.Features
	}
	body, err := wire.MarshalBody(ack)
	if err != nil {
		return err
	}
	return io.send(wire.NewLinkLocalEnvelope(wire.KindHelloAck, body))
}

func recvKind(io controlIO, kind uint8, timeout time.Duration) (*wire.Envelope, error) {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, wire.NewError(wire.CodeHandshakeTimeout, "timed out waiting for control kind %d", kind)
		}
		env, err := io.recv(remaining)
		if err != nil {
			return nil, err
		}
		if env.Kind == kind {
			return env, nil
		}
		// Anything else before the handshake completes is a protocol error.
		return nil, wire.NewError(wire.CodeProtocolError, "unexpected control kind %d during handshake", env.Kind)
	}
}

// ctlQueue buffers envelopes received during the handshake so that none are
// lost when the link starts forwarding them to the mesh.
type ctlQueue struct {
	ch <-chan *wire.Envelope

	mu      sync.Mutex
	pending []*wire.Envelope
}

func (q *ctlQueue) send(env *wire.Envelope) error { return nil }

func (q *ctlQueue) recv(timeout time.Duration) (*wire.Envelope, error) {
	q.mu.Lock()
	if len(q.pending) > 0 {
		env := q.pending[0]
		q.pending = q.pending[1:]
		q.mu.Unlock()
		return env, nil
	}
	q.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case env, ok := <-q.ch:
		if !ok {
			return nil, ErrLinkClosed
		}
		return env, nil
	case <-timer.C:
		return nil, wire.NewError(wire.CodeHandshakeTimeout, "control receive timeout")
	}
}

// stash keeps an envelope for later delivery.
func (q *ctlQueue) stash(env *wire.Envelope) {
	q.mu.Lock()
	q.pending = append(q.pending, env)
	q.mu.Unlock()
}

// drainPending returns the stashed envelopes in order.
func (q *ctlQueue) drainPending() []*wire.Envelope {
	q.mu.Lock()
	out := q.pending
	q.pending = nil
	q.mu.Unlock()
	return out
}

// tlsPeerIdentity extracts and validates the peer identity from a TLS state.
func tlsPeerIdentity(cs tls.ConnectionState) (*identity.PeerIdentity, error) {
	return identity.PeerFromState(cs)
}

func peerInfoFrom(hello *wire.Hello, addr, carrier string, peerID *identity.PeerIdentity) PeerInfo {
	id, err := wire.ParseNodeID(hello.NodeID)
	if err != nil {
		id = wire.NodeID{}
	}
	info := PeerInfo{
		Name:                hello.Name,
		NodeID:              id,
		Fingerprint:         hello.Fingerprint,
		Epoch:               hello.Epoch,
		Addr:                addr,
		Carrier:             carrier,
		Features:            hello.Features,
		MaxStreams:          hello.MaxStreams,
		InitialStreamWindow: hello.InitialStreamWindow,
		ControlWindow:       hello.ControlWindow,
		ConnWindow:          hello.ConnWindow,
		Agent:               hello.Agent,
		StartedAt:           hello.StartedAt,
		Isolated:            hello.Isolated,
		Direct:              hello.Direct,
		P2PPort:             hello.P2PPort,
	}
	if peerID != nil {
		info.Pub = peerID.Pub
	}
	return info
}

var _ = fmt.Sprintf
