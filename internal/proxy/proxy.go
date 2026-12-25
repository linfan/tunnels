// Package proxy implements the three data plane roles: endpoint (mapping
// initiator), relay and target, including OPEN source signatures, path
// validation and optional end to end encryption.
package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/e2e"
	"tun/internal/identity"
	"tun/internal/mesh"
	"tun/internal/obs"
	"tun/internal/target"
	"tun/internal/transport"
	"tun/internal/wire"
)

// Mesh is the read only mesh view the proxy needs.
type Mesh interface {
	Resolve(name string) (wire.NodeID, bool)
	MemberByID(id wire.NodeID) (mesh.Member, bool)
	Route(dst wire.NodeID) ([]wire.NodeID, error)
	LinkTo(peer wire.NodeID) (transport.Link, bool)
	PublicKey(id wire.NodeID) (ed25519.PublicKey, bool)
	E2EPub(id wire.NodeID) ([]byte, bool)
	Features(id wire.NodeID) ([]string, bool)
	IsNeighbor(id wire.NodeID) bool
	Stale() bool
}

// FileHandler serves file transfer OPENs addressed to this instance.
type FileHandler interface {
	ServeTarget(ctx context.Context, st transport.Stream, req *wire.OpenReq, sourceName string) error
}

// E2E modes.
const (
	E2EOff       = "off"
	E2EPreferred = "preferred"
	E2ERequired  = "required"
)

// Config configures the proxy.
type Config struct {
	Identity *identity.Identity
	Mesh     Mesh
	Dialer   *target.Dialer
	Forward  bool
	E2E      string

	OpenTimeout              time.Duration
	InitialWindow            uint32
	MaxStreamsPerLink        int
	MaxRelayStreamsPerSource int

	Logger      *slog.Logger
	Metrics     *obs.Registry
	FileHandler FileHandler
}

// EndpointRequest describes a mapping connection or a validation probe.
type EndpointRequest struct {
	TargetName   string
	TargetHost   string
	TargetPort   uint16
	MappingID    [16]byte
	OpenID       uint64
	TraceID      uint64
	ValidateOnly bool
	E2E          bool
}

// Handler implements the data plane.
type Handler struct {
	cfg Config

	mu            sync.Mutex
	linkCancels   map[transport.Link]context.CancelFunc
	relayBySource map[wire.NodeID]int
	streamsByLink map[transport.Link]int
	tap           RelayTap

	streamsOpen atomic.Int64
}

// RelayTap observes what a relay forwards: the OPEN payload it passes
// downstream and every stream byte in both directions. It exists for
// diagnostics and tests; a relay must never log or persist this data.
type RelayTap func(peer string, upstream bool, p []byte)

// SetRelayTap installs a relay observer.
func (h *Handler) SetRelayTap(tap RelayTap) {
	h.mu.Lock()
	h.tap = tap
	h.mu.Unlock()
}

func (h *Handler) relayTap() RelayTap {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tap
}

// tapSide wraps a bridge side so every byte is reported to a tap.
type tapSide struct {
	side
	tap func([]byte)
}

func (t *tapSide) Read(p []byte) (int, error) {
	n, err := t.side.Read(p)
	if n > 0 {
		t.tap(p[:n])
	}
	return n, err
}

func (t *tapSide) Write(p []byte) (int, error) {
	n, err := t.side.Write(p)
	if n > 0 {
		t.tap(p[:n])
	}
	return n, err
}

// New builds a proxy handler.
func New(cfg Config) *Handler {
	if cfg.OpenTimeout <= 0 {
		cfg.OpenTimeout = 10 * time.Second
	}
	if cfg.InitialWindow == 0 {
		cfg.InitialWindow = 512 << 10
	}
	if cfg.MaxStreamsPerLink <= 0 {
		cfg.MaxStreamsPerLink = 8192
	}
	if cfg.MaxRelayStreamsPerSource <= 0 {
		cfg.MaxRelayStreamsPerSource = 1024
	}
	if cfg.E2E == "" {
		cfg.E2E = E2EOff
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = obs.NewRegistry()
	}
	return &Handler{
		cfg:           cfg,
		linkCancels:   map[transport.Link]context.CancelFunc{},
		relayBySource: map[wire.NodeID]int{},
		streamsByLink: map[transport.Link]int{},
	}
}

// AttachLink starts serving incoming OPEN frames on a link.
func (h *Handler) AttachLink(l transport.Link) {
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	if _, exists := h.linkCancels[l]; exists {
		h.mu.Unlock()
		cancel()
		return
	}
	h.linkCancels[l] = cancel
	h.mu.Unlock()

	go func() {
		defer cancel()
		for {
			st, err := l.Accept(ctx)
			if err != nil {
				return
			}
			go h.handleIncoming(ctx, l, st)
		}
	}()
}

// DetachLink stops serving a link.
func (h *Handler) DetachLink(l transport.Link) {
	h.mu.Lock()
	cancel, ok := h.linkCancels[l]
	delete(h.linkCancels, l)
	delete(h.streamsByLink, l)
	h.mu.Unlock()
	if ok {
		cancel()
	}
}

// OnLinkEstablished implements mesh.LinkObserver.
func (h *Handler) OnLinkEstablished(l transport.Link) { h.AttachLink(l) }

// OnLinkClosed implements mesh.LinkObserver.
func (h *Handler) OnLinkClosed(l transport.Link) { h.DetachLink(l) }

// StreamsOpen returns the number of streams this instance is serving.
func (h *Handler) StreamsOpen() int64 { return h.streamsOpen.Load() }

// NewTraceID returns a random trace id.
func NewTraceID() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint64(b[:])
}

// buildOpen encodes and signs an OpenReq for an endpoint request.
func (h *Handler) buildOpen(req EndpointRequest) (payload []byte, session *e2e.Session, path []wire.NodeID, err error) {
	self := h.cfg.Identity
	targetID, ok := h.cfg.Mesh.Resolve(req.TargetName)
	if !ok {
		return nil, nil, nil, wire.NewError(wire.CodeTargetNotFound, "target %q is not a member", req.TargetName)
	}
	path, err = h.cfg.Mesh.Route(targetID)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(path) == 0 || path[0] != self.NodeID {
		return nil, nil, nil, wire.NewError(wire.CodeTargetUnreachable, "route does not start at this instance")
	}

	open := &wire.OpenReq{
		Version:    wire.ProtoVersion,
		Proto:      wire.ProtoTCP,
		Path:       path,
		TargetName: req.TargetName,
		MappingID:  req.MappingID,
		OpenID:     req.OpenID,
		TraceID:    req.TraceID,
	}
	if req.ValidateOnly {
		open.Flags = wire.OpenFlagValidateOnly
	}

	wantE2E := req.E2E || h.cfg.E2E == E2ERequired || h.cfg.E2E == E2EPreferred
	if wantE2E {
		pub, hasPub := h.cfg.Mesh.E2EPub(targetID)
		if !hasPub {
			if h.cfg.E2E == E2ERequired {
				return nil, nil, nil, wire.NewError(wire.CodeE2EUnsupported, "target does not advertise an E2E key")
			}
		} else {
			eph, err := e2e.GenerateEphemeral()
			if err != nil {
				return nil, nil, nil, wire.NewError(wire.CodeE2EFailed, "cannot generate an ephemeral key")
			}
			shared, err := e2e.SharedSecret(eph, pub)
			if err != nil {
				return nil, nil, nil, wire.NewError(wire.CodeE2EFailed, "%v", err)
			}
			metaKey, _, err := e2e.DeriveKeys(shared, req.TraceID, self.NodeID, targetID)
			if err != nil {
				return nil, nil, nil, wire.NewError(wire.CodeE2EFailed, "key derivation failed")
			}
			block, err := wire.EncodeEndpointBlock(wire.ProtoTCP, req.TargetHost, req.TargetPort, nil)
			if err != nil {
				return nil, nil, nil, err
			}
			aad := e2e.MetaAAD(path, req.TargetName, req.MappingID, req.TraceID)
			box, err := e2e.SealMeta(metaKey, block, aad)
			if err != nil {
				return nil, nil, nil, wire.NewError(wire.CodeE2EFailed, "cannot seal the meta box")
			}
			open.E2EFlags = wire.E2EFlagPresent
			copy(open.E2EEphPub[:], eph.PublicKey().Bytes())
			open.MetaBox = box

			session, err = e2e.NewSession(shared, req.TraceID, self.NodeID, targetID, true)
			if err != nil {
				return nil, nil, nil, wire.NewError(wire.CodeE2EFailed, "cannot build the stream keys")
			}
		}
	}
	if !open.E2EPresent() {
		open.TargetHost = req.TargetHost
		open.TargetPort = req.TargetPort
	}
	if err := wire.SignOpen(open, self.Priv); err != nil {
		return nil, nil, nil, err
	}
	payload, err = open.Encode()
	if err != nil {
		return nil, nil, nil, err
	}
	return payload, session, path, nil
}

// openStream opens a tunnel stream for an endpoint request.
func (h *Handler) openStream(ctx context.Context, req EndpointRequest) (transport.Stream, error) {
	payload, session, path, err := h.buildOpen(req)
	if err != nil {
		return nil, err
	}
	if len(path) < 2 {
		return nil, wire.NewError(wire.CodeTargetUnreachable, "target is this instance")
	}
	link, ok := h.cfg.Mesh.LinkTo(path[1])
	if !ok {
		return nil, wire.NewError(wire.CodeTargetUnreachable, "next hop is not a neighbour")
	}
	st, err := link.Open(ctx, payload)
	if err != nil {
		return nil, err
	}
	h.streamsOpen.Add(1)
	if session != nil {
		return newE2EStream(st, session), nil
	}
	return st, nil
}

// Validate performs a validate_only OPEN and reports the target's verdict.
func (h *Handler) Validate(ctx context.Context, req EndpointRequest) error {
	req.ValidateOnly = true
	ctx, cancel := context.WithTimeout(ctx, h.cfg.OpenTimeout)
	defer cancel()

	// A mapping that points at this instance is validated locally.
	if id, ok := h.cfg.Mesh.Resolve(req.TargetName); ok && id == h.cfg.Identity.NodeID {
		conn, err := h.cfg.Dialer.Dial(ctx, req.TargetHost, req.TargetPort, h.cfg.Identity.Name)
		if err != nil {
			return err
		}
		conn.Close()
		return nil
	}

	st, err := h.openStream(ctx, req)
	if err != nil {
		return err
	}
	defer func() {
		_ = st.Reset(wire.CodeMappingDeleted, "validation finished")
		h.streamsOpen.Add(-1)
	}()
	return nil
}

// HandleEndpoint bridges an accepted local connection into the mesh, or
// directly into a local target when the mapping points at this instance. It
// returns the bytes transferred in each direction.
func (h *Handler) HandleEndpoint(ctx context.Context, conn net.Conn, req EndpointRequest) (fromLocal, toLocal int64, err error) {
	self := h.cfg.Identity
	targetID, ok := h.cfg.Mesh.Resolve(req.TargetName)
	if !ok {
		return 0, 0, wire.NewError(wire.CodeTargetNotFound, "target %q is not a member", req.TargetName)
	}

	local, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, 0, errors.New("proxy: local connection is not TCP")
	}

	if targetID == self.NodeID {
		// Local mapping: dial directly, still subject to the export rules.
		inner, err := h.cfg.Dialer.Dial(ctx, req.TargetHost, req.TargetPort, self.Name)
		if err != nil {
			return 0, 0, err
		}
		defer inner.Close()
		innerTCP, ok := inner.(*net.TCPConn)
		if !ok {
			return 0, 0, errors.New("proxy: target connection is not TCP")
		}
		toLocal, fromLocal, err = bridge(tcpSide{innerTCP}, tcpSide{local})
		return fromLocal, toLocal, err
	}

	openCtx, cancel := context.WithTimeout(ctx, h.cfg.OpenTimeout)
	defer cancel()
	st, err := h.openStream(openCtx, req)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		h.streamsOpen.Add(-1)
		_ = st.Close()
	}()

	fromLocal, toLocal, err = bridge(tcpSide{local}, st)
	return fromLocal, toLocal, err
}

// handleIncoming serves an OPEN received on a link.
func (h *Handler) handleIncoming(ctx context.Context, l transport.Link, st transport.Stream) {
	req, unsigned, err := st.ParseOpen()
	if err != nil {
		_ = st.RespondOpen(&wire.OpenAck{Code: wire.CodeProtocolError, Msg: "malformed open"})
		_ = st.Reset(wire.CodeProtocolError, "malformed open")
		return
	}

	// OPEN source signature (00 C-24): the relay and the target both verify it.
	pub, ok := h.cfg.Mesh.PublicKey(req.Path[0])
	if !ok || wire.NodeIDFromPublicKey(pub) != req.Path[0] || !wire.VerifyOpenSig(unsigned, req.Sig, pub) {
		h.cfg.Metrics.Counter("tun_stream_errors_total", "code", "open_sig_invalid").Inc()
		_ = st.RespondOpen(&wire.OpenAck{Code: wire.CodeOpenSigInvalid, Msg: "invalid source signature"})
		_ = st.Reset(wire.CodeOpenSigInvalid, "invalid source signature")
		return
	}

	self := h.cfg.Identity
	pos := -1
	for i, id := range req.Path {
		if id == self.NodeID {
			if pos >= 0 {
				h.reject(st, wire.CodePathMismatch, "path contains this instance twice")
				return
			}
			pos = i
		}
	}
	if pos <= 0 {
		h.reject(st, wire.CodePathMismatch, "this instance is not an intermediate hop of the path")
		return
	}
	// The previous hop must be the link peer and an established neighbour.
	if req.Path[pos-1] != l.Peer().NodeID || !h.cfg.Mesh.IsNeighbor(req.Path[pos-1]) {
		h.reject(st, wire.CodePathMismatch, "previous hop is not the sending neighbour")
		return
	}
	isLast := pos == len(req.Path)-1
	if !isLast && !h.cfg.Mesh.IsNeighbor(req.Path[pos+1]) {
		h.reject(st, wire.CodePathMismatch, "next hop is not a neighbour")
		return
	}

	if !h.reserveLink(l) {
		h.reject(st, wire.CodeTooManyStreams, "link stream limit reached")
		return
	}
	defer h.releaseLink(l)

	h.streamsOpen.Add(1)
	defer h.streamsOpen.Add(-1)

	if isLast {
		h.serveTarget(ctx, st, req)
		return
	}
	h.serveRelay(ctx, l, st, req, pos)
}

// reject answers an OPEN with an error and half closes the stream. A reset
// here could race the acknowledgement on carriers that discard buffered data
// on reset, hiding the real reason from the opener.
func (h *Handler) reject(st transport.Stream, code uint32, msg string) {
	_ = st.RespondOpen(&wire.OpenAck{Code: code, Msg: msg})
	_ = st.CloseWrite()
}

// serveRelay forwards an OPEN downstream and splices the two streams. It never
// interprets the payload, so with end to end encryption it only ever sees
// ciphertext.
func (h *Handler) serveRelay(ctx context.Context, l transport.Link, up transport.Stream, req *wire.OpenReq, pos int) {
	if !h.cfg.Forward {
		h.reject(up, wire.CodeForwardDisabled, "this instance does not forward")
		return
	}
	source := req.Path[0]
	if !h.reserveRelay(source) {
		h.reject(up, wire.CodeTooManyStreams, "relay stream limit reached")
		return
	}
	defer h.releaseRelay(source)

	next := req.Path[pos+1]
	link, ok := h.cfg.Mesh.LinkTo(next)
	if !ok {
		h.reject(up, wire.CodeTargetUnreachable, "next hop is not a neighbour")
		return
	}
	openCtx, cancel := context.WithTimeout(ctx, h.cfg.OpenTimeout)
	defer cancel()
	// The payload is forwarded verbatim: a relay never re-signs or edits it.
	down, err := link.Open(openCtx, up.Payload())
	if err != nil {
		code := wire.CodeOf(err)
		h.cfg.Logger.Warn("relay downstream open failed",
			"next", next.String(), "code", code, "error", err)
		_ = up.RespondOpen(&wire.OpenAck{Code: code, Msg: err.Error() + " via " + h.cfg.Identity.Name})
		_ = up.CloseWrite()
		return
	}
	if err := up.RespondOpen(&wire.OpenAck{Code: wire.CodeOK, InitialWindow: h.cfg.InitialWindow}); err != nil {
		_ = down.Reset(wire.CodeLinkDown, "upstream ack failed")
		return
	}
	var upSide, downSide side = up, down
	if tap := h.relayTap(); tap != nil {
		peer := l.Peer().Name
		tap(peer, true, up.Payload())
		upSide = &tapSide{side: up, tap: func(b []byte) { tap(peer, true, b) }}
		downSide = &tapSide{side: down, tap: func(b []byte) { tap(peer, false, b) }}
	}
	if _, _, err := bridge(upSide, downSide); err != nil {
		h.cfg.Logger.Warn("relay bridge failed", "next", next.String(), "error", err)
	}
	_ = up.Close()
	_ = down.Close()
}

// serveTarget authorises and dials the target, then splices the stream.
func (h *Handler) serveTarget(ctx context.Context, st transport.Stream, req *wire.OpenReq) {
	self := h.cfg.Identity
	if req.TargetName != self.Name {
		h.reject(st, wire.CodeTargetNotFound, "this instance is not the target")
		return
	}
	sourceMem, ok := h.cfg.Mesh.MemberByID(req.Path[0])
	if !ok {
		h.reject(st, wire.CodeTargetNotFound, "source is not a member")
		return
	}
	// --e2e=required is enforced on both ends: an initiator that sends a
	// plaintext OPEN must not be able to downgrade the target.
	if !req.E2EPresent() && h.cfg.E2E == E2ERequired {
		h.reject(st, wire.CodeE2EUnsupported, "this instance requires end to end encryption")
		return
	}

	if req.Proto == wire.ProtoFile {
		if h.cfg.FileHandler == nil {
			h.reject(st, wire.CodeFileUnsupported, "file transfers are not enabled")
			return
		}
		// The file handler answers the OPEN, unseals an E2E FileReq itself and
		// owns the stream lifecycle.
		_ = h.cfg.FileHandler.ServeTarget(ctx, st, req, sourceMem.Name)
		return
	}

	var session *e2e.Session
	host, port := req.TargetHost, req.TargetPort
	if req.E2EPresent() {
		shared, err := e2e.SharedSecret(self.E2EPriv, req.E2EEphPub[:])
		if err != nil {
			h.reject(st, wire.CodeE2EFailed, "invalid ephemeral key")
			return
		}
		metaKey, _, err := e2e.DeriveKeys(shared, req.TraceID, req.Path[0], self.NodeID)
		if err != nil {
			h.reject(st, wire.CodeE2EFailed, "key derivation failed")
			return
		}
		aad := e2e.MetaAAD(req.Path, req.TargetName, req.MappingID, req.TraceID)
		block, err := e2e.OpenMeta(metaKey, req.MetaBox, aad)
		if err != nil {
			h.reject(st, wire.CodeE2EFailed, "meta box authentication failed")
			return
		}
		eHost, ePort, _, err := wire.DecodeEndpointBlock(req.Proto, block)
		if err != nil {
			h.reject(st, wire.CodeE2EFailed, "malformed sealed endpoint block")
			return
		}
		host, port = eHost, ePort
		session, err = e2e.NewSession(shared, req.TraceID, req.Path[0], self.NodeID, false)
		if err != nil {
			h.reject(st, wire.CodeE2EFailed, "cannot build the stream keys")
			return
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, h.cfg.OpenTimeout)
	defer cancel()
	inner, err := h.cfg.Dialer.Dial(dialCtx, host, port, sourceMem.Name)
	if err != nil {
		code := wire.CodeOf(err)
		h.cfg.Metrics.Counter("tun_stream_errors_total", "code", wire.APICode(code)).Inc()
		_ = st.RespondOpen(&wire.OpenAck{Code: code, Msg: err.Error()})
		_ = st.Reset(code, "target refused")
		return
	}

	if req.Flags&wire.OpenFlagValidateOnly != 0 {
		// Answer and half close: a reset here could race the acknowledgement
		// on carriers that discard buffered data on reset.
		_ = st.RespondOpen(&wire.OpenAck{Code: wire.CodeOK, InitialWindow: h.cfg.InitialWindow})
		inner.Close()
		_ = st.CloseWrite()
		return
	}

	ack := &wire.OpenAck{Code: wire.CodeOK, InitialWindow: h.cfg.InitialWindow}
	if session != nil {
		ack.E2EFlags = wire.AckE2EOK
	}
	if err := st.RespondOpen(ack); err != nil {
		inner.Close()
		return
	}

	var stream transport.Stream = st
	if session != nil {
		stream = newE2EStream(st, session)
	}
	tcp, ok := inner.(*net.TCPConn)
	if !ok {
		_ = st.Reset(wire.CodeTargetConnectFailed, "target is not TCP")
		inner.Close()
		return
	}
	_, _, _ = bridge(stream, tcpSide{tcp})
	_ = st.Close()
	inner.Close()
}

// reserveLink counts one served stream on a link and refuses it once the
// configured per link limit is reached. The multiplexer bounds a session; a
// pooled link carries several sessions, so the link needs its own bound.
func (h *Handler) reserveLink(l transport.Link) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streamsByLink[l] >= h.cfg.MaxStreamsPerLink {
		return false
	}
	h.streamsByLink[l]++
	return true
}

func (h *Handler) releaseLink(l transport.Link) {
	h.mu.Lock()
	if n := h.streamsByLink[l]; n > 1 {
		h.streamsByLink[l] = n - 1
	} else {
		delete(h.streamsByLink, l)
	}
	h.mu.Unlock()
}

func (h *Handler) reserveRelay(source wire.NodeID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.relayBySource[source] >= h.cfg.MaxRelayStreamsPerSource {
		return false
	}
	h.relayBySource[source]++
	return true
}

func (h *Handler) releaseRelay(source wire.NodeID) {
	h.mu.Lock()
	if n := h.relayBySource[source]; n > 1 {
		h.relayBySource[source] = n - 1
	} else {
		delete(h.relayBySource, source)
	}
	h.mu.Unlock()
}

// e2eStream wraps a stream with E2E record framing.
type e2eStream struct {
	transport.Stream
	rw io.ReadWriter
}

func newE2EStream(st transport.Stream, session *e2e.Session) *e2eStream {
	return &e2eStream{Stream: st, rw: session.Wrap(st)}
}

func (s *e2eStream) Read(p []byte) (int, error)  { return s.rw.Read(p) }
func (s *e2eStream) Write(p []byte) (int, error) { return s.rw.Write(p) }

// side is one end of a bridge.
type side interface {
	io.ReadWriter
	CloseWrite() error
	Reset(code uint32, msg string) error
	Close() error
}

// tcpSide adapts a TCP connection to the bridge interface.
type tcpSide struct{ *net.TCPConn }

func (t tcpSide) Reset(code uint32, msg string) error {
	_ = t.SetLinger(0)
	return t.Close()
}

// bridge splices two sides, propagating FIN and RST.
func bridge(a, b side) (aToB, bToA int64, err error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	record := func(e error) {
		if e == nil {
			return
		}
		mu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		mu.Unlock()
	}

	copyDir := func(src side, dst side, counter *int64) {
		defer wg.Done()
		n, cerr := io.Copy(dst, src)
		atomic.AddInt64(counter, n)
		if cerr != nil {
			record(cerr)
			// A hard error must be visible on the other side, with its own code.
			_ = dst.Reset(resetCode(cerr), "peer error")
			return
		}
		_ = dst.CloseWrite()
	}

	wg.Add(2)
	go copyDir(a, b, &aToB)
	go copyDir(b, a, &bToA)
	wg.Wait()

	mu.Lock()
	err = firstErr
	mu.Unlock()
	if err != nil {
		code := resetCode(err)
		_ = a.Reset(code, "bridge error")
		_ = b.Reset(code, "bridge error")
	}
	return aToB, bToA, err
}

// resetCode keeps the original protocol code so a relay never masks a
// downstream failure as a generic link error.
func resetCode(err error) uint32 {
	code := wire.CodeOf(err)
	switch code {
	case wire.CodeOK, wire.CodeInternal:
		return wire.CodeLinkDown
	default:
		return code
	}
}
