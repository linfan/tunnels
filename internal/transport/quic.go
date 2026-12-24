package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"tun/internal/wire"
)

// quicCarrier implements the UDP carrier: one QUIC connection per link, with
// the tun/1 control frames on the dialer's first bidirectional stream.
type quicCarrier struct{ cfg *Config }

// NewQUICCarrier builds the UDP (QUIC) carrier.
func NewQUICCarrier(cfg *Config) Carrier {
	cfg.Defaults()
	return &quicCarrier{cfg: cfg}
}

// Name returns the carrier name.
func (c *quicCarrier) Name() string { return "udp" }

func (c *quicCarrier) quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                c.cfg.Keepalive,
		MaxIncomingStreams:             int64(c.cfg.MaxStreams),
		MaxIncomingUniStreams:          0,
		InitialStreamReceiveWindow:     uint64(c.cfg.InitialStreamWindow),
		MaxStreamReceiveWindow:         4 << 20,
		InitialConnectionReceiveWindow: uint64(c.cfg.ConnWindow),
		MaxConnectionReceiveWindow:     uint64(c.cfg.ConnWindow),
		DisablePathMTUDiscovery:        false,
		Allow0RTT:                      false,
		EnableDatagrams:                false,
	}
}

// quicSession adapts a QUIC connection to the session interface.
type quicSession struct {
	conn *quic.Conn
	ctrl *quic.Stream
	cfg  *Config

	ctrlMu sync.Mutex

	envCh    chan *wire.Envelope
	pongCh   chan pingInfo
	goawayCh chan goawayInfo
	acceptCh chan Stream

	ready atomic.Bool

	mu      sync.Mutex
	streams map[int64]*quicStream

	bytesIn  atomic.Uint64
	bytesOut atomic.Uint64

	closeOnce sync.Once
	doneCh    chan struct{}
	errMu     sync.Mutex
	errVal    error
}

func newQUICSession(conn *quic.Conn, ctrl *quic.Stream, cfg *Config) *quicSession {
	s := &quicSession{
		conn:     conn,
		ctrl:     ctrl,
		cfg:      cfg,
		envCh:    make(chan *wire.Envelope, 512),
		pongCh:   make(chan pingInfo, 8),
		goawayCh: make(chan goawayInfo, 1),
		acceptCh: make(chan Stream, 128),
		streams:  map[int64]*quicStream{},
		doneCh:   make(chan struct{}),
	}
	go s.controlLoop()
	go s.acceptLoop()
	return s
}

func (s *quicSession) fail(err error) {
	s.closeOnce.Do(func() {
		s.errMu.Lock()
		if s.errVal == nil {
			s.errVal = err
		}
		s.errMu.Unlock()
		s.ready.Store(false)
		close(s.doneCh)
	})
}

func (s *quicSession) controlLoop() {
	for {
		f, err := wire.ReadFrame(s.ctrl)
		if err != nil {
			s.fail(quicErr(err))
			return
		}
		s.bytesIn.Add(uint64(wire.HeaderLen + len(f.Payload)))
		switch f.Type {
		case wire.FrameControl:
			env, n, err := wire.DecodeEnvelope(f.Payload)
			if err != nil || n != len(f.Payload) {
				continue
			}
			select {
			case s.envCh <- env:
			case <-s.doneCh:
				return
			}
		case wire.FramePing:
			_ = s.writeControlFrame(&wire.Frame{Type: wire.FramePong, Payload: f.Payload})
		case wire.FramePong:
			nonce, ts, err := wire.PingPayload(f.Payload)
			if err != nil {
				continue
			}
			select {
			case s.pongCh <- pingInfo{nonce: nonce, sentAt: ts, recvAt: s.cfg.Now()}:
			default:
			}
		case wire.FrameGoaway:
			code, msg, err := wire.CodedPayload(f.Payload)
			if err != nil {
				continue
			}
			s.ready.Store(false)
			select {
			case s.goawayCh <- goawayInfo{code: code, msg: msg}:
			default:
			}
		default:
			s.fail(wire.NewError(wire.CodeUnknownFrame, "unexpected frame 0x%02x on the control stream", uint8(f.Type)))
			return
		}
	}
}

func (s *quicSession) writeControlFrame(f *wire.Frame) error {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	b, err := f.Encode()
	if err != nil {
		return err
	}
	if _, err := s.ctrl.Write(b); err != nil {
		return quicErr(err)
	}
	s.bytesOut.Add(uint64(len(b)))
	return nil
}

func (s *quicSession) acceptLoop() {
	for {
		qs, err := s.conn.AcceptStream(context.Background())
		if err != nil {
			s.fail(quicErr(err))
			return
		}
		go s.handleIncoming(qs)
	}
}

func (s *quicSession) handleIncoming(qs *quic.Stream) {
	payload, err := readPrefixed(qs, wire.MaxOpenPayload)
	if err != nil {
		qs.CancelRead(quic.StreamErrorCode(wire.CodeProtocolError))
		qs.CancelWrite(quic.StreamErrorCode(wire.CodeProtocolError))
		return
	}
	s.bytesIn.Add(uint64(4 + len(payload)))
	if !s.ready.Load() {
		ack := &wire.OpenAck{Code: wire.CodeLinkNotReady, Msg: "link is not established"}
		if raw, err := ack.Encode(); err == nil {
			_ = writePrefixed(qs, raw)
		}
		qs.CancelWrite(quic.StreamErrorCode(wire.CodeLinkNotReady))
		qs.CancelRead(quic.StreamErrorCode(wire.CodeLinkNotReady))
		return
	}
	st := newQUICStream(s, qs)
	st.payload = payload
	s.track(st)
	select {
	case s.acceptCh <- st:
	case <-s.doneCh:
	}
}

func (s *quicSession) track(st *quicStream) {
	s.mu.Lock()
	s.streams[int64(st.qs.StreamID())] = st
	s.mu.Unlock()
}

func (s *quicSession) untrack(st *quicStream) {
	s.mu.Lock()
	delete(s.streams, int64(st.qs.StreamID()))
	s.mu.Unlock()
}

func (s *quicSession) sendControl(env *wire.Envelope) error {
	f, err := wire.NewControlFrame(env)
	if err != nil {
		return err
	}
	return s.writeControlFrame(f)
}

func (s *quicSession) control() <-chan *wire.Envelope { return s.envCh }

func (s *quicSession) open(ctx context.Context, payload []byte) (Stream, error) {
	if !s.ready.Load() {
		return nil, wire.NewError(wire.CodeLinkNotReady, "link is not established")
	}
	qs, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, quicErr(err)
	}
	st := newQUICStream(s, qs)
	s.track(st)
	if err := writePrefixed(qs, payload); err != nil {
		s.untrack(st)
		st.Reset(wire.CodeLinkDown, "open failed")
		return nil, quicErr(err)
	}
	s.bytesOut.Add(uint64(4 + len(payload)))

	if dl, ok := ctx.Deadline(); ok {
		_ = qs.SetReadDeadline(dl)
	}
	raw, err := readPrefixed(qs, wire.MaxOpenAckPayload)
	_ = qs.SetReadDeadline(time.Time{})
	if err != nil {
		s.untrack(st)
		st.Reset(wire.CodeProtocolError, "missing open ack")
		return nil, quicErr(err)
	}
	ack, err := wire.DecodeOpenAck(raw)
	if err != nil {
		s.untrack(st)
		st.Reset(wire.CodeProtocolError, "malformed open ack")
		return nil, err
	}
	if ack.Code != wire.CodeOK {
		s.untrack(st)
		st.resetLocal(ack.Code, ack.Msg)
		return nil, wire.NewError(ack.Code, "%s", ack.Msg)
	}
	st.open()
	return st, nil
}

func (s *quicSession) accept(ctx context.Context) (Stream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.doneCh:
		if err := s.err(); err != nil {
			return nil, err
		}
		return nil, ErrLinkClosed
	}
}

func (s *quicSession) ping(nonce, tsMillis uint64) error {
	return s.writeControlFrame(wire.NewPing(nonce, tsMillis))
}

func (s *quicSession) pong() <-chan pingInfo     { return s.pongCh }
func (s *quicSession) goaway() <-chan goawayInfo { return s.goawayCh }
func (s *quicSession) setReady(ready bool)       { s.ready.Store(ready) }

func (s *quicSession) goawayFrame(code uint32, msg string) error {
	s.ready.Store(false)
	return s.writeControlFrame(wire.NewGoaway(code, msg))
}

func (s *quicSession) close(code uint32, msg string) error {
	s.fail(wire.NewError(code, "%s", msg))
	return s.conn.CloseWithError(quic.ApplicationErrorCode(code), msg)
}

func (s *quicSession) done() <-chan struct{} { return s.doneCh }

func (s *quicSession) err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.errVal
}

func (s *quicSession) stats() sessionStats {
	s.mu.Lock()
	open := len(s.streams)
	s.mu.Unlock()
	return sessionStats{bytesIn: s.bytesIn.Load(), bytesOut: s.bytesOut.Load(), streamsOpen: open}
}

// prepareQUICTLS adapts the tunnel TLS profile to QUIC. quic-go requires the
// server to issue session tickets (it panics otherwise), so tickets are
// re-enabled for this carrier only. Resumption still cannot happen: the client
// session cache stays nil, so no ticket is ever stored or offered, and 0-RTT
// remains disabled in the QUIC config. Every connection therefore performs the
// full certificate verification plus the tun HELLO admission.
func prepareQUICTLS(cfg *tls.Config) {
	cfg.SessionTicketsDisabled = false
	cfg.ClientSessionCache = nil
}

// signal is a broadcast notifier.
type signal struct {
	mu sync.Mutex
	ch chan struct{}
}

func newSignal() *signal { return &signal{ch: make(chan struct{})} }

func (s *signal) wait() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ch
}

func (s *signal) broadcast() {
	s.mu.Lock()
	close(s.ch)
	s.ch = make(chan struct{})
	s.mu.Unlock()
}

// quicStream adapts a QUIC stream to the transport Stream interface. Metadata
// is always consumed before any payload byte is delivered. A read pump turns
// remote resets into an immediate Done() signal, matching the TCP carrier.
type quicStream struct {
	sess *quicSession
	qs   *quic.Stream
	id   uint32

	payload []byte

	opened     chan struct{}
	openedOnce sync.Once

	mu      sync.Mutex
	rstErr  error
	chunks  [][]byte
	readErr error

	readSig  *signal
	pumpOnce sync.Once

	done     chan struct{}
	doneOnce sync.Once
}

func newQUICStream(s *quicSession, qs *quic.Stream) *quicStream {
	return &quicStream{
		sess:    s,
		qs:      qs,
		id:      uint32(qs.StreamID()),
		opened:  make(chan struct{}),
		readSig: newSignal(),
		done:    make(chan struct{}),
	}
}

// open marks the stream usable and starts the read pump.
func (s *quicStream) open() {
	s.openedOnce.Do(func() {
		close(s.opened)
		s.pumpOnce.Do(func() { go s.readPump() })
	})
}

// readPump moves bytes from the QUIC stream into an internal queue so that a
// remote reset is observed even when the application is not reading.
func (s *quicStream) readPump() {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.qs.Read(buf)
		if n > 0 {
			s.sess.bytesIn.Add(uint64(n))
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			s.mu.Lock()
			s.chunks = append(s.chunks, chunk)
			s.mu.Unlock()
			s.readSig.broadcast()
		}
		if err != nil {
			s.mu.Lock()
			if errors.Is(err, io.EOF) {
				s.readErr = io.EOF
			} else {
				mapped := quicErr(err)
				s.readErr = mapped
				if s.rstErr == nil {
					s.rstErr = mapped
				}
			}
			s.mu.Unlock()
			s.readSig.broadcast()
			if !errors.Is(err, io.EOF) {
				// A reset is terminal for the whole stream.
				s.sess.untrack(s)
				s.markDone()
			}
			return
		}
	}
}

// ID returns the stream id.
func (s *quicStream) ID() uint32 { return s.id }

// Done is closed when the stream is gone.
func (s *quicStream) Done() <-chan struct{} { return s.done }

// Err returns the reset reason, if any.
func (s *quicStream) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rstErr
}

// Payload returns the raw OPEN payload of an accepted stream.
func (s *quicStream) Payload() []byte { return s.payload }

// ParseOpen decodes the OPEN payload.
func (s *quicStream) ParseOpen() (*wire.OpenReq, []byte, error) {
	return wire.DecodeOpenReq(s.payload)
}

// RespondOpen answers an accepted stream exactly once.
func (s *quicStream) RespondOpen(ack *wire.OpenAck) error {
	select {
	case <-s.opened:
		return wire.NewError(wire.CodeProtocolError, "open for stream %d already answered", s.id)
	default:
	}
	raw, err := ack.Encode()
	if err != nil {
		return err
	}
	if err := writePrefixed(s.qs, raw); err != nil {
		return quicErr(err)
	}
	s.sess.bytesOut.Add(uint64(4 + len(raw)))
	if ack.Code != wire.CodeOK {
		s.resetLocal(ack.Code, ack.Msg)
		return nil
	}
	s.open()
	return nil
}

// Read reads payload bytes; nothing is delivered before the stream is open.
func (s *quicStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-s.opened:
	case <-s.done:
		if err := s.Err(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	for {
		s.mu.Lock()
		if len(s.chunks) > 0 {
			chunk := s.chunks[0]
			n := copy(p, chunk)
			if n < len(chunk) {
				s.chunks[0] = chunk[n:]
			} else {
				s.chunks = s.chunks[1:]
			}
			s.mu.Unlock()
			return n, nil
		}
		if s.readErr != nil {
			err := s.readErr
			s.mu.Unlock()
			return 0, err
		}
		ch := s.readSig.wait()
		s.mu.Unlock()
		select {
		case <-ch:
		case <-s.done:
			if err := s.Err(); err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
	}
}

// Write writes payload bytes.
func (s *quicStream) Write(p []byte) (int, error) {
	select {
	case <-s.opened:
	default:
		return 0, wire.NewError(wire.CodeProtocolError, "stream %d is not open", s.id)
	}
	n, err := s.qs.Write(p)
	if n > 0 {
		s.sess.bytesOut.Add(uint64(n))
	}
	if err != nil {
		return n, quicErr(err)
	}
	return n, nil
}

// CloseWrite sends FIN.
func (s *quicStream) CloseWrite() error {
	select {
	case <-s.opened:
	default:
		return nil
	}
	return quicErr(s.qs.Close())
}

// Close ends the stream locally.
func (s *quicStream) Close() error {
	err := s.CloseWrite()
	s.sess.untrack(s)
	s.markDone()
	return err
}

// Reset aborts the stream.
func (s *quicStream) Reset(code uint32, msg string) error {
	s.qs.CancelWrite(quic.StreamErrorCode(code))
	s.qs.CancelRead(quic.StreamErrorCode(code))
	s.sess.untrack(s)
	s.resetLocal(code, msg)
	return nil
}

func (s *quicStream) resetLocal(code uint32, msg string) {
	s.mu.Lock()
	if s.rstErr == nil {
		s.rstErr = wire.NewError(code, "%s", msg)
	}
	if s.readErr == nil {
		s.readErr = s.rstErr
	}
	s.chunks = nil
	s.mu.Unlock()
	s.readSig.broadcast()
	s.sess.untrack(s)
	s.markDone()
}

func (s *quicStream) markDone() {
	s.doneOnce.Do(func() { close(s.done) })
	s.readSig.broadcast()
}

// quicControl implements controlIO over a QUIC session.
type quicControl struct{ sess *quicSession }

func (q *quicControl) send(env *wire.Envelope) error { return q.sess.sendControl(env) }

func (q *quicControl) recv(timeout time.Duration) (*wire.Envelope, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case env := <-q.sess.envCh:
		return env, nil
	case <-q.sess.doneCh:
		if err := q.sess.err(); err != nil {
			return nil, err
		}
		return nil, ErrLinkClosed
	case <-t.C:
		return nil, wire.NewError(wire.CodeHandshakeTimeout, "control receive timeout")
	}
}

func (c *quicCarrier) Dial(ctx context.Context, addr string) (Link, error) {
	tlsConf, err := c.cfg.Auth.ClientConfig(c.cfg.Identity)
	if err != nil {
		return nil, err
	}
	prepareQUICTLS(tlsConf)
	conn, err := quic.DialAddr(ctx, addr, tlsConf, c.quicConfig())
	if err != nil {
		c.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		return nil, err
	}
	peerID, err := tlsPeerIdentity(conn.ConnectionState().TLS)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeAuthFailed), "identity")
		return nil, err
	}
	ctrl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeLinkDown), "control stream")
		return nil, err
	}
	sess := newQUICSession(conn, ctrl, c.cfg)
	hs, err := handshake(&quicControl{sess: sess}, c.cfg, peerID, false)
	if err != nil {
		c.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = sess.close(wire.CodeAuthFailed, "handshake failed")
		return nil, err
	}
	link := newLink(c.cfg, peerInfoFrom(hs.hello, addr, "udp", hs.peerID), "udp")
	link.addSession(sess, nil)
	c.cfg.Handshaker.OnLink(link)
	return link, nil
}

// quicListener accepts inbound QUIC links.
type quicListener struct {
	cfg *Config
	ln  *quic.Listener
	sem chan struct{}
}

func (c *quicCarrier) Listen(ctx context.Context, addr string) (LinkListener, error) {
	tlsConf, err := c.cfg.Auth.ServerConfig(c.cfg.Identity)
	if err != nil {
		return nil, err
	}
	prepareQUICTLS(tlsConf)
	ln, err := quic.ListenAddr(addr, tlsConf, c.quicConfig())
	if err != nil {
		return nil, err
	}
	l := &quicListener{cfg: c.cfg, ln: ln, sem: make(chan struct{}, c.cfg.MaxHandshakes)}
	go l.acceptLoop(ctx)
	return l, nil
}

// Addr returns the bound address.
func (l *quicListener) Addr() string { return l.ln.Addr().String() }

// Close stops the listener.
func (l *quicListener) Close() error { return l.ln.Close() }

// Accept is not used: links are delivered through the handshaker.
func (l *quicListener) Accept(ctx context.Context) (Link, error) {
	return nil, errors.New("transport: links are delivered through the handshaker")
}

func (l *quicListener) acceptLoop(ctx context.Context) {
	for {
		conn, err := l.ln.Accept(ctx)
		if err != nil {
			return
		}
		select {
		case l.sem <- struct{}{}:
		default:
			_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeTooManyStreams), "busy")
			continue
		}
		go func(conn *quic.Conn) {
			defer func() { <-l.sem }()
			l.handle(ctx, conn)
		}(conn)
	}
}

func (l *quicListener) handle(ctx context.Context, conn *quic.Conn) {
	peerID, err := tlsPeerIdentity(conn.ConnectionState().TLS)
	if err != nil {
		l.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeAuthFailed), "identity")
		return
	}
	hctx, cancel := context.WithTimeout(ctx, l.cfg.HandshakeTimeout)
	defer cancel()
	ctrl, err := conn.AcceptStream(hctx)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeHandshakeTimeout), "control stream")
		return
	}
	sess := newQUICSession(conn, ctrl, l.cfg)
	hs, err := handshake(&quicControl{sess: sess}, l.cfg, peerID, false)
	if err != nil {
		l.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = sess.close(wire.CodeAuthFailed, "handshake failed")
		return
	}
	link := newLink(l.cfg, peerInfoFrom(hs.hello, conn.RemoteAddr().String(), "udp", hs.peerID), "udp")
	link.addSession(sess, nil)
	l.cfg.Handshaker.OnLink(link)
}

func writePrefixed(w io.Writer, payload []byte) error {
	if len(payload) > math.MaxUint32 {
		return wire.NewError(wire.CodeProtocolError, "metadata too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readPrefixed(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	// Validate before allocating.
	if int(n) > max || int(n) < 0 {
		return nil, wire.NewError(wire.CodeProtocolError, "metadata length %d exceeds %d", n, max)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// quicErr maps QUIC errors onto tun error codes.
func quicErr(err error) error {
	if err == nil {
		return nil
	}
	var se *quic.StreamError
	if errors.As(err, &se) {
		side := "local"
		if se.Remote {
			side = "peer"
		}
		return wire.NewError(uint32(se.ErrorCode), "stream reset by %s", side)
	}
	var ae *quic.ApplicationError
	if errors.As(err, &ae) {
		return wire.NewError(uint32(ae.ErrorCode), "connection closed: %s", ae.ErrorMessage)
	}
	return err
}

var _ net.Addr = (net.Addr)(nil)
