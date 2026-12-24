package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"tun/internal/mux"
	"tun/internal/wire"
)

// tcpCarrier implements the TCP carrier: TLS 1.3 plus the frame multiplexer,
// with a pool of sessions per link.
type tcpCarrier struct{ cfg *Config }

// NewTCPCarrier builds the TCP carrier.
func NewTCPCarrier(cfg *Config) Carrier {
	cfg.Defaults()
	return &tcpCarrier{cfg: cfg}
}

// Name returns the carrier name.
func (c *tcpCarrier) Name() string { return "tcp" }

// tcpSession adapts a mux session to the session interface.
type tcpSession struct {
	sess      *mux.Session
	conn      net.Conn
	pongCh    chan pingInfo
	goawayCh  chan goawayInfo
	closeOnce sync.Once
}

func newTCPSession(conn net.Conn, cfg *Config, isDialer bool, peerConnWindow uint32) (*tcpSession, error) {
	mc := mux.DefaultConfig(isDialer)
	mc.InitialStreamWindow = cfg.InitialStreamWindow
	mc.ConnWindow = cfg.ConnWindow
	mc.ControlWindow = cfg.ControlWindow
	mc.MaxStreams = cfg.MaxStreams
	mc.PeerConnWindow = peerConnWindow
	mc.Logger = cfg.Logger
	mc.Now = cfg.Now
	ms, err := mux.NewSession(conn, mc)
	if err != nil {
		return nil, err
	}
	s := &tcpSession{
		sess:     ms,
		conn:     conn,
		pongCh:   make(chan pingInfo, 8),
		goawayCh: make(chan goawayInfo, 1),
	}
	go func() {
		for info := range ms.Pong() {
			select {
			case s.pongCh <- pingInfo{nonce: info.Nonce, sentAt: info.SentAt, recvAt: info.RecvAt}:
			default:
			}
		}
	}()
	go func() {
		for info := range ms.Goaway() {
			select {
			case s.goawayCh <- goawayInfo{code: info.Code, msg: info.Msg}:
			default:
			}
		}
	}()
	return s, nil
}

func (s *tcpSession) sendControl(env *wire.Envelope) error { return s.sess.SendControl(env) }
func (s *tcpSession) control() <-chan *wire.Envelope       { return s.sess.Control() }

func (s *tcpSession) open(ctx context.Context, payload []byte) (Stream, error) {
	st, err := s.sess.Open(ctx, payload)
	if err != nil {
		return nil, err
	}
	return &muxStream{Stream: st}, nil
}

func (s *tcpSession) accept(ctx context.Context) (Stream, error) {
	st, err := s.sess.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &muxStream{Stream: st}, nil
}

func (s *tcpSession) ping(nonce, tsMillis uint64) error { return s.sess.SendPing(nonce, tsMillis) }
func (s *tcpSession) pong() <-chan pingInfo             { return s.pongCh }
func (s *tcpSession) goaway() <-chan goawayInfo         { return s.goawayCh }
func (s *tcpSession) setReady(ready bool)               { s.sess.SetReady(ready) }

func (s *tcpSession) goawayFrame(code uint32, msg string) error {
	return s.sess.SendGoaway(code, msg)
}

func (s *tcpSession) close(code uint32, msg string) error {
	var err error
	s.closeOnce.Do(func() { err = s.sess.Close(code, msg) })
	return err
}

func (s *tcpSession) done() <-chan struct{} { return s.sess.Done() }
func (s *tcpSession) err() error            { return s.sess.Err() }

func (s *tcpSession) stats() sessionStats {
	st := s.sess.Stats()
	return sessionStats{bytesIn: st.BytesIn, bytesOut: st.BytesOut, streamsOpen: st.StreamsOpen}
}

// muxStream adapts a mux stream to the transport Stream interface.
type muxStream struct{ *mux.Stream }

func (m *muxStream) Payload() []byte { return m.Stream.Payload() }

func (m *muxStream) ParseOpen() (*wire.OpenReq, []byte, error) { return m.Stream.ParseOpen() }

func (m *muxStream) RespondOpen(ack *wire.OpenAck) error { return m.Stream.RespondOpen(ack) }

// muxControl implements controlIO over a mux session.
type muxControl struct {
	sess *mux.Session
	q    *ctlQueue
}

func (m *muxControl) send(env *wire.Envelope) error { return m.sess.SendControl(env) }

func (m *muxControl) recv(timeout time.Duration) (*wire.Envelope, error) { return m.q.recv(timeout) }

func (c *tcpCarrier) dialSession(ctx context.Context, addr string, tlsConf *tls.Config) (*tcpSession, []*wire.Envelope, *handshakeResult, error) {
	d := &net.Dialer{Timeout: c.cfg.HandshakeTimeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	tconn := tls.Client(raw, tlsConf)
	hctx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	defer cancel()
	if err := tconn.HandshakeContext(hctx); err != nil {
		raw.Close()
		c.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		return nil, nil, nil, err
	}
	peerID, err := tlsPeerIdentity(tconn.ConnectionState())
	if err != nil {
		raw.Close()
		c.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		return nil, nil, nil, err
	}
	sess, err := newTCPSession(tconn, c.cfg, true, 0)
	if err != nil {
		tconn.Close()
		return nil, nil, nil, err
	}
	io := &muxControl{sess: sess.sess, q: &ctlQueue{ch: sess.sess.Control()}}
	hs, err := handshake(io, c.cfg, peerID, false)
	if err != nil {
		c.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = sess.close(wire.CodeAuthFailed, "handshake failed")
		return nil, nil, nil, err
	}
	return sess, io.q.drainPending(), hs, nil
}

// Dial opens a link with up to PoolSize pooled sessions.
func (c *tcpCarrier) Dial(ctx context.Context, addr string) (Link, error) {
	tlsConf, err := c.cfg.Auth.ClientConfig(c.cfg.Identity)
	if err != nil {
		return nil, err
	}
	var link *baseLink
	var lastErr error
	for i := 0; i < c.cfg.PoolSize; i++ {
		sess, pending, hs, err := c.dialSession(ctx, addr, tlsConf)
		if err != nil {
			lastErr = err
			if i == 0 {
				return nil, err
			}
			break
		}
		if link == nil {
			link = newLink(c.cfg, peerInfoFrom(hs.hello, addr, "tcp", hs.peerID), "tcp")
		}
		link.addSession(sess, pending)
	}
	if link == nil {
		if lastErr == nil {
			lastErr = errNoSession
		}
		return nil, lastErr
	}
	c.cfg.Handshaker.OnLink(link)
	return link, nil
}

// tcpListener accepts inbound TCP links and groups pooled sessions by peer.
type tcpListener struct {
	cfg     *Config
	ln      net.Listener
	tlsConf *tls.Config
	sem     chan struct{}

	mu    sync.Mutex
	links map[string]*baseLink
}

func (c *tcpCarrier) Listen(ctx context.Context, addr string) (LinkListener, error) {
	tlsConf, err := c.cfg.Auth.ServerConfig(c.cfg.Identity)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	l := &tcpListener{
		cfg:     c.cfg,
		ln:      ln,
		tlsConf: tlsConf,
		sem:     make(chan struct{}, c.cfg.MaxHandshakes),
		links:   map[string]*baseLink{},
	}
	go l.acceptLoop(ctx)
	return l, nil
}

// Addr returns the bound address.
func (l *tcpListener) Addr() string { return l.ln.Addr().String() }

// Close stops the listener.
func (l *tcpListener) Close() error { return l.ln.Close() }

// Accept is not used: links are delivered through the handshaker.
func (l *tcpListener) Accept(ctx context.Context) (Link, error) {
	return nil, errors.New("transport: links are delivered through the handshaker")
}

func (l *tcpListener) acceptLoop(ctx context.Context) {
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			return
		}
		select {
		case l.sem <- struct{}{}:
		default:
			// Too many concurrent handshakes: close without queueing.
			raw.Close()
			continue
		}
		go func(conn net.Conn) {
			defer func() { <-l.sem }()
			l.handle(ctx, conn)
		}(raw)
	}
}

func (l *tcpListener) handle(ctx context.Context, raw net.Conn) {
	deadline := time.Now().Add(3 * l.cfg.HandshakeTimeout)
	_ = raw.SetDeadline(deadline)

	tconn := tls.Server(raw, l.tlsConf)
	hctx, cancel := context.WithTimeout(ctx, l.cfg.HandshakeTimeout)
	defer cancel()
	if err := tconn.HandshakeContext(hctx); err != nil {
		raw.Close()
		l.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		return
	}
	peerID, err := tlsPeerIdentity(tconn.ConnectionState())
	if err != nil {
		raw.Close()
		l.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		return
	}
	sess, err := newTCPSession(tconn, l.cfg, false, 0)
	if err != nil {
		tconn.Close()
		return
	}
	io := &muxControl{sess: sess.sess, q: &ctlQueue{ch: sess.sess.Control()}}
	hs, err := handshake(io, l.cfg, peerID, false)
	if err != nil {
		l.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = sess.close(wire.CodeAuthFailed, "handshake failed")
		return
	}
	// Handshake deadlines must not leak into the long lived session.
	_ = tconn.SetDeadline(time.Time{})

	pending := io.q.drainPending()
	key := hs.hello.NodeID + "/" + hs.hello.Epoch

	l.mu.Lock()
	link, exists := l.links[key]
	if exists && (LinkState(link.state.Load()) == StateClosed || len(link.liveSessions()) >= l.cfg.PoolSize) {
		exists = false
	}
	created := false
	if !exists {
		link = newLink(l.cfg, peerInfoFrom(hs.hello, raw.RemoteAddr().String(), "tcp", hs.peerID), "tcp")
		l.links[key] = link
		created = true
	}
	link.addSession(sess, pending)
	l.mu.Unlock()

	if created {
		l.cfg.Handshaker.OnLink(link)
		go func() {
			<-link.Done()
			l.mu.Lock()
			if cur, ok := l.links[key]; ok && cur == link {
				delete(l.links, key)
			}
			l.mu.Unlock()
		}()
	}
}
