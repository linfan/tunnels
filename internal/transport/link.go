package transport

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/wire"
)

// pingInfo is a received PONG.
type pingInfo struct {
	nonce  uint64
	sentAt uint64
	recvAt time.Time
}

// goawayInfo is a received GOAWAY.
type goawayInfo struct {
	code uint32
	msg  string
}

// sessionStats reports per-session counters.
type sessionStats struct {
	bytesIn     uint64
	bytesOut    uint64
	streamsOpen int
}

// session is one carrier connection belonging to a link.
type session interface {
	sendControl(env *wire.Envelope) error
	control() <-chan *wire.Envelope
	open(ctx context.Context, payload []byte) (Stream, error)
	accept(ctx context.Context) (Stream, error)
	ping(nonce, tsMillis uint64) error
	pong() <-chan pingInfo
	goaway() <-chan goawayInfo
	setReady(bool)
	goawayFrame(code uint32, msg string) error
	close(code uint32, msg string) error
	done() <-chan struct{}
	err() error
	stats() sessionStats
}

// baseLink implements Link on top of one or more sessions.
type baseLink struct {
	cfg     *Config
	peer    PeerInfo
	carrier string
	log     *slog.Logger

	mu       sync.Mutex
	sessions []session
	pending  []*wire.Envelope
	rr       uint32

	state atomic.Int32
	since time.Time

	rttMicros atomic.Int64
	lastPong  atomic.Int64

	controlCh chan *wire.Envelope
	acceptCh  chan Stream

	closedOnce sync.Once
	done       chan struct{}
	errMu      sync.Mutex
	err        error

	keepaliveOnce sync.Once
	notifyOnce    sync.Once
}

func newLink(cfg *Config, peer PeerInfo, carrier string) *baseLink {
	l := &baseLink{
		cfg:       cfg,
		peer:      peer,
		carrier:   carrier,
		log:       cfg.Logger,
		since:     cfg.Now(),
		controlCh: make(chan *wire.Envelope, 512),
		acceptCh:  make(chan Stream, 128),
		done:      make(chan struct{}),
	}
	l.state.Store(int32(StateHandshaking))
	l.lastPong.Store(cfg.Now().UnixNano())
	return l
}

// Peer returns the authenticated peer description.
func (l *baseLink) Peer() PeerInfo { return l.peer }

// Carrier returns the carrier name ("tcp" or "udp").
func (l *baseLink) Carrier() string { return l.carrier }

// State returns the link state.
func (l *baseLink) State() LinkState { return LinkState(l.state.Load()) }

// Done is closed when the link is gone.
func (l *baseLink) Done() <-chan struct{} { return l.done }

// Err returns the link failure reason.
func (l *baseLink) Err() error {
	l.errMu.Lock()
	defer l.errMu.Unlock()
	return l.err
}

// Control returns received control envelopes.
func (l *baseLink) Control() <-chan *wire.Envelope { return l.controlCh }

// Stats returns link counters.
func (l *baseLink) Stats() LinkStats {
	var st sessionStats
	sessions := 0
	l.mu.Lock()
	for _, s := range l.sessions {
		ss := s.stats()
		st.bytesIn += ss.bytesIn
		st.bytesOut += ss.bytesOut
		st.streamsOpen += ss.streamsOpen
		sessions++
	}
	l.mu.Unlock()
	return LinkStats{
		State:       l.State(),
		BytesIn:     st.bytesIn,
		BytesOut:    st.bytesOut,
		StreamsOpen: st.streamsOpen,
		Sessions:    sessions,
		RTTMicros:   l.rttMicros.Load(),
		Since:       l.since,
	}
}

func (l *baseLink) liveSessions() []session {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]session, 0, len(l.sessions))
	for _, s := range l.sessions {
		select {
		case <-s.done():
		default:
			out = append(out, s)
		}
	}
	return out
}

func (l *baseLink) pickSession() session {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.sessions)
	if n == 0 {
		return nil
	}
	for i := 0; i < n; i++ {
		idx := (l.rr + uint32(i)) % uint32(n)
		s := l.sessions[idx]
		select {
		case <-s.done():
			continue
		default:
		}
		l.rr = idx + 1
		return s
	}
	return nil
}

// addSession attaches a session and starts its pumps.
func (l *baseLink) addSession(s session, pending []*wire.Envelope) {
	l.mu.Lock()
	l.sessions = append(l.sessions, s)
	l.pending = append(l.pending, pending...)
	l.mu.Unlock()

	go l.controlPump(s)
	go l.acceptPump(s)
	go l.watchSession(s)
}

func (l *baseLink) takePending() []*wire.Envelope {
	l.mu.Lock()
	out := l.pending
	l.pending = nil
	l.mu.Unlock()
	return out
}

func (l *baseLink) controlPump(s session) {
	for _, env := range l.takePending() {
		l.deliver(env)
	}
	for {
		select {
		case env, ok := <-s.control():
			if !ok {
				return
			}
			l.deliver(env)
		case <-s.done():
			return
		case <-l.done:
			return
		}
	}
}

func (l *baseLink) deliver(env *wire.Envelope) {
	select {
	case l.controlCh <- env:
	case <-l.done:
	}
}

func (l *baseLink) acceptPump(s session) {
	for {
		st, err := s.accept(context.Background())
		if err != nil {
			return
		}
		select {
		case l.acceptCh <- st:
		case <-l.done:
			return
		case <-s.done():
			return
		}
	}
}

func (l *baseLink) watchSession(s session) {
	for {
		select {
		case <-l.done:
			return
		case <-s.done():
			if len(l.liveSessions()) == 0 {
				err := s.err()
				if err == nil {
					err = ErrLinkClosed
				}
				l.fail(err)
			}
			return
		case info := <-s.goaway():
			l.startDrain(info.code, info.msg)
		case info := <-s.pong():
			now := l.cfg.Now()
			l.lastPong.Store(now.UnixNano())
			if info.sentAt > 0 {
				rtt := now.UnixMilli() - int64(info.sentAt)
				if rtt >= 0 {
					prev := l.rttMicros.Load()
					next := rtt * 1000
					if prev == 0 {
						l.rttMicros.Store(next)
					} else {
						// exponential moving average
						l.rttMicros.Store((prev*7 + next) / 8)
					}
				}
			}
		}
	}
}

// SendControl sends a control envelope on the primary session.
func (l *baseLink) SendControl(env *wire.Envelope) error {
	if LinkState(l.state.Load()) == StateClosed {
		return ErrLinkClosed
	}
	sessions := l.liveSessions()
	if len(sessions) == 0 {
		return ErrLinkClosed
	}
	return sessions[0].sendControl(env)
}

// Open sends an OPEN frame and waits for OPEN_ACK.
func (l *baseLink) Open(ctx context.Context, payload []byte) (Stream, error) {
	switch LinkState(l.state.Load()) {
	case StateEstablished:
	case StateDraining:
		return nil, wire.NewError(wire.CodeShuttingDown, "link is draining")
	default:
		return nil, wire.NewError(wire.CodeLinkNotReady, "link is %s", l.State())
	}
	s := l.pickSession()
	if s == nil {
		return nil, ErrLinkClosed
	}
	return s.open(ctx, payload)
}

// Accept returns the next incoming stream.
func (l *baseLink) Accept(ctx context.Context) (Stream, error) {
	select {
	case st := <-l.acceptCh:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
		if err := l.Err(); err != nil {
			return nil, err
		}
		return nil, ErrLinkClosed
	}
}

// SetEstablished marks the link ready for streams.
func (l *baseLink) SetEstablished() {
	l.state.Store(int32(StateEstablished))
	for _, s := range l.liveSessions() {
		s.setReady(true)
	}
	l.keepaliveOnce.Do(func() { go l.keepaliveLoop() })
}

func (l *baseLink) keepaliveLoop() {
	t := time.NewTicker(l.cfg.Keepalive)
	defer t.Stop()
	var nonce uint64
	for {
		select {
		case <-l.done:
			return
		case <-t.C:
			nonce++
			sessions := l.liveSessions()
			if len(sessions) == 0 {
				l.fail(ErrLinkClosed)
				return
			}
			pingErr := sessions[0].ping(nonce, uint64(l.cfg.Now().UnixMilli()))
			// The dead peer check must run even when the ping could not be
			// queued: a stuck writer fills the control queue, and skipping the
			// check would keep a dead link alive forever.
			last := time.Unix(0, l.lastPong.Load())
			if l.cfg.Now().Sub(last) > l.cfg.DeadTimeout {
				l.fail(wire.NewError(wire.CodeLinkDown, "peer stopped responding to keepalives"))
				return
			}
			if pingErr != nil {
				l.cfg.Logger.Warn("keepalive could not be sent", "peer", l.peer.Name, "error", pingErr)
			}
		}
	}
}

// startDrain begins draining after a received GOAWAY.
func (l *baseLink) startDrain(code uint32, msg string) {
	for {
		cur := LinkState(l.state.Load())
		if cur == StateDraining || cur == StateClosed {
			return
		}
		if l.state.CompareAndSwap(int32(cur), int32(StateDraining)) {
			break
		}
	}
	go l.drainAndFail(wire.NewError(code, "%s", msg))
}

// Close sends GOAWAY, drains active streams and tears the link down.
func (l *baseLink) Close(code uint32, msg string) error {
	l.state.Store(int32(StateDraining))
	for _, s := range l.liveSessions() {
		_ = s.goawayFrame(code, msg)
	}
	l.drainAndFail(wire.NewError(code, "%s", msg))
	return nil
}

func (l *baseLink) drainAndFail(err error) {
	if l.cfg.DrainTimeout > 0 {
		deadline := time.Now().Add(l.cfg.DrainTimeout)
		for time.Now().Before(deadline) {
			if l.Stats().StreamsOpen == 0 {
				break
			}
			select {
			case <-l.done:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	l.fail(err)
}

func (l *baseLink) fail(err error) {
	l.closedOnce.Do(func() {
		l.errMu.Lock()
		if l.err == nil {
			l.err = err
		}
		l.errMu.Unlock()
		l.state.Store(int32(StateClosed))

		l.mu.Lock()
		sessions := append([]session(nil), l.sessions...)
		l.mu.Unlock()
		for _, s := range sessions {
			_ = s.close(wire.CodeGoaway, "link closed")
		}
		close(l.done)
		l.notifyOnce.Do(func() {
			if l.cfg.Handshaker != nil {
				l.cfg.Handshaker.OnLinkClosed(l, err)
			}
		})
	})
}

// activeStreams returns the number of open streams across sessions.
func (l *baseLink) activeStreams() int { return l.Stats().StreamsOpen }

var errNoSession = errors.New("transport: link has no live session")

func (l *baseLink) log_() *slog.Logger { return l.log }
