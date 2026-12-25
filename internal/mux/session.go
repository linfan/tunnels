// Package mux implements the TCP carrier frame multiplexer: stream table,
// credit based flow control, tombstones and a single arbitrated writer.
package mux

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/wire"
)

// Config tunes one multiplexer session.
type Config struct {
	InitialStreamWindow uint32
	ConnWindow          uint32
	ControlWindow       uint32
	MaxStreams          uint32
	PeerConnWindow      uint32
	IsDialer            bool

	ReadTimeout   time.Duration
	WriteTimeout  time.Duration
	TombstoneTTL  time.Duration
	StuckTimeout  time.Duration
	WatchInterval time.Duration

	Now    func() time.Time
	Logger *slog.Logger
}

// DefaultConfig returns the spec defaults for one side of a link.
func DefaultConfig(isDialer bool) Config {
	return Config{
		InitialStreamWindow: 512 << 10,
		ConnWindow:          16 << 20,
		ControlWindow:       2 << 20,
		MaxStreams:          8192,
		IsDialer:            isDialer,
		ReadTimeout:         30 * time.Second,
		WriteTimeout:        15 * time.Second,
		TombstoneTTL:        60 * time.Second,
		StuckTimeout:        60 * time.Second,
		WatchInterval:       5 * time.Second,
		Now:                 time.Now,
		Logger:              slog.Default(),
	}
}

// PingInfo carries a received PONG for RTT measurement.
type PingInfo struct {
	Nonce   uint64
	SentAt  uint64
	RecvAt  time.Time
	Payload []byte
}

// GoawayInfo describes a received GOAWAY.
type GoawayInfo struct {
	Code uint32
	Msg  string
}

// Stats reports session counters.
type Stats struct {
	StreamsOpen int
	BytesIn     uint64
	BytesOut    uint64
	Dropped     uint64
}

type dataReq struct {
	frame *wire.Frame
	done  chan error
}

// Session multiplexes streams over one connection.
type Session struct {
	conn net.Conn
	cfg  Config
	log  *slog.Logger
	now  func() time.Time

	prioCh chan *wire.Frame
	dataCh chan *dataReq
	// openMu serialises OPEN allocation and transmission so that stream ids
	// reach the peer in strictly increasing order (03 §3.2).
	openMu sync.Mutex

	prioPending atomic.Int64
	prioFlushed *waiters

	mu         sync.Mutex
	streams    map[uint32]*Stream
	tombstones map[uint32]time.Time
	nextID     uint32
	maxPeerID  uint32
	ready      bool
	closed     bool

	connSendWin atomic.Int64
	connRecvWin atomic.Int64
	connUnacked atomic.Int64
	connNotify  *waiters

	controlCh    chan *wire.Envelope
	controlBytes atomic.Int64
	pongCh       chan PingInfo
	goawayCh     chan GoawayInfo
	acceptQ      chan *Stream

	bytesIn  atomic.Uint64
	bytesOut atomic.Uint64
	dropped  atomic.Uint64

	closeOnce sync.Once
	done      chan struct{}
	errMu     sync.Mutex
	err       error
	wg        sync.WaitGroup
}

// NewSession starts the reader, writer and watchdog goroutines.
func NewSession(conn net.Conn, cfg Config) (*Session, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.InitialStreamWindow == 0 || cfg.ConnWindow == 0 || cfg.MaxStreams == 0 {
		return nil, errors.New("mux: window and stream limits must be non-zero")
	}
	peerConn := cfg.PeerConnWindow
	if peerConn == 0 {
		peerConn = cfg.ConnWindow
	}
	s := &Session{
		conn:        conn,
		cfg:         cfg,
		log:         cfg.Logger,
		now:         cfg.Now,
		prioCh:      make(chan *wire.Frame, 512),
		dataCh:      make(chan *dataReq, 256),
		streams:     map[uint32]*Stream{},
		tombstones:  map[uint32]time.Time{},
		nextID:      1,
		connNotify:  newWaiters(),
		prioFlushed: newWaiters(),
		controlCh:   make(chan *wire.Envelope, 256),
		pongCh:      make(chan PingInfo, 8),
		goawayCh:    make(chan GoawayInfo, 1),
		acceptQ:     make(chan *Stream, 64),
		done:        make(chan struct{}),
	}
	if !cfg.IsDialer {
		s.nextID = 2
	}
	s.connSendWin.Store(int64(peerConn))
	s.connRecvWin.Store(int64(cfg.ConnWindow))

	s.wg.Add(3)
	go s.readLoop()
	go s.writeLoop()
	go s.watchLoop()
	return s, nil
}

// Done is closed when the session stops.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err returns the session failure reason.
func (s *Session) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

// SetReady controls whether incoming OPEN frames are accepted. Before the link
// is established, OPEN frames are answered with RST(LINK_NOT_READY).
func (s *Session) SetReady(ready bool) {
	s.mu.Lock()
	s.ready = ready
	s.mu.Unlock()
}

// Ready reports whether the link accepts streams.
func (s *Session) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

// Stats returns session counters.
func (s *Session) Stats() Stats {
	s.mu.Lock()
	open := len(s.streams)
	s.mu.Unlock()
	return Stats{
		StreamsOpen: open,
		BytesIn:     s.bytesIn.Load(),
		BytesOut:    s.bytesOut.Load(),
		Dropped:     s.dropped.Load(),
	}
}

// Control returns the channel of received control envelopes.
func (s *Session) Control() <-chan *wire.Envelope { return s.controlCh }

// Pong returns received PONG payloads.
func (s *Session) Pong() <-chan PingInfo { return s.pongCh }

// Goaway returns the received GOAWAY, if any.
func (s *Session) Goaway() <-chan GoawayInfo { return s.goawayCh }

// SendControl sends a control envelope.
func (s *Session) SendControl(env *wire.Envelope) error {
	f, err := wire.NewControlFrame(env)
	if err != nil {
		return err
	}
	return s.sendPriority(f)
}

// SendPing sends an application level PING.
func (s *Session) SendPing(nonce, tsMillis uint64) error {
	return s.sendPriority(wire.NewPing(nonce, tsMillis))
}

// SendFrame sends a priority (non DATA) frame.
func (s *Session) SendFrame(f *wire.Frame) error { return s.sendPriority(f) }

// priorityQueueTimeout bounds how long a control frame may wait for room in
// the priority queue. A peer whose writer is stuck must never block the
// caller, and in particular must never block shutdown, forever.
const priorityQueueTimeout = 5 * time.Second

func (s *Session) sendPriority(f *wire.Frame) error {
	if _, err := f.Encode(); err != nil {
		return err
	}
	s.prioPending.Add(1)
	timer := time.NewTimer(priorityQueueTimeout)
	defer timer.Stop()
	select {
	case s.prioCh <- f:
		return nil
	case <-timer.C:
		s.prioPending.Add(-1)
		s.dropped.Add(1)
		return wire.NewError(wire.CodeLinkDown, "control queue is full")
	case <-s.done:
		s.prioPending.Add(-1)
		return s.Err()
	}
}

// flushPriority waits until every queued priority frame has been written.
func (s *Session) flushPriority(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for s.prioPending.Load() > 0 && time.Now().Before(deadline) {
		select {
		case <-s.prioFlushed.wait():
		case <-time.After(5 * time.Millisecond):
		case <-s.done:
			return
		}
	}
}

// SendGoaway sends GOAWAY without tearing the session down, so that existing
// streams can drain.
func (s *Session) SendGoaway(code uint32, msg string) error {
	s.mu.Lock()
	s.ready = false
	s.mu.Unlock()
	return s.sendPriority(wire.NewGoaway(code, msg))
}

// Close sends GOAWAY and tears the session down.
func (s *Session) Close(code uint32, msg string) error {
	if err := s.sendPriority(wire.NewGoaway(code, msg)); err != nil {
		s.fail(wire.NewError(code, "%s", msg))
		return err
	}
	s.flushPriority(time.Second)
	s.fail(wire.NewError(code, "%s", msg))
	return nil
}

func (s *Session) fail(err error) {
	s.closeOnce.Do(func() {
		s.errMu.Lock()
		if s.err == nil {
			s.err = err
		}
		s.errMu.Unlock()

		s.mu.Lock()
		s.closed = true
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = map[uint32]*Stream{}
		s.mu.Unlock()

		close(s.done)
		_ = s.conn.Close()
		for _, st := range streams {
			st.resetLocal(wire.CodeLinkDown, "link down")
		}
		s.connNotify.broadcast()
	})
}

// Open allocates a stream and waits for OPEN_ACK.
func (s *Session) Open(ctx context.Context, payload []byte) (*Stream, error) {
	st, err := s.OpenAsync(payload)
	if err != nil {
		return nil, err
	}
	code, msg, err := st.WaitOpenAck(ctx)
	if err != nil {
		return nil, err
	}
	if code != wire.CodeOK {
		return nil, wire.NewError(code, "%s", msg)
	}
	return st, nil
}

// OpenAsync allocates a stream and sends OPEN without waiting for the ack.
func (s *Session) OpenAsync(payload []byte) (*Stream, error) {
	s.openMu.Lock()
	defer s.openMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, wire.NewError(wire.CodeLinkDown, "session closed")
	}
	if uint32(len(s.streams)) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		return nil, wire.NewError(wire.CodeTooManyStreams, "stream limit %d reached", s.cfg.MaxStreams)
	}
	id := s.nextID
	if id > math.MaxInt32-2 {
		s.mu.Unlock()
		return nil, wire.NewError(wire.CodeTooManyStreams, "stream id space exhausted")
	}
	s.nextID += 2
	st := newStream(s, id)
	st.state = stateOpenPending
	s.streams[id] = st
	s.mu.Unlock()

	if err := s.sendPriority(&wire.Frame{Type: wire.FrameOpen, StreamID: id, Payload: payload}); err != nil {
		s.removeStream(st, true)
		return nil, err
	}
	return st, nil
}

// Accept returns the next incoming stream.
func (s *Session) Accept(ctx context.Context) (*Stream, error) {
	select {
	case st := <-s.acceptQ:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, s.Err()
	}
}

func (s *Session) removeStream(st *Stream, tombstone bool) {
	s.mu.Lock()
	delete(s.streams, st.id)
	if tombstone {
		s.tombstones[st.id] = s.now().Add(s.cfg.TombstoneTTL)
	}
	s.mu.Unlock()
}

func (s *Session) lookup(id uint32) (*Stream, bool) {
	s.mu.Lock()
	st, ok := s.streams[id]
	s.mu.Unlock()
	return st, ok
}

func (s *Session) isTombstone(id uint32) bool {
	s.mu.Lock()
	exp, ok := s.tombstones[id]
	s.mu.Unlock()
	if !ok {
		return false
	}
	return s.now().Before(exp)
}

func (s *Session) readLoop() {
	defer s.wg.Done()
	for {
		if s.cfg.ReadTimeout > 0 {
			_ = s.conn.SetReadDeadline(s.now().Add(s.cfg.ReadTimeout))
		}
		f, err := wire.ReadFrame(s.conn)
		if err != nil {
			s.fail(err)
			return
		}
		s.bytesIn.Add(uint64(wire.HeaderLen + len(f.Payload)))
		if err := s.dispatch(f); err != nil {
			s.fail(err)
			return
		}
	}
}

func (s *Session) writeLoop() {
	defer s.wg.Done()
	for {
		// Priority frames always win over data (03 §4.5).
		select {
		case f := <-s.prioCh:
			if err := s.writeFrame(f); err != nil {
				s.fail(err)
				return
			}
			s.priorityWritten()
			continue
		default:
		}
		select {
		case f := <-s.prioCh:
			if err := s.writeFrame(f); err != nil {
				s.fail(err)
				return
			}
			s.priorityWritten()
		case d := <-s.dataCh:
			err := s.writeFrame(d.frame)
			select {
			case d.done <- err:
			default:
			}
			if err != nil {
				s.fail(err)
				return
			}
		case <-s.done:
			return
		}
	}
}

func (s *Session) priorityWritten() {
	if s.prioPending.Add(-1) == 0 {
		s.prioFlushed.broadcast()
	}
}

func (s *Session) writeFrame(f *wire.Frame) error {
	b, err := f.Encode()
	if err != nil {
		return err
	}
	if s.cfg.WriteTimeout > 0 {
		_ = s.conn.SetWriteDeadline(s.now().Add(s.cfg.WriteTimeout))
	}
	if _, err := s.conn.Write(b); err != nil {
		return err
	}
	s.bytesOut.Add(uint64(len(b)))
	return nil
}

func (s *Session) watchLoop() {
	defer s.wg.Done()
	interval := s.cfg.WatchInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.pruneTombstones()
			s.checkStuck()
		}
	}
}

func (s *Session) pruneTombstones() {
	now := s.now()
	s.mu.Lock()
	for id, exp := range s.tombstones {
		if !now.Before(exp) {
			delete(s.tombstones, id)
		}
	}
	s.mu.Unlock()
}

func (s *Session) checkStuck() {
	if s.cfg.StuckTimeout <= 0 {
		return
	}
	now := s.now()
	s.mu.Lock()
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()
	for _, st := range streams {
		st.mu.Lock()
		stuck := st.hasBuffered && now.Sub(st.bufferedSince) > s.cfg.StuckTimeout
		st.mu.Unlock()
		if stuck {
			_ = st.Reset(wire.CodeStreamStuck, "peer is not consuming this stream")
		}
	}
}

func (s *Session) dispatch(f *wire.Frame) error {
	switch f.Type {
	case wire.FrameControl:
		return s.handleControl(f)
	case wire.FramePing:
		return s.sendPriority(&wire.Frame{Type: wire.FramePong, Payload: f.Payload})
	case wire.FramePong:
		nonce, ts, err := wire.PingPayload(f.Payload)
		if err != nil {
			return err
		}
		select {
		case s.pongCh <- PingInfo{Nonce: nonce, SentAt: ts, RecvAt: s.now(), Payload: f.Payload}:
		default:
		}
		return nil
	case wire.FrameGoaway:
		code, msg, err := wire.CodedPayload(f.Payload)
		if err != nil {
			return err
		}
		// GOAWAY starts a drain: no new streams, existing streams keep running
		// until the owner tears the session down.
		s.mu.Lock()
		s.ready = false
		s.mu.Unlock()
		select {
		case s.goawayCh <- GoawayInfo{Code: code, Msg: msg}:
		default:
		}
		return nil
	case wire.FrameConnWindow:
		inc, err := wire.WindowIncrement(f.Payload)
		if err != nil {
			return err
		}
		if inc == 0 {
			return wire.NewError(wire.CodeFlowControlViolation, "connection window increment must be non-zero")
		}
		if v := s.connSendWin.Add(int64(inc)); v > int64(s.cfg.ConnWindow)*2 || v > math.MaxInt32 {
			s.connSendWin.Add(-int64(inc))
			return wire.NewError(wire.CodeFlowControlViolation, "connection window overflow")
		}
		s.connNotify.broadcast()
		return nil
	case wire.FrameOpen:
		return s.handleOpen(f)
	case wire.FrameOpenAck:
		return s.handleOpenAck(f)
	case wire.FrameData:
		return s.handleData(f)
	case wire.FrameWindowUpdate:
		return s.handleWindowUpdate(f)
	case wire.FrameRST:
		return s.handleRST(f)
	default:
		return wire.NewError(wire.CodeUnknownFrame, "unhandled frame type 0x%02x", uint8(f.Type))
	}
}

func (s *Session) handleControl(f *wire.Frame) error {
	env, n, err := wire.DecodeEnvelope(f.Payload)
	if err != nil || n != len(f.Payload) {
		// Control plane malformations are dropped and counted, never fatal.
		s.dropped.Add(1)
		return nil
	}
	size := int64(len(f.Payload))
	if cur := s.controlBytes.Add(size); cur > int64(s.cfg.ControlWindow) {
		s.controlBytes.Add(-size)
		return wire.NewError(wire.CodeFlowControlViolation, "control window exceeded")
	}
	// Control bytes are charged to the link receive window and returned when
	// the envelope is handed to the consumer.
	if v := s.connRecvWin.Add(-size); v < 0 {
		s.connRecvWin.Add(size)
		s.controlBytes.Add(-size)
		return wire.NewError(wire.CodeFlowControlViolation, "link receive window exceeded by control traffic")
	}
	select {
	case s.controlCh <- env:
		s.controlBytes.Add(-size)
		s.returnConnWindow(size)
		return nil
	case <-s.done:
		return s.Err()
	}
}

// returnConnWindow gives link receive credit back to the peer. Updates are
// batched so that a busy stream does not emit one frame per read.
func (s *Session) returnConnWindow(n int64) {
	if n <= 0 {
		return
	}
	s.connRecvWin.Add(n)
	total := s.connUnacked.Add(n)
	threshold := int64(s.cfg.ConnWindow) / 4
	if max := int64(64 << 10); threshold > max {
		threshold = max
	}
	if total < threshold && s.connRecvWin.Load() > int64(s.cfg.ConnWindow)/2 {
		return
	}
	if !s.connUnacked.CompareAndSwap(total, 0) {
		return
	}
	select {
	case <-s.done:
		return
	default:
	}
	_ = s.sendPriority(wire.NewConnWindow(uint32(total)))
}

func (s *Session) handleOpen(f *wire.Frame) error {
	id := f.StreamID
	peerOdd := !s.cfg.IsDialer
	if (id%2 == 1) != peerOdd {
		return wire.NewError(wire.CodeBadFrame, "peer used stream id %d from our parity", id)
	}
	s.mu.Lock()
	if id <= s.maxPeerID {
		s.mu.Unlock()
		return wire.NewError(wire.CodeBadFrame, "open stream id %d is not greater than %d", id, s.maxPeerID)
	}
	s.maxPeerID = id
	if _, exists := s.streams[id]; exists {
		s.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "duplicate open for stream %d", id)
	}
	if _, tomb := s.tombstones[id]; tomb {
		s.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "open for closed stream %d", id)
	}
	ready := s.ready
	atLimit := uint32(len(s.streams)) >= s.cfg.MaxStreams
	s.mu.Unlock()

	if !ready {
		return s.sendPriority(wire.NewRST(id, wire.CodeLinkNotReady, "link is not established"))
	}
	if atLimit {
		ack := &wire.OpenAck{Code: wire.CodeTooManyStreams, Msg: "stream limit reached"}
		return s.sendOpenAckFrame(id, ack)
	}

	st := newStream(s, id)
	st.state = stateAcceptPending
	st.payload = append([]byte(nil), f.Payload...)
	s.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()

	select {
	case s.acceptQ <- st:
		return nil
	case <-s.done:
		return s.Err()
	}
}

func (s *Session) sendOpenAckFrame(id uint32, ack *wire.OpenAck) error {
	p, err := ack.Encode()
	if err != nil {
		return err
	}
	return s.sendPriority(&wire.Frame{Type: wire.FrameOpenAck, StreamID: id, Payload: p})
}

func (s *Session) handleOpenAck(f *wire.Frame) error {
	st, ok := s.lookup(f.StreamID)
	if !ok {
		if s.isTombstone(f.StreamID) {
			return nil
		}
		return wire.NewError(wire.CodeProtocolError, "open ack for unknown stream %d", f.StreamID)
	}
	st.mu.Lock()
	if st.state != stateOpenPending {
		st.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "unexpected open ack for stream %d", f.StreamID)
	}
	ack, err := wire.DecodeOpenAck(f.Payload)
	if err != nil {
		st.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "malformed open ack: %v", err)
	}
	st.ack = &ackResult{code: ack.Code, msg: ack.Msg, win: ack.InitialWindow, e2e: ack.E2EFlags}
	if ack.Code == wire.CodeOK {
		// The state must flip here, not in the caller's goroutine: the peer may
		// start sending DATA as soon as this frame is on the wire.
		st.state = stateOpen
		st.sendWin = int64(ack.InitialWindow)
	} else {
		st.state = stateClosed
		st.rstErr = wire.NewError(ack.Code, "%s", ack.Msg)
	}
	st.mu.Unlock()
	st.ackReady.broadcast()
	return nil
}

func (s *Session) handleData(f *wire.Frame) error {
	st, ok := s.lookup(f.StreamID)
	if !ok {
		if s.isTombstone(f.StreamID) {
			// Late DATA for a closed stream is ignored, never fatal (T-31).
			return nil
		}
		return wire.NewError(wire.CodeProtocolError, "data for unknown stream %d", f.StreamID)
	}
	fin := f.Flags&wire.DataFlagFin != 0
	n := int64(len(f.Payload))

	st.mu.Lock()
	if st.state != stateOpen {
		st.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "data on stream %d in state %s", f.StreamID, st.state)
	}
	if st.recvEOF && n > 0 {
		st.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "data after FIN on stream %d", f.StreamID)
	}
	if st.recvWin-n < 0 {
		st.mu.Unlock()
		return wire.NewError(wire.CodeFlowControlViolation, "stream %d exceeded its advertised window", f.StreamID)
	}
	st.recvWin -= n
	st.mu.Unlock()

	if v := s.connRecvWin.Add(-n); v < 0 {
		s.connRecvWin.Add(n)
		st.mu.Lock()
		st.recvWin += n
		st.mu.Unlock()
		return wire.NewError(wire.CodeFlowControlViolation, "link receive window exceeded on stream %d", f.StreamID)
	}

	st.mu.Lock()
	if n > 0 {
		st.recvBuf = append(st.recvBuf, f.Payload...)
		st.bytesIn += n
		if !st.hasBuffered {
			st.hasBuffered = true
			st.bufferedSince = s.now()
		}
	}
	if fin {
		st.recvEOF = true
	}
	st.mu.Unlock()
	st.readNotify.broadcast()
	return nil
}

func (s *Session) handleWindowUpdate(f *wire.Frame) error {
	inc, err := wire.WindowIncrement(f.Payload)
	if err != nil {
		return err
	}
	if inc == 0 {
		return wire.NewError(wire.CodeFlowControlViolation, "window increment must be non-zero")
	}
	st, ok := s.lookup(f.StreamID)
	if !ok {
		if s.isTombstone(f.StreamID) {
			return nil
		}
		return wire.NewError(wire.CodeProtocolError, "window update for unknown stream %d", f.StreamID)
	}
	st.mu.Lock()
	if st.state != stateOpen {
		st.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "window update on stream %d in state %s", f.StreamID, st.state)
	}
	next := st.sendWin + int64(inc)
	if next > int64(s.cfg.InitialStreamWindow)*2 || next > math.MaxInt32 {
		st.mu.Unlock()
		return wire.NewError(wire.CodeFlowControlViolation, "stream %d window overflow", f.StreamID)
	}
	st.sendWin = next
	st.mu.Unlock()
	st.writeNotify.broadcast()
	return nil
}

func (s *Session) handleRST(f *wire.Frame) error {
	code, msg, err := wire.CodedPayload(f.Payload)
	if err != nil {
		return err
	}
	st, ok := s.lookup(f.StreamID)
	if !ok {
		// RST for an unknown or tombstoned stream is ignored.
		return nil
	}
	s.removeStream(st, true)
	st.resetLocal(code, msg)
	s.returnUnread(st)
	return nil
}

// returnUnread returns the link receive credit held by a stream's unread
// buffer (T-35).
func (s *Session) returnUnread(st *Stream) {
	st.mu.Lock()
	unread := int64(len(st.recvBuf) - st.recvOff)
	st.recvBuf, st.recvOff = nil, 0
	st.hasBuffered = false
	st.mu.Unlock()
	if unread <= 0 {
		return
	}
	s.connRecvWin.Add(unread)
	select {
	case <-s.done:
		return
	default:
	}
	_ = s.sendPriority(wire.NewConnWindow(uint32(unread)))
}
