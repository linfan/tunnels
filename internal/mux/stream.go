package mux

import (
	"context"
	"io"
	"sync"
	"time"

	"tun/internal/wire"
)

// streamState tracks the lifecycle of one multiplexed stream.
type streamState int

const (
	stateOpenPending   streamState = iota // we sent OPEN, waiting for OPEN_ACK
	stateAcceptPending                    // peer sent OPEN, waiting for our OPEN_ACK
	stateOpen
	stateClosed
)

func (s streamState) String() string {
	switch s {
	case stateOpenPending:
		return "open_pending"
	case stateAcceptPending:
		return "accept_pending"
	case stateOpen:
		return "open"
	default:
		return "closed"
	}
}

// waiters is a broadcast notifier: waiters observe the current channel and
// every broadcast replaces it.
type waiters struct {
	mu sync.Mutex
	ch chan struct{}
}

func newWaiters() *waiters { return &waiters{ch: make(chan struct{})} }

func (w *waiters) wait() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ch
}

func (w *waiters) broadcast() {
	w.mu.Lock()
	close(w.ch)
	w.ch = make(chan struct{})
	w.mu.Unlock()
}

// Stream is one multiplexed stream on a TCP carrier link.
type Stream struct {
	sess *Session
	id   uint32

	payload []byte // raw OPEN payload for accepted streams

	mu            sync.Mutex
	state         streamState
	sendWin       int64
	recvWin       int64
	recvBuf       []byte
	recvOff       int
	recvEOF       bool
	finSent       bool
	rstErr        error
	ack           *ackResult
	consumed      int64
	bytesIn       int64
	bytesOut      int64
	hasBuffered   bool
	bufferedSince time.Time

	ackReady    *waiters
	readNotify  *waiters
	writeNotify *waiters

	done     chan struct{}
	doneOnce sync.Once
}

type ackResult struct {
	code uint32
	msg  string
	win  uint32
	e2e  uint8
}

func newStream(s *Session, id uint32) *Stream {
	return &Stream{
		sess:        s,
		id:          id,
		recvWin:     int64(s.cfg.InitialStreamWindow),
		ackReady:    newWaiters(),
		readNotify:  newWaiters(),
		writeNotify: newWaiters(),
		done:        make(chan struct{}),
	}
}

// ID returns the stream id.
func (s *Stream) ID() uint32 { return s.id }

// Done is closed when the stream is fully closed.
func (s *Stream) Done() <-chan struct{} { return s.done }

// State returns the current stream state.
func (s *Stream) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.String()
}

// Err returns the reset reason, if the stream was reset.
func (s *Stream) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rstErr
}

// Payload returns the raw OPEN payload of an accepted stream.
func (s *Stream) Payload() []byte { return s.payload }

// ParseOpen decodes the OPEN payload and returns the request plus the unsigned
// prefix covered by the source signature.
func (s *Stream) ParseOpen() (*wire.OpenReq, []byte, error) {
	return wire.DecodeOpenReq(s.payload)
}

// BytesIn returns the number of payload bytes received.
func (s *Stream) BytesIn() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytesIn
}

// BytesOut returns the number of payload bytes sent.
func (s *Stream) BytesOut() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytesOut
}

// SendWindow returns the remaining send credit.
func (s *Stream) SendWindow() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendWin
}

// RecvWindow returns the remaining receive credit.
func (s *Stream) RecvWindow() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recvWin
}

func (s *Stream) markClosed() {
	s.doneOnce.Do(func() { close(s.done) })
	s.readNotify.broadcast()
	s.writeNotify.broadcast()
}

// resetLocal aborts the stream without sending anything (link is gone or the
// peer already reset it).
func (s *Stream) resetLocal(code uint32, msg string) {
	s.mu.Lock()
	if s.rstErr == nil {
		s.rstErr = wire.NewError(code, "%s", msg)
	}
	s.state = stateClosed
	s.mu.Unlock()
	s.markClosed()
}

// RespondOpen answers an accepted stream. It must be called exactly once.
func (s *Stream) RespondOpen(ack *wire.OpenAck) error {
	s.mu.Lock()
	if s.state != stateAcceptPending {
		s.mu.Unlock()
		return wire.NewError(wire.CodeProtocolError, "open for stream %d already answered", s.id)
	}
	if ack.Code == wire.CodeOK {
		// Flip the state before the ack is written: the peer may send DATA as
		// soon as it sees OPEN_ACK.
		s.state = stateOpen
		s.sendWin = int64(s.sess.cfg.InitialStreamWindow)
		s.mu.Unlock()
	} else {
		s.state = stateClosed
		s.rstErr = wire.NewError(ack.Code, "%s", ack.Msg)
		s.mu.Unlock()
		s.sess.removeStream(s, true)
	}
	if err := s.sess.sendOpenAckFrame(s.id, ack); err != nil {
		return err
	}
	if ack.Code != wire.CodeOK {
		s.markClosed()
	}
	return nil
}

// WaitOpenAck blocks until the peer answers our OPEN.
func (s *Stream) WaitOpenAck(ctx context.Context) (code uint32, msg string, err error) {
	for {
		s.mu.Lock()
		if s.ack != nil {
			ack := s.ack
			s.mu.Unlock()
			if ack.code != wire.CodeOK {
				s.sess.removeStream(s, true)
				s.markClosed()
			}
			return ack.code, ack.msg, nil
		}
		if s.state == stateClosed {
			err := s.rstErr
			s.mu.Unlock()
			if err == nil {
				err = wire.NewError(wire.CodeLinkDown, "stream %d closed before OPEN_ACK", s.id)
			}
			return 0, "", err
		}
		ch := s.ackReady.wait()
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			s.sess.removeStream(s, true)
			return 0, "", ctx.Err()
		case <-s.sess.done:
			return 0, "", s.sess.Err()
		case <-s.done:
			return 0, "", s.writeErr()
		}
	}
}

// Read reads payload bytes. It never returns data before the stream is open.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.recvOff < len(s.recvBuf) {
			n := copy(p, s.recvBuf[s.recvOff:])
			s.recvOff += n
			s.consumed += int64(n)
			if s.recvOff >= len(s.recvBuf) {
				s.recvBuf = s.recvBuf[:0]
				s.recvOff = 0
				s.hasBuffered = false
			}
			s.mu.Unlock()
			s.maybeReturnWindow(n)
			return n, nil
		}
		if s.rstErr != nil {
			err := s.rstErr
			s.mu.Unlock()
			return 0, err
		}
		if s.recvEOF {
			finSent := s.finSent
			s.mu.Unlock()
			if finSent {
				s.finish()
			}
			return 0, io.EOF
		}
		if s.state == stateClosed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		ch := s.readNotify.wait()
		s.mu.Unlock()

		select {
		case <-ch:
		case <-s.done:
		case <-s.sess.done:
		}
	}
}

func (s *Stream) maybeReturnWindow(n int) {
	s.mu.Lock()
	s.recvWin += int64(n)
	outstanding := s.consumed
	threshold := int64(s.sess.cfg.InitialStreamWindow) / 4
	if max := int64(64 << 10); threshold > max {
		threshold = max
	}
	low := s.recvWin < int64(s.sess.cfg.InitialStreamWindow)/2
	if outstanding < threshold && !low {
		s.mu.Unlock()
		s.sess.returnConnWindow(int64(n))
		return
	}
	s.consumed = 0
	s.mu.Unlock()
	_ = s.sess.sendPriority(wire.NewWindowUpdate(s.id, uint32(outstanding)))
	s.sess.returnConnWindow(int64(n))
}

// Write writes payload bytes, honouring stream and link credit.
func (s *Stream) Write(p []byte) (int, error) { return s.WriteContext(context.Background(), p) }

// WriteContext is Write with cancellation.
func (s *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := s.reserve(ctx, len(p))
		if err != nil {
			return total, err
		}
		frame := wire.NewDataFrame(s.id, p[:n], false)
		done := make(chan error, 1)
		select {
		case s.sess.dataCh <- &dataReq{frame: frame, done: done}:
		case <-ctx.Done():
			s.unreserve(int64(n))
			return total, ctx.Err()
		case <-s.sess.done:
			s.unreserve(int64(n))
			return total, s.sess.Err()
		case <-s.done:
			s.unreserve(int64(n))
			return total, s.writeErr()
		}
		select {
		case err := <-done:
			if err != nil {
				return total, err
			}
		case <-ctx.Done():
			return total, ctx.Err()
		case <-s.sess.done:
			return total, s.sess.Err()
		case <-s.done:
			return total, s.writeErr()
		}
		s.mu.Lock()
		s.bytesOut += int64(n)
		s.mu.Unlock()
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *Stream) writeErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rstErr != nil {
		return s.rstErr
	}
	return wire.NewError(wire.CodeLinkDown, "stream %d closed", s.id)
}

// reserve blocks until both the stream and the link have send credit, then
// takes up to one frame worth of it.
func (s *Stream) reserve(ctx context.Context, want int) (int, error) {
	for {
		s.mu.Lock()
		if err := s.writableLocked(); err != nil {
			s.mu.Unlock()
			return 0, err
		}
		avail := s.sendWin
		s.mu.Unlock()

		connAvail := s.sess.connSendWin.Load()
		n := int64(want)
		if n > int64(wire.MaxDataPayload) {
			n = int64(wire.MaxDataPayload)
		}
		if n > avail {
			n = avail
		}
		if n > connAvail {
			n = connAvail
		}
		if n > 0 {
			if !s.sess.connSendWin.CompareAndSwap(connAvail, connAvail-n) {
				continue
			}
			s.mu.Lock()
			if s.sendWin < n {
				s.mu.Unlock()
				s.sess.connSendWin.Add(n)
				continue
			}
			if err := s.writableLocked(); err != nil {
				s.mu.Unlock()
				s.sess.connSendWin.Add(n)
				return 0, err
			}
			s.sendWin -= n
			s.mu.Unlock()
			return int(n), nil
		}

		streamCh := s.writeNotify.wait()
		connCh := s.sess.connNotify.wait()
		select {
		case <-streamCh:
		case <-connCh:
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-s.sess.done:
			return 0, s.sess.Err()
		case <-s.done:
			return 0, s.writeErr()
		}
	}
}

func (s *Stream) writableLocked() error {
	if s.rstErr != nil {
		return s.rstErr
	}
	if s.state != stateOpen {
		return wire.NewError(wire.CodeProtocolError, "stream %d is %s", s.id, s.state)
	}
	if s.finSent {
		return wire.NewError(wire.CodeProtocolError, "stream %d already sent FIN", s.id)
	}
	return nil
}

func (s *Stream) unreserve(n int64) {
	s.mu.Lock()
	s.sendWin += n
	s.mu.Unlock()
	s.sess.connSendWin.Add(n)
	s.writeNotify.broadcast()
	s.sess.connNotify.broadcast()
}

// CloseWrite sends FIN; the read side keeps working.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.finSent || s.state != stateOpen {
		s.mu.Unlock()
		return nil
	}
	s.finSent = true
	recvEOF := s.recvEOF
	drained := s.recvOff >= len(s.recvBuf)
	s.mu.Unlock()

	frame := wire.NewDataFrame(s.id, nil, true)
	done := make(chan error, 1)
	select {
	case s.sess.dataCh <- &dataReq{frame: frame, done: done}:
	case <-s.sess.done:
		return s.sess.Err()
	case <-s.done:
		return nil
	}
	select {
	case err := <-done:
		if err != nil {
			return err
		}
	case <-s.sess.done:
		return s.sess.Err()
	case <-s.done:
		return nil
	}
	if recvEOF && drained {
		s.finish()
	}
	return nil
}

// Close ends the stream locally: FIN is sent and the read side is discarded.
func (s *Stream) Close() error {
	err := s.CloseWrite()
	s.mu.Lock()
	s.state = stateClosed
	s.mu.Unlock()
	s.sess.removeStream(s, true)
	s.sess.returnUnread(s)
	s.markClosed()
	return err
}

// Reset aborts the stream with RST.
func (s *Stream) Reset(code uint32, msg string) error {
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	err := s.sess.sendPriority(wire.NewRST(s.id, code, msg))
	s.sess.removeStream(s, true)
	s.resetLocal(code, msg)
	s.sess.returnUnread(s)
	return err
}

// finish retires a stream after both directions completed.
func (s *Stream) finish() {
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		return
	}
	s.state = stateClosed
	s.mu.Unlock()
	s.sess.removeStream(s, true)
	s.sess.returnUnread(s)
	s.markClosed()
}
