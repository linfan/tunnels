package mux

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"tun/internal/wire"
)

func testConfig(isDialer bool) Config {
	c := DefaultConfig(isDialer)
	// Production pairs a 15s keepalive with a 30s frame read timeout, so an
	// idle link never trips the read timeout. These tests disable keepalive,
	// so the timeout must stay generous or a scheduling stall would tear a
	// healthy session down. TestReadTimeoutTearsDownLink overrides it.
	c.ReadTimeout = 30 * time.Second
	c.WriteTimeout = 15 * time.Second
	c.TombstoneTTL = 2 * time.Second
	c.StuckTimeout = 0
	c.WatchInterval = 50 * time.Millisecond
	return c
}

type pair struct {
	a, b    *Session
	rawA    net.Conn
	rawB    net.Conn
	cfgA    Config
	cfgB    Config
	autoAck bool

	mu     sync.Mutex
	cond   *sync.Cond
	byID   map[uint32]*Stream
	closed bool
}

func newPair(t *testing.T, autoAck bool, mutate func(a, b *Config)) *pair {
	t.Helper()
	ca, cb := net.Pipe()
	cfgA, cfgB := testConfig(true), testConfig(false)
	if mutate != nil {
		mutate(&cfgA, &cfgB)
	}
	a, err := NewSession(ca, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSession(cb, cfgB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.fail(errors.New("test teardown"))
		b.fail(errors.New("test teardown"))
	})
	p := &pair{a: a, b: b, rawA: ca, rawB: cb, cfgA: cfgA, cfgB: cfgB, autoAck: autoAck, byID: map[uint32]*Stream{}}
	p.cond = sync.NewCond(&p.mu)
	a.SetReady(true)
	b.SetReady(true)
	go func() {
		for {
			st, err := b.Accept(context.Background())
			if err != nil {
				p.mu.Lock()
				p.closed = true
				p.cond.Broadcast()
				p.mu.Unlock()
				return
			}
			if p.autoAck {
				_ = st.RespondOpen(&wire.OpenAck{Code: wire.CodeOK, InitialWindow: cfgB.InitialStreamWindow})
			}
			p.mu.Lock()
			p.byID[st.ID()] = st
			p.cond.Broadcast()
			p.mu.Unlock()
		}
	}()
	return p
}

// acceptedCount reports how many streams B has accepted so far.
func (p *pair) acceptedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byID)
}

// acceptServer waits for the accepted stream with the given id. Streams with
// other ids stay queued for their own waiters.
func (p *pair) acceptServer(t *testing.T, id uint32) *Stream {
	t.Helper()
	timer := time.AfterFunc(3*time.Second, func() {
		p.mu.Lock()
		p.cond.Broadcast()
		p.mu.Unlock()
	})
	defer timer.Stop()

	deadline := time.Now().Add(3 * time.Second)
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if st, ok := p.byID[id]; ok {
			delete(p.byID, id)
			return st
		}
		if p.closed {
			t.Fatalf("accept loop stopped while waiting for stream %d", id)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for accepted stream %d", id)
		}
		p.cond.Wait()
	}
}

// openPair opens a stream on A, answers it on B and waits for the ack.
func (p *pair) openPair(t *testing.T, payload []byte) (client, server *Stream) {
	t.Helper()
	st, err := p.a.OpenAsync(payload)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	var srv *Stream
	if !p.autoAck {
		srv = p.acceptServer(t, st.ID())
		if err := srv.RespondOpen(&wire.OpenAck{Code: wire.CodeOK, InitialWindow: p.cfgB.InitialStreamWindow}); err != nil {
			t.Fatalf("respond open: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	code, msg, err := st.WaitOpenAck(ctx)
	if err != nil {
		t.Fatalf("wait ack: %v", err)
	}
	if code != wire.CodeOK {
		t.Fatalf("open rejected: %d %s", code, msg)
	}
	if srv == nil {
		srv = p.acceptServer(t, st.ID())
	}
	return st, srv
}

// openPairCode opens a stream and answers it with an error code.
func (p *pair) openPairCode(t *testing.T, payload []byte, code uint32, msg string) (uint32, string, error) {
	t.Helper()
	st, err := p.a.OpenAsync(payload)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	srv := p.acceptServer(t, st.ID())
	if err := srv.RespondOpen(&wire.OpenAck{Code: code, Msg: msg, InitialWindow: p.cfgB.InitialStreamWindow}); err != nil {
		t.Fatalf("respond open: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return st.WaitOpenAck(ctx)
}

func frameBytes(t wire.FrameType, flags uint8, stream uint32, payload []byte) []byte {
	b := make([]byte, wire.HeaderLen+len(payload))
	b[0] = uint8(t)
	b[1] = flags
	binary.BigEndian.PutUint32(b[4:8], stream)
	binary.BigEndian.PutUint32(b[8:12], uint32(len(payload)))
	copy(b[wire.HeaderLen:], payload)
	return b
}

// writeRaw injects bytes on A's side of the link. Write errors are ignored:
// once a peer tears the link down the pipe closes and the assertion that
// follows checks the resulting session error instead.
func (p *pair) writeRaw(b []byte) {
	_, _ = p.rawA.Write(b)
}

func waitDone(t *testing.T, s *Session) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("session did not stop")
	}
}

func TestStreamRoundTripAndHalfClose(t *testing.T) {
	p := newPair(t, false, nil)
	payload := []byte("open-payload")
	st, srv := p.openPair(t, payload)

	if !bytes.Equal(srv.Payload(), payload) {
		t.Fatal("OPEN payload mismatch")
	}

	msg := []byte("hello from the dialer")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("payload mismatch")
	}

	reply := []byte("and back again")
	if _, err := srv.Write(reply); err != nil {
		t.Fatal(err)
	}
	if err := srv.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	back := make([]byte, len(reply))
	if _, err := io.ReadFull(st, back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, reply) {
		t.Fatal("reply mismatch")
	}
	// The peer sent FIN: reading must return EOF (T-98).
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF after FIN, got %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not finish after both FINs")
	}
	if p.a.Stats().StreamsOpen != 0 {
		t.Fatalf("stream slot was not returned: %+v", p.a.Stats())
	}
}

func TestOpenAckErrorPropagates(t *testing.T) {
	p := newPair(t, false, nil)
	code, msg, err := p.openPairCode(t, []byte("x"), wire.CodePortNotExported, "not exported")
	if err != nil {
		t.Fatal(err)
	}
	if code != wire.CodePortNotExported || msg != "not exported" {
		t.Fatalf("got %d %q", code, msg)
	}
}

func TestLargeTransferIntegrity(t *testing.T) {
	p := newPair(t, true, nil)
	st, srv := p.openPair(t, []byte("x"))

	const size = 3 << 20
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var writeErr error
	go func() {
		defer wg.Done()
		_, writeErr = st.Write(data)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(srv)
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("transfer mismatch: got %d bytes", len(got))
	}
	if st.BytesOut() != size || srv.BytesIn() != size {
		t.Fatalf("byte counters wrong: out=%d in=%d", st.BytesOut(), srv.BytesIn())
	}
}

// T-32: one stream exhausting its window must not stall other streams.
func TestWindowExhaustionIsPerStream(t *testing.T) {
	p := newPair(t, true, func(a, b *Config) {
		a.InitialStreamWindow = 64 << 10
		b.InitialStreamWindow = 64 << 10
	})
	blocked, blockedSrv := p.openPair(t, []byte("blocked"))
	other, otherSrv := p.openPair(t, []byte("other"))

	big := bytes.Repeat([]byte("x"), 64<<10)
	writeDone := make(chan error, 1)
	go func() {
		_, err := blocked.Write(append(big, big...))
		writeDone <- err
	}()

	msg := []byte("unaffected")
	if _, err := other.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(otherSrv, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("unrelated stream payload mismatch")
	}

	select {
	case err := <-writeDone:
		t.Fatalf("blocked write must not complete while the peer does not read: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	go io.Copy(io.Discard, blockedSrv)
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write after drain: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("write did not resume after the peer drained")
	}
}

// T-33: control frames are not starved by a saturating data stream.
func TestControlFramesArePrioritised(t *testing.T) {
	p := newPair(t, true, nil)
	st, srv := p.openPair(t, []byte("data"))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		chunk := bytes.Repeat([]byte("d"), 32<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := st.Write(chunk); err != nil {
				return
			}
		}
	}()
	go io.Copy(io.Discard, srv)

	env := wire.NewLinkLocalEnvelope(wire.KindNotice, []byte(`{"level":"info"}`))
	start := time.Now()
	if err := p.a.SendControl(env); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-p.b.Control():
		if got.Kind != wire.KindNotice {
			t.Fatalf("unexpected control kind %d", got.Kind)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("control frame took %s while data saturated the link", time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("control frame was starved by data")
	}
	close(stop)
	wg.Wait()
}

func TestPingPong(t *testing.T) {
	p := newPair(t, true, nil)
	if err := p.a.SendPing(7, 1234); err != nil {
		t.Fatal(err)
	}
	select {
	case info := <-p.a.Pong():
		if info.Nonce != 7 || info.SentAt != 1234 {
			t.Fatalf("pong mismatch: %+v", info)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no pong")
	}
}

func TestGoawayDrainsInsteadOfTearingDown(t *testing.T) {
	p := newPair(t, true, nil)
	st, srv := p.openPair(t, []byte("existing"))

	if err := p.a.SendGoaway(wire.CodeGoaway, "shutting down"); err != nil {
		t.Fatal(err)
	}
	select {
	case info := <-p.b.Goaway():
		if info.Code != wire.CodeGoaway || info.Msg != "shutting down" {
			t.Fatalf("goaway mismatch: %+v", info)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no GOAWAY received")
	}

	// GOAWAY starts a drain: existing streams keep flowing.
	if _, err := st.Write([]byte("still flowing")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("still flowing"))
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Fatalf("existing stream must survive GOAWAY: %v", err)
	}
	if string(buf) != "still flowing" {
		t.Fatal("payload mismatch")
	}

	// New streams are refused per stream and the link survives.
	p.writeRaw(frameBytes(wire.FrameOpen, 0, 99, []byte("x")))
	time.Sleep(100 * time.Millisecond)
	if n := p.acceptedCount(); n != 0 {
		t.Fatalf("no stream may be accepted after GOAWAY, got %d", n)
	}
	select {
	case <-p.b.Done():
		t.Fatal("link must survive until the owner tears it down")
	default:
	}
}

func TestCloseTearsDownPeer(t *testing.T) {
	p := newPair(t, true, nil)
	if err := p.a.Close(wire.CodeGoaway, "shutting down"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.b.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("peer session did not stop after the owner closed the link")
	}
}

// T-19 / T-20 / T-22: malformed frames tear the link down.
func TestMalformedFramesTearDownLink(t *testing.T) {
	cases := []struct {
		name string
		raw  func() []byte
		code uint32
	}{
		{"reserved bits", func() []byte {
			b := frameBytes(wire.FrameData, 0, 1, nil)
			b[2] = 1
			return b
		}, wire.CodeBadFrame},
		{"unknown frame type", func() []byte { return frameBytes(0x7f, 0, 1, nil) }, wire.CodeUnknownFrame},
		{"control on stream", func() []byte { return frameBytes(wire.FrameControl, 0, 4, nil) }, wire.CodeBadFrame},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPair(t, true, nil)
			p.writeRaw(tc.raw())
			waitDone(t, p.b)
			if wire.CodeOf(p.b.Err()) != tc.code {
				t.Fatalf("want code %d, got %v", tc.code, p.b.Err())
			}
		})
	}
}

// T-25 / T-26 / T-27: flow control violations tear the link down.
func TestFlowControlViolations(t *testing.T) {
	t.Run("zero window increment", func(t *testing.T) {
		p := newPair(t, true, nil)
		p.openPair(t, []byte("x"))
		p.writeRaw(frameBytes(wire.FrameConnWindow, 0, 0, make([]byte, 4)))
		waitDone(t, p.b)
		if wire.CodeOf(p.b.Err()) != wire.CodeFlowControlViolation {
			t.Fatalf("got %v", p.b.Err())
		}
	})

	t.Run("data beyond advertised window", func(t *testing.T) {
		p := newPair(t, true, func(a, b *Config) { b.InitialStreamWindow = 1024 })
		p.openPair(t, []byte("x"))
		p.writeRaw(frameBytes(wire.FrameData, 0, 1, make([]byte, 4096)))
		waitDone(t, p.b)
		if wire.CodeOf(p.b.Err()) != wire.CodeFlowControlViolation {
			t.Fatalf("got %v", p.b.Err())
		}
	})

	t.Run("window overflow", func(t *testing.T) {
		p := newPair(t, true, func(a, b *Config) { b.InitialStreamWindow = 4096 })
		p.openPair(t, []byte("x"))
		payload := make([]byte, 4)
		binary.BigEndian.PutUint32(payload, 1<<20)
		p.writeRaw(frameBytes(wire.FrameWindowUpdate, 0, 1, payload))
		waitDone(t, p.b)
		if wire.CodeOf(p.b.Err()) != wire.CodeFlowControlViolation {
			t.Fatalf("got %v", p.b.Err())
		}
	})
}

// T-28 / T-29 / T-30: stream id rules.
func TestStreamIDRules(t *testing.T) {
	t.Run("peer uses our parity", func(t *testing.T) {
		p := newPair(t, true, nil)
		p.writeRaw(frameBytes(wire.FrameOpen, 0, 2, []byte("x")))
		waitDone(t, p.b)
		if wire.CodeOf(p.b.Err()) != wire.CodeBadFrame {
			t.Fatalf("got %v", p.b.Err())
		}
	})

	t.Run("non monotonic id", func(t *testing.T) {
		p := newPair(t, false, nil)
		p.writeRaw(frameBytes(wire.FrameOpen, 0, 5, []byte("x")))
		// The first OPEN is accepted but deliberately not acknowledged: an ack
		// for a stream the peer session never opened would make that session
		// fail and close the shared pipe, racing the assertion below.
		_ = p.acceptServer(t, 5)
		p.writeRaw(frameBytes(wire.FrameOpen, 0, 3, []byte("x")))
		waitDone(t, p.b)
		if wire.CodeOf(p.b.Err()) != wire.CodeBadFrame {
			t.Fatalf("got %v", p.b.Err())
		}
	})

	t.Run("open on tombstoned id", func(t *testing.T) {
		p := newPair(t, true, nil)
		st, _ := p.openPair(t, []byte("x"))
		if err := st.Reset(wire.CodeFileAborted, "aborted"); err != nil {
			t.Fatal(err)
		}
		p.writeRaw(frameBytes(wire.FrameOpen, 0, 1, []byte("x")))
		waitDone(t, p.b)
		if code := wire.CodeOf(p.b.Err()); code != wire.CodeProtocolError && code != wire.CodeBadFrame {
			t.Fatalf("got %v", p.b.Err())
		}
	})
}

// T-31: late frames for a tombstoned stream are ignored.
func TestTombstoneIgnoresLateFrames(t *testing.T) {
	p := newPair(t, true, nil)
	st, _ := p.openPair(t, []byte("x"))
	if err := st.Reset(wire.CodeFileAborted, "aborted"); err != nil {
		t.Fatal(err)
	}

	windowPayload := make([]byte, 4)
	binary.BigEndian.PutUint32(windowPayload, 1024)
	late := [][]byte{
		frameBytes(wire.FrameData, 0, 1, []byte("late")),
		frameBytes(wire.FrameData, wire.DataFlagFin, 1, nil),
		frameBytes(wire.FrameWindowUpdate, 0, 1, windowPayload),
		frameBytes(wire.FrameRST, 0, 1, wire.NewRST(1, wire.CodeFileAborted, "again").Payload),
	}
	for _, raw := range late {
		p.writeRaw(raw)
	}
	// The link must survive: open another stream and use it.
	st2, srv2 := p.openPair(t, []byte("second"))
	if _, err := st2.Write([]byte("still alive")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("still alive"))
	if _, err := io.ReadFull(srv2, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "still alive" {
		t.Fatal("payload mismatch after late frames")
	}
}

// T-36: DATA after FIN is a protocol error.
func TestDataAfterFinTearsDownLink(t *testing.T) {
	p := newPair(t, true, nil)
	st, srv := p.openPair(t, []byte("x"))
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(srv); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	p.writeRaw(frameBytes(wire.FrameData, 0, 1, []byte("after fin")))
	waitDone(t, p.b)
	if wire.CodeOf(p.b.Err()) != wire.CodeProtocolError {
		t.Fatalf("got %v", p.b.Err())
	}
}

// 1011: OPEN before the link is established is refused per stream.
func TestOpenBeforeReadyIsRefused(t *testing.T) {
	p := newPair(t, true, nil)
	p.b.SetReady(false)
	// An early OPEN consumes the id space on B, so the link is proven alive
	// through the control plane instead of a later stream.
	p.writeRaw(frameBytes(wire.FrameOpen, 0, 1, []byte("x")))
	time.Sleep(200 * time.Millisecond)
	if n := p.acceptedCount(); n != 0 {
		t.Fatalf("%d stream(s) must not be accepted before the link is ready", n)
	}
	select {
	case <-p.b.Done():
		t.Fatal("link must survive an early OPEN")
	default:
	}
	if err := p.a.SendPing(1, 2); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.a.Pong():
	case <-time.After(2 * time.Second):
		t.Fatal("control plane must keep working after an early OPEN")
	}
	p.b.SetReady(true)
}

func TestMaxStreams(t *testing.T) {
	p := newPair(t, true, func(a, b *Config) {
		a.MaxStreams = 1
		b.MaxStreams = 1
	})
	st, _ := p.openPair(t, []byte("one"))
	_ = st
	if _, err := p.a.OpenAsync([]byte("two")); wire.CodeOf(err) != wire.CodeTooManyStreams {
		t.Fatalf("want TOO_MANY_STREAMS, got %v", err)
	}
}

// T-34: a stream the peer never consumes is reset, the link survives.
func TestStuckStreamIsReset(t *testing.T) {
	p := newPair(t, true, func(a, b *Config) {
		b.StuckTimeout = 200 * time.Millisecond
		b.WatchInterval = 50 * time.Millisecond
		b.InitialStreamWindow = 64 << 10
	})
	st, srv := p.openPair(t, []byte("x"))
	if _, err := st.Write(bytes.Repeat([]byte("y"), 4096)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-srv.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("stuck stream was not reset")
	}
	if wire.CodeOf(srv.Err()) != wire.CodeStreamStuck {
		t.Fatalf("want STREAM_STUCK, got %v", srv.Err())
	}
	select {
	case <-p.b.Done():
		t.Fatal("link must survive a stuck stream")
	default:
	}
}

// T-24: a peer that stops mid frame trips the read timeout.
func TestReadTimeoutTearsDownLink(t *testing.T) {
	p := newPair(t, true, func(a, b *Config) { b.ReadTimeout = 200 * time.Millisecond })
	half := frameBytes(wire.FrameData, 0, 1, make([]byte, 100))
	p.writeRaw(half[:wire.HeaderLen+10])
	waitDone(t, p.b)
}

// T-35: resetting a stream returns the link credit it held.
func TestResetReturnsLinkCredit(t *testing.T) {
	p := newPair(t, true, func(a, b *Config) {
		a.ConnWindow = 256 << 10
		b.ConnWindow = 256 << 10
	})
	st, srv := p.openPair(t, []byte("x"))
	if _, err := st.Write(bytes.Repeat([]byte("z"), 200<<10)); err != nil {
		t.Fatal(err)
	}
	if err := srv.Reset(wire.CodeMappingDeleted, "deleted"); err != nil {
		t.Fatal(err)
	}
	st2, srv2 := p.openPair(t, []byte("y"))
	data := bytes.Repeat([]byte("q"), 200<<10)
	go func() {
		if _, err := st2.Write(data); err != nil {
			t.Error(err)
		}
		_ = st2.CloseWrite()
	}()
	got, err := io.ReadAll(srv2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("second transfer mismatch: %d bytes", len(got))
	}
}

// Concurrent OPEN frames must reach the peer in stream id order.
func TestConcurrentOpensPreserveIDOrder(t *testing.T) {
	p := newPair(t, true, nil)
	const n = 64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			st, err := p.a.Open(ctx, []byte("x"))
			if err != nil {
				errs <- err
				return
			}
			if _, err := st.Write([]byte("payload")); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent open failed: %v", err)
	}
	if p.b.Stats().Dropped != 0 {
		t.Fatalf("unexpected drops: %+v", p.b.Stats())
	}
}

func TestConcurrentStreams(t *testing.T) {
	p := newPair(t, true, nil)
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			st, err := p.a.Open(ctx, []byte{byte(i)})
			if err != nil {
				errs <- fmt.Errorf("open: %w (a=%v b=%v)", err, p.a.Err(), p.b.Err())
				return
			}
			srv := p.acceptServer(t, st.ID())
			payload := bytes.Repeat([]byte{byte(i)}, 4096+i)
			go func() {
				if _, err := srv.Write(payload); err != nil {
					errs <- err
					return
				}
				_ = srv.CloseWrite()
			}()
			if _, err := st.Write(payload); err != nil {
				errs <- err
				return
			}
			if err := st.CloseWrite(); err != nil {
				errs <- err
				return
			}
			got, err := io.ReadAll(srv)
			if err != nil {
				errs <- err
				return
			}
			back, err := io.ReadAll(st)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, payload) || !bytes.Equal(back, payload) {
				errs <- errors.New("payload mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("%v (a=%v b=%v)", err, p.a.Err(), p.b.Err())
	}
}

func TestWriteAfterCloseWriteFails(t *testing.T) {
	p := newPair(t, true, nil)
	st, _ := p.openPair(t, []byte("x"))
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("late")); err == nil {
		t.Fatal("write after FIN must fail")
	}
}

func TestOpenPayloadParse(t *testing.T) {
	p := newPair(t, false, nil)
	req := &wire.OpenReq{
		Version:    wire.ProtoVersion,
		Proto:      wire.ProtoTCP,
		Path:       []wire.NodeID{{1}, {2}},
		TargetName: "db-host",
		TargetHost: "127.0.0.1",
		TargetPort: 5432,
	}
	raw, err := req.UnsignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, make([]byte, wire.SignatureLen)...)
	st, srv := p.openPair(t, raw)
	_ = st
	got, unsigned, err := srv.ParseOpen()
	if err != nil {
		t.Fatal(err)
	}
	if got.TargetName != "db-host" || got.TargetPort != 5432 {
		t.Fatalf("decoded mismatch: %+v", got)
	}
	if !bytes.Equal(unsigned, raw[:len(raw)-wire.SignatureLen]) {
		t.Fatal("unsigned prefix mismatch")
	}
}

// A peer whose writer is stuck must never block control sends forever: the
// queue wait is bounded, so shutdown can always proceed.
func TestControlQueueDoesNotBlockForever(t *testing.T) {
	ca, cb := net.Pipe()
	cfg := testConfig(true)
	cfg.ReadTimeout = time.Minute
	a, err := NewSession(ca, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.fail(errors.New("test teardown"))
	// Nobody reads from cb, so the writer blocks on its first frame.
	_ = cb

	// Let the writer take one frame and block on the unread pipe, then fill
	// the queue so that no room is left.
	a.prioCh <- wire.NewPing(1, 1)
	time.Sleep(100 * time.Millisecond)
	filler := wire.NewPing(1, 1)
	for i := 0; i < cap(a.prioCh); i++ {
		a.prioCh <- filler
	}

	start := time.Now()
	err = a.SendGoaway(wire.CodeGoaway, "shutting down")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a full control queue must report an error")
	}
	if wire.CodeOf(err) != wire.CodeLinkDown {
		t.Fatalf("want LINK_DOWN, got %v", err)
	}
	if elapsed > priorityQueueTimeout+3*time.Second {
		t.Fatalf("send blocked for %s", elapsed)
	}
}

func TestResetPropagatesToPeer(t *testing.T) {
	p := newPair(t, true, nil)
	st, srv := p.openPair(t, []byte("x"))
	if err := st.Reset(wire.CodeFileDiscard, "discard"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-srv.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("peer stream was not reset")
	}
	if wire.CodeOf(srv.Err()) != wire.CodeFileDiscard {
		t.Fatalf("want FILE_DISCARD, got %v", srv.Err())
	}
	if _, err := srv.Write([]byte("x")); err == nil {
		t.Fatal("write after reset must fail")
	}
}
