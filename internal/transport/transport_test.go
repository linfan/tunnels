package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/wire"
)

type testHandshaker struct {
	id     *identity.Identity
	hello  *wire.Hello
	links  chan Link
	closed chan error
	admit  func(*wire.Hello, *identity.PeerIdentity) (string, error)
}

func (h *testHandshaker) Hello() *wire.Hello { return h.hello }

func (h *testHandshaker) Admit(peer *wire.Hello, id *identity.PeerIdentity) (string, error) {
	if h.admit != nil {
		return h.admit(peer, id)
	}
	return wire.StatusOK, nil
}

func (h *testHandshaker) OnLink(l Link) { h.links <- l }

func (h *testHandshaker) OnLinkClosed(l Link, err error) {
	select {
	case h.closed <- err:
	default:
	}
}

func allFeatures() []string {
	return []string{
		wire.FeatureSrcRoute,
		wire.FeatureSignOpen,
		wire.FeatureForward,
		wire.FeatureValidate,
		wire.FeatureE2E,
		wire.FeatureFile,
	}
}

func newTestNode(t *testing.T, name string, peers ...*identity.Identity) (*Config, *testHandshaker) {
	t.Helper()
	id, _, err := identity.Generate(name)
	if err != nil {
		t.Fatal(err)
	}
	tl := &identity.TrustList{Version: 1}
	for _, p := range append([]*identity.Identity{id}, peers...) {
		tl.Peers = append(tl.Peers, identity.Peer{
			Name:      p.Name,
			PublicKey: base64.StdEncoding.EncodeToString(p.Pub),
			NodeID:    p.NodeID.String(),
		})
	}
	if err := tl.Validate(); err != nil {
		t.Fatal(err)
	}
	hs := &testHandshaker{
		id:     id,
		links:  make(chan Link, 8),
		closed: make(chan error, 8),
		hello: &wire.Hello{
			Proto:               int(wire.ProtoVersion),
			Name:                id.Name,
			NodeID:              id.NodeID.String(),
			Fingerprint:         id.Fingerprint,
			Epoch:               id.Epoch,
			Mode:                "relay",
			Features:            allFeatures(),
			MaxStreams:          8192,
			InitialStreamWindow: 512 << 10,
			ControlWindow:       2 << 20,
			ConnWindow:          16 << 20,
			Agent:               "tun/test",
			StartedAt:           time.Now().UTC(),
		},
	}
	cfg := &Config{
		Identity:         id,
		Auth:             &identity.Auth{Mode: identity.ModeTrustList, Trust: tl},
		Handshaker:       hs,
		Mode:             "relay",
		PoolSize:         1,
		Keepalive:        200 * time.Millisecond,
		DeadTimeout:      3 * time.Second,
		DrainTimeout:     300 * time.Millisecond,
		HandshakeTimeout: 5 * time.Second,
	}
	cfg.Defaults()
	return cfg, hs
}

type nodeBundle struct {
	cfg *Config
	hs  *testHandshaker
	id  *identity.Identity
}

// pair brings up a link between two nodes over the given carrier.
func pair(t *testing.T, newCarrier func(*Config) Carrier, pool int) (Link, Link, *nodeBundle, *nodeBundle) {
	t.Helper()
	cfgA, hsA := newTestNode(t, "client-a")
	cfgB, hsB := newTestNode(t, "db-host")
	// trust each other
	tlA := &identity.TrustList{Version: 1, Peers: []identity.Peer{{
		Name:      cfgB.Identity.Name,
		PublicKey: base64.StdEncoding.EncodeToString(cfgB.Identity.Pub),
		NodeID:    cfgB.Identity.NodeID.String(),
	}}}
	if err := tlA.Validate(); err != nil {
		t.Fatal(err)
	}
	cfgA.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tlA}
	tlB := &identity.TrustList{Version: 1, Peers: []identity.Peer{{
		Name:      cfgA.Identity.Name,
		PublicKey: base64.StdEncoding.EncodeToString(cfgA.Identity.Pub),
		NodeID:    cfgA.Identity.NodeID.String(),
	}}}
	if err := tlB.Validate(); err != nil {
		t.Fatal(err)
	}
	cfgB.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tlB}
	cfgA.PoolSize, cfgB.PoolSize = pool, pool

	carrierB := newCarrier(cfgB)
	ln, err := carrierB.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	carrierA := newCarrier(cfgA)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	linkA, err := carrierA.Dial(ctx, ln.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var linkB Link
	select {
	case linkB = <-hsB.links:
	case <-time.After(15 * time.Second):
		t.Fatal("listener never produced a link")
	}
	t.Cleanup(func() {
		_ = linkA.Close(wire.CodeGoaway, "test teardown")
		_ = linkB.Close(wire.CodeGoaway, "test teardown")
	})
	return linkA, linkB, &nodeBundle{cfg: cfgA, hs: hsA, id: cfgA.Identity}, &nodeBundle{cfg: cfgB, hs: hsB, id: cfgB.Identity}
}

func openPayload(t *testing.T) []byte {
	t.Helper()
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
	return append(raw, make([]byte, wire.SignatureLen)...)
}

// acceptAndAck accepts the next stream on l and answers it, so that a blocking
// Open on the other side can complete.
func acceptAndAck(l Link) chan Stream {
	ch := make(chan Stream, 1)
	go func() {
		st, err := l.Accept(context.Background())
		if err != nil {
			ch <- nil
			return
		}
		if err := st.RespondOpen(&wire.OpenAck{Code: wire.CodeOK, InitialWindow: 512 << 10}); err != nil {
			ch <- nil
			return
		}
		ch <- st
	}()
	return ch
}

func runCarrierSuite(t *testing.T, name string, newCarrier func(*Config) Carrier) {
	t.Run(name+"/handshake and stream", func(t *testing.T) {
		linkA, linkB, nodeA, nodeB := pair(t, newCarrier, 1)

		if linkA.Peer().Name != "db-host" || linkB.Peer().Name != "client-a" {
			t.Fatalf("peer names wrong: %q / %q", linkA.Peer().Name, linkB.Peer().Name)
		}
		if linkA.Peer().NodeID != nodeB.id.NodeID || linkB.Peer().NodeID != nodeA.id.NodeID {
			t.Fatalf("peer node ids wrong: %s / %s", linkA.Peer().NodeID, linkB.Peer().NodeID)
		}
		if linkA.Peer().Fingerprint != nodeB.id.Fingerprint {
			t.Fatal("peer fingerprint mismatch")
		}
		if !linkA.Peer().HasFeature(wire.FeatureSignOpen) {
			t.Fatal("peer must advertise sign-open")
		}
		if linkA.State() != StateHandshaking || linkB.State() != StateHandshaking {
			t.Fatalf("links must wait for the mesh: %s / %s", linkA.State(), linkB.State())
		}

		// 1011: streams before the link is established are refused.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := linkA.Open(ctx, openPayload(t)); wire.CodeOf(err) != wire.CodeLinkNotReady {
			t.Fatalf("want LINK_NOT_READY, got %v", err)
		}

		linkA.SetEstablished()
		linkB.SetEstablished()
		if linkA.State() != StateEstablished {
			t.Fatalf("state = %s", linkA.State())
		}

		payload := openPayload(t)
		accepted := acceptAndAck(linkB)

		octx, ocancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ocancel()
		stA, err := linkA.Open(octx, payload)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		stB := <-accepted
		if stB == nil {
			t.Fatal("accept failed")
		}

		req, unsigned, err := stB.ParseOpen()
		if err != nil {
			t.Fatal(err)
		}
		if req.TargetName != "db-host" || req.TargetPort != 5432 {
			t.Fatalf("open metadata mismatch: %+v", req)
		}
		if len(unsigned) == 0 {
			t.Fatal("unsigned prefix must be available for signature verification")
		}

		msg := []byte("payload through the tunnel")
		if _, err := stA.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(stB, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatal("payload mismatch")
		}
		if _, err := stB.Write([]byte("and back")); err != nil {
			t.Fatal(err)
		}
		if err := stB.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		back := make([]byte, len("and back"))
		if _, err := io.ReadFull(stA, back); err != nil {
			t.Fatal(err)
		}
		if string(back) != "and back" {
			t.Fatal("reverse payload mismatch")
		}
		if _, err := stA.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("want EOF after FIN, got %v", err)
		}
		if err := stA.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run(name+"/open ack error", func(t *testing.T) {
		linkA, linkB, _, _ := pair(t, newCarrier, 1)
		linkA.SetEstablished()
		linkB.SetEstablished()

		go func() {
			st, err := linkB.Accept(context.Background())
			if err != nil {
				return
			}
			_ = st.RespondOpen(&wire.OpenAck{Code: wire.CodePortNotExported, Msg: "not exported"})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := linkA.Open(ctx, openPayload(t))
		if wire.CodeOf(err) != wire.CodePortNotExported {
			t.Fatalf("want PORT_NOT_EXPORTED, got %v", err)
		}
	})

	t.Run(name+"/reset propagates", func(t *testing.T) {
		linkA, linkB, _, _ := pair(t, newCarrier, 1)
		linkA.SetEstablished()
		linkB.SetEstablished()

		accepted := acceptAndAck(linkB)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stA, err := linkA.Open(ctx, openPayload(t))
		if err != nil {
			t.Fatal(err)
		}
		stB := <-accepted

		if err := stA.Reset(wire.CodeFileDiscard, "discard"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stB.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("peer stream was not reset")
		}
		if wire.CodeOf(stB.Err()) != wire.CodeFileDiscard {
			t.Fatalf("want FILE_DISCARD, got %v", stB.Err())
		}
	})

	t.Run(name+"/goaway drains active stream", func(t *testing.T) {
		linkA, linkB, _, _ := pair(t, newCarrier, 1)
		linkA.SetEstablished()
		linkB.SetEstablished()

		accepted := acceptAndAck(linkB)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stA, err := linkA.Open(ctx, openPayload(t))
		if err != nil {
			t.Fatal(err)
		}
		stB := <-accepted

		// B closes with a live stream: it must drain, not hard cut.
		go func() { _ = linkB.Close(wire.CodeGoaway, "draining") }()

		// The stream keeps working while draining.
		if _, err := stA.Write([]byte("still flowing")); err != nil {
			t.Fatalf("stream must survive GOAWAY: %v", err)
		}
		buf := make([]byte, len("still flowing"))
		if _, err := io.ReadFull(stB, buf); err != nil {
			t.Fatalf("stream must survive GOAWAY: %v", err)
		}
		select {
		case <-linkB.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("link did not finish draining")
		}
		select {
		case <-linkA.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("peer link did not observe the close")
		}
	})

	t.Run(name+"/keepalive measures rtt", func(t *testing.T) {
		linkA, linkB, _, _ := pair(t, newCarrier, 1)
		linkA.SetEstablished()
		linkB.SetEstablished()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if linkA.Stats().RTTMicros > 0 && linkB.Stats().RTTMicros > 0 {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no RTT measured: a=%d b=%d", linkA.Stats().RTTMicros, linkB.Stats().RTTMicros)
	})

	t.Run(name+"/untrusted peer is rejected", func(t *testing.T) {
		cfgA, _ := newTestNode(t, "client-a")
		cfgB, hsB := newTestNode(t, "db-host")
		// A trusts nobody but itself.
		tlA := &identity.TrustList{Version: 1, Peers: []identity.Peer{{
			Name:      cfgA.Identity.Name,
			PublicKey: base64.StdEncoding.EncodeToString(cfgA.Identity.Pub),
			NodeID:    cfgA.Identity.NodeID.String(),
		}}}
		if err := tlA.Validate(); err != nil {
			t.Fatal(err)
		}
		cfgA.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tlA}
		cfgB.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tlA}

		carrierB := newCarrier(cfgB)
		ln, err := carrierB.Listen(context.Background(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := newCarrier(cfgA).Dial(ctx, ln.Addr()); err == nil {
			t.Fatal("dial must fail when the peer is not trusted")
		}
		select {
		case l := <-hsB.links:
			t.Fatalf("listener must not produce a link, got %+v", l.Peer())
		case <-time.After(300 * time.Millisecond):
		}
	})

	t.Run(name+"/handshaker can refuse admission", func(t *testing.T) {
		cfgA, _ := newTestNode(t, "client-a")
		cfgB, hsB := newTestNode(t, "db-host")
		tl := &identity.TrustList{Version: 1, Peers: []identity.Peer{
			{
				Name:      cfgA.Identity.Name,
				PublicKey: base64.StdEncoding.EncodeToString(cfgA.Identity.Pub),
				NodeID:    cfgA.Identity.NodeID.String(),
			},
			{
				Name:      cfgB.Identity.Name,
				PublicKey: base64.StdEncoding.EncodeToString(cfgB.Identity.Pub),
				NodeID:    cfgB.Identity.NodeID.String(),
			},
		}}
		if err := tl.Validate(); err != nil {
			t.Fatal(err)
		}
		cfgA.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
		cfgB.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
		hsB.admit = func(*wire.Hello, *identity.PeerIdentity) (string, error) {
			return wire.StatusNameTaken, errors.New("name taken")
		}

		carrierB := newCarrier(cfgB)
		ln, err := carrierB.Listen(context.Background(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := newCarrier(cfgA).Dial(ctx, ln.Addr()); err == nil {
			t.Fatal("dial must fail when admission is refused")
		}
	})

	t.Run(name+"/missing sign-open feature is rejected", func(t *testing.T) {
		cfgA, _ := newTestNode(t, "client-a")
		cfgB, hsB := newTestNode(t, "db-host")
		tl := &identity.TrustList{Version: 1, Peers: []identity.Peer{
			{
				Name:      cfgA.Identity.Name,
				PublicKey: base64.StdEncoding.EncodeToString(cfgA.Identity.Pub),
				NodeID:    cfgA.Identity.NodeID.String(),
			},
			{
				Name:      cfgB.Identity.Name,
				PublicKey: base64.StdEncoding.EncodeToString(cfgB.Identity.Pub),
				NodeID:    cfgB.Identity.NodeID.String(),
			},
		}}
		if err := tl.Validate(); err != nil {
			t.Fatal(err)
		}
		cfgA.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
		cfgB.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
		// B drops the mandatory feature: no downgrade is allowed.
		hsB.hello.Features = []string{wire.FeatureSrcRoute}

		carrierB := newCarrier(cfgB)
		ln, err := carrierB.Listen(context.Background(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := newCarrier(cfgA).Dial(ctx, ln.Addr()); err == nil {
			t.Fatal("a peer without sign-open must be rejected")
		}
	})

	t.Run(name+"/hello identity must match the certificate", func(t *testing.T) {
		cfgA, _ := newTestNode(t, "client-a")
		cfgB, hsB := newTestNode(t, "db-host")
		tl := &identity.TrustList{Version: 1, Peers: []identity.Peer{
			{
				Name:      cfgA.Identity.Name,
				PublicKey: base64.StdEncoding.EncodeToString(cfgA.Identity.Pub),
				NodeID:    cfgA.Identity.NodeID.String(),
			},
			{
				Name:      cfgB.Identity.Name,
				PublicKey: base64.StdEncoding.EncodeToString(cfgB.Identity.Pub),
				NodeID:    cfgB.Identity.NodeID.String(),
			},
		}}
		if err := tl.Validate(); err != nil {
			t.Fatal(err)
		}
		cfgA.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
		cfgB.Auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
		// B claims a different name than the one committed in its certificate.
		hsB.hello.Name = "impostor"

		carrierB := newCarrier(cfgB)
		ln, err := carrierB.Listen(context.Background(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := newCarrier(cfgA).Dial(ctx, ln.Addr()); err == nil {
			t.Fatal("a name that does not match the certificate commitment must be rejected")
		}
	})
}

func TestTCPCarrier(t *testing.T) { runCarrierSuite(t, "tcp", NewTCPCarrier) }

func TestQUICCarrier(t *testing.T) { runCarrierSuite(t, "udp", NewQUICCarrier) }

func TestTCPPooledSessions(t *testing.T) {
	linkA, linkB, _, _ := pair(t, NewTCPCarrier, 4)
	// The listener attaches pooled sessions as they arrive.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if linkA.Stats().Sessions == 4 && linkB.Stats().Sessions == 4 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := linkA.Stats().Sessions; got != 4 {
		t.Fatalf("dialer sessions = %d, want 4", got)
	}
	if got := linkB.Stats().Sessions; got != 4 {
		t.Fatalf("listener sessions = %d, want 4", got)
	}
	linkA.SetEstablished()
	linkB.SetEstablished()

	// Streams must be spread over the pool and all work.
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			accepted := acceptAndAck(linkB)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			st, err := linkA.Open(ctx, openPayload(t))
			if err != nil {
				errs <- err
				return
			}
			srv := <-accepted
			payload := bytes.Repeat([]byte("p"), 4096)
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
			if !bytes.Equal(got, payload) {
				errs <- errors.New("pooled payload mismatch")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestParseAddr(t *testing.T) {
	cases := map[string][2]string{
		"tcp://127.0.0.1:7000": {"tcp", "127.0.0.1:7000"},
		"udp://[::1]:7000":     {"udp", "[::1]:7000"},
	}
	for in, want := range cases {
		scheme, addr, err := ParseAddr(in)
		if err != nil || scheme != want[0] || addr != want[1] {
			t.Fatalf("ParseAddr(%q) = %q %q %v", in, scheme, addr, err)
		}
	}
	for _, bad := range []string{"", "127.0.0.1:7000", "http://x", "tcp://"} {
		if _, _, err := ParseAddr(bad); err == nil {
			t.Fatalf("ParseAddr(%q) must fail", bad)
		}
	}
}

func TestDialToClosedPortFails(t *testing.T) {
	cfg, _ := newTestNode(t, "client-a")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := NewTCPCarrier(cfg).Dial(ctx, "127.0.0.1:1"); err == nil {
		t.Fatal("dialing a closed port must fail")
	}
	if _, err := NewQUICCarrier(cfg).Dial(ctx, "127.0.0.1:1"); err == nil {
		t.Fatal("QUIC dial to a closed port must fail")
	}
}

func TestLinkStateStrings(t *testing.T) {
	for state, want := range map[LinkState]string{
		StateNew: "new", StateHandshaking: "handshaking", StateSyncing: "syncing",
		StateEstablished: "established", StateDraining: "draining", StateClosed: "closed",
	} {
		if state.String() != want {
			t.Fatalf("%d = %q, want %q", state, state.String(), want)
		}
	}
}

func TestControlEnvelopeRoundTripOverLink(t *testing.T) {
	linkA, linkB, _, _ := pair(t, NewTCPCarrier, 1)
	linkA.SetEstablished()
	linkB.SetEstablished()

	env := wire.NewLinkLocalEnvelope(wire.KindNotice, []byte(`{"level":"info","message":"hello"}`))
	if err := linkA.SendControl(env); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-linkB.Control():
		if got.Kind != wire.KindNotice || !strings.Contains(string(got.Body), "hello") {
			t.Fatalf("unexpected envelope %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no control envelope delivered")
	}
}
