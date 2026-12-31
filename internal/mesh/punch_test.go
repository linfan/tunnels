package mesh

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/transport"
	"tun/internal/wire"
)

type mockLink struct {
	mu     sync.Mutex
	sent   []*wire.Envelope
	peerID wire.NodeID
	closed bool
	state  transport.LinkState
}

func (l *mockLink) Peer() transport.PeerInfo { return transport.PeerInfo{NodeID: l.peerID} }
func (l *mockLink) Open(ctx context.Context, payload []byte) (transport.Stream, error) {
	return nil, transport.ErrLinkClosed
}
func (l *mockLink) Accept(ctx context.Context) (transport.Stream, error) { return nil, ctx.Err() }
func (l *mockLink) SendControl(env *wire.Envelope) error {
	l.mu.Lock()
	cp := *env
	cp.Body = append([]byte(nil), env.Body...)
	l.sent = append(l.sent, &cp)
	l.mu.Unlock()
	return nil
}
func (l *mockLink) Control() <-chan *wire.Envelope { return make(chan *wire.Envelope) }
func (l *mockLink) Close(code uint32, msg string) error {
	l.mu.Lock()
	l.closed = true
	l.state = transport.StateClosed
	l.mu.Unlock()
	return nil
}
func (l *mockLink) SetEstablished()            { l.state = transport.StateEstablished }
func (l *mockLink) State() transport.LinkState { return l.state }
func (l *mockLink) Stats() transport.LinkStats { return transport.LinkStats{} }
func (l *mockLink) Done() <-chan struct{}      { return make(chan struct{}) }
func (l *mockLink) Err() error                 { return nil }
func (l *mockLink) Carrier() string            { return "udp" }

func (l *mockLink) sentCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sent)
}

func TestPunchSignallingSecurityAndRouting(t *testing.T) {
	selfID, _, err := identity.Generate("relay-self")
	if err != nil {
		t.Fatal(err)
	}
	aID, aPriv, err := generatePunchID("punch-a")
	bID, _, err2 := generatePunchID("punch-b")
	_ = err2
	if err != nil {
		t.Fatal(err)
	}

	m := New(Config{Identity: selfID, Forward: true, Logger: quietLogger()})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()

	inbox := make(chan *wire.PunchMsg, 32)
	m.SetPunchInbox(inbox)

	// Pre-load public keys and simulate an established link from peer A to self.
	mlA := &mockLink{peerID: aID.NodeID, state: transport.StateEstablished}
	entryA := &linkEntry{peer: transport.PeerInfo{NodeID: aID.NodeID}, peerID: aID.NodeID, link: mlA, established: true}

	// A direct link already exists to dst so forwarding uses directLinks if targeted there.
	m.do(func() {
		m.keyCache[aID.NodeID] = aID.Pub
		m.keyCache[bID.NodeID] = bID.Pub
	})

	makeOffer := func(to string, path []string, host []string) *wire.Envelope {
		msg := wire.PunchMsg{
			From:     aID.NodeID.String(),
			To:       to,
			Session:  "00112233445566778899aabbccddeeff",
			Mode:     wire.PunchOffer,
			Host:     host,
			Path:     path,
			IssuedAt: time.Now(),
		}
		body, err := json.Marshal(&msg)
		if err != nil {
			t.Fatal(err)
		}
		env := wire.NewSignedEnvelope(wire.KindPunch, body, aPriv)
		env.TTL = 4
		return env
	}

	// 1. Valid direct delivery A -> self.
	env := makeOffer(selfID.NodeID.String(), []string{aID.NodeID.String(), selfID.NodeID.String()}, []string{"192.168.1.2:12345"})
	m.do(func() { m.handlePunchEnvelope(entryA, env) })
	select {
	case got := <-inbox:
		if got.From != aID.NodeID.String() || len(got.Candidates) != 1 {
			t.Fatalf("unexpected delivered punch: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("valid punch not delivered to local inbox")
	}
	if mlA.sentCount() != 0 {
		t.Fatal("local delivery was also forwarded")
	}

	// 2. Valid relay A -> self -> B forwards along path to B with TTL-1.
	mlB := &mockLink{peerID: bID.NodeID, state: transport.StateEstablished}
	m.do(func() {
		m.neighbors[bID.NodeID] = []*linkEntry{{peerID: bID.NodeID, peer: transport.PeerInfo{NodeID: bID.NodeID}, link: mlB, established: true}}
	})
	relayEnv := makeOffer(bID.NodeID.String(), []string{aID.NodeID.String(), selfID.NodeID.String(), bID.NodeID.String()}, []string{"192.168.1.2:12345"})
	relayEnv.TTL = 3
	m.do(func() { m.handlePunchEnvelope(entryA, relayEnv) })
	testutilSleepUntil(t, func() bool { return mlB.sentCount() == 1 })
	if len(mlB.sent) == 0 || mlB.sent[0].TTL != 2 || mlB.sent[0].Flags&wire.EnvelopeFlagSigned == 0 {
		t.Fatalf("relay forward TTL/signature wrong: %+v", mlB.sent)
	}
	select {
	case <-inbox:
		t.Fatal("relayed punch leaked into local inbox")
	default:
	}

	// 3. Forged From (body claims B, envelope signed by A) -> rejected.
	forge := wire.PunchMsg{From: bID.NodeID.String(), To: selfID.NodeID.String(), Session: "00112233445566778899aabbccddeeff", Mode: wire.PunchOffer, Host: []string{"192.168.1.2:12345"}, Path: []string{bID.NodeID.String(), selfID.NodeID.String()}, IssuedAt: time.Now()}
	fb, _ := json.Marshal(&forge)
	forgeEnv := wire.NewSignedEnvelope(wire.KindPunch, fb, aPriv) // signed by A, From claims B
	m.do(func() { m.handlePunchEnvelope(entryA, forgeEnv) })
	select {
	case got := <-inbox:
		t.Fatalf("forged From accepted: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	// 4. Tampered body after signing -> signature invalid.
	tampered := makeOffer(selfID.NodeID.String(), []string{aID.NodeID.String(), selfID.NodeID.String()}, []string{"192.168.1.2:12345"})
	tampered.Body[len(tampered.Body)-5] ^= 0x01
	m.do(func() { m.handlePunchEnvelope(entryA, tampered) })

	// 5. Unspecified candidate address 0.0.0.0:port -> rejected even with valid signature.
	badCand := makeOffer(selfID.NodeID.String(), []string{aID.NodeID.String(), selfID.NodeID.String()}, []string{"0.0.0.0:9999"})
	m.do(func() { m.handlePunchEnvelope(entryA, badCand) })

	// 6. Stale timestamp outside +-300s -> rejected.
	staleMsg := wire.PunchMsg{From: aID.NodeID.String(), To: selfID.NodeID.String(), Session: "00112233445566778899aabbccddeeff", Mode: wire.PunchOffer, Host: []string{"192.168.1.2:12345"}, Path: []string{aID.NodeID.String(), selfID.NodeID.String()}, IssuedAt: time.Now().Add(-10 * time.Minute)}
	sb, _ := json.Marshal(&staleMsg)
	staleEnv := wire.NewSignedEnvelope(wire.KindPunch, sb, aPriv)
	staleEnv.TTL = 4
	m.do(func() { m.handlePunchEnvelope(entryA, staleEnv) })

	// 7. Unestablished link -> ignored.
	entrySyncing := &linkEntry{peer: transport.PeerInfo{NodeID: aID.NodeID}, peerID: aID.NodeID, link: mlA, established: false}
	validSync := makeOffer(selfID.NodeID.String(), []string{aID.NodeID.String(), selfID.NodeID.String()}, []string{"192.168.1.2:12345"})
	m.do(func() { m.handlePunchEnvelope(entrySyncing, validSync) })

	select {
	case got := <-inbox:
		t.Fatalf("invalid punch accepted: %+v", got)
	case <-time.After(80 * time.Millisecond):
	}

	// 8. SendPunch signs with local key, sets Path and From/To from routing table.
	// Insert overlay route [self, A, B] (m.routes entries include self at index 0).
	m.do(func() {
		m.neighbors[aID.NodeID] = []*linkEntry{entryA}
		m.origins[bID.NodeID] = &origin{nodeID: bID.NodeID, lsa: &LSA{Neighbors: nil}}
		m.routes[bID.NodeID] = []wire.NodeID{selfID.NodeID, aID.NodeID, bID.NodeID}
	})
	err = m.SendPunch(bID.NodeID, &wire.PunchMsg{Session: "ffeeddccbbaa99887766554433221100", Mode: wire.PunchOffer, Host: []string{"10.0.0.5:7000"}})
	if err != nil {
		t.Fatalf("SendPunch failed: %v", err)
	}
	mlA.mu.Lock()
	last := mlA.sent[len(mlA.sent)-1]
	mlA.mu.Unlock()
	if last == nil || last.Kind != wire.KindPunch || !wire.VerifyControl(wire.KindPunch, last.Body, last.Sig, selfID.Pub) {
		t.Fatal("SendPunch did not emit a valid self-signed KindPunch envelope")
	}
	var parsed wire.PunchMsg
	if err := json.Unmarshal(last.Body, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.From != selfID.NodeID.String() || len(parsed.Path) != 3 || parsed.Path[1] != aID.NodeID.String() || parsed.Path[2] != bID.NodeID.String() {
		t.Fatalf("SendPunch path/from mismatch: %+v", parsed)
	}
}

func generatePunchID(name string) (*identity.Identity, []byte, error) {
	id, _, err := identity.Generate(name)
	if err != nil {
		return nil, nil, err
	}
	return id, id.Priv, nil
}

func testutilSleepUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before deadline")
}
