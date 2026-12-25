package mesh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/obs"
	"tun/internal/transport"
	"tun/internal/wire"
)

type node struct {
	name      string
	id        *identity.Identity
	mesh      *Mesh
	carrier   transport.Carrier
	listeners []transport.LinkListener
}

type cluster struct {
	t     *testing.T
	ids   map[string]*identity.Identity
	nodes map[string]*node
	auth  *identity.Auth
	ca    *identity.NetworkCA
}

// newCluster builds a trust-list cluster: every name is bound to one identity.
func newCluster(t *testing.T, names ...string) *cluster {
	t.Helper()
	c := &cluster{t: t, ids: map[string]*identity.Identity{}, nodes: map[string]*node{}}
	tl := &identity.TrustList{Version: 1}
	for _, name := range names {
		id, _, err := identity.Generate(name)
		if err != nil {
			t.Fatal(err)
		}
		c.ids[name] = id
		tl.Peers = append(tl.Peers, identity.Peer{
			Name:      name,
			PublicKey: base64.StdEncoding.EncodeToString(id.Pub),
			NodeID:    id.NodeID.String(),
		})
	}
	if err := tl.Validate(); err != nil {
		t.Fatal(err)
	}
	c.auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
	return c
}

// newNetworkCluster builds a network-key cluster, where names are not bound by
// a trust list and therefore can collide.
func newNetworkCluster(t *testing.T, names ...string) *cluster {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	ca, err := identity.DeriveNetworkCA(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &cluster{t: t, ids: map[string]*identity.Identity{}, nodes: map[string]*node{}, ca: ca}
	c.auth = &identity.Auth{Mode: identity.ModeNetworkKey, CA: ca}
	for _, name := range names {
		id, _, err := identity.Generate(name)
		if err != nil {
			t.Fatal(err)
		}
		c.ids[name] = id
	}
	return c
}

func quietLogger() *slog.Logger {
	if os.Getenv("TUN_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

type nodeOpts struct {
	noForward bool
	policy    string
	identity  *identity.Identity
}

func (c *cluster) newNode(name string, opts nodeOpts) *node {
	c.t.Helper()
	id := c.ids[name]
	if opts.identity != nil {
		id = opts.identity
	}
	cfg := Config{
		Identity:           id,
		Auth:               c.auth,
		Mode:               "relay",
		Agent:              "tun/test",
		Logger:             quietLogger(),
		Metrics:            obs.NewRegistry(),
		Forward:            !opts.noForward,
		LSARefresh:         time.Second,
		LSATTL:             5 * time.Second,
		SyncTimeout:        5 * time.Second,
		MaxMembers:         64,
		NameConflictPolicy: opts.policy,
		MapPropagation:     "network",
	}
	if cfg.NameConflictPolicy == "" {
		cfg.NameConflictPolicy = "incumbent-wins"
	}
	if c.ca != nil {
		certDER, err := c.ca.IssueLeaf(id)
		if err != nil {
			c.t.Fatal(err)
		}
		cfg.OwnCertDER = certDER
	}
	m := New(cfg)
	if err := m.Start(context.Background()); err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(m.Stop)

	tcfg := &transport.Config{
		Identity:         id,
		Auth:             c.auth,
		Handshaker:       m,
		Mode:             "relay",
		PoolSize:         1,
		Keepalive:        200 * time.Millisecond,
		DeadTimeout:      3 * time.Second,
		DrainTimeout:     100 * time.Millisecond,
		HandshakeTimeout: 5 * time.Second,
		Logger:           quietLogger(),
		Metrics:          obs.NewRegistry(),
	}
	n := &node{name: name, id: id, mesh: m, carrier: transport.NewTCPCarrier(tcfg)}
	c.nodes[name] = n
	return n
}

func (n *node) listen(t *testing.T) string {
	t.Helper()
	ln, err := n.carrier.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n.listeners = append(n.listeners, ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr()
}

func (n *node) connect(t *testing.T, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := n.carrier.Dial(ctx, addr); err != nil {
		t.Fatalf("%s dial %s: %v", n.name, addr, err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// cloneWithNewEpoch simulates a process restart: same identity keys, new epoch.
func cloneWithNewEpoch(t *testing.T, id *identity.Identity) *identity.Identity {
	t.Helper()
	epoch, err := identity.NewEpoch()
	if err != nil {
		t.Fatal(err)
	}
	cp := *id
	cp.Epoch = epoch
	return &cp
}

func TestThreeNodeChainRouting(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b", "db-host")
	a := c.newNode("client-a", nodeOpts{})
	b := c.newNode("relay-b", nodeOpts{})
	cc := c.newNode("db-host", nodeOpts{})

	addr := b.listen(t)
	a.connect(t, addr)
	cc.connect(t, addr)

	waitFor(t, "A sees C at hop 2", func() bool {
		mem, ok := a.mesh.MemberByName("db-host")
		return ok && mem.State == "online" && mem.Hop == 2 && mem.Via == b.id.NodeID
	})

	path, err := a.mesh.Route(cc.id.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(path) != 3 || path[0] != a.id.NodeID || path[1] != b.id.NodeID || path[2] != cc.id.NodeID {
		t.Fatalf("route = %v", path)
	}
	if !a.mesh.IsNeighbor(b.id.NodeID) || a.mesh.IsNeighbor(cc.id.NodeID) {
		t.Fatal("neighbour table is wrong")
	}

	waitFor(t, "view digests converge", func() bool {
		va, vb, vc := a.mesh.View(), b.mesh.View(), cc.mesh.View()
		return va.Digest == vb.Digest && vb.Digest == vc.Digest && va.Members == 3
	})
}

func TestLinkDownAndRecovery(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b", "db-host")
	a := c.newNode("client-a", nodeOpts{})
	b := c.newNode("relay-b", nodeOpts{})
	cc := c.newNode("db-host", nodeOpts{})

	addr := b.listen(t)
	a.connect(t, addr)
	cc.connect(t, addr)
	waitFor(t, "C reachable from A", func() bool {
		_, err := a.mesh.Route(cc.id.NodeID)
		return err == nil
	})

	// T-41: cut the B-C link.
	if err := b.mesh.Disconnect(cc.id.NodeID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "C unreachable from A", func() bool {
		mem, ok := a.mesh.MemberByName("db-host")
		return ok && mem.State == "unreachable"
	})
	if _, err := a.mesh.Route(cc.id.NodeID); wire.CodeOf(err) != wire.CodeTargetUnreachable {
		t.Fatalf("want TARGET_UNREACHABLE, got %v", err)
	}

	// T-42: restore the link.
	cc.connect(t, addr)
	waitFor(t, "C reachable again", func() bool {
		_, err := a.mesh.Route(cc.id.NodeID)
		return err == nil
	})
}

// T-57: a newcomer with a taken name is rejected and the incumbent is untouched.
func TestNewcomerWithTakenNameIsRejected(t *testing.T) {
	c := newNetworkCluster(t, "client-a", "relay-b")
	a := c.newNode("client-a", nodeOpts{})
	b := c.newNode("relay-b", nodeOpts{})
	addr := b.listen(t)
	a.connect(t, addr)
	waitFor(t, "A joined", func() bool { return b.mesh.Links() == 1 })

	// A second identity claims the name of an online member.
	impostor, _, err := identity.Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}
	c.ids["dup"] = impostor
	dup := c.newNode("dup", nodeOpts{identity: impostor})
	dup.connect(t, addr)
	time.Sleep(700 * time.Millisecond)

	if b.mesh.Links() != 1 {
		t.Fatalf("incumbent link count changed: %d", b.mesh.Links())
	}
	mem, ok := b.mesh.MemberByName("client-a")
	if !ok || mem.NodeID != a.id.NodeID {
		t.Fatalf("incumbent must keep the name, got %+v", mem)
	}
	if _, ok := b.mesh.MemberByID(impostor.NodeID); ok {
		t.Fatal("the rejected newcomer must not be a member")
	}
	if b.mesh.NameConflict() != nil {
		t.Fatal("the incumbent must not enter conflict state")
	}
}

// T-61: two isolated instances with the same name adjudicate by node id.
func TestIsolatedSameNameTieBreak(t *testing.T) {
	c := newNetworkCluster(t, "dup")
	first := c.ids["dup"]
	second, _, err := identity.Generate("dup")
	if err != nil {
		t.Fatal(err)
	}
	c.ids["n1"] = first
	c.ids["n2"] = second

	n1 := c.newNode("n1", nodeOpts{identity: first})
	n2 := c.newNode("n2", nodeOpts{identity: second})
	addr := n1.listen(t)
	n2.connect(t, addr)

	winner, loser := first, second
	if second.NodeID.String() < first.NodeID.String() {
		winner, loser = second, first
	}
	winNode, loseNode := n1, n2
	if winner == second {
		winNode, loseNode = n2, n1
	}

	waitFor(t, "adjudication", func() bool { return loseNode.mesh.NameConflict() != nil })
	conflict := loseNode.mesh.NameConflict()
	if conflict == nil {
		t.Fatal("the loser must enter conflict state")
	}
	if conflict.WinnerNodeID != winner.NodeID.String() || conflict.LoserNodeID != loser.NodeID.String() {
		t.Fatalf("conflict = %+v", conflict)
	}
	if winNode.mesh.NameConflict() != nil {
		t.Fatal("the winner must not be in conflict")
	}
}

// T-144 / T-148: a restart (new epoch) replaces records without a name conflict.
func TestEpochRolloverOnRestart(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b", "db-host")
	a := c.newNode("client-a", nodeOpts{})
	b := c.newNode("relay-b", nodeOpts{})
	first := c.newNode("db-host", nodeOpts{})

	addr := b.listen(t)
	a.connect(t, addr)
	first.connect(t, addr)
	waitFor(t, "C visible", func() bool {
		_, ok := a.mesh.MemberByName("db-host")
		return ok
	})

	oldMem, _ := a.mesh.MemberByName("db-host")
	first.mesh.PublishMapAdd(MapRecord{
		ID:         "m_00000000000000000000000000000001",
		BindAddr:   "127.0.0.1",
		LocalPort:  15000,
		TargetName: "client-a",
		TargetHost: "127.0.0.1",
		TargetPort: 80,
		CreatedAt:  time.Now(),
	})
	waitFor(t, "map record visible", func() bool { return len(a.mesh.Maps()) == 1 })

	// Restart C: same identity keys, new epoch.
	first.mesh.Stop()
	restartedID := cloneWithNewEpoch(t, first.id)
	restarted := c.newNode("db-host", nodeOpts{identity: restartedID})
	restarted.connect(t, addr)

	waitFor(t, "new epoch visible", func() bool {
		mem, ok := a.mesh.MemberByName("db-host")
		return ok && mem.Epoch != oldMem.Epoch && mem.NodeID == first.id.NodeID
	})
	waitFor(t, "old mapping records cleared", func() bool { return len(a.mesh.Maps()) == 0 })
	if a.mesh.NameConflict() != nil || b.mesh.NameConflict() != nil {
		t.Fatal("a restart must not be treated as a name conflict")
	}
}

func TestRecordValidation(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b")
	a := c.newNode("client-a", nodeOpts{})
	other := c.ids["relay-b"]

	base := &LSA{
		Origin:    other.NodeID.String(),
		Epoch:     "0123456789abcdef0123456789abcdef",
		Seq:       1,
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(time.Minute),
		Name:      "relay-b",
		Forward:   true,
	}

	apply := func(lsa *LSA, signer *identity.Identity) bool {
		body, err := json.Marshal(lsa)
		if err != nil {
			t.Fatal(err)
		}
		env := wire.NewSignedEnvelope(wire.KindLSA, body, signer.Priv)
		applied := false
		a.mesh.query(func() { applied = a.mesh.applyRecord(env, nil) })
		return applied
	}

	// T-47: a record signed by the wrong key is dropped.
	if apply(base, c.ids["client-a"]) {
		t.Fatal("a forged LSA must be rejected")
	}
	// T-48: a record far outside the time window is dropped.
	future := *base
	future.IssuedAt = time.Now().Add(10 * time.Minute)
	future.ExpiresAt = future.IssuedAt.Add(time.Minute)
	if apply(&future, other) {
		t.Fatal("a future dated LSA must be rejected")
	}
	// A correctly signed record is applied.
	if !apply(base, other) {
		t.Fatal("a valid LSA must be applied")
	}
	a.mesh.query(func() { a.mesh.recomputeRoutes() })
	if _, ok := a.mesh.MemberByID(other.NodeID); !ok {
		t.Fatal("member must appear after applying its LSA")
	}
	// Replaying the same record is a no-op.
	if apply(base, other) {
		t.Fatal("a duplicate record must be dropped by the dedup cache")
	}
	// An invalid sequence number is rejected.
	older := *base
	older.Seq = 0
	if apply(&older, other) {
		t.Fatal("a record with seq 0 must be rejected")
	}
}

func TestHopLimitAndForwardRules(t *testing.T) {
	names := []string{"client-a"}
	for i := 1; i <= 17; i++ {
		names = append(names, "n"+strconv.Itoa(i))
	}
	c := newCluster(t, names...)
	a := c.newNode("client-a", nodeOpts{})

	ids := make([]*identity.Identity, 0, 18)
	ids = append(ids, a.id)
	for i := 1; i <= 17; i++ {
		ids = append(ids, c.ids["n"+strconv.Itoa(i)])
	}

	// Build a bidirectional chain: client-a - n1 - ... - n17.
	applyLSA := func(idx int, forward bool, seq int64) {
		id := ids[idx]
		var neighbors []LSANeighbor
		if idx > 0 {
			neighbors = append(neighbors, LSANeighbor{NodeID: ids[idx-1].NodeID.String(), Cost: 1, Since: time.Now()})
		}
		if idx+1 < len(ids) {
			neighbors = append(neighbors, LSANeighbor{NodeID: ids[idx+1].NodeID.String(), Cost: 1, Since: time.Now()})
		}
		lsa := &LSA{
			Origin:    id.NodeID.String(),
			Epoch:     "epoch-" + id.NodeID.String(),
			Seq:       seq,
			IssuedAt:  time.Now(),
			ExpiresAt: time.Now().Add(time.Minute),
			Name:      id.Name,
			Forward:   forward,
			Neighbors: neighbors,
		}
		body, err := json.Marshal(lsa)
		if err != nil {
			t.Fatal(err)
		}
		env := wire.NewSignedEnvelope(wire.KindLSA, body, id.Priv)
		a.mesh.query(func() { a.mesh.applyRecord(env, nil) })
	}

	for i := 1; i < len(ids); i++ {
		applyLSA(i, true, 1)
	}
	// Our own record must list n1 as a neighbour for the chain to connect.
	applyLSA(0, true, 100)
	a.mesh.query(func() { a.mesh.recomputeRoutes() })

	// T-44: the far end is beyond the hop limit.
	far := ids[17]
	if _, err := a.mesh.Route(far.NodeID); wire.CodeOf(err) != wire.CodeTargetUnreachable {
		t.Fatalf("want the far node to be unreachable, got %v", err)
	}
	mem, ok := a.mesh.MemberByID(far.NodeID)
	if !ok || mem.State != "unreachable" {
		t.Fatalf("far member state = %+v", mem)
	}
	// A node within the limit is routable.
	if _, err := a.mesh.Route(ids[5].NodeID); err != nil {
		t.Fatalf("near node must be routable: %v", err)
	}

	// T-45: a node that does not forward is never an intermediate hop.
	applyLSA(3, false, 2)
	a.mesh.query(func() { a.mesh.recomputeRoutes() })

	if _, err := a.mesh.Route(ids[5].NodeID); err == nil {
		t.Fatal("a non forwarding node must not be used as an intermediate hop")
	}
	if _, err := a.mesh.Route(ids[3].NodeID); err != nil {
		t.Fatalf("a non forwarding node must stay reachable as a destination: %v", err)
	}
}

func TestMapsDigestAndRecords(t *testing.T) {
	records := []MapRecord{
		{ID: "m_b", BindAddr: "127.0.0.1", LocalPort: 2, TargetName: "x", TargetHost: "127.0.0.1", TargetPort: 2},
		{ID: "m_a", BindAddr: "127.0.0.1", LocalPort: 1, TargetName: "x", TargetHost: "127.0.0.1", TargetPort: 1},
	}
	d1 := ComputeMapsDigest(records)
	d2 := ComputeMapsDigest([]MapRecord{records[1], records[0]})
	if d1 != d2 {
		t.Fatal("digest must not depend on input order")
	}
	if len(d1) != 16 {
		t.Fatalf("digest must be 16 hex chars, got %q", d1)
	}
	changed := append([]MapRecord(nil), records...)
	changed[0].LocalPort = 3
	if ComputeMapsDigest(changed) == d1 {
		t.Fatal("digest must change with the mapping set")
	}
	volatile := append([]MapRecord(nil), records...)
	volatile[0].CreatedAt = time.Now()
	if ComputeMapsDigest(volatile) != d1 {
		t.Fatal("created_at must not affect the digest")
	}
}

func TestValidMappingID(t *testing.T) {
	if !ValidMappingID("m_0123456789abcdef0123456789abcdef") {
		t.Fatal("valid id rejected")
	}
	for _, bad := range []string{"", "m_", "m_0123", "m_0123456789ABCDEF0123456789abcdef", "x_0123456789abcdef0123456789abcdef"} {
		if ValidMappingID(bad) {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestMapRecordsPropagate(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b")
	a := c.newNode("client-a", nodeOpts{})
	b := c.newNode("relay-b", nodeOpts{})
	addr := b.listen(t)
	a.connect(t, addr)
	waitFor(t, "link up", func() bool { return a.mesh.Links() == 1 && b.mesh.Links() == 1 })

	rec := MapRecord{
		ID:         "m_11111111111111111111111111111111",
		BindAddr:   "127.0.0.1",
		LocalPort:  18000,
		TargetName: "relay-b",
		TargetHost: "127.0.0.1",
		TargetPort: 5432,
		CreatedAt:  time.Now(),
	}
	a.mesh.PublishMapAdd(rec)
	waitFor(t, "map record on the peer", func() bool {
		maps := b.mesh.Maps()
		return len(maps) == 1 && maps[0].ID == rec.ID
	})

	a.mesh.PublishMapDel(rec.ID)
	waitFor(t, "map record withdrawn", func() bool { return len(b.mesh.Maps()) == 0 })
}

func TestDedupLazyEpochValidation(t *testing.T) {
	c := newCluster(t, "client-a")
	a := c.newNode("client-a", nodeOpts{})
	id := a.id.NodeID

	a.mesh.query(func() {
		cur, ok := a.mesh.origins[id]
		if !ok {
			t.Fatal("own origin must exist")
		}
		key := dedupKey{origin: id.String(), epoch: cur.epoch, kind: wire.KindLSA, seq: 999}
		a.mesh.recordDedup(key)
		if !a.mesh.dedupHit(key, id) {
			t.Error("a key of the current epoch must hit")
		}
		// Once the origin moves to a new epoch the stale key must not suppress
		// records and must be evicted (00 C-32).
		cur.epoch = "new-epoch"
		if a.mesh.dedupHit(key, id) {
			t.Error("a stale epoch key must not hit")
		}
		if _, ok := a.mesh.dedup[key]; ok {
			t.Error("a stale epoch key must be evicted")
		}
	})
}

func TestViewDigestReflectsSeqs(t *testing.T) {
	c := newCluster(t, "client-a")
	a := c.newNode("client-a", nodeOpts{})
	waitFor(t, "own member visible", func() bool { return a.mesh.View().Members == 1 })
	v1 := a.mesh.View()
	a.mesh.query(func() { a.mesh.issueOwnLSA("test") })
	v2 := a.mesh.View()
	if v1.Digest == v2.Digest {
		t.Fatal("digest must change when a sequence number changes")
	}
	if len(v2.LSDBSeqs) != 1 {
		t.Fatalf("lsdb seqs = %v", v2.LSDBSeqs)
	}
}

// T-130 / T-167: closing the mesh sends GOAWAY and the peer observes it.
func TestCloseLinksSendsGoaway(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b")
	a := c.newNode("client-a", nodeOpts{})
	b := c.newNode("relay-b", nodeOpts{})
	addr := b.listen(t)
	a.connect(t, addr)
	waitFor(t, "link up", func() bool { return a.mesh.Links() == 1 && b.mesh.Links() == 1 })

	a.mesh.CloseLinks(wire.CodeGoaway, "shutting down")
	waitFor(t, "peer link closed", func() bool { return b.mesh.Links() == 0 })
	if b.mesh.Isolated() != true {
		t.Fatal("the peer must become isolated once the link is gone")
	}
}

// Shutdown must not depend on a responsive event loop.
func TestCloseLinksWithoutEventLoop(t *testing.T) {
	c := newCluster(t, "client-a")
	id := c.ids["client-a"]
	m := New(Config{
		Identity: id,
		Auth:     c.auth,
		Mode:     "relay",
		Logger:   quietLogger(),
		Metrics:  obs.NewRegistry(),
	})
	// Deliberately not started: the event loop never drains the inbox.
	done := make(chan struct{})
	go func() {
		m.CloseLinks(wire.CodeGoaway, "shutting down")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("CloseLinks must return even when the event loop is unavailable")
	}
}

func TestIsolatedFlagAndNeighbors(t *testing.T) {
	c := newCluster(t, "client-a", "relay-b")
	a := c.newNode("client-a", nodeOpts{})
	if !a.mesh.Isolated() {
		t.Fatal("a fresh instance must be isolated")
	}
	b := c.newNode("relay-b", nodeOpts{})
	addr := b.listen(t)
	a.connect(t, addr)
	waitFor(t, "not isolated", func() bool { return !a.mesh.Isolated() })
	if len(a.mesh.Neighbors()) != 1 {
		t.Fatalf("neighbours = %v", a.mesh.Neighbors())
	}
}
