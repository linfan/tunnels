package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"tun/internal/api"
	"tun/internal/app"
	"tun/internal/obs"
	"tun/internal/p2p"
	"tun/internal/proxy"
	"tun/internal/testutil"
)

func startNodeAPI(t *testing.T, n *testutil.Node) string {
	t.Helper()
	addr, err := n.App.StartAPI(context.Background(), api.Config{
		BindAddr: "127.0.0.1",
		Port:     0,
		Version:  "p2p-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

func apiDo(t *testing.T, method, base, path, body string, want int) map[string]any {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d (%s)", method, path, resp.StatusCode, want, raw)
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

type relayCounter struct {
	mu    sync.Mutex
	calls int
	bytes int
}

func (rc *relayCounter) tap(_ string, _ bool, p []byte) {
	rc.mu.Lock()
	rc.calls++
	rc.bytes += len(p)
	rc.mu.Unlock()
}

func (rc *relayCounter) counts() (int, int) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.calls, rc.bytes
}

func testP2PConfig() p2p.Config {
	return p2p.Config{
		OfferTimeout: 800 * time.Millisecond,
		HostWindow:   600 * time.Millisecond,
		PunchWindow:  2 * time.Second,
		Cooldown:     15 * time.Second,
		STUNTimeout:  400 * time.Millisecond,
	}
}

func createMapping(t *testing.T, base, target string, targetPort uint16, extra string) (string, map[string]any) {
	t.Helper()
	localPort := testutil.FreePort(t)
	body := fmt.Sprintf(`{"target":%q,"local_port":%d,"target_port":%d%s}`,
		target, localPort, targetPort, extra)
	out := apiDo(t, "POST", base, "/v1/mappings", body, 201)
	mp, _ := out["mapping"].(map[string]any)
	id, _ := mp["id"].(string)
	if id == "" {
		t.Fatalf("mapping without id: %v", out)
	}
	return id, mp
}

func roundTripTCP(t *testing.T, addr string, size int) {
	t.Helper()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write mapping: %v", err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read mapping: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestP2PHostDirectBypassesRelay(t *testing.T) {
	cluster := testutil.NewTrustCluster(t, "node-a", "node-b", "node-c")
	echoB := testutil.NewEchoServer(t)
	mkOpts := func(enabled bool) testutil.NodeOptions {
		return testutil.NodeOptions{
			Exports: []string{"127.0.0.1:" + echoB.PortString()},
			Extra: func(cfg *app.Config) {
				cfg.P2P = enabled
				if enabled {
					cfg.P2PConfig = testP2PConfig()
					cfg.P2PConfig.Logger = cfg.Logger
					cfg.P2PConfig.Metrics = cfg.Metrics
				}
			},
		}
	}
	cn := cluster.Node("node-c", mkOpts(true))
	an := cluster.Node("node-a", mkOpts(true))
	bn := cluster.Node("node-b", mkOpts(true))
	cAddr := cn.Listen(t, "tcp")
	an.Connect(t, cAddr)
	bn.Connect(t, cAddr)
	aAPI := startNodeAPI(t, an)

	cRelay := &relayCounter{}
	cn.App.Proxy.SetRelayTap(cRelay.tap)
	t.Cleanup(func() { cn.App.Proxy.SetRelayTap(nil) })

	testutil.WaitFor(t, "members converged", func() bool {
		m, ok := an.App.Mesh.MemberByName("node-b")
		return ok && m.State == "online"
	})
	memB, _ := an.App.Mesh.MemberByName("node-b")
	if memB.Hop != 2 || memB.Direct || an.App.Mesh.IsNeighbor(bn.Identity.NodeID) {
		t.Fatalf("initial topology not star: hop=%d direct=%v", memB.Hop, memB.Direct)
	}

	id, mp := createMapping(t, aAPI, "node-b", echoB.Port, "")
	if mp["validated"] != true {
		t.Fatalf("mapping not validated: %v", mp)
	}
	defer apiDo(t, "DELETE", aAPI, "/v1/mappings/"+id, "", 200)

	// Direct link established in mesh without becoming an LSA neighbour.
	if !an.App.Mesh.HasDirect(bn.Identity.NodeID) {
		t.Fatal("direct link not established after mapping creation")
	}
	path, err := an.App.Mesh.Route(bn.Identity.NodeID)
	if err != nil || len(path) != 2 || path[1] != bn.Identity.NodeID {
		t.Fatalf("Route with direct link = %v, %v", path, err)
	}
	testutil.WaitFor(t, "member view marks B direct", func() bool {
		memB2, _ := an.App.Mesh.MemberByID(bn.Identity.NodeID)
		return memB2.Direct && memB2.Hop == 2
	})
	if nbs := an.App.Mesh.Neighbors(); len(nbs) != 1 || nbs[0] != cn.Identity.NodeID {
		t.Fatalf("LSA neighbours changed: %v", nbs)
	}

	// B side also routes A over its direct link (reused bidirectionally).
	if !bn.App.Mesh.HasDirect(an.Identity.NodeID) {
		t.Fatal("B does not see established direct link to A")
	}

	localPort := mp["local_port"].(float64)
	roundTripTCP(t, fmt.Sprintf("127.0.0.1:%d", int(localPort)), 512<<10)
	roundTripTCP(t, fmt.Sprintf("127.0.0.1:%d", int(localPort)), 64<<10)

	calls, tapBytes := cRelay.counts()
	if calls != 0 || tapBytes != 0 {
		t.Fatalf("relay C observed %d relay stream callbacks / %d bytes, want zero", calls, tapBytes)
	}
	if cn.App.Proxy.StreamsOpen() != 0 {
		t.Fatalf("C is serving %d relay streams", cn.App.Proxy.StreamsOpen())
	}

	// LinkInfo reports direct=true on A's links API.
	linksOut := apiDo(t, "GET", aAPI, "/v1/links", "", 200)
	links, _ := linksOut["links"].([]any)
	foundDirect := false
	for _, raw := range links {
		m, _ := raw.(map[string]any)
		if m["node_id"] == bn.Identity.NodeID.String() && m["direct"] == true {
			foundDirect = true
		}
	}
	if !foundDirect {
		t.Fatalf("links API lacks direct link to B: %v", links)
	}
}

func TestP2PSrflxHolePunchBypassesRelay(t *testing.T) {
	cluster := testutil.NewTrustCluster(t, "node-a", "node-b", "node-c")
	echoB := testutil.NewEchoServer(t)
	aReg := obs.NewRegistry()
	mkOpts := func(isA bool) testutil.NodeOptions {
		return testutil.NodeOptions{
			Exports: []string{"127.0.0.1:" + echoB.PortString()},
			Extra: func(cfg *app.Config) {
				cfg.P2P = true
				cfg.E2E = proxy.E2ERequired
				cfg.P2PConfig = testP2PConfig()
				cfg.P2PConfig.DisableHostCandidates = true
				if isA {
					cfg.Metrics = aReg
					cfg.P2PConfig.Metrics = aReg
				}
			},
		}
	}
	cn := cluster.Node("node-c", mkOpts(false))
	an := cluster.Node("node-a", mkOpts(true))
	bn := cluster.Node("node-b", mkOpts(false))
	cAddr := cn.Listen(t, "tcp")
	an.Connect(t, cAddr)
	bn.Connect(t, cAddr)
	aAPI := startNodeAPI(t, an)

	cRelay := &relayCounter{}
	cn.App.Proxy.SetRelayTap(cRelay.tap)
	t.Cleanup(func() { cn.App.Proxy.SetRelayTap(nil) })

	testutil.WaitFor(t, "members converged", func() bool {
		_, ok := an.App.Mesh.MemberByName("node-b")
		return ok
	})

	_, mp := createMapping(t, aAPI, "node-b", echoB.Port, "")
	if mp["validated"] != true || mp["e2e"] != true {
		t.Fatalf("hole-punched mapping must be validated and E2E encrypted: %v", mp)
	}
	if got := aReg.Counter("tun_p2p_attempt_total", "outcome", "punch").Value(); got != 1 {
		t.Fatalf("expected 1 punch-outcome attempt, got %d", got)
	}
	if !an.App.Mesh.HasDirect(bn.Identity.NodeID) {
		t.Fatal("hole punch did not establish direct link")
	}
	localPort := mp["local_port"].(float64)
	roundTripTCP(t, fmt.Sprintf("127.0.0.1:%d", int(localPort)), 256<<10)
	if calls, _ := cRelay.counts(); calls != 0 {
		t.Fatalf("relay C forwarded %d calls during hole-punched transfer", calls)
	}
}

func TestP2PFallbackWhenPeerDisabledAndCooldown(t *testing.T) {
	cluster := testutil.NewTrustCluster(t, "node-a", "node-b", "node-c")
	echoB := testutil.NewEchoServer(t)
	aReg := obs.NewRegistry()
	mkOpts := func(enabled, isA bool) testutil.NodeOptions {
		return testutil.NodeOptions{
			Exports: []string{"127.0.0.1:" + echoB.PortString()},
			Extra: func(cfg *app.Config) {
				cfg.P2P = enabled
				if isA {
					cfg.Metrics = aReg
				}
				if enabled {
					cfg.P2PConfig = testP2PConfig()
					cfg.P2PConfig.Metrics = cfg.Metrics
					cfg.P2PConfig.Logger = cfg.Logger
					cfg.P2PConfig.OfferTimeout = 500 * time.Millisecond
					cfg.P2PConfig.STUNTimeout = 200 * time.Millisecond
					cfg.P2PConfig.Cooldown = 20 * time.Second
				}
			},
		}
	}
	cn := cluster.Node("node-c", mkOpts(true, false))
	an := cluster.Node("node-a", mkOpts(true, true))
	bn := cluster.Node("node-b", mkOpts(false, false))
	cAddr := cn.Listen(t, "tcp")
	an.Connect(t, cAddr)
	bn.Connect(t, cAddr)
	aAPI := startNodeAPI(t, an)

	cRelay := &relayCounter{}
	cn.App.Proxy.SetRelayTap(cRelay.tap)
	t.Cleanup(func() { cn.App.Proxy.SetRelayTap(nil) })

	testutil.WaitFor(t, "members converged", func() bool {
		_, ok := an.App.Mesh.MemberByName("node-b")
		return ok
	})

	id, mp := createMapping(t, aAPI, "node-b", echoB.Port, "")
	defer apiDo(t, "DELETE", aAPI, "/v1/mappings/"+id, "", 200)
	if mp["validated"] != true {
		t.Fatalf("fallback mapping not validated: %v", mp)
	}
	if an.App.Mesh.HasDirect(bn.Identity.NodeID) {
		t.Fatal("unexpected direct link to P2P-disabled peer")
	}
	localPort := mp["local_port"].(float64)
	addr := fmt.Sprintf("127.0.0.1:%d", int(localPort))
	roundTripTCP(t, addr, 64<<10)
	if calls, _ := cRelay.counts(); calls == 0 {
		t.Fatal("expected fallback traffic to be relayed through C")
	}

	// Cooldown: subsequent connections skip punching entirely and never send a new offer.
	timeoutCounter := aReg.Counter("tun_p2p_attempt_total", "outcome", "offer_timeout")
	afterCreate := timeoutCounter.Value()
	if afterCreate == 0 {
		t.Fatal("expected at least one offer timeout before entering cooldown")
	}
	beforeCalls, _ := cRelay.counts()
	roundTripTCP(t, addr, 32<<10)
	roundTripTCP(t, addr, 32<<10)
	if got := timeoutCounter.Value(); got != afterCreate {
		t.Fatalf("cooldown did not suppress re-punch: offer_timeout %d -> %d", afterCreate, got)
	}
	if afterCalls, _ := cRelay.counts(); afterCalls <= beforeCalls {
		t.Fatal("cooldown connections were not relayed through C")
	}
}

func TestP2PDirectDropFallsBackToRelay(t *testing.T) {
	cluster := testutil.NewTrustCluster(t, "node-a", "node-b", "node-c")
	echoB := testutil.NewEchoServer(t)
	mkOpts := func() testutil.NodeOptions {
		return testutil.NodeOptions{
			Exports: []string{"127.0.0.1:" + echoB.PortString()},
			Extra: func(cfg *app.Config) {
				cfg.P2P = true
				cfg.P2PConfig = testP2PConfig()
				cfg.P2PConfig.Cooldown = 5 * time.Second
			},
		}
	}
	cn := cluster.Node("node-c", mkOpts())
	an := cluster.Node("node-a", mkOpts())
	bn := cluster.Node("node-b", mkOpts())
	cAddr := cn.Listen(t, "tcp")
	an.Connect(t, cAddr)
	bn.Connect(t, cAddr)
	aAPI := startNodeAPI(t, an)

	cRelay := &relayCounter{}
	cn.App.Proxy.SetRelayTap(cRelay.tap)
	t.Cleanup(func() { cn.App.Proxy.SetRelayTap(nil) })

	testutil.WaitFor(t, "members converged", func() bool {
		_, ok := an.App.Mesh.MemberByName("node-b")
		return ok
	})
	id, mp := createMapping(t, aAPI, "node-b", echoB.Port, "")
	defer apiDo(t, "DELETE", aAPI, "/v1/mappings/"+id, "", 200)
	localPort := mp["local_port"].(float64)
	addr := fmt.Sprintf("127.0.0.1:%d", int(localPort))
	roundTripTCP(t, addr, 64<<10)
	if calls, _ := cRelay.counts(); calls != 0 {
		t.Fatalf("expected direct traffic before drop, got relay calls %d", calls)
	}

	// Sever the P2P subsystem on A and close the direct link; new connections
	// must fall back to A -> C -> B.
	an.App.P2P.Close()
	an.App.Mesh.CloseDirectLinks(bn.Identity.NodeID)
	testutil.WaitFor(t, "direct link removed on A", func() bool {
		return !an.App.Mesh.HasDirect(bn.Identity.NodeID)
	})
	beforeCalls, _ := cRelay.counts()
	roundTripTCP(t, addr, 64<<10)
	afterCalls, _ := cRelay.counts()
	if afterCalls <= beforeCalls {
		t.Fatalf("new connections did not fall back to relay C (calls %d -> %d)", beforeCalls, afterCalls)
	}
}
