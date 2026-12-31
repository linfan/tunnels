//go:build e2e && linux

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tun/internal/identity"
)

// setupLabNamespaces creates named network namespaces with loopback up inside
// the isolated unshare environment and returns a cleanup helper.
func setupLabNamespaces(t *testing.T, names ...string) {
	t.Helper()
	if out, err := exec.Command("mount", "--make-rprivate", "/").CombinedOutput(); err != nil {
		t.Fatalf("make mounts rprivate: %v\n%s", err, out)
	}
	if err := os.MkdirAll("/run/netns", 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mount", "-t", "tmpfs", "tmpfs", "/run/netns").CombinedOutput(); err != nil {
		t.Fatalf("mount netns tmpfs: %v\n%s", err, out)
	}
	for _, ns := range names {
		nsExec(t, "", "ip", "netns", "add", ns)
		nsExec(t, ns, "ip", "link", "set", "lo", "up")
	}
}

func vethToNS(t *testing.T, outerName, ns, innerName string) {
	t.Helper()
	nsExec(t, "", "ip", "link", "add", outerName, "type", "veth", "peer", "name", innerName)
	if ns != "" {
		nsExec(t, "", "ip", "link", "set", innerName, "netns", ns)
	}
}

type labProcs struct {
	procs []*nsProc
	dir   string
}

func (l *labProcs) startTun(t *testing.T, tunBin, ns string, args ...string) *nsProc {
	t.Helper()
	tunLogSeq := len(l.procs) + 1
	logPath := filepath.Join(l.dir, fmt.Sprintf("tun-%s-%d.log", ns, tunLogSeq))
	p, err := startNSProcess(ns, logPath, append(append([]string{tunBin}, args...), "--log-level", "info")...)
	if err != nil {
		t.Fatalf("start tun in %s: %v", ns, err)
	}
	l.procs = append(l.procs, p)
	t.Cleanup(p.stop)
	return p
}

func (l *labProcs) logOf(t *testing.T, prefix string) string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(l.dir, prefix+"*.log"))
	var out strings.Builder
	for _, fp := range files {
		raw, _ := os.ReadFile(fp)
		out.Write(raw)
		out.WriteString("\n")
	}
	return out.String()
}

func (l *labProcs) dumpOnFail(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		files, _ := filepath.Glob(filepath.Join(l.dir, "*.log"))
		for _, fp := range files {
			raw, _ := os.ReadFile(fp)
			if len(raw) > 0 {
				t.Logf("log %s:\n%s", filepath.Base(fp), raw)
			}
		}
	})
}

func writeLabTrust(t *testing.T, dir string, names ...string) (map[string]*identity.Identity, string) {
	t.Helper()
	ids := map[string]*identity.Identity{}
	trust := &identity.TrustList{Version: 1}
	for _, n := range names {
		id, kf, err := identity.Generate(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := kf.Save(filepath.Join(dir, n+".key.json")); err != nil {
			t.Fatal(err)
		}
		ids[n] = id
		trust.Peers = append(trust.Peers, identity.Peer{
			Name: n, PublicKey: base64.StdEncoding.EncodeToString(id.Pub), NodeID: id.NodeID.String(),
		})
	}
	if err := trust.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(trust)
	tp := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(tp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return ids, tp
}

func startLabNAT(t *testing.T, dir, ns, wanIP, wanDev, mode string) {
	t.Helper()
	ipBin := lookupTool("ip")
	cmd := exec.Command(ipBin, "netns", "exec", ns, selfExe())
	logPath := filepath.Join(dir, "natgw-"+ns+".log")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"TUN_NETNS_HELPER=natgw",
		"NAT_LAN_IP=" + "0.0.0.0",
		"NAT_WAN_IP=" + wanIP,
		"NAT_WAN_DEV=" + wanDev,
		"NAT_MODE=" + mode,
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &nsProc{cmd: cmd, done: make(chan error, 1), log: f}
	go func() { p.done <- cmd.Wait() }()
	t.Cleanup(p.stop)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(logPath); err == nil && strings.Contains(string(raw), "NATGW READY") {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("NAT gateway in %s failed to start", ns)
}

func waitLabAPI(t *testing.T, ns, port string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		code, _ := nsHTTP(t, ns, "GET", "http://127.0.0.1:"+port+"/v1/healthz", "")
		if code == 200 {
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("API on port %s in namespace %s did not become healthy", port, ns)
}

func waitLabPeerOnline(t *testing.T, ns, api, peerName string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out := nsHTTPExpect(t, ns, "GET", "http://127.0.0.1:"+api+"/v1/peers", "", 200)
		for _, item := range out["peers"].([]any) {
			m := item.(map[string]any)
			if m["name"] == peerName && m["state"] == "online" {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("peer %s not online on %s/%s", peerName, ns, api)
}

// TestP2PSameLANNamespaceAcceptance covers: A->C and B->C star overlay where A
// and B are actually on the SAME private LAN. A's mapping to B must establish a
// direct LAN connection (host candidate path, not hole punching) and data must
// not pass through C.
func TestP2PSameLANNamespaceAcceptance(t *testing.T) {
	if os.Getenv("TUN_NETNS_ROLE") == "inner" {
		runSameLANInner(t)
		return
	}
	runInNetnsLab(t, "TestP2PSameLANNamespaceAcceptance")
}

func runSameLANInner(t *testing.T) {
	tunBin := os.Getenv("TUN_BIN_PATH")
	workDir := os.Getenv("TUN_NS_WORKDIR")
	setupLabNamespaces(t, "c", "a", "b")

	// Outer namespace hosts two bridges acting as the LAN gateway and the WAN link:
	// LAN 192.168.50.0/24 (brlan, gateway 192.168.50.1 in outer ns), WAN segment
	// 198.51.100.0/24 (brpub, outer interface 198.51.100.2, C at 198.51.100.1).
	nsExec(t, "", "ip", "link", "add", "brlan", "type", "bridge")
	nsExec(t, "", "ip", "addr", "add", "192.168.50.1/24", "dev", "brlan")
	nsExec(t, "", "ip", "link", "set", "brlan", "up")
	nsExec(t, "", "ip", "link", "add", "brpub", "type", "bridge")
	nsExec(t, "", "ip", "addr", "add", "198.51.100.2/24", "dev", "brpub")
	nsExec(t, "", "ip", "link", "set", "brpub", "up")

	// Attach A and B LAN veth pairs to brlan.
	vethToNS(t, "lan-a-br", "a", "v-a-lan")
	nsExec(t, "", "ip", "link", "set", "lan-a-br", "master", "brlan")
	nsExec(t, "", "ip", "link", "set", "lan-a-br", "up")
	vethToNS(t, "lan-b-br", "b", "v-b-lan")
	nsExec(t, "", "ip", "link", "set", "lan-b-br", "master", "brlan")
	nsExec(t, "", "ip", "link", "set", "lan-b-br", "up")

	// C WAN link to brpub.
	vethToNS(t, "wan-c-br", "c", "v-c-wan")
	nsExec(t, "", "ip", "link", "set", "wan-c-br", "master", "brpub")
	nsExec(t, "", "ip", "link", "set", "wan-c-br", "up")

	// Enable routing between brlan and brpub in outer ns.
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/brlan/rp_filter", []byte("0"), 0o644)
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/brpub/rp_filter", []byte("0"), 0o644)

	// Addresses on A, B, C.
	nsExec(t, "a", "ip", "addr", "add", "192.168.50.2/24", "dev", "v-a-lan")
	nsExec(t, "a", "ip", "link", "set", "v-a-lan", "up")
	nsExec(t, "a", "ip", "route", "add", "default", "via", "192.168.50.1", "dev", "v-a-lan")

	nsExec(t, "b", "ip", "addr", "add", "192.168.50.3/24", "dev", "v-b-lan")
	nsExec(t, "b", "ip", "link", "set", "v-b-lan", "up")
	nsExec(t, "b", "ip", "route", "add", "default", "via", "192.168.50.1", "dev", "v-b-lan")

	nsExec(t, "c", "ip", "addr", "add", "198.51.100.1/24", "dev", "v-c-wan")
	nsExec(t, "c", "ip", "link", "set", "v-c-wan", "up")
	nsExec(t, "c", "ip", "route", "add", "192.168.50.0/24", "via", "198.51.100.2")

	// Verify A and B share a directly reachable LAN and both reach C.
	nsExec(t, "a", "ping", "-c", "1", "-W", "2", "192.168.50.3")

	ids, trustPath := writeLabTrust(t, workDir, "node-a", "node-b", "node-c")
	_, echoBPort := startNSEcho(t, "b")
	lp := &labProcs{dir: workDir}
	lp.dumpOnFail(t)

	const (
		cAPI  = "27200"
		aAPI  = "27201"
		bAPI  = "27202"
		cPort = 27100
	)
	lp.startTun(t, tunBin, "c", "listen", "--name", "node-c",
		"--key-file", filepath.Join(workDir, "node-c.key.json"),
		"--trust-file", trustPath,
		"--listen", fmt.Sprintf("tcp://0.0.0.0:%d", cPort),
		"--api-port", cAPI, "--p2p=true")

	// A and B both dial C (star topology A->C and B->C); neither has --listen.
	lp.startTun(t, tunBin, "a", "connect", "--name", "node-a",
		"--key-file", filepath.Join(workDir, "node-a.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cPort),
		"--api-port", aAPI, "--p2p=true")
	lp.startTun(t, tunBin, "b", "connect", "--name", "node-b",
		"--key-file", filepath.Join(workDir, "node-b.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cPort),
		"--api-port", bAPI,
		"--export", fmt.Sprintf("127.0.0.1:%d", echoBPort),
		"--p2p=true")
	waitLabAPI(t, "c", cAPI)
	waitLabAPI(t, "a", aAPI)
	waitLabAPI(t, "b", bAPI)
	waitLabPeerOnline(t, "a", aAPI, "node-b")

	// Initially B is a 2-hop overlay peer via C and not direct.
	peers0 := nsHTTPExpect(t, "a", "GET", "http://127.0.0.1:"+aAPI+"/v1/peers", "", 200)
	for _, it := range peers0["peers"].([]any) {
		m := it.(map[string]any)
		if m["name"] == "node-b" && (int(m["hop"].(float64)) != 2 || m["direct"] != false) {
			t.Fatalf("expected initial overlay hop=2 direct=false, got %v", m)
		}
	}

	// Create mapping A -> B.
	body := fmt.Sprintf(`{"target":"node-b","local_port":27500,"target_port":%d}`, echoBPort)
	mOut := nsHTTPExpect(t, "a", "POST", "http://127.0.0.1:"+aAPI+"/v1/mappings", body, 201)
	if mOut["mapping"].(map[string]any)["validated"] != true {
		t.Fatalf("same-LAN mapping not validated: %v", mOut)
	}

	// Direct link must be established and A's log must show host candidate path
	// (method=host), NOT UDP hole punching (method=hole-punch).
	deadline := time.Now().Add(5 * time.Second)
	sawDirect := false
	for time.Now().Before(deadline) {
		linksOut := nsHTTPExpect(t, "a", "GET", "http://127.0.0.1:"+aAPI+"/v1/links", "", 200)
		for _, it := range linksOut["links"].([]any) {
			m := it.(map[string]any)
			if m["node_id"] == ids["node-b"].NodeID.String() && m["direct"] == true {
				sawDirect = true
			}
		}
		if sawDirect {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawDirect {
		t.Fatal("A did not establish direct link to same-LAN B")
	}
	time.Sleep(200 * time.Millisecond)
	logs := lp.logOf(t, "tun-a")
	if !strings.Contains(logs, "method=host") {
		t.Fatalf("expected LAN host candidate direct establishment (method=host) in A log, got:\n%s", logs)
	}
	if strings.Contains(logs, "method=hole-punch") {
		t.Fatalf("same-LAN direct link must not need hole punching, got:\n%s", logs)
	}

	// Transfer 2 MiB through mapping: C must carry virtually zero bytes.
	cBefore := nsAllLinkBytes(t, "c", cAPI)
	startNSHelper(t, "a", "tcp", map[string]string{
		"NS_TCP_ADDR": "127.0.0.1:27500",
		"NS_TCP_SIZE": "2097333",
	})
	cAfter := nsAllLinkBytes(t, "c", cAPI)
	delta := cAfter - cBefore
	t.Logf("same-LAN 2 MiB mapping transfer: C link byte delta=%d (direct host path)", delta)
	if delta >= 128<<10 {
		t.Fatalf("same-LAN traffic went through relay C (C byte delta=%d)", delta)
	}
	t.Log("verified: same-LAN A and B connect directly without relaying via C or hole punching")
}

// TestP2PNATFailureFallbackNamespaceAcceptance covers: A and B are in two
// different private LANs behind Symmetric NAT, so UDP hole punching genuinely
// fails even with --p2p=true; A must automatically fall back to relaying through
// C and complete the port mapping and data transfer via C.
func TestP2PNATFailureFallbackNamespaceAcceptance(t *testing.T) {
	if os.Getenv("TUN_NETNS_ROLE") == "inner" {
		runNATFailureFallbackInner(t)
		return
	}
	runInNetnsLab(t, "TestP2PNATFailureFallbackNamespaceAcceptance")
}

func runNATFailureFallbackInner(t *testing.T) {
	tunBin := os.Getenv("TUN_BIN_PATH")
	workDir := os.Getenv("TUN_NS_WORKDIR")
	namespaces := []string{"c", "nata", "a", "natb", "b"}
	setupLabNamespaces(t, namespaces...)

	// Public segment 198.51.100.0/24 on outer bridge brwan.
	nsExec(t, "", "ip", "link", "add", "brwan", "type", "bridge")
	for _, pair := range [][3]string{{"brc", "v-cwan", "c"}, {"brna", "v-nawan", "nata"}, {"brnb", "v-nbwan", "natb"}} {
		vethToNS(t, pair[0], pair[2], pair[1])
		nsExec(t, "", "ip", "link", "set", pair[0], "master", "brwan")
		nsExec(t, "", "ip", "link", "set", pair[0], "up")
	}
	nsExec(t, "", "ip", "link", "set", "brwan", "up")
	nsExec(t, "c", "ip", "addr", "add", "198.51.100.1/24", "dev", "v-cwan")
	nsExec(t, "c", "ip", "link", "set", "v-cwan", "up")

	// NAT-A and NAT-B interfaces.
	nsExec(t, "", "ip", "link", "add", "v-nal", "type", "veth", "peer", "name", "v-al")
	nsExec(t, "", "ip", "link", "set", "v-nal", "netns", "nata")
	nsExec(t, "", "ip", "link", "set", "v-al", "netns", "a")
	nsExec(t, "", "ip", "link", "add", "v-nbl", "type", "veth", "peer", "name", "v-bl")
	nsExec(t, "", "ip", "link", "set", "v-nbl", "netns", "natb")
	nsExec(t, "", "ip", "link", "set", "v-bl", "netns", "b")

	nsExec(t, "nata", "ip", "addr", "add", "192.168.10.1/24", "dev", "v-nal")
	nsExec(t, "nata", "ip", "addr", "add", "198.51.100.10/24", "dev", "v-nawan")
	nsExec(t, "nata", "ip", "link", "set", "v-nal", "up")
	nsExec(t, "nata", "ip", "link", "set", "v-nawan", "up")

	nsExec(t, "a", "ip", "addr", "add", "192.168.10.2/24", "dev", "v-al")
	nsExec(t, "a", "ip", "link", "set", "v-al", "up")
	nsExec(t, "a", "ip", "route", "add", "default", "via", "192.168.10.1", "dev", "v-al")

	nsExec(t, "natb", "ip", "addr", "add", "192.168.20.1/24", "dev", "v-nbl")
	nsExec(t, "natb", "ip", "addr", "add", "198.51.100.20/24", "dev", "v-nbwan")
	nsExec(t, "natb", "ip", "link", "set", "v-nbl", "up")
	nsExec(t, "natb", "ip", "link", "set", "v-nbwan", "up")

	nsExec(t, "b", "ip", "addr", "add", "192.168.20.2/24", "dev", "v-bl")
	nsExec(t, "b", "ip", "link", "set", "v-bl", "up")
	nsExec(t, "b", "ip", "route", "add", "default", "via", "192.168.20.1", "dev", "v-bl")

	// Static TCP return routes on C for private LAN IPs.
	nsExec(t, "c", "ip", "route", "add", "192.168.10.0/24", "via", "198.51.100.10")
	nsExec(t, "c", "ip", "route", "add", "192.168.20.0/24", "via", "198.51.100.20")

	// Symmetric NAT gateways: per-destination external port allocation.
	startLabNAT(t, workDir, "nata", "198.51.100.10", "v-nawan", "symmetric")
	startLabNAT(t, workDir, "natb", "198.51.100.20", "v-nbwan", "symmetric")

	ids, trustPath := writeLabTrust(t, workDir, "node-a", "node-b", "node-c")
	_, echoBPort := startNSEcho(t, "b")
	lp := &labProcs{dir: workDir}
	lp.dumpOnFail(t)

	const (
		cAPI  = "27200"
		aAPI  = "27201"
		bAPI  = "27202"
		cPort = 27100
	)
	lp.startTun(t, tunBin, "c", "listen", "--name", "node-c",
		"--key-file", filepath.Join(workDir, "node-c.key.json"),
		"--trust-file", trustPath,
		"--listen", fmt.Sprintf("tcp://0.0.0.0:%d", cPort),
		"--api-port", cAPI, "--p2p=true")

	// A and B keep --p2p=true (the default) so A genuinely attempts punching.
	lp.startTun(t, tunBin, "a", "connect", "--name", "node-a",
		"--key-file", filepath.Join(workDir, "node-a.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cPort),
		"--api-port", aAPI, "--p2p=true")
	lp.startTun(t, tunBin, "b", "connect", "--name", "node-b",
		"--key-file", filepath.Join(workDir, "node-b.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cPort),
		"--api-port", bAPI,
		"--export", fmt.Sprintf("127.0.0.1:%d", echoBPort),
		"--p2p=true")

	waitLabAPI(t, "c", cAPI)
	waitLabAPI(t, "a", aAPI)
	waitLabAPI(t, "b", bAPI)
	waitLabPeerOnline(t, "a", aAPI, "node-b")

	// Confirm LAN separation: B's LAN service address is unreachable from A.
	probeOut := startNSHelper(t, "a", "probe", map[string]string{
		"NS_PROBE_ADDR": fmt.Sprintf("192.168.20.2:%d", echoBPort),
	})
	if probeOut != "UNREACHABLE" {
		t.Fatalf("expected cross-LAN private address unreachable from A, got %s", probeOut)
	}

	// A initiates mapping; P2P hole punching fails on symmetric NAT, then mapping
	// automatically falls back to relay via C and still validates.
	mBody := fmt.Sprintf(`{"target":"node-b","local_port":27600,"target_port":%d}`, echoBPort)
	mOut := nsHTTPExpect(t, "a", "POST", "http://127.0.0.1:"+aAPI+"/v1/mappings", mBody, 201)
	mp := mOut["mapping"].(map[string]any)
	if mp["validated"] != true {
		t.Fatalf("fallback mapping must be validated via C relay: %v", mp)
	}

	// Confirm no direct link to B exists and data goes via C.
	linksOut := nsHTTPExpect(t, "a", "GET", "http://127.0.0.1:"+aAPI+"/v1/links", "", 200)
	for _, it := range linksOut["links"].([]any) {
		m := it.(map[string]any)
		if m["node_id"] == ids["node-b"].NodeID.String() && m["direct"] == true {
			t.Fatalf("unexpected direct link established behind symmetric NAT: %v", m)
		}
	}

	time.Sleep(300 * time.Millisecond)
	cBefore := nsAllLinkBytes(t, "c", cAPI)
	startNSHelper(t, "a", "tcp", map[string]string{
		"NS_TCP_ADDR": "127.0.0.1:27600",
		"NS_TCP_SIZE": "2097152",
	})
	cAfter := nsAllLinkBytes(t, "c", cAPI)
	delta := cAfter - cBefore
	t.Logf("symmetric NAT failed punch fallback: C link byte delta=%d during 2 MiB transfer", delta)
	if delta < 2<<20 {
		t.Fatalf("fallback data did not traverse relay C (C byte delta=%d, want >=2 MiB)", delta)
	}
	if strings.Contains(lp.logOf(t, "tun-a"), "p2p direct tunnel established") {
		t.Fatal("log claims direct tunnel established behind symmetric NAT")
	}
	t.Log("verified: failed NAT hole punching automatically degrades to relay through C")
}
