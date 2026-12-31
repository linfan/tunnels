//go:build e2e && linux

package e2e

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tun/internal/identity"
)

// Helpers that run inside specific network namespaces via `ip netns exec`.
// Dispatched in init() before testing flag parsing.
func init() {
	switch os.Getenv("TUN_NETNS_HELPER") {
	case "echo":
		nsRunEcho()
	case "http":
		nsRunHTTP()
	case "tcp":
		nsRunTCPRoundTrip()
	case "probe":
		nsRunProbe()
	case "sysctl":
		if err := os.WriteFile(os.Getenv("NS_SYSCTL_FILE"), []byte(os.Getenv("NS_SYSCTL_VAL")), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func nsRunEcho() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("PORT %d\n", ln.Addr().(*net.TCPAddr).Port)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}

func nsRunHTTP() {
	method := os.Getenv("NS_HTTP_METHOD")
	url := os.Getenv("NS_HTTP_URL")
	body := os.Getenv("NS_HTTP_BODY")
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	fmt.Printf("STATUS %d\n%s", resp.StatusCode, string(raw))
	os.Exit(0)
}

func nsRunTCPRoundTrip() {
	addr := os.Getenv("NS_TCP_ADDR")
	size, _ := strconv.Atoi(os.Getenv("NS_TCP_SIZE"))
	if size <= 0 {
		size = 4096
	}
	payload := make([]byte, size)
	rnd := rand.New(rand.NewSource(42))
	_, _ = rnd.Read(payload)

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial %s: %v\n", addr, err)
		os.Exit(1)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", err)
		os.Exit(1)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read: %v\n", err)
		os.Exit(1)
	}
	if !bytes.Equal(got, payload) {
		fmt.Fprintf(os.Stderr, "mismatch: got %d bytes want %d\n", len(got), len(payload))
		os.Exit(1)
	}
	fmt.Printf("OK %d\n", len(got))
	os.Exit(0)
}

func nsRunProbe() {
	addr := os.Getenv("NS_PROBE_ADDR")
	conn, err := net.DialTimeout("tcp", addr, 1500*time.Millisecond)
	if err == nil {
		conn.Close()
		fmt.Println("REACHABLE")
		return
	}
	fmt.Println("UNREACHABLE")
	os.Exit(0)
}

// TestP2PNATNamespaceAcceptance runs three network namespaces (two private
// LANs behind Port-Restricted Cone NAT gateways and one public relay C) and
// executes real `tun` CLI processes in them to verify:
//   - isolated private networks cannot reach each other's LAN addresses;
//   - A mapping a port on B first tries LAN direct, then UDP hole punching via
//     C's coordination, establishing a point to point tunnel whose bytes do NOT
//     pass through C (verified with C's link byte counters);
//   - file transfer also uses the point to point tunnel;
//   - a peer with P2P disabled falls back to relaying through C, and its 2 MiB
//     transfer measurably passes through C's link counters.
func TestP2PNATNamespaceAcceptance(t *testing.T) {
	if os.Getenv("TUN_NETNS_ROLE") == "inner" {
		runP2PNATInner(t)
		return
	}
	runInNetnsLab(t, "TestP2PNATNamespaceAcceptance")
}

// runInNetnsLab re-executes the single named top-level test inside a fresh
// user+mount+network namespace with a freshly built `tun` binary path exported.
func runInNetnsLab(t *testing.T, topTestName string) {
	t.Helper()
	unsharePath, err := exec.LookPath("unshare")
	if err != nil {
		t.Skipf("unshare not available: %v", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		found := false
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin"} {
			if st, serr := os.Stat(filepath.Join(dir, "ip")); serr == nil && !st.IsDir() {
				found = true
				break
			}
		}
		if !found {
			t.Skipf("ip tool not available")
		}
	}
	probe := exec.Command(unsharePath, "-r", "-m", "-n", "true")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("network namespaces unavailable: %v (%s)", err, out)
	}

	rootDir, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tunBin := filepath.Join(t.TempDir(), "tun")
	build := exec.Command("go", "build", "-o", tunBin, "./cmd/tun")
	build.Dir = rootDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build tun binary: %v\n%s", err, out)
	}

	workDir := t.TempDir()
	cmd := exec.Command(unsharePath, "-r", "-m", "-n", selfExe(),
		"-test.run=^"+topTestName+"$", "-test.v", "-test.timeout=3m")
	cmd.Env = append(os.Environ(),
		"TUN_NETNS_ROLE=inner",
		"TUN_BIN_PATH="+tunBin,
		"TUN_NS_WORKDIR="+workDir,
	)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace test output:\n%s", out)
	if err != nil {
		t.Fatalf("isolated namespace test failed: %v", err)
	}
}

func nsExec(t *testing.T, ns string, args ...string) string {
	t.Helper()
	argv := args
	prog := lookupTool("ip")
	if ns != "" {
		argv = append([]string{"netns", "exec", ns}, args...)
	} else {
		prog = args[0]
		argv = args[1:]
	}
	cmd := exec.Command(prog, argv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", ns, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func nsCmd(t *testing.T, ns string, cmd string, args ...string) {
	t.Helper()
	nsExec(t, ns, append([]string{cmd}, args...)...)
}

func lookupTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return name
}

type nsProc struct {
	cmd  *exec.Cmd
	done chan error
	log  *os.File
}

func (p *nsProc) stop() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
	}
	if p.log != nil {
		p.log.Close()
	}
}

func startNSProcess(ns, logPath string, argv ...string) (*nsProc, error) {
	ipBin := lookupTool("ip")
	full := append([]string{"netns", "exec", ns}, argv...)
	cmd := exec.Command(ipBin, full...)
	f, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if err := cmd.Start(); err != nil {
		f.Close()
		return nil, err
	}
	p := &nsProc{cmd: cmd, done: make(chan error, 1), log: f}
	go func() { p.done <- cmd.Wait() }()
	return p, nil
}

func selfExe() string {
	p, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	return p
}

func startNSEcho(t *testing.T, ns string) (*nsProc, uint16) {
	t.Helper()
	ipBin := lookupTool("ip")
	cmd := exec.Command(ipBin, "netns", "exec", ns, selfExe())
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TUN_NETNS_HELPER=echo"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
		for sc.Scan() {
		}
	}()
	line := <-lines
	var port int
	if _, err := fmt.Sscanf(line, "PORT %d", &port); err != nil || port == 0 {
		t.Fatalf("echo helper in %s failed, line=%q", ns, line)
	}
	p := &nsProc{cmd: cmd, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	t.Cleanup(p.stop)
	return p, uint16(port)
}

// startNSHelper runs a short-lived helper inside ns and returns its stdout.
func startNSHelper(t *testing.T, ns, role string, extraEnv map[string]string) string {
	t.Helper()
	ipBin := lookupTool("ip")
	cmd := exec.Command(ipBin, "netns", "exec", ns, selfExe())
	env := []string{"PATH=" + os.Getenv("PATH"), "TUN_NETNS_HELPER=" + role}
	for k, v := range extraEnv {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper %s in %s failed: %v\n%s", role, ns, err, out)
	}
	return strings.TrimSpace(string(out))
}

func nsHTTP(t *testing.T, ns, method, url, body string) (int, map[string]any) {
	t.Helper()
	ipBin := lookupTool("ip")
	cmd := exec.Command(ipBin, "netns", "exec", ns, selfExe())
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"TUN_NETNS_HELPER=http",
		"NS_HTTP_METHOD=" + method,
		"NS_HTTP_URL=" + url,
		"NS_HTTP_BODY=" + body,
	}
	rawB, _ := cmd.CombinedOutput()
	raw := strings.TrimSpace(string(rawB))
	if !strings.HasPrefix(raw, "STATUS ") {
		return 0, map[string]any{"error": raw}
	}
	lines := strings.SplitN(raw, "\n", 2)
	code := 0
	fmt.Sscanf(lines[0], "STATUS %d", &code)
	out := map[string]any{}
	if len(lines) > 1 {
		_ = json.Unmarshal([]byte(lines[1]), &out)
	}
	return code, out
}

func nsHTTPExpect(t *testing.T, ns, method, url, body string, want int) map[string]any {
	t.Helper()
	code, out := nsHTTP(t, ns, method, url, body)
	if code != want {
		t.Fatalf("HTTP %s %s in %s = %d want %d (%v)", method, url, ns, code, want, out)
	}
	return out
}

func nsTunnelBytes(t *testing.T, ns, apiPort, peerNodeID string) (uint64, bool) {
	t.Helper()
	out := nsHTTPExpect(t, ns, "GET", "http://127.0.0.1:"+apiPort+"/v1/links", "", 200)
	links, _ := out["links"].([]any)
	var total uint64
	found := false
	for _, item := range links {
		m, _ := item.(map[string]any)
		if m["node_id"] == peerNodeID {
			found = true
			bi, _ := m["bytes_in"].(float64)
			bo, _ := m["bytes_out"].(float64)
			total += uint64(bi) + uint64(bo)
		}
	}
	return total, found
}

func nsAllLinkBytes(t *testing.T, ns, apiPort string) uint64 {
	t.Helper()
	out := nsHTTPExpect(t, ns, "GET", "http://127.0.0.1:"+apiPort+"/v1/links", "", 200)
	links, _ := out["links"].([]any)
	var total uint64
	for _, item := range links {
		m, _ := item.(map[string]any)
		bi, _ := m["bytes_in"].(float64)
		bo, _ := m["bytes_out"].(float64)
		total += uint64(bi) + uint64(bo)
	}
	return total
}

func runP2PNATInner(t *testing.T) {
	tunBin := os.Getenv("TUN_BIN_PATH")
	workDir := os.Getenv("TUN_NS_WORKDIR")

	// Mount namespace setup so named network namespaces are visible via ip netns.
	if out, err := exec.Command("mount", "--make-rprivate", "/").CombinedOutput(); err != nil {
		t.Fatalf("make mounts rprivate: %v\n%s", err, out)
	}
	if err := os.MkdirAll("/run/netns", 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mount", "-t", "tmpfs", "tmpfs", "/run/netns").CombinedOutput(); err != nil {
		t.Fatalf("mount netns tmpfs: %v\n%s", err, out)
	}

	namespaces := []string{"c", "nata", "a", "natb", "b", "b2"}
	for _, ns := range namespaces {
		if out, err := exec.Command(lookupTool("ip"), "netns", "add", ns).CombinedOutput(); err != nil {
			t.Fatalf("ip netns add %s: %v (%s)", ns, err, out)
		}
		nsExec(t, ns, "ip", "link", "set", "lo", "up")
	}

	// Outer WAN bridge segment 198.51.100.0/24 connecting C, NAT-A WAN, NAT-B WAN.
	nsExec(t, "", "ip", "link", "add", "brwan", "type", "bridge")
	vethPair := func(nameA, nsA, nameB, nsB string) {
		nsExec(t, "", "ip", "link", "add", nameA, "type", "veth", "peer", "name", nameB)
		if nsA != "" {
			nsExec(t, "", "ip", "link", "set", nameA, "netns", nsA)
		}
		if nsB != "" {
			nsExec(t, "", "ip", "link", "set", nameB, "netns", nsB)
		}
	}
	// Connect C eth0, NAT-A wan, NAT-B wan to brwan.
	vethPair("brc", "", "v-cwan", "c")
	nsExec(t, "", "ip", "link", "set", "brc", "master", "brwan")
	nsExec(t, "", "ip", "link", "set", "brc", "up")

	vethPair("brna", "", "v-nawan", "nata")
	nsExec(t, "", "ip", "link", "set", "brna", "master", "brwan")
	nsExec(t, "", "ip", "link", "set", "brna", "up")

	vethPair("brnb", "", "v-nbwan", "natb")
	nsExec(t, "", "ip", "link", "set", "brnb", "master", "brwan")
	nsExec(t, "", "ip", "link", "set", "brnb", "up")

	nsExec(t, "", "ip", "link", "set", "brwan", "up")

	// LAN links and addresses.
	// A's LAN: 192.168.10.0/24, NAT-A lan 192.168.10.1, A eth0 192.168.10.2.
	vethPair("v-nal", "nata", "v-al", "a")
	// B's LAN uses a bridge inside natb so two private hosts (b and b2) share it.
	nsExec(t, "natb", "ip", "link", "add", "brlan", "type", "bridge")
	vethPair("v-nbl1", "natb", "v-b1", "b")
	vethPair("v-nbl2", "natb", "v-b2", "b2")
	nsExec(t, "natb", "ip", "link", "set", "v-nbl1", "master", "brlan")
	nsExec(t, "natb", "ip", "link", "set", "v-nbl2", "master", "brlan")

	// Configure C public interface.
	nsExec(t, "c", "ip", "addr", "add", "198.51.100.1/24", "dev", "v-cwan")
	nsExec(t, "c", "ip", "link", "set", "v-cwan", "up")

	// Configure NAT-A LAN and WAN addresses (forwarding handled by userspace TUN NAT gateway).
	nsExec(t, "nata", "ip", "addr", "add", "192.168.10.1/24", "dev", "v-nal")
	nsExec(t, "nata", "ip", "addr", "add", "198.51.100.10/24", "dev", "v-nawan")
	nsExec(t, "nata", "ip", "link", "set", "v-nal", "up")
	nsExec(t, "nata", "ip", "link", "set", "v-nawan", "up")

	// Configure A private interface.
	nsExec(t, "a", "ip", "addr", "add", "192.168.10.2/24", "dev", "v-al")
	nsExec(t, "a", "ip", "link", "set", "v-al", "up")
	nsExec(t, "a", "ip", "route", "add", "default", "via", "192.168.10.1", "dev", "v-al")

	// Configure NAT-B with LAN bridge brlan (192.168.20.1) and WAN v-nbwan.
	nsExec(t, "natb", "ip", "addr", "add", "192.168.20.1/24", "dev", "brlan")
	nsExec(t, "natb", "ip", "addr", "add", "198.51.100.20/24", "dev", "v-nbwan")
	nsExec(t, "natb", "ip", "link", "set", "brlan", "up")
	nsExec(t, "natb", "ip", "link", "set", "v-nbl1", "up")
	nsExec(t, "natb", "ip", "link", "set", "v-nbl2", "up")
	nsExec(t, "natb", "ip", "link", "set", "v-nbwan", "up")

	// Return routes on C for traffic sourced from private LAN IPs on TCP links.
	nsExec(t, "c", "ip", "route", "add", "192.168.10.0/24", "via", "198.51.100.10")
	nsExec(t, "c", "ip", "route", "add", "192.168.20.0/24", "via", "198.51.100.20")

	// Start userspace Port-Restricted Cone NAT gateways on NAT-A and NAT-B.
	startNATDaemon := func(ns, lanIP, wanIP, wanDev, mode string) {
		t.Helper()
		ipBin := lookupTool("ip")
		cmd := exec.Command(ipBin, "netns", "exec", ns, selfExe())
		logPath := filepath.Join(workDir, "natgw-"+ns+".log")
		f, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout = f
		cmd.Stderr = f
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"TUN_NETNS_HELPER=natgw",
			"NAT_LAN_IP=" + lanIP,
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
		// Wait for NATGW READY line via a small ready file/poll or check TUN interface exists.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if raw, err := os.ReadFile(logPath); err == nil && strings.Contains(string(raw), "NATGW READY") {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("natgw in %s did not create nat0", ns)
	}
	startNATDaemon("nata", "192.168.10.1", "198.51.100.10", "v-nawan", "cone")
	startNATDaemon("natb", "192.168.20.1", "198.51.100.20", "v-nbwan", "cone")
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, ns := range []string{"nata", "natb"} {
			if raw, err := os.ReadFile(filepath.Join(workDir, "natgw-"+ns+".log")); err == nil && len(raw) > 0 {
				t.Logf("natgw %s log:\n%s", ns, raw)
			}
		}
	})

	// Configure B and B2 private interfaces.
	nsExec(t, "b", "ip", "addr", "add", "192.168.20.2/24", "dev", "v-b1")
	nsExec(t, "b", "ip", "link", "set", "v-b1", "up")
	nsExec(t, "b", "ip", "route", "add", "default", "via", "192.168.20.1", "dev", "v-b1")
	nsExec(t, "b2", "ip", "addr", "add", "192.168.20.3/24", "dev", "v-b2")
	nsExec(t, "b2", "ip", "link", "set", "v-b2", "up")
	nsExec(t, "b2", "ip", "route", "add", "default", "via", "192.168.20.1", "dev", "v-b2")

	// Identities and trust list.
	names := []string{"node-a", "node-b", "node-b2", "node-c"}
	ids := map[string]*identity.Identity{}
	trust := &identity.TrustList{Version: 1}
	for _, n := range names {
		id, kf, err := identity.Generate(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := kf.Save(filepath.Join(workDir, n+".key.json")); err != nil {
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
	tb, _ := json.Marshal(trust)
	trustPath := filepath.Join(workDir, "trust.json")
	if err := os.WriteFile(trustPath, tb, 0o600); err != nil {
		t.Fatal(err)
	}

	// Target echo servers on loopback of b and b2.
	_, echoBPort := startNSEcho(t, "b")
	_, echoB2Port := startNSEcho(t, "b2")

	// Start real tun processes.
	var procs []*nsProc
	defer func() {
		for _, p := range procs {
			p.stop()
		}
	}()
	tunLogSeq := 0
	startTun := func(ns string, args ...string) *nsProc {
		full := append([]string{tunBin}, args...)
		tunLogSeq++
		logPath := filepath.Join(workDir, fmt.Sprintf("tun-%s-%d.log", ns, tunLogSeq))
		p, err := startNSProcess(ns, logPath, full...)
		if err != nil {
			t.Fatalf("start tun in %s: %v", ns, err)
		}
		procs = append(procs, p)
		return p
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, f := range procs {
			if f.log != nil {
				f.log.Sync()
			}
		}
		files, _ := filepath.Glob(filepath.Join(workDir, "tun-*.log"))
		for _, fp := range files {
			raw, _ := os.ReadFile(fp)
			if len(raw) > 0 {
				t.Logf("tun log %s:\n%s", filepath.Base(fp), raw)
			}
		}
	})

	const (
		cTunnelPort = 27100
		cAPI        = "27200"
		aAPI        = "27201"
		bAPI        = "27202"
		b2API       = "27203"
	)

	startTun("c", "listen", "--name", "node-c",
		"--key-file", filepath.Join(workDir, "node-c.key.json"),
		"--trust-file", trustPath,
		"--listen", fmt.Sprintf("tcp://0.0.0.0:%d", cTunnelPort),
		"--api-port", cAPI, "--p2p=true")

	startTun("a", "connect", "--name", "node-a",
		"--key-file", filepath.Join(workDir, "node-a.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cTunnelPort),
		"--api-port", aAPI,
		"--file-local-root", workDir+":rw",
		"--p2p=true")

	startTun("b", "connect", "--name", "node-b",
		"--key-file", filepath.Join(workDir, "node-b.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cTunnelPort),
		"--api-port", bAPI,
		"--export", fmt.Sprintf("127.0.0.1:%d", echoBPort),
		"--file-export", workDir+":rw",
		"--file-local-root", workDir+":rw",
		"--p2p=true")

	waitAPI := func(ns, port string) {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			code, _ := nsHTTP(t, ns, "GET", "http://127.0.0.1:"+port+"/v1/healthz", "")
			if code == 200 {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("API %s:%s in namespace %s did not come up", ns, port, ns)
	}
	waitAPI("c", cAPI)
	waitAPI("a", aAPI)
	waitAPI("b", bAPI)

	// Wait for star overlay membership: A sees B at hop 2 (via C), not direct.
	waitOnline := func(ns, api, peerName string) {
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
		t.Fatalf("%s in %s did not become online", peerName, ns)
	}
	waitOnline("a", aAPI, "node-b")

	// Verify genuine network isolation: B's private LAN address is NOT dialable from A.
	probeOut := startNSHelper(t, "a", "probe", map[string]string{
		"NS_PROBE_ADDR": fmt.Sprintf("192.168.20.2:%d", echoBPort),
	})
	if probeOut != "UNREACHABLE" {
		t.Fatalf("expected B private address unreachable from A, got %s", probeOut)
	}
	t.Log("verified: A cannot directly dial B's private LAN service address")

	// Create mapping A -> B. This triggers P2P on demand (host fails, then UDP hole punch).
	mBody := fmt.Sprintf(`{"target":"node-b","local_port":27400,"target_port":%d}`, echoBPort)
	mOut := nsHTTPExpect(t, "a", "POST", "http://127.0.0.1:"+aAPI+"/v1/mappings", mBody, 201)
	mp, _ := mOut["mapping"].(map[string]any)
	if mp == nil || mp["validated"] != true {
		t.Fatalf("P2P mapping not validated: %v", mOut)
	}

	// Direct link must appear in /v1/links with direct=true and in /v1/peers.
	deadline := time.Now().Add(10 * time.Second)
	directOK := false
	for time.Now().Before(deadline) {
		_, exists := nsTunnelBytes(t, "a", aAPI, ids["node-b"].NodeID.String())
		linksOut := nsHTTPExpect(t, "a", "GET", "http://127.0.0.1:"+aAPI+"/v1/links", "", 200)
		for _, it := range linksOut["links"].([]any) {
			m := it.(map[string]any)
			if m["node_id"] == ids["node-b"].NodeID.String() && m["direct"] == true {
				_, _ = exists, directOK
				directOK = true
			}
		}
		if directOK {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !directOK {
		t.Fatal("A did not establish a direct=true link to B")
	}
	t.Log("verified: A-B direct point to point link established over UDP hole punching via C coordination")

	// Settle brief control/LSA traffic then measure C's link bytes during 2 MiB direct transfer.
	time.Sleep(300 * time.Millisecond)
	cBefore := nsAllLinkBytes(t, "c", cAPI)
	aDirectBefore, _ := nsTunnelBytes(t, "a", aAPI, ids["node-b"].NodeID.String())

	out := startNSHelper(t, "a", "tcp", map[string]string{
		"NS_TCP_ADDR": "127.0.0.1:27400",
		"NS_TCP_SIZE": strconv.Itoa(2<<20 + 321),
	})
	if !strings.HasPrefix(out, "OK ") {
		t.Fatalf("unexpected TCP helper output: %s", out)
	}

	cAfter := nsAllLinkBytes(t, "c", cAPI)
	aDirectAfter, _ := nsTunnelBytes(t, "a", aAPI, ids["node-b"].NodeID.String())
	cDelta := cAfter - cBefore
	aDirectDelta := aDirectAfter - aDirectBefore
	t.Logf("2 MiB direct transfer: A-direct-link byte delta=%d, C link byte delta=%d", aDirectDelta, cDelta)
	if aDirectDelta < uint64(2<<20) {
		t.Fatalf("A's direct link only carried %d bytes; payload did not traverse A-B direct link", aDirectDelta)
	}
	if cDelta >= 128<<10 {
		t.Fatalf("relay C carried %d bytes during P2P direct transfer; traffic was not purely point-to-point", cDelta)
	}

	// File push also rides the direct link without C relaying.
	pushSrc := filepath.Join(workDir, "push-src.bin")
	contents := bytes.Repeat([]byte("0123456789abcdef"), (1<<20)/16+17)
	if err := os.WriteFile(pushSrc, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	pushDst := filepath.Join(workDir, "push-dst.bin")
	pBody := fmt.Sprintf(`{"target":"node-b","local_path":%q,"target_path":%q}`, pushSrc, pushDst)
	cBeforeFile := nsAllLinkBytes(t, "c", cAPI)
	pOut := nsHTTPExpect(t, "a", "POST", "http://127.0.0.1:"+aAPI+"/v1/files/push", pBody, 200)
	tr := pOut["transfer"].(map[string]any)
	if tr["state"] != "done" {
		t.Fatalf("push over P2P failed: %v", tr)
	}
	landed, err := os.ReadFile(pushDst)
	if err != nil || !bytes.Equal(landed, contents) {
		t.Fatalf("pushed file mismatch on B: err=%v len=%d", err, len(landed))
	}
	cAfterFile := nsAllLinkBytes(t, "c", cAPI)
	if d := cAfterFile - cBeforeFile; d >= 128<<10 {
		t.Fatalf("C relayed %d bytes during direct file push", d)
	}
	t.Log("verified: port mapping bytes and file transfer bytes bypass C on the P2P link")

	// Phase 2: peer b2 has --p2p=false. A must fall back to relaying through C.
	startTun("b2", "connect", "--name", "node-b2",
		"--key-file", filepath.Join(workDir, "node-b2.key.json"),
		"--trust-file", trustPath,
		"--connect", fmt.Sprintf("tcp://198.51.100.1:%d", cTunnelPort),
		"--api-port", b2API,
		"--export", fmt.Sprintf("127.0.0.1:%d", echoB2Port),
		"--p2p=false")
	waitAPI("b2", b2API)
	waitOnline("a", aAPI, "node-b2")

	m2Body := fmt.Sprintf(`{"target":"node-b2","local_port":27401,"target_port":%d}`, echoB2Port)
	m2Out := nsHTTPExpect(t, "a", "POST", "http://127.0.0.1:"+aAPI+"/v1/mappings", m2Body, 201)
	mp2 := m2Out["mapping"].(map[string]any)
	if mp2["validated"] != true {
		t.Fatalf("fallback mapping to P2P-disabled b2 not validated: %v", m2Out)
	}
	if _, found := nsTunnelBytes(t, "a", aAPI, ids["node-b2"].NodeID.String()); found {
		t.Fatal("unexpected direct link established to P2P-disabled b2")
	}

	time.Sleep(300 * time.Millisecond)
	cBeforeRelay := nsAllLinkBytes(t, "c", cAPI)
	startNSHelper(t, "a", "tcp", map[string]string{
		"NS_TCP_ADDR": "127.0.0.1:27401",
		"NS_TCP_SIZE": strconv.Itoa(2 << 20),
	})
	cAfterRelay := nsAllLinkBytes(t, "c", cAPI)
	relayDelta := cAfterRelay - cBeforeRelay
	t.Logf("2 MiB relayed transfer to b2: C link byte delta=%d", relayDelta)
	if relayDelta < uint64(2<<20) {
		t.Fatalf("expected relayed traffic via C to add >=2 MiB on C links, got %d", relayDelta)
	}
	t.Log("verified: non-P2P peer traffic is relayed through C; all acceptance criteria met")
}
