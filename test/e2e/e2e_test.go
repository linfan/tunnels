//go:build e2e

// Package e2e holds the multi node acceptance test: five instances with mixed
// TCP and UDP links, a relay, port mappings and file transfers between
// arbitrary node pairs, all driven through the HTTP API.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tun/internal/api"
	"tun/internal/testutil"
)

const (
	linkSetupTimeout = 30 * time.Second
	apiTimeout       = 30 * time.Second
)

type apiClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func newAPIClient(t *testing.T, base string) *apiClient {
	return &apiClient{t: t, base: base, http: &http.Client{Timeout: apiTimeout}}
}

func (c *apiClient) call(method, path, body string) (int, map[string]any) {
	c.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

func (c *apiClient) mustCall(method, path, body string, want int) map[string]any {
	c.t.Helper()
	status, out := c.call(method, path, body)
	if status != want {
		c.t.Fatalf("%s %s = %d, want %d (%v)", method, path, status, want, out)
	}
	return out
}

type instance struct {
	name  string
	node  *testutil.Node
	api   *apiClient
	dir   string
	echo  *testutil.EchoServer
	links []string
}

func TestFiveNodeMeshAcceptance(t *testing.T) {
	names := []string{"node-a", "node-b", "node-c", "node-d", "node-e"}
	cluster := testutil.NewTrustCluster(t, names...)

	instances := map[string]*instance{}
	for _, name := range names {
		dir := t.TempDir()
		echo := testutil.NewEchoServer(t)
		node := cluster.Node(name, testutil.NodeOptions{
			Exports:     []string{"127.0.0.1:" + echo.PortString()},
			FileExports: []string{dir + ":rw"},
			FileLocal:   []string{dir + ":rw"},
		})
		addr, err := node.App.StartAPI(context.Background(), api.Config{
			BindAddr: "127.0.0.1",
			Port:     0,
			Version:  "e2e",
		})
		if err != nil {
			t.Fatalf("start api for %s: %v", name, err)
		}
		instances[name] = &instance{
			name: name,
			node: node,
			api:  newAPIClient(t, "http://"+addr),
			dir:  dir,
			echo: echo,
		}
	}

	// Topology:
	//   node-a -UDP-> node-c
	//   node-b -TCP-> node-c
	//   node-d -UDP-> node-c
	//   node-e -TCP-> node-d
	cTCP := instances["node-c"].node.Listen(t, "tcp")
	cUDP := instances["node-c"].node.Listen(t, "udp")
	dTCP := instances["node-d"].node.Listen(t, "tcp")

	instances["node-a"].node.Connect(t, cUDP)
	instances["node-a"].links = append(instances["node-a"].links, "udp->node-c")
	instances["node-b"].node.Connect(t, cTCP)
	instances["node-b"].links = append(instances["node-b"].links, "tcp->node-c")
	instances["node-d"].node.Connect(t, cUDP)
	instances["node-d"].links = append(instances["node-d"].links, "udp->node-c")
	instances["node-e"].node.Connect(t, dTCP)
	instances["node-e"].links = append(instances["node-e"].links, "tcp->node-d")

	// Every node must converge on the full membership.
	for _, name := range names {
		inst := instances[name]
		testutil.WaitFor(t, name+" sees all members", func() bool {
			out := inst.api.mustCall("GET", "/v1/peers", "", 200)
			peers, _ := out["peers"].([]any)
			return len(peers) == len(names)
		})
	}

	// Hop expectations from the topology.
	assertHop(t, instances["node-a"], "node-c", 1)
	assertHop(t, instances["node-b"], "node-c", 1)
	assertHop(t, instances["node-d"], "node-c", 1)
	assertHop(t, instances["node-e"], "node-d", 1)
	assertHop(t, instances["node-a"], "node-d", 2) // a -> c -> d
	assertHop(t, instances["node-e"], "node-c", 2) // e -> d -> c
	assertHop(t, instances["node-e"], "node-a", 3) // e -> d -> c -> a
	assertHop(t, instances["node-b"], "node-e", 3) // b -> c -> d -> e

	// Status must report the view and the links.
	for _, name := range names {
		out := instances[name].api.mustCall("GET", "/v1/status", "", 200)
		view, _ := out["view"].(map[string]any)
		if view == nil || view["members"].(float64) != float64(len(names)) {
			t.Fatalf("%s status view = %v", name, out["view"])
		}
		links, _ := out["links"].([]any)
		if len(links) == 0 {
			t.Fatalf("%s has no links", name)
		}
	}

	// Port mappings between arbitrary node pairs, including relayed and mixed
	// carrier paths.
	pairs := [][2]string{
		{"node-a", "node-c"}, // direct over UDP
		{"node-b", "node-c"}, // direct over TCP
		{"node-e", "node-d"}, // direct over TCP
		{"node-a", "node-b"}, // relayed through node-c, UDP then TCP
		{"node-d", "node-b"}, // relayed through node-c
		{"node-e", "node-a"}, // three hops, TCP then UDP then UDP
		{"node-b", "node-e"}, // three hops through node-c and node-d
	}
	for _, pair := range pairs {
		src, dst := instances[pair[0]], instances[pair[1]]
		t.Run("mapping "+pair[0]+"->"+pair[1], func(t *testing.T) {
			verifyMapping(t, src, dst)
		})
	}

	// File transfers between arbitrary node pairs.
	filePairs := [][2]string{
		{"node-a", "node-c"},
		{"node-e", "node-d"},
		{"node-a", "node-e"}, // relayed push
		{"node-b", "node-d"}, // relayed pull
	}
	for _, pair := range filePairs {
		src, dst := instances[pair[0]], instances[pair[1]]
		t.Run("files "+pair[0]+"<->"+pair[1], func(t *testing.T) {
			verifyFileTransfer(t, src, dst)
		})
	}
}

func assertHop(t *testing.T, from *instance, to string, want int) {
	t.Helper()
	out := from.api.mustCall("GET", "/v1/peers", "", 200)
	peers, _ := out["peers"].([]any)
	for _, raw := range peers {
		p, _ := raw.(map[string]any)
		if p["name"] != to {
			continue
		}
		if int(p["hop"].(float64)) != want {
			t.Fatalf("%s sees %s at hop %v, want %d", from.name, to, p["hop"], want)
		}
		if p["state"] != "online" {
			t.Fatalf("%s sees %s as %v", from.name, to, p["state"])
		}
		return
	}
	t.Fatalf("%s does not see %s", from.name, to)
}

// verifyMapping creates a mapping on src towards dst and checks that bytes
// flow in both directions through the tunnel.
func verifyMapping(t *testing.T, src, dst *instance) {
	t.Helper()
	localPort := testutil.FreePort(t)
	body := fmt.Sprintf(`{"target":%q,"local_port":%d,"target_port":%d}`,
		dst.name, localPort, dst.echo.Port)

	out := src.api.mustCall("POST", "/v1/mappings", body, 201)
	mp, _ := out["mapping"].(map[string]any)
	id, _ := mp["id"].(string)
	if id == "" || mp["validated"] != true {
		t.Fatalf("mapping = %v", mp)
	}
	defer src.api.mustCall("DELETE", "/v1/mappings/"+id, "", 200)

	// The record must reach the target instance through the mesh.
	testutil.WaitFor(t, "mapping record visible on the target", func() bool {
		out := dst.api.mustCall("GET", "/v1/mappings?scope=network", "", 200)
		mappings, _ := out["mappings"].([]any)
		for _, raw := range mappings {
			m, _ := raw.(map[string]any)
			if m["id"] == id {
				return true
			}
		}
		return false
	})

	payload := make([]byte, 256<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 10*time.Second)
	if err != nil {
		t.Fatalf("dial mapping port: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	// The mapping must report traffic.
	detail := src.api.mustCall("GET", "/v1/mappings/"+id, "", 200)
	m, _ := detail["mapping"].(map[string]any)
	stats, _ := m["stats"].(map[string]any)
	if stats == nil || stats["bytes_from_local"].(float64) == 0 || stats["bytes_to_local"].(float64) == 0 {
		t.Fatalf("stats = %v", stats)
	}
}

// verifyFileTransfer pushes a file from src to dst and pulls it back.
func verifyFileTransfer(t *testing.T, src, dst *instance) {
	t.Helper()
	data := make([]byte, 3<<20+17)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	stamp := src.name + "-" + dst.name
	srcPath := filepath.Join(src.dir, "push-"+stamp+".bin")
	if err := os.WriteFile(srcPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	dstPath := filepath.Join(dst.dir, "push-"+stamp+".bin")

	body := fmt.Sprintf(`{"target":%q,"target_path":%q,"local_path":%q}`, dst.name, dstPath, srcPath)
	out := src.api.mustCall("POST", "/v1/files/push", body, 200)
	tr, _ := out["transfer"].(map[string]any)
	if tr["state"] != "done" {
		t.Fatalf("push transfer = %v", tr)
	}
	sum := sha256.Sum256(data)
	if tr["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("push sha256 = %v", tr["sha256"])
	}
	landed, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read landed file: %v", err)
	}
	if !bytes.Equal(landed, data) {
		t.Fatal("pushed file content mismatch")
	}

	// Pull the same file back under a different name.
	backPath := filepath.Join(src.dir, "pull-"+stamp+".bin")
	body = fmt.Sprintf(`{"target":%q,"target_path":%q,"local_path":%q}`, dst.name, dstPath, backPath)
	out = src.api.mustCall("POST", "/v1/files/pull", body, 200)
	tr, _ = out["transfer"].(map[string]any)
	if tr["state"] != "done" {
		t.Fatalf("pull transfer = %v", tr)
	}
	back, err := os.ReadFile(backPath)
	if err != nil {
		t.Fatalf("read pulled file: %v", err)
	}
	if !bytes.Equal(back, data) {
		t.Fatal("pulled file content mismatch")
	}

	// The transfer registry must expose both transfers.
	list := src.api.mustCall("GET", "/v1/files/transfers", "", 200)
	transfers, _ := list["transfers"].([]any)
	if len(transfers) < 2 {
		t.Fatalf("transfers = %v", list)
	}
}
