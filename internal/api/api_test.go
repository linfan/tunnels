package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tun/internal/api"
	"tun/internal/testutil"
)

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func newClient(t *testing.T, base string) *client {
	return &client{t: t, base: base, http: &http.Client{Timeout: 30 * time.Second}}
}

func (c *client) do(method, path, body string, headers map[string]string) (int, map[string]any) {
	c.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != "" && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		if k == "Host" {
			// Go sends the Host header from req.Host, not from the header map.
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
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

func startAPI(t *testing.T, n *testutil.Node, token string) string {
	t.Helper()
	addr, err := n.App.StartAPI(context.Background(), api.Config{
		BindAddr: "127.0.0.1",
		Port:     0,
		Token:    token,
		Version:  "test",
	})
	if err != nil {
		t.Fatalf("start api: %v", err)
	}
	return "http://" + addr
}

func apiCluster(t *testing.T) (*testutil.Node, *testutil.Node, string, string, uint16) {
	t.Helper()
	dirA := t.TempDir()
	dirB := t.TempDir()
	echo := testutil.NewEchoServer(t)
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{
		FileLocal: []string{dirA + ":rw"},
	})
	b := c.Node("db-host", testutil.NodeOptions{
		Exports:     []string{"127.0.0.1:" + echo.PortString()},
		FileExports: []string{dirB + ":rw"},
	})
	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})
	return a, b, dirA, dirB, echo.Port
}

func TestAPIMappingsLifecycle(t *testing.T) {
	a, _, _, _, port := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	body := fmt.Sprintf(`{"target":"db-host","local_port":%d,"target_port":%d}`, testutil.FreePort(t), port)
	status, out := c.do("POST", "/v1/mappings", body, nil)
	if status != 201 {
		t.Fatalf("create status = %d (%v)", status, out)
	}
	mp, ok := out["mapping"].(map[string]any)
	if !ok || out["created"] != true {
		t.Fatalf("create response = %v", out)
	}
	id, _ := mp["id"].(string)
	if id == "" {
		t.Fatalf("mapping id missing: %v", mp)
	}

	// Idempotent repeat.
	status, out = c.do("POST", "/v1/mappings", body, nil)
	if status != 200 || out["created"] != false {
		t.Fatalf("idempotent create = %d %v", status, out)
	}

	status, out = c.do("GET", "/v1/mappings", "", nil)
	if status != 200 {
		t.Fatalf("list status = %d", status)
	}
	list, _ := out["mappings"].([]any)
	if len(list) != 1 {
		t.Fatalf("list = %v", out)
	}

	status, out = c.do("GET", "/v1/mappings/"+id, "", nil)
	if status != 200 {
		t.Fatalf("get status = %d (%v)", status, out)
	}

	status, out = c.do("DELETE", "/v1/mappings/"+id, "", nil)
	if status != 200 || out["deleted"] != true {
		t.Fatalf("delete = %d %v", status, out)
	}

	status, _ = c.do("GET", "/v1/mappings/"+id, "", nil)
	if status != 404 {
		t.Fatalf("get after delete = %d", status)
	}
	status, _ = c.do("DELETE", "/v1/mappings/m_00000000000000000000000000000000", "", nil)
	if status != 404 {
		t.Fatalf("delete unknown = %d", status)
	}
	status, _ = c.do("GET", "/v1/mappings/not-an-id", "", nil)
	if status != 400 {
		t.Fatalf("malformed id = %d", status)
	}
}

func TestAPIDefences(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	valid := `{"target":"db-host","local_port":18000,"target_port":9}`

	if status, _ := c.do("POST", "/v1/mappings", valid, map[string]string{"Origin": "http://evil.example"}); status != 403 {
		t.Fatalf("Origin must be rejected, got %d", status)
	}
	if status, _ := c.do("GET", "/v1/status", "", map[string]string{"Host": "evil.example:1234"}); status != 403 {
		t.Fatalf("foreign Host must be rejected, got %d", status)
	}
	if status, _ := c.do("POST", "/v1/mappings", valid, map[string]string{"Content-Type": "text/plain"}); status != 415 {
		t.Fatalf("text/plain must be rejected, got %d", status)
	}
	if status, _ := c.do("POST", "/v1/mappings", `{"target":"db-host","local_port":1,"target_port":2,"unknown":1}`, nil); status != 400 {
		t.Fatalf("unknown field must be rejected, got %d", status)
	}
	if status, _ := c.do("POST", "/v1/mappings", `{"target":"db-host","local_port":1.5,"target_port":2}`, nil); status != 400 {
		t.Fatalf("float port must be rejected, got %d", status)
	}
	if status, _ := c.do("POST", "/v1/mappings", `{"target":"db-host","local_port":"1","target_port":2}`, nil); status != 400 {
		t.Fatalf("string port must be rejected, got %d", status)
	}
	if status, _ := c.do("POST", "/v1/mappings", valid+`{"x":1}`, nil); status != 400 {
		t.Fatalf("trailing data must be rejected, got %d", status)
	}
	if status, _ := c.do("POST", "/v1/mappings", `{"target":"db-host"}`, nil); status != 400 {
		t.Fatalf("missing fields must be rejected, got %d", status)
	}
	big := `{"target":"db-host","local_port":1,"target_port":2,"pad":"` + strings.Repeat("a", 70<<10) + `"}`
	if status, _ := c.do("POST", "/v1/mappings", big, nil); status != 413 && status != 400 {
		t.Fatalf("oversized body must be rejected, got %d", status)
	}
	if status, _ := c.do("OPTIONS", "/v1/mappings", "", nil); status != 405 {
		t.Fatalf("OPTIONS must be 405, got %d", status)
	}
	if status, _ := c.do("PUT", "/v1/mappings", valid, nil); status != 405 {
		t.Fatalf("PUT must be 405, got %d", status)
	}
	if status, _ := c.do("GET", "/v1/does-not-exist", "", nil); status != 404 {
		t.Fatalf("unknown path = %d", status)
	}
}

func TestAPIToken(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, "s3cret-token"))

	if status, _ := c.do("GET", "/v1/status", "", nil); status != 401 {
		t.Fatalf("missing token = %d", status)
	}
	if status, _ := c.do("GET", "/v1/status", "", map[string]string{"Authorization": "Bearer wrong"}); status != 401 {
		t.Fatalf("wrong token = %d", status)
	}
	if status, _ := c.do("GET", "/v1/status", "", map[string]string{"Authorization": "Bearer s3cret-token"}); status != 200 {
		t.Fatalf("correct token = %d", status)
	}
	// healthz stays reachable without a token? No: authentication applies to
	// every endpoint, healthz included.
	if status, _ := c.do("GET", "/v1/healthz", "", nil); status != 401 {
		t.Fatalf("healthz without token = %d", status)
	}
}

func TestAPIStatusPeersLinks(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	status, out := c.do("GET", "/v1/status", "", nil)
	if status != 200 {
		t.Fatalf("status = %d", status)
	}
	for _, key := range []string{"name", "node_id", "fingerprint", "epoch", "view", "links"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("status missing %q: %v", key, out)
		}
	}
	view, _ := out["view"].(map[string]any)
	if view["members"].(float64) < 2 {
		t.Fatalf("view = %v", view)
	}

	status, out = c.do("GET", "/v1/peers", "", nil)
	if status != 200 {
		t.Fatalf("peers = %d", status)
	}
	peers, _ := out["peers"].([]any)
	if len(peers) < 2 {
		t.Fatalf("peers = %v", out)
	}

	status, out = c.do("GET", "/v1/links", "", nil)
	if status != 200 {
		t.Fatalf("links = %d", status)
	}
	links, _ := out["links"].([]any)
	if len(links) != 1 {
		t.Fatalf("links = %v", out)
	}
	link := links[0].(map[string]any)
	if link["peer"] != "db-host" || link["carrier"] != "tcp" {
		t.Fatalf("link = %v", link)
	}

	if status, _ := c.do("GET", "/v1/healthz", "", nil); status != 200 {
		t.Fatalf("healthz = %d", status)
	}
	if status, _ := c.do("GET", "/v1/metrics", "", nil); status != 200 {
		t.Fatalf("metrics = %d", status)
	}
}

func TestAPIFiles(t *testing.T) {
	a, _, dirA, dirB, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	src := filepath.Join(dirA, "src.bin")
	data := make([]byte, 512<<10)
	for i := range data {
		data[i] = byte(i)
	}
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dirB, "dst.bin")

	body := fmt.Sprintf(`{"target":"db-host","target_path":%q,"local_path":%q}`, dst, src)
	status, out := c.do("POST", "/v1/files/push", body, nil)
	if status != 200 {
		t.Fatalf("push = %d (%v)", status, out)
	}
	tr, _ := out["transfer"].(map[string]any)
	id, _ := tr["transfer_id"].(string)
	if id == "" || tr["state"] != "done" {
		t.Fatalf("transfer = %v", tr)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(got)
	if hex.EncodeToString(sum[:]) != tr["sha256"] {
		t.Fatal("transferred content does not match the reported checksum")
	}

	status, out = c.do("GET", "/v1/files/transfers", "", nil)
	if status != 200 {
		t.Fatalf("transfers = %d", status)
	}
	list, _ := out["transfers"].([]any)
	if len(list) != 1 {
		t.Fatalf("transfers = %v", out)
	}

	status, out = c.do("GET", "/v1/files/transfers/"+id, "", nil)
	if status != 200 {
		t.Fatalf("transfer detail = %d", status)
	}

	// Pausing a finished transfer is a no-op.
	status, out = c.do("POST", "/v1/files/transfers/"+id+"/pause", "", nil)
	if status != 200 || out["paused"] != false {
		t.Fatalf("pause on done = %d %v", status, out)
	}
	// Cancelling a finished transfer keeps the record.
	status, out = c.do("DELETE", "/v1/files/transfers/"+id, "", nil)
	if status != 200 || out["cancelled"] != false {
		t.Fatalf("cancel on done = %d %v", status, out)
	}
	// Unknown and malformed ids.
	if status, _ := c.do("GET", "/v1/files/transfers/t_00000000000000000000000000000000", "", nil); status != 404 {
		t.Fatalf("unknown transfer = %d", status)
	}
	if status, _ := c.do("GET", "/v1/files/transfers/nope", "", nil); status != 400 {
		t.Fatalf("malformed transfer id = %d", status)
	}

	// A bad request body.
	if status, _ := c.do("POST", "/v1/files/push", `{"target":"db-host"}`, nil); status != 400 {
		t.Fatalf("incomplete file request = %d", status)
	}
	// An unauthorised local path.
	body = fmt.Sprintf(`{"target":"db-host","target_path":%q,"local_path":"/etc/passwd"}`, filepath.Join(dirB, "x.bin"))
	if status, _ := c.do("POST", "/v1/files/push", body, nil); status != 403 {
		t.Fatalf("unauthorised local path = %d", status)
	}
}

func TestAPIShutdownAndNonLoopback(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	if status, _ := c.do("GET", "/v1/status", "", nil); status != 200 {
		t.Fatalf("status before shutdown = %d", status)
	}
	a.App.API.SetShuttingDown(true)
	if status, _ := c.do("GET", "/v1/status", "", nil); status != 503 {
		t.Fatalf("status during shutdown = %d", status)
	}
	if status, _ := c.do("GET", "/v1/healthz", "", nil); status != 200 {
		t.Fatalf("healthz during shutdown = %d", status)
	}

	// A non loopback API must refuse to start without a token and TLS.
	if _, err := api.New(api.Config{BindAddr: "0.0.0.0", Port: 8080}); err == nil {
		t.Fatal("non loopback without a token must fail")
	}
	if _, err := api.New(api.Config{BindAddr: "0.0.0.0", Port: 8080, Token: "t"}); err == nil {
		t.Fatal("non loopback without TLS must fail")
	}
}
