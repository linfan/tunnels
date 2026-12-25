package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"tun/internal/testutil"
)

func TestAPIContentTypeIsStrict(t *testing.T) {
	a, _, _, _, port := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))
	body := fmt.Sprintf(`{"target":"db-host","local_port":%d,"target_port":%d}`, testutil.FreePort(t), port)

	for _, ct := range []string{
		"application/jsonp",
		"text/json",
		"application/x-www-form-urlencoded",
		"application",
		"",
	} {
		if status, _ := c.do("POST", "/v1/mappings", body, map[string]string{"Content-Type": ct}); status != 415 {
			t.Errorf("content type %q = %d, want 415", ct, status)
		}
	}
	for _, ct := range []string{
		"application/json",
		"application/json; charset=utf-8",
		"Application/JSON",
	} {
		if status, _ := c.do("POST", "/v1/mappings", body, map[string]string{"Content-Type": ct}); status == 415 {
			t.Errorf("content type %q must be accepted, got 415", ct)
		}
	}
}

// A body of exactly 64 KiB is accepted; one byte more is refused.
func TestAPIBodySizeBoundary(t *testing.T) {
	a, _, _, _, port := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))
	base := fmt.Sprintf(`{"target":"db-host","local_port":%d,"target_port":%d`, testutil.FreePort(t), port)

	for _, tc := range []struct {
		size      int
		mustNotBe int
	}{
		{64 << 10, 413},
		{(64 << 10) + 1, 200},
	} {
		body := base + strings.Repeat(" ", tc.size-len(base)-1) + "}"
		if len(body) != tc.size {
			t.Fatalf("body is %d bytes, want %d", len(body), tc.size)
		}
		status, out := c.do("POST", "/v1/mappings", body, nil)
		if status == tc.mustNotBe {
			t.Fatalf("a body of %d bytes = %d (%v)", tc.size, status, out)
		}
	}
}

func TestAPITokenEdgeCases(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, "s3cret"))

	for _, tc := range []struct {
		header string
		want   int
	}{
		{"", 401},
		{"Bearer", 401},
		{"Bearer ", 401},
		{"bearer s3cret", 401},
		{"Basic s3cret", 401},
		{"Bearer wrong", 401},
		{"Bearer s3cre", 401},
		{"Bearer s3cretX", 401},
		{"Bearer s3cret", 200},
	} {
		if status, _ := c.do("GET", "/v1/status", "", map[string]string{"Authorization": tc.header}); status != tc.want {
			t.Errorf("Authorization %q = %d, want %d", tc.header, status, tc.want)
		}
	}
	// An oversized header must never reach the token comparison.
	if status, _ := c.do("GET", "/v1/status", "", map[string]string{
		"Authorization": "Bearer " + strings.Repeat("a", 32<<10),
	}); status == 200 {
		t.Fatal("an oversized Authorization header must be refused")
	}
}

func TestAPIHostHeaderVariants(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	base := startAPI(t, a, "")
	port := strings.TrimPrefix(base, "http://127.0.0.1:")
	c := newClient(t, base)

	for _, host := range []string{
		"evil.example:" + port,
		"127.0.0.1",
		"127.0.0.1:1",
		"127.0.0.2:" + port,
		"LOCALHOST:" + port,
	} {
		if status, _ := c.do("GET", "/v1/status", "", map[string]string{"Host": host}); status != 403 {
			t.Errorf("Host %q = %d, want 403", host, status)
		}
	}
	for _, host := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port} {
		if status, _ := c.do("GET", "/v1/status", "", map[string]string{"Host": host}); status != 200 {
			t.Errorf("Host %q = %d, want 200", host, status)
		}
	}
}

func TestAPIMalformedIDs(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	for _, p := range []string{
		"/v1/mappings/m_",
		"/v1/mappings/m_0123456789abcdef0123456789abcde",
		"/v1/mappings/m_0123456789ABCDEF0123456789abcdef",
		"/v1/mappings/m_0123456789abcdef0123456789abcdef/extra",
		"/v1/mappings/",
	} {
		if status, _ := c.do("GET", p, "", nil); status != 400 {
			t.Errorf("GET %s = %d, want 400", p, status)
		}
	}
	if status, _ := c.do("GET", "/v1/files/transfers/", "", nil); status != 400 {
		t.Errorf("GET /v1/files/transfers/ = %d, want 400", status)
	}

	id := "t_0123456789abcdef0123456789abcdef"
	for _, p := range []string{
		"/v1/files/transfers/" + id + "/unknown",
		"/v1/files/transfers/" + id + "/pause/extra",
		"/v1/files/transfers/" + id + "/",
	} {
		if status, _ := c.do("GET", p, "", nil); status != 404 {
			t.Errorf("GET %s = %d, want 404", p, status)
		}
	}
}

func TestAPIMethodMatrix(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	for _, tc := range []struct {
		method string
		path   string
	}{
		{"GET", "/v1/files/push"},
		{"GET", "/v1/files/pull"},
		{"POST", "/v1/status"},
		{"POST", "/v1/peers"},
		{"POST", "/v1/links"},
		{"POST", "/v1/files/transfers"},
		{"DELETE", "/v1/status"},
		{"DELETE", "/v1/peers"},
		{"POST", "/v1/mappings/m_0123456789abcdef0123456789abcdef"},
		{"GET", "/v1/files/transfers/t_0123456789abcdef0123456789abcdef/pause"},
		{"DELETE", "/v1/files/transfers/t_0123456789abcdef0123456789abcdef/pause"},
		{"PUT", "/v1/status"},
		{"PATCH", "/v1/mappings"},
		{"HEAD", "/v1/status"},
	} {
		if status, _ := c.do(tc.method, tc.path, "", nil); status != 405 {
			t.Errorf("%s %s = %d, want 405", tc.method, tc.path, status)
		}
	}
}

func TestAPIJSONEdgeCases(t *testing.T) {
	a, _, _, _, port := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))
	valid := fmt.Sprintf(`{"target":"db-host","local_port":%d,"target_port":%d}`, testutil.FreePort(t), port)

	for _, body := range []string{
		"null",
		"[]",
		`"text"`,
		"123",
		`{"target":"db-host","local_port":true,"target_port":2}`,
		`{"target":"db-host","local_port":1e400,"target_port":2}`,
		`{"target":"db-host","local_port":1,"target_port":2,}`,
		"\xef\xbb\xbf" + valid,
		valid + " {",
	} {
		if status, out := c.do("POST", "/v1/mappings", body, nil); status != 400 {
			t.Errorf("body %q = %d (%v), want 400", body, status, out)
		}
	}
}

// An unknown filter value must be reported instead of silently returning an
// empty list.
func TestAPIFilterValuesAreValidated(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	c := newClient(t, startAPI(t, a, ""))

	if status, _ := c.do("GET", "/v1/mappings?scope=local&unknown=1", "", nil); status != 200 {
		t.Fatalf("unknown query parameters must be ignored, got %d", status)
	}
	for _, q := range []string{
		"/v1/mappings?state=nope",
		"/v1/files/transfers?state=nope",
		"/v1/files/transfers?direction=sideways",
	} {
		if status, _ := c.do("GET", q, "", nil); status != 400 {
			t.Errorf("GET %s = %d, want 400", q, status)
		}
	}
	for _, q := range []string{
		"/v1/mappings?state=ready",
		"/v1/files/transfers?state=done&direction=push",
	} {
		if status, _ := c.do("GET", q, "", nil); status != 200 {
			t.Errorf("GET %s = %d, want 200", q, status)
		}
	}
}

func TestAPIRateLimitIsEnforced(t *testing.T) {
	a, _, _, _, _ := apiCluster(t)
	base := startAPI(t, a, "")
	c := newClient(t, base)

	limited := 0
	for i := 0; i < 260; i++ {
		if status, _ := c.do("GET", "/v1/healthz", "", nil); status == 429 {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("the rate limit never kicked in")
	}

	req, err := http.NewRequest("GET", base+"/v1/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 && resp.Header.Get("Retry-After") == "" {
		t.Fatal("a rate limited answer must carry Retry-After")
	}
}
