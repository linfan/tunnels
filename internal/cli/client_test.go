package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func envFor(out *bytes.Buffer, args ...string) Env {
	return Env{Stdout: out, Stderr: out, Args: args, Getenv: func(string) string { return "" }}
}

// An unreachable API must be a clean runtime error, never a panic.
func TestClientAgainstAnUnreachableAPI(t *testing.T) {
	var out bytes.Buffer
	code := Run(envFor(&out, "status", "--api", "http://127.0.0.1:1"))
	if code != ExitError {
		t.Fatalf("exit code = %d, want %d:\n%s", code, ExitError, out.String())
	}
	if !strings.Contains(out.String(), "tun status") {
		t.Fatalf("the failure must name the command:\n%s", out.String())
	}
	if strings.Contains(out.String(), "panic") {
		t.Fatalf("no panic may escape:\n%s", out.String())
	}
}

// An API error must reach the operator and be a runtime error.
func TestClientSurfacesAnAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"a valid token is required"}}`))
	}))
	defer srv.Close()

	var out bytes.Buffer
	code := Run(envFor(&out, "status", "--api", srv.URL))
	if code != ExitError {
		t.Fatalf("exit code = %d, want %d:\n%s", code, ExitError, out.String())
	}
	if !strings.Contains(out.String(), "unauthorized") {
		t.Fatalf("the API error must be printed:\n%s", out.String())
	}
}

func TestClientRejectsUnknownCommandsAndMissingIDs(t *testing.T) {
	for _, args := range [][]string{
		{"nope"},
		{"map", "nope", "--api", "http://127.0.0.1:1"},
		{"map", "delete", "--api", "http://127.0.0.1:1"},
		{"files", "nope", "--api", "http://127.0.0.1:1"},
		{"files", "get", "--api", "http://127.0.0.1:1"},
		{"status", "--api", "http://127.0.0.1:1", "--api-token-file", "/nonexistent/token"},
	} {
		var out bytes.Buffer
		if code := Run(envFor(&out, args...)); code != ExitConfig {
			t.Errorf("%v = %d, want %d:\n%s", args, code, ExitConfig, out.String())
		}
	}
}
