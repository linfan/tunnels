package cli

import (
	"bytes"
	"strings"
	"testing"
)

// An unparsable value must stop the instance with a configuration error that
// names every offending option, instead of falling back to a zero value.
func TestInstanceRejectsUnparsableValues(t *testing.T) {
	var out bytes.Buffer
	code := Run(Env{
		Stdout: &out,
		Stderr: &out,
		Args: []string{
			"listen",
			"--name", "node-a",
			"--key-file", "/nonexistent/key.json",
			"--trust-file", "/nonexistent/trust.json",
			"--listen", "tcp://127.0.0.1:7000",
			"--api-port", "7801",
			"--forward=maybe",
			"--pool-size", "abc",
			"--keepalive", "soon",
			"--max-file-rate", "-5",
		},
		Getenv: func(string) string { return "" },
	})
	if code != ExitConfig {
		t.Fatalf("exit code = %d, want %d:\n%s", code, ExitConfig, out.String())
	}
	for _, want := range []string{"--forward", "--pool-size", "--keepalive", "--max-file-rate"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output does not mention %s:\n%s", want, out.String())
		}
	}
}

// A client command must reject an unparsable value before it talks to an API.
func TestClientRejectsUnparsableValues(t *testing.T) {
	var out bytes.Buffer
	code := Run(Env{
		Stdout: &out,
		Stderr: &out,
		Args: []string{
			"map", "list",
			"--api", "http://127.0.0.1:1",
			"--local-port", "abc",
		},
		Getenv: func(string) string { return "" },
	})
	if code != ExitConfig {
		t.Fatalf("exit code = %d, want %d:\n%s", code, ExitConfig, out.String())
	}
	if !strings.Contains(out.String(), "--local-port") {
		t.Fatalf("output does not mention --local-port:\n%s", out.String())
	}
}
