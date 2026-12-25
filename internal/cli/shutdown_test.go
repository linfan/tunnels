package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The second termination signal must exit immediately, the first one must not.
func TestWatchForceExitOnSecondSignal(t *testing.T) {
	sig := make(chan os.Signal, 2)
	var out bytes.Buffer
	codes := make(chan int, 1)

	// The instance consumes the first signal itself and only then arms the
	// watcher, so the watcher must exit on the next signal it receives.
	sig <- os.Interrupt
	<-sig

	go watchForceExit(sig, &out, func(code int) { codes <- code })

	select {
	case code := <-codes:
		t.Fatalf("exited with %d without a second signal", code)
	case <-time.After(50 * time.Millisecond):
	}

	sig <- os.Interrupt
	select {
	case code := <-codes:
		if code != ExitSignal {
			t.Fatalf("exit code = %d, want %d", code, ExitSignal)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no exit after the second signal")
	}
	if !strings.Contains(out.String(), "second signal") {
		t.Fatalf("expected a notice on stderr, got %q", out.String())
	}
}

// A real instance that is stuck draining must exit with 130 on the second
// signal instead of waiting for the drain timeout.
func TestInstanceExits130OnSecondSignal(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	root := shutdownRepoRoot(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "tun")

	build := exec.Command("go", "build", "-o", bin, "./cmd/tun")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	keyPath := filepath.Join(dir, "solo.key.json")
	runBinary(t, bin, "keygen", "--name", "solo", "--key-file", keyPath)

	var id struct {
		Name      string `json:"name"`
		NodeID    string `json:"node_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(runBinary(t, bin, "id", "--key-file", keyPath)), &id); err != nil {
		t.Fatalf("parse tun id: %v", err)
	}
	trustPath := filepath.Join(dir, "trust.json")
	trust := fmt.Sprintf(`{"version":1,"peers":[{"name":%q,"public_key":%q,"node_id":%q}]}`,
		id.Name, id.PublicKey, id.NodeID)
	if err := os.WriteFile(trustPath, []byte(trust), 0o600); err != nil {
		t.Fatal(err)
	}

	// A target service that accepts connections and never closes them.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	held := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := hold.Accept()
			if err != nil {
				return
			}
			held <- conn
		}
	}()
	defer func() {
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	}()
	targetPort := hold.Addr().(*net.TCPAddr).Port

	apiPort := shutdownFreePort(t)
	listenPort := shutdownFreePort(t)
	localPort := shutdownFreePort(t)

	var logs bytes.Buffer
	cmd := exec.Command(bin, "listen",
		"--name", "solo",
		"--key-file", keyPath,
		"--trust-file", trustPath,
		"--listen", fmt.Sprintf("tcp://127.0.0.1:%d", listenPort),
		"--api-port", strconv.Itoa(apiPort),
		"--export", fmt.Sprintf("127.0.0.1:%d", targetPort),
		"--drain-timeout", "30s",
	)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	api := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	waitForAPI(t, api)

	// A self mapping with a live connection makes the shutdown drain for the
	// full drain timeout.
	body := fmt.Sprintf(`{"target":%q,"local_port":%d,"target_port":%d}`, id.Name, localPort, targetPort)
	resp, err := http.Post(api+"/v1/mappings", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("create mapping: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("create mapping status = %d\n%s", resp.StatusCode, logs.String())
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		t.Fatalf("dial mapping: %v", err)
	}
	defer conn.Close()

	// First signal: graceful shutdown starts and blocks while draining.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)

	// Second signal: immediate exit with code 130.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	select {
	case err := <-waitCh:
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("expected a non-zero exit, got %v\n%s", err, logs.String())
		}
		if exitErr.ExitCode() != ExitSignal {
			t.Fatalf("exit code = %d, want %d\n%s", exitErr.ExitCode(), ExitSignal, logs.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("process did not exit after the second signal\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "second signal") {
		t.Fatalf("expected the force exit notice in the output:\n%s", logs.String())
	}
}

func runBinary(t *testing.T, bin string, args ...string) string {
	t.Helper()
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", bin, args, err, out)
	}
	return string(out)
}

func waitForAPI(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/v1/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("api at %s never became ready", base)
}

func shutdownFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func shutdownRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
