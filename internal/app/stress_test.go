package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"tun/internal/file"
	"tun/internal/mapping"
	"tun/internal/testutil"
)

// roundTripErr is the goroutine safe variant of echoRoundTrip.
func roundTripErr(port uint16, payload []byte) error {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(port)), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	return nil
}

// Mappings and transfers must survive being created, used and deleted while
// other mappings and transfers are in flight.
func TestConcurrentMappingsAndTransfers(t *testing.T) {
	echo := testutil.NewEchoServer(t)
	dirA := t.TempDir()
	dirB := t.TempDir()

	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{FileLocal: []string{dirA + ":rw"}})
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

	// Ports and files are prepared up front: helpers that use *testing.T must
	// stay on the test goroutine.
	const mappingWorkers = 4
	const roundsPerWorker = 4
	// Every listener is held open until all of them exist, so the kernel
	// cannot hand the same port out twice; two workers sharing a port would
	// make one of them adopt the other's mapping.
	var held []net.Listener
	ports := make([]uint16, 0, mappingWorkers*roundsPerWorker)
	for i := 0; i < mappingWorkers*roundsPerWorker; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, ln)
		ports = append(ports, uint16(ln.Addr().(*net.TCPAddr).Port))
	}
	for _, ln := range held {
		ln.Close()
	}
	seen := map[uint16]bool{}
	for _, p := range ports {
		if seen[p] {
			t.Fatalf("port %d was handed out twice", p)
		}
		seen[p] = true
	}
	payload := make([]byte, 4<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	const transferWorkers = 2
	sources := make([]string, transferWorkers)
	sums := make([]string, transferWorkers)
	for i := range sources {
		sources[i] = filepath.Join(dirA, fmt.Sprintf("src-%d.bin", i))
		data := writeFile(t, sources[i], 256<<10)
		sums[i] = sha256Hex(data)
	}

	errCh := make(chan error, 512)
	var wg sync.WaitGroup

	for w := 0; w < mappingWorkers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < roundsPerWorker; r++ {
				local := ports[w*roundsPerWorker+r]
				mp, created, err := a.App.Mappings.Create(context.Background(), mapping.CreateRequest{
					Target:     "db-host",
					LocalPort:  local,
					TargetPort: echo.Port,
				})
				if err != nil {
					errCh <- fmt.Errorf("worker %d round %d create: %w", w, r, err)
					continue
				}
				if !created {
					errCh <- fmt.Errorf("worker %d round %d: mapping was not created", w, r)
				}
				if err := roundTripErr(local, payload); err != nil {
					snap, ok := a.App.Mappings.Get(mp.ID)
					detail := "mapping gone"
					if ok {
						detail = fmt.Sprintf("state=%s validated=%v active=%d total=%d rejected=%d last_error=%+v",
							snap.State, snap.Validated, snap.Stats.ActiveConnections,
							snap.Stats.TotalConnections, snap.Stats.RejectedConnections, snap.Stats.LastError)
					}
					errCh <- fmt.Errorf("worker %d round %d round trip: %w (%s)", w, r, err, detail)
				}
				if _, err := a.App.Mappings.Delete(context.Background(), mp.ID); err != nil {
					errCh <- fmt.Errorf("worker %d round %d delete: %w", w, r, err)
				}
			}
		}(w)
	}

	for w := 0; w < transferWorkers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			dst := filepath.Join(dirB, fmt.Sprintf("pushed-%d.bin", w))
			tr, err := a.App.Files.Push(context.Background(), file.Request{
				Target:     "db-host",
				TargetPath: dst,
				LocalPath:  sources[w],
				Wait:       true,
			})
			if err != nil {
				errCh <- fmt.Errorf("transfer %d push: %w", w, err)
				return
			}
			if tr.State != file.StateDone {
				errCh <- fmt.Errorf("transfer %d push state %s (%+v)", w, tr.State, tr.Error)
				return
			}
			got, err := os.ReadFile(dst)
			if err != nil {
				errCh <- fmt.Errorf("transfer %d read: %w", w, err)
				return
			}
			if sha256Hex(got) != sums[w] {
				errCh <- fmt.Errorf("transfer %d content mismatch", w)
			}
			back := filepath.Join(dirA, fmt.Sprintf("back-%d.bin", w))
			tr2, err := a.App.Files.Pull(context.Background(), file.Request{
				Target:     "db-host",
				TargetPath: dst,
				LocalPath:  back,
				Wait:       true,
			})
			if err != nil {
				errCh <- fmt.Errorf("transfer %d pull: %w", w, err)
				return
			}
			if tr2.State != file.StateDone {
				errCh <- fmt.Errorf("transfer %d pull state %s (%+v)", w, tr2.State, tr2.Error)
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if t.Failed() {
		return
	}

	// Everything must be released again.
	if left := a.App.Mappings.List(mapping.ScopeLocal, mapping.Filter{}); len(left) != 0 {
		t.Fatalf("mappings left behind: %+v", left)
	}
	for _, port := range ports {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(int(port)))
		if err != nil {
			t.Fatalf("port %d was not released: %v", port, err)
		}
		ln.Close()
	}
	for i := 0; i < transferWorkers; i++ {
		for _, p := range []string{
			filepath.Join(dirB, fmt.Sprintf("pushed-%d.bin.tun-part", i)),
			filepath.Join(dirA, fmt.Sprintf("back-%d.bin.tun-part", i)),
		} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("temporary file %s must not remain", p)
			}
		}
	}
	if echo.ActiveConnections() != 0 {
		t.Fatalf("the target still has %d open connections", echo.ActiveConnections())
	}
}
