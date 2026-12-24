package app_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tun/internal/file"
	"tun/internal/testutil"
)

func writeFile(t *testing.T, path string, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileCluster(t *testing.T) (*testutil.Node, *testutil.Node, string, string) {
	t.Helper()
	dirA := t.TempDir()
	dirB := t.TempDir()
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{
		FileLocal: []string{dirA + ":rw"},
	})
	b := c.Node("db-host", testutil.NodeOptions{
		FileExports: []string{dirB + ":rw"},
	})
	addr := b.Listen(t, "tcp")
	a.Connect(t, addr)
	testutil.WaitFor(t, "A sees B", func() bool {
		mem, ok := a.App.Mesh.MemberByName("db-host")
		return ok && mem.State == "online"
	})
	return a, b, dirA, dirB
}

func TestFilePushAndPull(t *testing.T) {
	a, b, dirA, dirB := fileCluster(t)

	src := filepath.Join(dirA, "source.bin")
	data := writeFile(t, src, 3<<20+1234)
	dst := filepath.Join(dirB, "pushed.bin")

	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if tr.State != file.StateDone {
		t.Fatalf("state = %s (%+v)", tr.State, tr.Error)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read pushed file: %v", err)
	}
	if sha256Hex(got) != sha256Hex(data) {
		t.Fatal("pushed file content mismatch")
	}
	if tr.SHA256 != sha256Hex(data) {
		t.Fatalf("transfer sha256 = %s", tr.SHA256)
	}
	if tr.BytesTransferred != uint64(len(data)) {
		t.Fatalf("bytes transferred = %d, want %d", tr.BytesTransferred, len(data))
	}
	// No temporary files may remain.
	for _, p := range []string{dst + ".tun-part", dst + ".tun-part.idx"} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("temporary file %s must not remain", p)
		}
	}

	// Pull the same file back under a new name.
	back := filepath.Join(dirA, "pulled.bin")
	tr2, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  back,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if tr2.State != file.StateDone {
		t.Fatalf("pull state = %s (%+v)", tr2.State, tr2.Error)
	}
	pulled, err := os.ReadFile(back)
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(pulled) != sha256Hex(data) {
		t.Fatal("pulled file content mismatch")
	}
	_ = b
}

func TestFileAuthorizationAndConflicts(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	src := filepath.Join(dirA, "src.bin")
	writeFile(t, src, 1024)

	// The target path is outside the exported prefix.
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(filepath.Dir(dirB), "escape.bin"),
		LocalPath:  src,
		Wait:       true,
	}); err == nil {
		t.Fatal("an unexported target path must be refused")
	} else if apiErr, ok := err.(*file.APIError); !ok || apiErr.Code != "file_not_exported" {
		t.Fatalf("want file_not_exported, got %v (%T)", err, err)
	}

	// The local path is outside the authorised root.
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "x.bin"),
		LocalPath:  filepath.Join(filepath.Dir(dirA), "outside.bin"),
		Wait:       true,
	}); err == nil {
		t.Fatal("an unauthorised local path must be refused")
	} else if apiErr, ok := err.(*file.APIError); !ok || apiErr.Code != "file_local_not_allowed" {
		t.Fatalf("want file_local_not_allowed, got %v", err)
	}

	// An existing destination must never be overwritten.
	existing := filepath.Join(dirB, "exists.bin")
	if err := os.WriteFile(existing, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: existing,
		LocalPath:  src,
		Wait:       true,
	}); err == nil {
		t.Fatal("an existing destination must be refused")
	} else if apiErr, ok := err.(*file.APIError); !ok || apiErr.Code != "file_exists" {
		t.Fatalf("want file_exists, got %v", err)
	}
	kept, err := os.ReadFile(existing)
	if err != nil || string(kept) != "keep me" {
		t.Fatalf("the existing file must be untouched: %q %v", kept, err)
	}

	// Invalid paths.
	for _, bad := range []string{"relative/path", "/a/../b", ""} {
		if _, err := a.App.Files.Push(context.Background(), file.Request{
			Target:     "db-host",
			TargetPath: bad,
			LocalPath:  src,
			Wait:       true,
		}); err == nil {
			t.Fatalf("invalid target path %q must be refused", bad)
		}
	}

	// Unknown target.
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "nobody",
		TargetPath: filepath.Join(dirB, "y.bin"),
		LocalPath:  src,
		Wait:       true,
	}); err == nil {
		t.Fatal("an unknown target must be refused")
	}
}

func TestFilePauseResumeAndCancel(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	src := filepath.Join(dirA, "big.bin")
	data := writeFile(t, src, 8<<20)
	dst := filepath.Join(dirB, "big.bin")

	// Start an asynchronous, rate limited transfer so it can be paused.
	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src,
		RateLimit:  "512KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if tr.State != file.StateRunning {
		t.Fatalf("state = %s", tr.State)
	}
	time.Sleep(300 * time.Millisecond)

	pause, err := a.App.Files.Pause(tr.ID)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if !pause.Paused || pause.State != file.StatePaused || !pause.PartRetained {
		t.Fatalf("pause result = %+v", pause)
	}
	snap, ok := a.App.Files.Get(tr.ID)
	if !ok {
		t.Fatal("a paused transfer must remain queryable")
	}
	if snap.State != file.StatePaused || !snap.PartRetained {
		t.Fatalf("paused snapshot = %+v", snap)
	}
	// Pausing twice is a no-op.
	again, err := a.App.Files.Pause(tr.ID)
	if err != nil || again.Paused {
		t.Fatalf("second pause must be a no-op: %+v %v", again, err)
	}

	// The partial file must be retained on the receiving side.
	testutil.WaitFor(t, "partial file retained", func() bool {
		_, err := os.Stat(dst + ".tun-part")
		return err == nil
	})

	// Resume: the same transfer id is reused and the file completes.
	resumed, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src,
		Resume:     true,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.ID != tr.ID {
		t.Fatalf("resume must reuse the transfer id: %s vs %s", resumed.ID, tr.ID)
	}
	if resumed.State != file.StateDone {
		t.Fatalf("resumed state = %s (%+v)", resumed.State, resumed.Error)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(got) != sha256Hex(data) {
		t.Fatal("resumed file content mismatch")
	}

	// Cancel a fresh transfer: the record and both temporary files go away.
	dst2 := filepath.Join(dirB, "cancel.bin")
	tr2, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst2,
		LocalPath:  src,
		RateLimit:  "512KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	res, err := a.App.Files.Cancel(tr2.ID)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !res.Cancelled || !res.RecordRemoved {
		t.Fatalf("cancel result = %+v", res)
	}
	if _, ok := a.App.Files.Get(tr2.ID); ok {
		t.Fatal("a cancelled transfer must not be queryable")
	}
	if _, err := a.App.Files.Pause(tr2.ID); err == nil {
		t.Fatal("pausing a cancelled transfer must fail")
	}
	// The receiving side deletes its temporary files once the discard arrives.
	testutil.WaitFor(t, "remote temporary files removed", func() bool {
		_, err1 := os.Stat(dst2 + ".tun-part")
		_, err2 := os.Stat(dst2 + ".tun-part.idx")
		return os.IsNotExist(err1) && os.IsNotExist(err2)
	})
	if _, err := os.Stat(dst2); err == nil {
		t.Fatal("a cancelled transfer must not leave a final file")
	}
}

func TestFileListGetAndRateLimit(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	src := filepath.Join(dirA, "rate.bin")
	data := writeFile(t, src, 2<<20)

	start := time.Now()
	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "rate.bin"),
		LocalPath:  src,
		RateLimit:  "1MiB/s",
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	elapsed := time.Since(start)
	if tr.State != file.StateDone {
		t.Fatalf("state = %s (%+v)", tr.State, tr.Error)
	}
	// 2 MiB at 1 MiB/s cannot finish instantly; allow generous slack.
	if elapsed < 900*time.Millisecond {
		t.Fatalf("rate limit not enforced: transfer took %s", elapsed)
	}

	list := a.App.Files.List(file.Filter{})
	if len(list) != 1 || list[0].ID != tr.ID {
		t.Fatalf("list = %+v", list)
	}
	if len(a.App.Files.List(file.Filter{State: file.StateDone})) != 1 {
		t.Fatal("state filter must work")
	}
	if len(a.App.Files.List(file.Filter{Direction: file.DirectionPull})) != 0 {
		t.Fatal("direction filter must work")
	}
	got, ok := a.App.Files.Get(tr.ID)
	if !ok || got.Direction != file.DirectionPush {
		t.Fatalf("get = %+v %v", got, ok)
	}
	if _, ok := a.App.Files.Get("t_00000000000000000000000000000000"); ok {
		t.Fatal("unknown transfer must not resolve")
	}
	if _, err := a.App.Files.Pause("not-an-id"); err == nil {
		t.Fatal("a malformed id must be rejected")
	}
	_ = data
}
