package app_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"tun/internal/app"
	"tun/internal/file"
	"tun/internal/testutil"
)

// Zero length files and files that sit exactly on a chunk boundary must
// transfer byte for byte, in both directions.
func TestFileZeroLengthAndChunkBoundaries(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)

	for _, size := range []int{0, 1, 1 << 20, (1 << 20) + 1} {
		src := filepath.Join(dirA, fmt.Sprintf("src-%d.bin", size))
		data := writeFile(t, src, size)
		dst := filepath.Join(dirB, fmt.Sprintf("dst-%d.bin", size))

		tr, err := a.App.Files.Push(context.Background(), file.Request{
			Target:     "db-host",
			TargetPath: dst,
			LocalPath:  src,
			Wait:       true,
		})
		if err != nil {
			t.Fatalf("push %d bytes: %v", size, err)
		}
		if tr.State != file.StateDone {
			t.Fatalf("push %d bytes: state %s (%+v)", size, tr.State, tr.Error)
		}
		if tr.BytesTransferred != uint64(size) {
			t.Fatalf("push %d bytes: transferred %d", size, tr.BytesTransferred)
		}
		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("read %s: %v", dst, err)
		}
		if sha256Hex(got) != sha256Hex(data) {
			t.Fatalf("push %d bytes: content mismatch", size)
		}

		back := filepath.Join(dirA, fmt.Sprintf("back-%d.bin", size))
		tr2, err := a.App.Files.Pull(context.Background(), file.Request{
			Target:     "db-host",
			TargetPath: dst,
			LocalPath:  back,
			Wait:       true,
		})
		if err != nil {
			t.Fatalf("pull %d bytes: %v", size, err)
		}
		if tr2.State != file.StateDone {
			t.Fatalf("pull %d bytes: state %s (%+v)", size, tr2.State, tr2.Error)
		}
		pulled, err := os.ReadFile(back)
		if err != nil {
			t.Fatalf("read %s: %v", back, err)
		}
		if sha256Hex(pulled) != sha256Hex(data) {
			t.Fatalf("pull %d bytes: content mismatch", size)
		}

		for _, p := range []string{dst + ".tun-part", dst + ".tun-part.idx", back + ".tun-part", back + ".tun-part.idx"} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("temporary file %s must not remain", p)
			}
		}
	}
}

// Two transfers must never write the same destination at the same time.
func TestFileConcurrentWritesToTheSamePath(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	src1 := filepath.Join(dirA, "one.bin")
	writeFile(t, src1, 2<<20)
	src2 := filepath.Join(dirA, "two.bin")
	writeFile(t, src2, 4096)
	dst := filepath.Join(dirB, "shared.bin")

	// A slow transfer keeps the destination busy.
	slow, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src1,
		RateLimit:  "1KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatalf("slow push: %v", err)
	}
	testutil.WaitFor(t, "the destination is being written", func() bool {
		_, err := os.Stat(dst + ".tun-part")
		return err == nil
	})

	_, err = a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src2,
		Wait:       true,
	})
	var apiErr *file.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "file_exists" {
		t.Fatalf("want file_exists, got %v (%T)", err, err)
	}

	if _, err := a.App.Files.Cancel(slow.ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
}

// --max-transfers bounds the number of transfers in flight.
func TestFileMaxTransfersLimit(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	c := testutil.NewTrustCluster(t, "client-a", "db-host")
	a := c.Node("client-a", testutil.NodeOptions{
		FileLocal: []string{dirA + ":rw"},
		Extra:     func(cfg *app.Config) { cfg.FileMaxTransfers = 1 },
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

	src1 := filepath.Join(dirA, "one.bin")
	writeFile(t, src1, 2<<20)
	src2 := filepath.Join(dirA, "two.bin")
	writeFile(t, src2, 4096)

	slow, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "slow.bin"),
		LocalPath:  src1,
		RateLimit:  "1KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatalf("slow push: %v", err)
	}
	testutil.WaitFor(t, "the slow transfer is running", func() bool {
		tr, ok := a.App.Files.Get(slow.ID)
		return ok && tr.State == file.StateRunning && tr.BytesTransferred > 0
	})

	_, err = a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "second.bin"),
		LocalPath:  src2,
		Wait:       true,
	})
	var apiErr *file.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "file_limit" {
		t.Fatalf("want file_limit, got %v (%T)", err, err)
	}

	if _, err := a.App.Files.Cancel(slow.ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	// The slot must be free again.
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "third.bin"),
		LocalPath:  src2,
		Wait:       true,
	}); err != nil {
		t.Fatalf("the transfer slot must be free after the cancel: %v", err)
	}
}

// A resume must rehash the temporary file and resend whatever no longer
// verifies, instead of trusting it.
func TestFileResumeAfterPartCorruption(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	src := filepath.Join(dirA, "src.bin")
	data := writeFile(t, src, 2<<20)
	dst := filepath.Join(dirB, "dst.bin")
	part := dst + ".tun-part"

	slow, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src,
		RateLimit:  "1KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatalf("slow push: %v", err)
	}
	testutil.WaitFor(t, "the first chunk landed", func() bool {
		info, err := os.Stat(part)
		return err == nil && info.Size() >= 1<<20
	})
	if _, err := a.App.Files.Pause(slow.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}

	// Corrupt the prefix that was already verified.
	f, err := os.OpenFile(part, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xff}, 0); err != nil {
		t.Fatal(err)
	}
	f.Close()

	tr, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: dst,
		LocalPath:  src,
		Resume:     true,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if tr.State != file.StateDone {
		t.Fatalf("resume state = %s (%+v)", tr.State, tr.Error)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read resumed file: %v", err)
	}
	if sha256Hex(got) != sha256Hex(data) {
		t.Fatal("the resumed file does not match the source")
	}
	for _, p := range []string{part, part + ".idx"} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("temporary file %s must not remain", p)
		}
	}
}

// Cancelling an old record must not release the path of a transfer that is
// still running.
func TestCancelOfAnOldRecordDoesNotStealThePathLock(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	src := filepath.Join(dirA, "src.bin")
	writeFile(t, src, 2<<20)

	// An old transfer on the same local path that fails.
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "missing-dir", "x.bin"),
		LocalPath:  src,
		Wait:       true,
	}); err == nil {
		t.Fatal("the transfer into a missing directory must fail")
	}
	oldID := ""
	for _, tr := range a.App.Files.List(file.Filter{}) {
		if tr.State == file.StateFailed {
			oldID = tr.ID
		}
	}
	if oldID == "" {
		t.Fatal("no failed record to cancel")
	}

	// A slow transfer that keeps the local path locked.
	slow, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "slow.bin"),
		LocalPath:  src,
		RateLimit:  "1KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatalf("slow push: %v", err)
	}
	testutil.WaitFor(t, "the slow transfer is running", func() bool {
		tr, ok := a.App.Files.Get(slow.ID)
		return ok && tr.State == file.StateRunning && tr.BytesTransferred > 0
	})

	if _, err := a.App.Files.Cancel(oldID); err != nil {
		t.Fatalf("cancel the old record: %v", err)
	}

	_, err = a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "third.bin"),
		LocalPath:  src,
		Wait:       true,
	})
	var apiErr *file.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "file_limit" {
		t.Fatalf("the running transfer must still own the path, got %v (%T)", err, err)
	}

	if _, err := a.App.Files.Cancel(slow.ID); err != nil {
		t.Fatalf("cancel the slow transfer: %v", err)
	}
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "fourth.bin"),
		LocalPath:  src,
		Wait:       true,
	}); err != nil {
		t.Fatalf("the path must be free after the owner was cancelled: %v", err)
	}
}

// Cancelling an old record must not delete the temporary files of a transfer
// that is still writing the same path.
func TestCancelOfAnOldRecordKeepsAnotherTransfersPartFile(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	remote := filepath.Join(dirB, "remote.bin")
	writeFile(t, remote, 2<<20)
	local := filepath.Join(dirA, "landed.bin")
	part := local + ".tun-part"

	// An old pull on the same local path that fails.
	if _, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "nope.bin"),
		LocalPath:  local,
		Wait:       true,
	}); err == nil {
		t.Fatal("pulling a missing remote file must fail")
	}
	oldID := ""
	for _, tr := range a.App.Files.List(file.Filter{}) {
		if tr.State == file.StateFailed {
			oldID = tr.ID
		}
	}
	if oldID == "" {
		t.Fatal("no failed record to cancel")
	}

	// A slow pull that writes a temporary file next to the local path.
	slow, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: remote,
		LocalPath:  local,
		RateLimit:  "1KiB/s",
		Wait:       false,
	})
	if err != nil {
		t.Fatalf("slow pull: %v", err)
	}
	testutil.WaitFor(t, "the temporary file is being written", func() bool {
		info, err := os.Stat(part)
		return err == nil && info.Size() > 0
	})

	if _, err := a.App.Files.Cancel(oldID); err != nil {
		t.Fatalf("cancel the old record: %v", err)
	}
	if _, err := os.Stat(part); err != nil {
		t.Fatalf("the running transfer lost its temporary file: %v", err)
	}

	if _, err := a.App.Files.Cancel(slow.ID); err != nil {
		t.Fatalf("cancel the slow transfer: %v", err)
	}
	if _, err := os.Stat(part); err == nil {
		t.Fatal("cancelling the owner must remove its temporary files")
	}
}
