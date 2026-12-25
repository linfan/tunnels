package app_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"tun/internal/file"
)

// A symlink must never be able to carry a transfer outside the authorised
// prefixes, on either side of the mesh.
func TestFileSymlinkEscapeIsRefused(t *testing.T) {
	a, _, dirA, dirB := fileCluster(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The target must not serve a symlinked file that leaves its export.
	if err := os.Symlink(secret, filepath.Join(dirB, "escape.txt")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	landed := filepath.Join(dirA, "pulled.txt")
	if _, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "escape.txt"),
		LocalPath:  landed,
		Wait:       true,
	}); err == nil {
		t.Fatal("a symlinked remote file outside the export must be refused")
	} else if apiErr, ok := err.(*file.APIError); !ok || apiErr.Code != "file_not_exported" {
		t.Fatalf("want file_not_exported, got %v (%T)", err, err)
	}
	if _, err := os.Stat(landed); err == nil {
		t.Fatal("a refused pull must not create the local file")
	}

	// The initiator must not read a symlinked source that leaves its local root.
	if err := os.Symlink(secret, filepath.Join(dirA, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.App.Files.Push(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "pushed.txt"),
		LocalPath:  filepath.Join(dirA, "escape.txt"),
		Wait:       true,
	}); err == nil {
		t.Fatal("a symlinked local source outside the local root must be refused")
	} else if apiErr, ok := err.(*file.APIError); !ok || apiErr.Code != "file_local_not_allowed" {
		t.Fatalf("want file_local_not_allowed, got %v (%T)", err, err)
	}
	if _, err := os.Stat(filepath.Join(dirB, "pushed.txt")); err == nil {
		t.Fatal("a refused push must not create the remote file")
	}

	// The initiator must not write through a symlinked parent directory.
	if err := os.Symlink(outside, filepath.Join(dirA, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "escape.txt"),
		LocalPath:  filepath.Join(dirA, "escape-dir", "landed.txt"),
		Wait:       true,
	}); err == nil {
		t.Fatal("a symlinked local parent outside the local root must be refused")
	} else if apiErr, ok := err.(*file.APIError); !ok || apiErr.Code != "file_local_not_allowed" {
		t.Fatalf("want file_local_not_allowed, got %v (%T)", err, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "landed.txt")); err == nil {
		t.Fatal("a refused pull must not write outside the local root")
	}

	// A symlink that stays inside the export still works.
	real := filepath.Join(dirB, "real.txt")
	if err := os.WriteFile(real, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dirB, "inside.txt")); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(dirA, "inside.txt")
	tr, err := a.App.Files.Pull(context.Background(), file.Request{
		Target:     "db-host",
		TargetPath: filepath.Join(dirB, "inside.txt"),
		LocalPath:  inside,
		Wait:       true,
	})
	if err != nil {
		t.Fatalf("a symlink inside the export must be served: %v", err)
	}
	if tr.State != file.StateDone {
		t.Fatalf("state = %s (%+v)", tr.State, tr.Error)
	}
	got, err := os.ReadFile(inside)
	if err != nil || string(got) != "payload" {
		t.Fatalf("pulled content = %q, %v", got, err)
	}
}
