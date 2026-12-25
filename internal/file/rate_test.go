package file

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tun/internal/wire"
)

// startAckPeer answers a transfer: it acknowledges the header, drains the
// chunks and answers a trailer with a result, so no timing can leave the
// sender waiting forever. onHeader runs before the acknowledgement is sent,
// which makes it a deterministic point for a test to change the source file.
func startAckPeer(t *testing.T, onHeader func(), onChunk func(n int)) *fakeStream {
	t.Helper()
	ours, peer := newFakeStream()
	go func() {
		chunks := 0
		for {
			typ, body, err := readRecord(peer)
			if err != nil {
				return
			}
			switch typ {
			case RecHeader:
				if onHeader != nil {
					onHeader()
				}
				_ = writeRecord(peer, RecAck, Ack{AcceptedOffset: 0, ChunkSize: wire.FileChunkSize}.Encode())
			case RecChunk:
				chunks++
				if onChunk != nil {
					onChunk(chunks)
				}
			case RecTrailer:
				trailer, err := DecodeTrailer(body)
				if err != nil {
					return
				}
				res := Result{Status: 0, BytesWritten: trailer.TotalSize, Sum: trailer.Sum}
				_ = writeRecord(peer, RecResult, res.Encode())
			}
		}
	}()
	return ours
}

func openSource(t *testing.T, size int) (*os.File, string, Header) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	hdr := Header{
		Size:        uint64(info.Size()),
		MtimeNs:     uint64(info.ModTime().UnixNano()),
		ChunkSize:   wire.FileChunkSize,
		TransferKey: [32]byte{7},
	}
	return f, path, hdr
}

// A rate limit that overflows must be rejected instead of wrapping into an
// effectively unlimited transfer.
func TestParseRateLimitRejectsOverflow(t *testing.T) {
	for _, bad := range []string{
		"18014398509481984GiB", // 2^54 * 2^30 does not fit in 64 bits
		"9223372036854775807GiB",
		"18446744073709551616", // 2^64
		"4611686018427387905",  // 2^62 + 1
	} {
		if got, err := ParseRateLimit(bad); err == nil {
			t.Fatalf("ParseRateLimit(%q) = %d, want an error", bad, got)
		}
	}
	for in, want := range map[string]uint64{
		"4611686018427387904": 1 << 62,
		"4294967296GiB":       1 << 62,
		"1B":                  1,
	} {
		got, err := ParseRateLimit(in)
		if err != nil {
			t.Fatalf("ParseRateLimit(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseRateLimit(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestParseRateLimitForms(t *testing.T) {
	good := map[string]uint64{
		"1B": 1, "1K": 1 << 10, "1M": 1 << 20, "1G": 1 << 30,
		"1KB": 1 << 10, "1MB": 1 << 20, "1GB": 1 << 30,
		"1KiB": 1 << 10, "1MiB": 1 << 20, "1GiB": 1 << 30,
		"1/s": 1, "0MiB": 0, "00": 0, "1MiB/s": 1 << 20,
	}
	for in, want := range good {
		got, err := ParseRateLimit(in)
		if err != nil {
			t.Fatalf("ParseRateLimit(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseRateLimit(%q) = %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{
		" 1MiB", "1MiB ", "1MiBs", "1 MiB", "MiB/s", "1..2", "+1", "1e3", "0x10", "1MiB//s",
	} {
		if got, err := ParseRateLimit(bad); err == nil {
			t.Fatalf("ParseRateLimit(%q) = %d, want an error", bad, got)
		}
	}
}

// A cancelled transfer must not have to sit out a rate limit that would take
// hours to elapse.
func TestSendAbortsWhileWaitingForTheRateLimit(t *testing.T) {
	f, _, hdr := openSource(t, 2<<20)
	defer f.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ours := startAckPeer(t, nil, func(n int) {
		if n == 1 {
			// The first chunk fits in the burst; the second one would sleep
			// for hours at 1 KiB/s.
			cancel()
		}
	})

	done := make(chan error, 1)
	go func() {
		_, err := Send(ctx, ours, f, hdr, SendOptions{RateLimit: 1 << 10, Timeout: time.Minute})
		done <- err
	}()
	select {
	case err := <-done:
		if wire.CodeOf(err) != wire.CodeFileAborted {
			t.Fatalf("want FILE_ABORTED, got %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Send did not abort after the context was cancelled")
	}
}

// A source that shrinks while it is being read must fail the transfer.
func TestSendDetectsSourceShrink(t *testing.T) {
	f, path, hdr := openSource(t, 2<<20)
	defer f.Close()

	ours := startAckPeer(t, func() {
		if err := os.Truncate(path, 1<<20); err != nil {
			t.Error(err)
		}
	}, nil)
	if _, err := Send(context.Background(), ours, f, hdr, SendOptions{Timeout: time.Minute}); wire.CodeOf(err) != wire.CodeFileChanged {
		t.Fatalf("want FILE_CHANGED, got %v", err)
	}
}

// A source that grows while it is being read must fail the transfer instead of
// landing a file that does not match the announced size.
func TestSendDetectsSourceGrowth(t *testing.T) {
	f, path, hdr := openSource(t, 1<<20)
	defer f.Close()

	ours := startAckPeer(t, func() {
		extra, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := extra.Write([]byte("extra")); err != nil {
			t.Error(err)
		}
		extra.Close()
	}, nil)
	if _, err := Send(context.Background(), ours, f, hdr, SendOptions{Timeout: time.Minute}); wire.CodeOf(err) != wire.CodeFileChanged {
		t.Fatalf("want FILE_CHANGED, got %v", err)
	}
}
