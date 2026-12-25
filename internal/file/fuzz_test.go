package file

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"tun/internal/wire"
)

// The record reader must never panic and must never hand out a body larger
// than the record limit.
func FuzzReadRecord(f *testing.F) {
	f.Add([]byte{0x01, 0, 0, 0, 4, 1, 2, 3, 4})
	f.Add([]byte{0x03, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		typ, body, err := readRecord(bytes.NewReader(data))
		if err == nil {
			if len(body) > MaxRecordLen {
				t.Fatalf("record %d returned %d bytes, limit is %d", typ, len(body), MaxRecordLen)
			}
		}
	})
}

// Every record decoder must reject malformed input without panicking.
func FuzzDecodeRecords(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 68))
	f.Add(make([]byte, 36))
	f.Fuzz(func(t *testing.T, data []byte) {
		if h, err := DecodeHeader(data); err == nil && h.ChunkSize != wire.FileChunkSize {
			t.Fatalf("accepted a header with chunk size %d", h.ChunkSize)
		}
		if a, err := DecodeAck(data); err == nil && a.ChunkSize != wire.FileChunkSize {
			t.Fatalf("accepted an ack with chunk size %d", a.ChunkSize)
		}
		if c, err := DecodeChunk(data); err == nil && uint32(len(c.Data)) > wire.FileChunkSize {
			t.Fatalf("accepted a chunk of %d bytes", len(c.Data))
		}
		if _, err := DecodeTrailer(data); err != nil {
			return
		}
		if _, err := DecodeResult(data); err != nil {
			return
		}
	})
}

func FuzzParseRateLimit(f *testing.F) {
	for _, seed := range []string{"", "0", "1MiB/s", "512KiB", "1B", "abc", "18014398509481984GiB"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseRateLimit(s)
		if err != nil {
			return
		}
		if v > 1<<62 {
			t.Fatalf("ParseRateLimit(%q) = %d, above the cap", s, v)
		}
	})
}

func FuzzParseRule(f *testing.F) {
	for _, seed := range []string{"/srv/backup:rw", "/srv:ro@a+b", "relative:ro", "", "/:rw"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		rule, err := ParseRule(spec, nil)
		if err != nil {
			return
		}
		if rule.Prefix == "" {
			t.Fatalf("ParseRule(%q) accepted an empty prefix", spec)
		}
		if !PrefixMatch(rule.Prefix, rule.Prefix) {
			t.Fatalf("ParseRule(%q) prefix %q does not match itself", spec, rule.Prefix)
		}
	})
}

func FuzzValidatePath(f *testing.F) {
	for _, seed := range []string{"/srv/data/a.bin", "/", "/a/../b", "relative", "/a\x00b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if err := ValidatePath(p); err != nil {
			return
		}
		if p == "" || len(p) > wire.MaxTransferPathLen || strings.ContainsRune(p, 0) {
			t.Fatalf("ValidatePath(%q) accepted an unusable path", p)
		}
		if !filepath.IsAbs(p) {
			t.Fatalf("ValidatePath(%q) accepted a relative path", p)
		}
	})
}
