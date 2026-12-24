package file

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"tun/internal/wire"
)

func TestRecordRoundTrips(t *testing.T) {
	var buf bytes.Buffer
	hdr := Header{Size: 42, MtimeNs: 7, ChunkSize: wire.FileChunkSize, Offset: 0, RateLimit: 1 << 20}
	if err := writeRecord(&buf, RecHeader, hdr.Encode()); err != nil {
		t.Fatal(err)
	}
	typ, body, err := readRecord(&buf)
	if err != nil || typ != RecHeader {
		t.Fatalf("read header: %v %d", err, typ)
	}
	got, err := DecodeHeader(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Size != hdr.Size || got.MtimeNs != hdr.MtimeNs || got.RateLimit != hdr.RateLimit {
		t.Fatalf("header mismatch: %+v", got)
	}

	ack := Ack{AcceptedOffset: 2 * uint64(wire.FileChunkSize), ChunkSize: wire.FileChunkSize, Flags: AckResumed}
	buf.Reset()
	if err := writeRecord(&buf, RecAck, ack.Encode()); err != nil {
		t.Fatal(err)
	}
	typ, body, err = readRecord(&buf)
	if err != nil || typ != RecAck {
		t.Fatalf("read ack: %v", err)
	}
	gotAck, err := DecodeAck(body)
	if err != nil || gotAck != ack {
		t.Fatalf("ack mismatch: %+v %v", gotAck, err)
	}

	chunk := Chunk{Index: 3, Sum: sha256.Sum256([]byte("data")), Data: []byte("data")}
	buf.Reset()
	if err := writeRecord(&buf, RecChunk, chunk.Encode()); err != nil {
		t.Fatal(err)
	}
	typ, body, err = readRecord(&buf)
	if err != nil || typ != RecChunk {
		t.Fatalf("read chunk: %v", err)
	}
	gotChunk, err := DecodeChunk(body)
	if err != nil || gotChunk.Index != 3 || !bytes.Equal(gotChunk.Data, chunk.Data) || gotChunk.Sum != chunk.Sum {
		t.Fatalf("chunk mismatch: %+v %v", gotChunk, err)
	}

	trailer := Trailer{TotalSize: 99, Sum: sha256.Sum256([]byte("x")), MtimeNs: 5}
	buf.Reset()
	if err := writeRecord(&buf, RecTrailer, trailer.Encode()); err != nil {
		t.Fatal(err)
	}
	_, body, err = readRecord(&buf)
	if err != nil {
		t.Fatal(err)
	}
	gotTrailer, err := DecodeTrailer(body)
	if err != nil || gotTrailer.TotalSize != 99 {
		t.Fatalf("trailer mismatch: %+v %v", gotTrailer, err)
	}

	res := Result{Status: 0, BytesWritten: 99, Sum: trailer.Sum}
	buf.Reset()
	if err := writeRecord(&buf, RecResult, res.Encode()); err != nil {
		t.Fatal(err)
	}
	_, body, err = readRecord(&buf)
	if err != nil {
		t.Fatal(err)
	}
	gotRes, err := DecodeResult(body)
	if err != nil || gotRes.BytesWritten != 99 || gotRes.Sum != res.Sum {
		t.Fatalf("result mismatch: %+v %v", gotRes, err)
	}
}

func TestRecordRejectsMalformed(t *testing.T) {
	// length field larger than the limit must be rejected before allocating
	hdr := []byte{RecChunk, 0xff, 0xff, 0xff, 0xff}
	if _, _, err := readRecord(bytes.NewReader(hdr)); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("want PROTOCOL_ERROR, got %v", err)
	}
	// truncated record
	if _, _, err := readRecord(bytes.NewReader([]byte{RecChunk, 0, 0, 0, 4, 1, 2})); err == nil {
		t.Fatal("a truncated record must fail")
	}
	if _, err := DecodeHeader([]byte{1, 2, 3}); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("malformed header must be rejected: %v", err)
	}
	if _, err := DecodeAck([]byte{1}); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("malformed ack must be rejected: %v", err)
	}
	if _, err := DecodeChunk([]byte{1}); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("malformed chunk must be rejected: %v", err)
	}
	if _, err := DecodeTrailer([]byte{1}); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("malformed trailer must be rejected: %v", err)
	}
	if _, err := DecodeResult([]byte{1}); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("malformed result must be rejected: %v", err)
	}
	// wrong chunk size in the header
	bad := Header{ChunkSize: 4096}
	if _, err := DecodeHeader(bad.Encode()); wire.CodeOf(err) != wire.CodeProtocolError {
		t.Fatalf("chunk size must be fixed: %v", err)
	}
}

func TestParseRateLimit(t *testing.T) {
	cases := map[string]uint64{
		"":         0,
		"0":        0,
		"1048576":  1 << 20,
		"1MiB/s":   1 << 20,
		"512KiB":   512 << 10,
		"2MiB/s":   2 << 20,
		"1MB":      1 << 20,
		"100B/s":   100,
	}
	for in, want := range cases {
		got, err := ParseRateLimit(in)
		if err != nil {
			t.Fatalf("ParseRateLimit(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseRateLimit(%q) = %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{"-1", "abc", "1.5MiB", "MiB", "1XiB"} {
		if _, err := ParseRateLimit(bad); err == nil {
			t.Fatalf("ParseRateLimit(%q) must fail", bad)
		}
	}
}

func TestValidatePath(t *testing.T) {
	for _, good := range []string{"/srv/data/a.bin", "/", "/a"} {
		if err := ValidatePath(good); err != nil {
			t.Fatalf("%q must be valid: %v", good, err)
		}
	}
	for _, bad := range []string{"", "relative/path", "/srv/../etc/passwd", "/a/..", "/a\x00b", string(make([]byte, 1025))} {
		if err := ValidatePath(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestPrefixMatch(t *testing.T) {
	if !PrefixMatch("/srv/data", "/srv/data/x") {
		t.Fatal("child path must match")
	}
	if !PrefixMatch("/srv/data", "/srv/data") {
		t.Fatal("the prefix itself must match")
	}
	if PrefixMatch("/srv/data", "/srv/database/x") {
		t.Fatal("prefix match must respect component boundaries")
	}
	if PrefixMatch("/srv/data", "/srv/other") {
		t.Fatal("unrelated path must not match")
	}
}

func TestParseRuleAndPolicy(t *testing.T) {
	ro, err := ParseRule("/srv/pub:ro", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ro.Write {
		t.Fatal("ro rule must not allow writes")
	}
	rw, err := ParseRule("/srv/backup:rw@client-a+client-b", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rw.Write || len(rw.From) != 2 {
		t.Fatalf("rule = %+v", rw)
	}

	for _, bad := range []string{"relative:ro", "/srv:x", "/srv:rw@bad name", ""} {
		if _, err := ParseRule(bad, nil); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
	if _, err := ParseRule("/srv:rw@client-a", []string{"client-b"}); err == nil {
		t.Fatal("inline and flag sources must conflict")
	}

	p := &Policy{Exports: []Rule{ro, rw}, Local: []Rule{ro}}
	if !p.AuthorizeRemote("/srv/pub/a", false, "anyone") {
		t.Fatal("read must be allowed")
	}
	if p.AuthorizeRemote("/srv/pub/a", true, "anyone") {
		t.Fatal("write must be denied on a read only rule")
	}
	if !p.AuthorizeRemote("/srv/backup/a", true, "client-a") {
		t.Fatal("write must be allowed for a listed source")
	}
	if p.AuthorizeRemote("/srv/backup/a", true, "client-z") {
		t.Fatal("an unlisted source must be denied")
	}
	if p.AuthorizeRemote("/srv/other/a", false, "client-a") {
		t.Fatal("an unexported prefix must be denied")
	}
	if !p.AuthorizeLocal("/srv/pub/a", false) {
		t.Fatal("local read must be allowed")
	}
	if p.AuthorizeLocal("/srv/pub/a", true) {
		t.Fatal("local write must be denied on a read only rule")
	}
	// Default zero trust.
	empty := &Policy{}
	if empty.AuthorizeRemote("/srv/x", false, "a") || empty.AuthorizeLocal("/srv/x", false) {
		t.Fatal("an empty policy must deny everything")
	}
}

func TestValidTransferID(t *testing.T) {
	if !ValidTransferID("t_0123456789abcdef0123456789abcdef") {
		t.Fatal("valid id rejected")
	}
	for _, bad := range []string{"", "t_", "t_0123", "x_0123456789abcdef0123456789abcdef", "t_0123456789ABCDEF0123456789abcdef"} {
		if ValidTransferID(bad) {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}
