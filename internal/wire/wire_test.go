package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []*Frame{
		NewDataFrame(7, []byte("hello"), true),
		NewWindowUpdate(9, 1024),
		NewConnWindow(4096),
		NewPing(1, 2),
		{Type: FramePong, Payload: make([]byte, 16)},
		NewRST(11, CodeFileAborted, "aborted"),
		NewGoaway(CodeGoaway, "bye"),
		{Type: FrameOpen, StreamID: 1, Payload: []byte("open")},
		{Type: FrameOpenAck, StreamID: 1, Payload: []byte("ack")},
	}
	for _, f := range cases {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatalf("encode %v: %v", f.Type, err)
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("decode %v: %v", f.Type, err)
		}
		if got.Type != f.Type || got.Flags != f.Flags || got.StreamID != f.StreamID || !bytes.Equal(got.Payload, f.Payload) {
			t.Fatalf("round trip mismatch: %+v vs %+v", got, f)
		}
		if buf.Len() != 0 {
			t.Fatalf("decoder consumed %d extra bytes", buf.Len())
		}
	}
}

func TestFrameHeaderRules(t *testing.T) {
	hdr := func(typ uint8, flags uint8, stream uint32, length uint32) []byte {
		b := make([]byte, HeaderLen+int(length))
		b[0] = typ
		b[1] = flags
		binary.BigEndian.PutUint32(b[4:8], stream)
		binary.BigEndian.PutUint32(b[8:12], length)
		return b
	}
	tests := []struct {
		name string
		in   []byte
		code uint32
	}{
		{"reserved bits set", hdr(uint8(FrameData), 0, 1, 0), CodeBadFrame},
		{"unknown frame type", hdr(0x7f, 0, 1, 0), CodeUnknownFrame},
		{"control on non-zero stream", hdr(uint8(FrameControl), 0, 5, 0), CodeBadFrame},
		{"data on stream zero", hdr(uint8(FrameData), 0, 0, 0), CodeBadFrame},
		{"undefined flags", hdr(uint8(FramePing), 0x04, 0, 0), CodeBadFrame},
		{"open ack flags must be zero", hdr(uint8(FrameOpenAck), 1, 3, 0), CodeBadFrame},
		{"payload over limit", hdr(uint8(FrameData), 0, 1, MaxDataPayload+1), CodeBadFrame},
		{"window payload length", hdr(uint8(FrameWindowUpdate), 0, 1, 3), CodeBadFrame},
		{"ping payload length", hdr(uint8(FramePing), 0, 0, 8), CodeBadFrame},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "reserved bits set" {
				tc.in[2] = 1
			}
			_, err := ReadFrame(bytes.NewReader(tc.in))
			if err == nil {
				t.Fatal("expected error")
			}
			if CodeOf(err) != tc.code {
				t.Fatalf("got code %d (%v), want %d", CodeOf(err), err, tc.code)
			}
		})
	}
}

// T-23: a truncated frame must not allocate a large buffer.
func TestTruncatedFrameNoLargeAllocation(t *testing.T) {
	hdr := make([]byte, HeaderLen)
	hdr[0] = uint8(FrameData)
	binary.BigEndian.PutUint32(hdr[4:8], 1)
	binary.BigEndian.PutUint32(hdr[8:12], MaxDataPayload)
	r := &countingReader{r: bytes.NewReader(append(hdr, 1, 2, 3))}
	if _, err := ReadFrame(r); !errors.Is(err, ErrShortRead) {
		t.Fatalf("want ErrShortRead, got %v", err)
	}
	if r.n > HeaderLen+3 {
		t.Fatalf("read %d bytes, expected at most %d", r.n, HeaderLen+3)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestOversizedPayloadRejectedBeforeAllocation(t *testing.T) {
	hdr := make([]byte, HeaderLen)
	hdr[0] = uint8(FrameControl)
	binary.BigEndian.PutUint32(hdr[8:12], MaxControlPayload+1)
	r := &countingReader{r: bytes.NewReader(hdr)}
	if _, err := ReadFrame(r); CodeOf(err) != CodeBadFrame {
		t.Fatalf("want BAD_FRAME, got %v", err)
	}
	if r.n != HeaderLen {
		t.Fatalf("read %d bytes, expected only the header", r.n)
	}
}

func TestCodedPayload(t *testing.T) {
	f := NewRST(3, CodeTargetConnectFailed, "connect failed")
	code, msg, err := CodedPayload(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if code != CodeTargetConnectFailed || msg != "connect failed" {
		t.Fatalf("got %d %q", code, msg)
	}
	// length field lying about the message size must be rejected
	bad := append([]byte(nil), f.Payload...)
	binary.BigEndian.PutUint16(bad[4:6], uint16(len(msg)+1))
	if _, _, err := CodedPayload(bad); CodeOf(err) != CodeBadFrame {
		t.Fatalf("want BAD_FRAME, got %v", err)
	}
}

func TestEnvelopeRoundTripAndSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"origin":"abc"}`)
	env := NewSignedEnvelope(KindLSA, body, priv)
	raw, err := env.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := DecodeEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(raw) {
		t.Fatalf("consumed %d of %d", n, len(raw))
	}
	if got.Kind != KindLSA || got.TTL != InitialTTL || !bytes.Equal(got.Body, body) {
		t.Fatalf("decoded envelope mismatch: %+v", got)
	}
	if !VerifyControl(got.Kind, got.Body, got.Sig, pub) {
		t.Fatal("signature must verify")
	}
	// Cross-type replay must fail: same body, different kind.
	if VerifyControl(KindMapAdd, got.Body, got.Sig, pub) {
		t.Fatal("signature must not verify for another kind")
	}
	// Tampered body must fail.
	tampered := append([]byte(nil), got.Body...)
	tampered[0] ^= 0xff
	if VerifyControl(got.Kind, tampered, got.Sig, pub) {
		t.Fatal("tampered body must not verify")
	}
}

func TestEnvelopeRejectsBadLengths(t *testing.T) {
	raw := make([]byte, envelopeHeaderLen)
	binary.BigEndian.PutUint32(raw[4:8], MaxEnvelopeBody+1)
	if _, _, err := DecodeEnvelope(raw); CodeOf(err) != CodeLSAInvalid {
		t.Fatalf("want LSA_INVALID, got %v", err)
	}
	if _, _, err := DecodeEnvelope(raw[:4]); !errors.Is(err, ErrShortRead) {
		t.Fatalf("want ErrShortRead, got %v", err)
	}
	// signed flag without a signature
	raw = make([]byte, envelopeHeaderLen)
	raw[1] = EnvelopeFlagSigned
	if _, _, err := DecodeEnvelope(raw); !errors.Is(err, ErrShortRead) {
		t.Fatalf("want ErrShortRead, got %v", err)
	}
}

func TestBatchKeepsValidRecords(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	var envs []*Envelope
	for i := 0; i < 3; i++ {
		envs = append(envs, NewSignedEnvelope(KindMapAdd, []byte(`{"seq":1}`), priv))
	}
	raw, err := EncodeBatch(envs)
	if err != nil {
		t.Fatal(err)
	}
	got, dropped := DecodeBatch(raw)
	if dropped != 0 || len(got) != 3 {
		t.Fatalf("got %d envelopes, %d dropped", len(got), dropped)
	}
	// A trailing partial record must be dropped without losing the good ones.
	got, dropped = DecodeBatch(raw[:len(raw)-10])
	if len(got) != 2 || dropped != 1 {
		t.Fatalf("got %d envelopes, %d dropped", len(got), dropped)
	}
}

func newTestOpen(t testing.TB) *OpenReq {
	t.Helper()
	id1 := NodeIDFromPublicKey(ed25519.PublicKey(make([]byte, 32)))
	id2 := NodeID{1, 2, 3}
	return &OpenReq{
		Version:    ProtoVersion,
		Proto:      ProtoTCP,
		Path:       []NodeID{id1, id2},
		TargetName: "db-host",
		OpenID:     42,
		TraceID:    99,
		TargetHost: "127.0.0.1",
		TargetPort: 5432,
	}
}

func TestOpenReqRoundTripAndSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	req := newTestOpen(t)
	req.Path[0] = NodeIDFromPublicKey(pub)
	if err := SignOpen(req, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, unsigned, err := DecodeOpenReq(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.TargetHost != "127.0.0.1" || got.TargetPort != 5432 || got.TargetName != "db-host" {
		t.Fatalf("decoded mismatch: %+v", got)
	}
	if !VerifyOpenSig(unsigned, got.Sig, pub) {
		t.Fatal("open signature must verify")
	}
	// A relay that edits a signed field must invalidate the signature.
	tampered := append([]byte(nil), unsigned...)
	tampered[len(tampered)-1] ^= 0x01
	if VerifyOpenSig(tampered, got.Sig, pub) {
		t.Fatal("tampered open request must not verify")
	}
	// A different key must not verify (T-158).
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyOpenSig(unsigned, got.Sig, other) {
		t.Fatal("signature must not verify under another key")
	}
}

func TestOpenReqFileBlock(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	req := newTestOpen(t)
	req.Proto = ProtoFile
	req.TargetHost, req.TargetPort = "", 0
	req.File = &FileReq{
		Mode:        FileModePush,
		Flags:       FileReqResume,
		Path:        "/srv/backup/db.sql",
		Offset:      2 * uint64(FileChunkSize),
		ChunkSize:   FileChunkSize,
		RateLimit:   1 << 20,
		TransferKey: FileTransferKey(FileModePush, req.Path[0], req.Path[1], "/tmp/a", "/srv/backup/db.sql"),
	}
	if err := SignOpen(req, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := DecodeOpenReq(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.File == nil || got.File.Path != "/srv/backup/db.sql" || got.File.Offset != 2*uint64(FileChunkSize) {
		t.Fatalf("file block mismatch: %+v", got.File)
	}
	if got.File.TransferKey != req.File.TransferKey {
		t.Fatal("transfer key mismatch")
	}
}

func TestOpenReqE2EBlock(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	req := newTestOpen(t)
	req.E2EFlags = E2EFlagPresent
	req.TargetHost, req.TargetPort = "", 0
	req.MetaBox = []byte("sealed-meta")
	if err := SignOpen(req, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, unsigned, err := DecodeOpenReq(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.E2EPresent() || got.TargetHost != "" || !bytes.Equal(got.MetaBox, []byte("sealed-meta")) {
		t.Fatalf("e2e block mismatch: %+v", got)
	}
	if !VerifyOpenSig(unsigned, got.Sig, pubOf(priv)) {
		t.Fatal("e2e open signature must verify")
	}
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey { return priv.Public().(ed25519.PublicKey) }

func TestOpenReqRejectsInvalidInput(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	base := func() []byte {
		req := newTestOpen(t)
		if err := SignOpen(req, priv); err != nil {
			t.Fatal(err)
		}
		raw, err := req.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	t.Run("duplicate path node", func(t *testing.T) {
		req := newTestOpen(t)
		req.Path = []NodeID{req.Path[0], req.Path[0]}
		if err := SignOpen(req, priv); err == nil {
			t.Fatal("expected encode failure")
		}
	})
	t.Run("too many hops", func(t *testing.T) {
		req := newTestOpen(t)
		for i := 0; i < MaxPathLen; i++ {
			req.Path = append(req.Path, NodeID{byte(i + 10)})
		}
		if _, err := req.UnsignedBytes(); CodeOf(err) != CodeTooManyHops {
			t.Fatalf("want TOO_MANY_HOPS, got %v", err)
		}
	})
	t.Run("zero target port", func(t *testing.T) {
		req := newTestOpen(t)
		req.TargetPort = 0
		if _, err := req.UnsignedBytes(); err == nil {
			t.Fatal("expected failure")
		}
	})
	t.Run("invalid name", func(t *testing.T) {
		req := newTestOpen(t)
		req.TargetName = "bad name"
		if _, err := req.UnsignedBytes(); CodeOf(err) != CodeProtocolError {
			t.Fatalf("want PROTOCOL_ERROR, got %v", err)
		}
	})
	t.Run("bad version", func(t *testing.T) {
		raw := base()
		raw[0] = 2
		if _, _, err := DecodeOpenReq(raw); CodeOf(err) != CodeProtocolError {
			t.Fatalf("want PROTOCOL_ERROR, got %v", err)
		}
	})
	t.Run("bad proto", func(t *testing.T) {
		raw := base()
		raw[2] = 9
		if _, _, err := DecodeOpenReq(raw); CodeOf(err) != CodeProtocolError {
			t.Fatalf("want PROTOCOL_ERROR, got %v", err)
		}
	})
	t.Run("truncated", func(t *testing.T) {
		raw := base()
		if _, _, err := DecodeOpenReq(raw[:20]); CodeOf(err) != CodeProtocolError {
			t.Fatalf("want PROTOCOL_ERROR, got %v", err)
		}
	})
	t.Run("trailing bytes", func(t *testing.T) {
		raw := base()
		extra := append(append([]byte(nil), raw[:len(raw)-SignatureLen]...), make([]byte, SignatureLen+1)...)
		if _, _, err := DecodeOpenReq(extra); CodeOf(err) != CodeProtocolError {
			t.Fatalf("want PROTOCOL_ERROR, got %v", err)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		if _, _, err := DecodeOpenReq(make([]byte, MaxOpenPayload+1)); CodeOf(err) != CodeProtocolError {
			t.Fatalf("want PROTOCOL_ERROR, got %v", err)
		}
	})
}

func TestValidTransferPath(t *testing.T) {
	good := []string{"/srv/data/a.bin", "/", `C:\srv\data`, "/srv/data/.hidden"}
	bad := []string{"", "relative/path", "/srv/../etc/passwd", "/srv/..", "/a\x00b", string(make([]byte, 1025))}
	for _, p := range good {
		if !ValidTransferPath(p) {
			t.Fatalf("%q should be valid", p)
		}
	}
	for _, p := range bad {
		if ValidTransferPath(p) {
			t.Fatalf("%q should be invalid", p)
		}
	}
}

func TestOpenAckRoundTrip(t *testing.T) {
	a := &OpenAck{Code: CodePortNotExported, Msg: "not exported", InitialWindow: 512 << 10, E2EFlags: AckE2EOK}
	raw, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeOpenAck(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != a.Code || got.Msg != a.Msg || got.InitialWindow != a.InitialWindow || got.E2EFlags != a.E2EFlags {
		t.Fatalf("mismatch: %+v", got)
	}
	if _, err := DecodeOpenAck(raw[:5]); CodeOf(err) != CodeProtocolError {
		t.Fatalf("want PROTOCOL_ERROR, got %v", err)
	}
}

func TestIdentityDerivations(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := NodeIDFromPublicKey(pub)
	if len(id.String()) != 32 {
		t.Fatalf("node id must be 32 hex chars, got %q", id.String())
	}
	parsed, err := ParseNodeID(id.String())
	if err != nil || parsed != id {
		t.Fatalf("node id round trip failed: %v", err)
	}
	if _, err := ParseNodeID("zz"); err == nil {
		t.Fatal("expected parse error")
	}
	if len(FingerprintFromPublicKey(pub)) != 64 {
		t.Fatal("fingerprint must be 64 hex chars")
	}
	if NameHash("a") == NameHash("b") {
		t.Fatal("name hashes must differ")
	}
	// node_id must be the fingerprint prefix
	fp := FingerprintFromPublicKey(pub)
	if fp[:32] != id.String() {
		t.Fatal("node id must be the first 16 bytes of the fingerprint")
	}
}

func TestFileTransferKeyBindsBothSides(t *testing.T) {
	src := NodeID{1}
	dst := NodeID{2}
	base := FileTransferKey(FileModePush, src, dst, "/tmp/a", "/srv/b")
	if base == FileTransferKey(FileModePush, src, dst, "/tmp/a", "/srv/c") {
		t.Fatal("destination path must change the key")
	}
	if base == FileTransferKey(FileModePull, src, dst, "/tmp/a", "/srv/b") {
		t.Fatal("mode must change the key")
	}
	if base == FileTransferKey(FileModePush, dst, src, "/tmp/a", "/srv/b") {
		t.Fatal("node ids must change the key")
	}
}

func TestAPICodeNames(t *testing.T) {
	if got := APICode(CodeLocalPortInUse); got != "local_port_in_use" {
		t.Fatalf("got %q", got)
	}
	if got := APICode(CodeFileDiscard); got != "file_discard" {
		t.Fatalf("got %q", got)
	}
	if got := APICode(9999); got != "internal" {
		t.Fatalf("unknown codes must map to internal, got %q", got)
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"a", "client-a", "A.b_c", "x" + string(make([]byte, 0))} {
		if !ValidName(n) {
			t.Fatalf("%q should be valid", n)
		}
	}
	for _, n := range []string{"", "-abc", ".abc", "a b", "a/b", string(make([]byte, 64))} {
		if ValidName(n) {
			t.Fatalf("%q should be invalid", n)
		}
	}
	// names are case sensitive: Prod and prod coexist (T-66)
	if !ValidName("Prod") || !ValidName("prod") {
		t.Fatal("both casings must be valid")
	}
}
