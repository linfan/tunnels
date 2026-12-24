package wire

import (
	"bytes"
	"testing"
)

// FuzzReadFrame covers T-39 / L5: random byte streams must never panic, never
// allocate unbounded memory, and must reject over-long length fields before
// allocating.
func FuzzReadFrame(f *testing.F) {
	seed := []*Frame{
		NewDataFrame(1, []byte("hello"), false),
		NewWindowUpdate(3, 100),
		NewPing(1, 2),
		NewRST(5, CodeFileAborted, "x"),
		{Type: FrameControl, Payload: []byte("body")},
	}
	for _, fr := range seed {
		b, err := fr.Encode()
		if err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := ReadFrame(bytes.NewReader(data))
		if err != nil {
			return
		}
		if err := fr.Validate(); err != nil {
			t.Fatalf("decoded frame failed validation: %v", err)
		}
		if len(fr.Payload) > MaxControlPayload {
			t.Fatalf("payload too large: %d", len(fr.Payload))
		}
	})
}

// FuzzDecodeEnvelope checks the control envelope decoder.
func FuzzDecodeEnvelope(f *testing.F) {
	env := NewLinkLocalEnvelope(KindNotice, []byte(`{"level":"warn"}`))
	if b, err := env.Encode(); err == nil {
		f.Add(b)
	}
	f.Add([]byte{0x01, 0x00, 0x00, 0x10, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		e, n, err := DecodeEnvelope(data)
		if err != nil {
			return
		}
		if n <= 0 || n > len(data) {
			t.Fatalf("consumed %d of %d bytes", n, len(data))
		}
		if len(e.Body) > MaxEnvelopeBody {
			t.Fatalf("body too large: %d", len(e.Body))
		}
		raw, err := e.Encode()
		if err != nil {
			t.Fatalf("re-encode failed: %v", err)
		}
		if len(raw) != n {
			t.Fatalf("re-encode length %d != %d", len(raw), n)
		}
	})
}

// FuzzDecodeOpenReq checks the OPEN payload decoder.
func FuzzDecodeOpenReq(f *testing.F) {
	req := newTestOpen(f)
	if b, err := req.UnsignedBytes(); err == nil {
		f.Add(append(b, make([]byte, SignatureLen)...))
	}
	f.Add([]byte{1, 0, 1, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		o, unsigned, err := DecodeOpenReq(data)
		if err != nil {
			return
		}
		if len(unsigned) != len(data)-SignatureLen {
			t.Fatalf("unsigned prefix length %d for %d bytes", len(unsigned), len(data))
		}
		if len(o.Path) < 1 || len(o.Path) > MaxPathLen {
			t.Fatalf("path length %d", len(o.Path))
		}
		if len(o.MetaBox) > MaxMetaBoxLen {
			t.Fatalf("meta box length %d", len(o.MetaBox))
		}
	})
}

// FuzzDecodeBatch checks sync_batch concatenation handling.
func FuzzDecodeBatch(f *testing.F) {
	env := NewLinkLocalEnvelope(KindSyncDone, []byte(`{"records":1}`))
	if b, err := env.Encode(); err == nil {
		f.Add(b)
		f.Add(append(append([]byte(nil), b...), b...))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		envs, dropped := DecodeBatch(data)
		if dropped < 0 || dropped > 1 {
			t.Fatalf("unexpected dropped count %d", dropped)
		}
		for _, e := range envs {
			if len(e.Body) > MaxEnvelopeBody {
				t.Fatalf("body too large")
			}
		}
	})
}

// FuzzValidTransferPath checks path validation boundaries.
func FuzzValidTransferPath(f *testing.F) {
	for _, p := range []string{"/srv/a", "../x", "/a/../b", "", "/"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if ValidTransferPath(p) {
			if len(p) > MaxTransferPathLen {
				t.Fatalf("accepted over-long path of %d bytes", len(p))
			}
			if bytes.ContainsRune([]byte(p), 0) {
				t.Fatal("accepted a path containing NUL")
			}
		}
	})
}
