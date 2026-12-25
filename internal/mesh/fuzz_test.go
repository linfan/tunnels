package mesh

import (
	"testing"

	"tun/internal/wire"
)

// Record parsing must never panic, whatever a peer sends.
func FuzzParseRecord(f *testing.F) {
	f.Add(uint8(wire.KindLSA), []byte(`{"origin":"00000000000000000000000000000000","epoch":"e","seq":1,"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:01:00Z","name":"node-a"}`))
	f.Add(uint8(wire.KindMapAdd), []byte(`{}`))
	f.Add(uint8(wire.KindMapDel), []byte(`{"origin":"x"}`))
	f.Add(uint8(wire.KindNameConflict), []byte(`[]`))
	f.Fuzz(func(t *testing.T, kind uint8, body []byte) {
		rec, origin, epoch, err := parseRecord(kind, body)
		if err != nil {
			return
		}
		if rec == nil || origin == "" || epoch == "" {
			t.Fatalf("accepted a record without origin or epoch: %+v", rec)
		}
		if _, err := wire.ParseNodeID(origin); err != nil {
			t.Fatalf("accepted an unparsable origin %q", origin)
		}
	})
}
