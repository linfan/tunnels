package mesh

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"tun/internal/identity"
	"tun/internal/obs"
	"tun/internal/transport"
	"tun/internal/wire"
)

// newIdleMesh builds a mesh without an event loop, for white box tests of the
// record handling paths.
func newIdleMesh(t *testing.T) *Mesh {
	t.Helper()
	id, _, err := identity.Generate("node-a")
	if err != nil {
		t.Fatal(err)
	}
	m := New(Config{
		Identity:   id,
		Logger:     quietLogger(),
		Metrics:    obs.NewRegistry(),
		MaxMembers: 64,
	})
	t.Cleanup(m.Stop)
	return m
}

func mapAddRecord(origin, epoch string, seq int64, mappingID string) *MapAdd {
	now := time.Now().UTC()
	return &MapAdd{
		Origin:   origin,
		Epoch:    epoch,
		Seq:      seq,
		IssuedAt: now,
		Mapping: MapRecord{
			ID:         mappingID,
			BindAddr:   "127.0.0.1",
			LocalPort:  1000,
			TargetName: "db-host",
			TargetHost: "127.0.0.1",
			TargetPort: 5432,
			CreatedAt:  now,
		},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func counterValue(m *Mesh, key string) uint64 {
	return m.cfg.Metrics.Snapshot()[key]
}

// Records buffered while a link is still synchronising must be bounded: a peer
// must not be able to grow the buffer without limit.
func TestPendingRecordsAreCapped(t *testing.T) {
	m := newIdleMesh(t)
	entry := &linkEntry{
		peerOrigins: map[wire.NodeID]bool{},
		peerLSAs:    map[wire.NodeID]*LSA{},
	}
	origin := m.cfg.Identity.NodeID.String()

	total := MaxPendingRecords + 100
	var lastBody []byte
	for i := 0; i < total; i++ {
		rec := mapAddRecord(origin, "epoch-1", int64(i+1), fmt.Sprintf("m_%032x", i))
		lastBody = mustJSON(t, rec)
		m.handleSignedOrBuffered(entry, &wire.Envelope{
			Kind:  wire.KindMapAdd,
			Flags: wire.EnvelopeFlagSigned,
			Body:  lastBody,
		})
	}
	if len(entry.pending) > MaxPendingRecords {
		t.Fatalf("buffered %d records, cap is %d", len(entry.pending), MaxPendingRecords)
	}
	if len(entry.pending) != MaxPendingRecords {
		t.Fatalf("buffered %d records, want the cap %d", len(entry.pending), MaxPendingRecords)
	}
	if got := counterValue(m, "tun_ctl_rejected_total{reason,pending_limit}"); got != uint64(total-MaxPendingRecords) {
		t.Fatalf("dropped counter = %d, want %d", got, total-MaxPendingRecords)
	}
	// The most recent records must survive: they carry the newest state.
	if string(entry.pending[len(entry.pending)-1].Body) != string(lastBody) {
		t.Fatal("the newest record must be kept")
	}
}

// A member must not be able to publish an unbounded number of mappings.
func TestMapsPerOriginAreCapped(t *testing.T) {
	m := newIdleMesh(t)
	originID := m.cfg.Identity.NodeID
	origin := originID.String()

	total := MaxMapsPerOrigin + 50
	for i := 0; i < total; i++ {
		rec := mapAddRecord(origin, "epoch-1", int64(i+1), fmt.Sprintf("m_%032x", i))
		m.applyToLSDB(rec, originID, "epoch-1", rec.IssuedAt, rec.Seq, nil)
	}
	o := m.origins[originID]
	if o == nil {
		t.Fatal("the origin was never created")
	}
	if len(o.maps) != MaxMapsPerOrigin {
		t.Fatalf("origin holds %d mappings, cap is %d", len(o.maps), MaxMapsPerOrigin)
	}
	if got := counterValue(m, "tun_ctl_rejected_total{reason,map_limit}"); got != uint64(total-MaxMapsPerOrigin) {
		t.Fatalf("rejected counter = %d, want %d", got, total-MaxMapsPerOrigin)
	}

	// An update to a mapping that is already known is still accepted.
	known := fmt.Sprintf("m_%032x", 0)
	update := mapAddRecord(origin, "epoch-1", int64(total+1), known)
	update.Mapping.LocalPort = 2000
	if !m.applyToLSDB(update, originID, "epoch-1", update.IssuedAt, update.Seq, nil) {
		t.Fatal("an update to a known mapping must be applied")
	}
	if o.maps[known].rec.LocalPort != 2000 {
		t.Fatalf("the update was lost: %+v", o.maps[known].rec)
	}
}

// A record body must be exactly one JSON document.
func TestParseRecordRejectsTrailingData(t *testing.T) {
	m := newIdleMesh(t)
	origin := m.cfg.Identity.NodeID.String()
	now := time.Now().UTC()
	lsa := LSA{
		Origin:    origin,
		Epoch:     "epoch-1",
		Seq:       1,
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
		Name:      "node-a",
		Forward:   true,
	}
	body := mustJSON(t, lsa)
	if _, _, _, err := parseRecord(wire.KindLSA, body); err != nil {
		t.Fatalf("a valid record must parse: %v", err)
	}
	// Unknown fields stay acceptable: control messages are forward compatible.
	withUnknown := append(append([]byte(nil), body[:len(body)-1]...), []byte(`,"future_field":1}`)...)
	if _, _, _, err := parseRecord(wire.KindLSA, withUnknown); err != nil {
		t.Fatalf("an unknown field must be tolerated: %v", err)
	}
	// Trailing data is not.
	if _, _, _, err := parseRecord(wire.KindLSA, append(append([]byte(nil), body...), []byte(`{"x":1}`)...)); err == nil {
		t.Fatal("trailing data after a record must be rejected")
	}
	_ = m
}

// The per link control frame rate limit must hold and be counted.
func TestControlFrameRateIsLimited(t *testing.T) {
	m := newIdleMesh(t)
	entry := &linkEntry{peer: transport.PeerInfo{Name: "peer"}}

	allowed := 0
	for i := 0; i < 250; i++ {
		if m.allowFrame(entry) {
			allowed++
		}
	}
	if allowed != 200 {
		t.Fatalf("allowed %d frames in one second, want 200", allowed)
	}
	if got := counterValue(m, "tun_ctl_rejected_total{reason,rate_limit}"); got != 50 {
		t.Fatalf("rejected counter = %d, want 50", got)
	}
}

// The replay protection cache must stay bounded.
func TestDedupCacheIsBounded(t *testing.T) {
	m := newIdleMesh(t)
	for i := 0; i < DedupCacheLimit*2; i++ {
		m.recordDedup(dedupKey{origin: "o", epoch: "e", kind: wire.KindLSA, seq: int64(i + 1)})
	}
	if len(m.dedup) > DedupCacheLimit {
		t.Fatalf("dedup cache holds %d keys, limit is %d", len(m.dedup), DedupCacheLimit)
	}
	if len(m.dedupRing) > DedupCacheLimit {
		t.Fatalf("dedup ring holds %d keys, limit is %d", len(m.dedupRing), DedupCacheLimit)
	}
	// The oldest key must have been evicted, the newest kept.
	if m.dedupHit(dedupKey{origin: "o", epoch: "e", kind: wire.KindLSA, seq: 1}, wire.NodeID{}) {
		t.Fatal("the oldest key must have been evicted")
	}
	if !m.dedupHit(dedupKey{origin: "o", epoch: "e", kind: wire.KindLSA, seq: int64(DedupCacheLimit * 2)}, wire.NodeID{}) {
		t.Fatal("the newest key must be remembered")
	}
}
