package mesh

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"tun/internal/wire"
)

// Body size limits (03 §5.3, 02 §4.4).
const (
	MaxLSABody      = 4096
	MaxRecordBody   = 65536
	MaxNeighbors    = 256
	MaxEndpoints    = 8
	TimeWindow      = 300 * time.Second
	MaxHops         = 16
	DefaultMembers  = 256
	DedupCacheLimit = 8192

	// MaxPendingRecords bounds the records buffered while a link is still
	// synchronising, so a peer cannot grow that buffer without limit.
	MaxPendingRecords = 4096
	// MaxMapsPerOrigin bounds the mapping records one member may publish.
	MaxMapsPerOrigin = 1024
)

// LSANeighbor is one adjacency inside an LSA.
type LSANeighbor struct {
	NodeID string    `json:"node_id"`
	Cost   int       `json:"cost"`
	Since  time.Time `json:"since"`
}

// LSA is a signed link state record (03 §5.3).
type LSA struct {
	Origin       string        `json:"origin"`
	Epoch        string        `json:"epoch"`
	Seq          int64         `json:"seq"`
	IssuedAt     time.Time     `json:"issued_at"`
	ExpiresAt    time.Time     `json:"expires_at"`
	Name         string        `json:"name"`
	Endpoints    []string      `json:"endpoints"`
	E2EPub       string        `json:"e2e_pub"`
	IdentityCert string        `json:"identity_cert,omitempty"`
	MapsDigest   string        `json:"maps_digest,omitempty"`
	Forward      bool          `json:"forward"`
	Neighbors    []LSANeighbor `json:"neighbors"`
}

// MapRecord is the mapping description carried by map_add.
type MapRecord struct {
	ID         string    `json:"id"`
	BindAddr   string    `json:"bind_addr"`
	LocalPort  uint16    `json:"local_port"`
	TargetName string    `json:"target_name"`
	TargetHost string    `json:"target_host"`
	TargetPort uint16    `json:"target_port"`
	E2E        bool      `json:"e2e"`
	CreatedAt  time.Time `json:"created_at"`
}

// MapAdd announces a new mapping. It never carries expires_at: the record
// follows the owner LSA and epoch (00 C-23).
type MapAdd struct {
	Origin   string    `json:"origin"`
	Epoch    string    `json:"epoch"`
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	Mapping  MapRecord `json:"mapping"`
}

// MapDel withdraws a mapping.
type MapDel struct {
	Origin    string    `json:"origin"`
	Epoch     string    `json:"epoch"`
	Seq       int64     `json:"seq"`
	IssuedAt  time.Time `json:"issued_at"`
	MappingID string    `json:"mapping_id"`
}

// NameConflictRecord announces a name adjudication result.
type NameConflictRecord struct {
	Origin   string    `json:"origin"`
	Epoch    string    `json:"epoch"`
	Seq      int64     `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	Name     string    `json:"name"`
	Winner   string    `json:"winner"`
	Loser    string    `json:"loser"`
	Reason   string    `json:"reason"`
	Policy   string    `json:"policy"`
}

// Validate checks the structural rules of an LSA.
func (l *LSA) Validate() error {
	if l.Origin == "" || l.Epoch == "" {
		return fmt.Errorf("lsa requires origin and epoch")
	}
	if _, err := wire.ParseNodeID(l.Origin); err != nil {
		return fmt.Errorf("invalid origin: %w", err)
	}
	if !wire.ValidName(l.Name) {
		return fmt.Errorf("invalid name %q", l.Name)
	}
	if l.Seq < 1 {
		return fmt.Errorf("seq must be positive")
	}
	if l.IssuedAt.IsZero() || l.ExpiresAt.IsZero() {
		return fmt.Errorf("lsa requires issued_at and expires_at")
	}
	if !l.ExpiresAt.After(l.IssuedAt) {
		return fmt.Errorf("expires_at must be after issued_at")
	}
	if len(l.Neighbors) > MaxNeighbors {
		return fmt.Errorf("too many neighbors: %d", len(l.Neighbors))
	}
	if len(l.Endpoints) > MaxEndpoints {
		return fmt.Errorf("too many endpoints: %d", len(l.Endpoints))
	}
	seen := make(map[string]bool, len(l.Neighbors))
	for _, n := range l.Neighbors {
		if _, err := wire.ParseNodeID(n.NodeID); err != nil {
			return fmt.Errorf("invalid neighbor node id: %w", err)
		}
		if n.NodeID == l.Origin {
			return fmt.Errorf("lsa must not list itself as a neighbor")
		}
		if seen[n.NodeID] {
			return fmt.Errorf("duplicate neighbor %s", n.NodeID)
		}
		seen[n.NodeID] = true
	}
	if l.E2EPub != "" {
		raw, err := base64.StdEncoding.DecodeString(l.E2EPub)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("e2e_pub must be 32 base64 bytes")
		}
	}
	if l.IdentityCert != "" {
		if _, err := base64.StdEncoding.DecodeString(l.IdentityCert); err != nil {
			return fmt.Errorf("identity_cert must be base64")
		}
	}
	if l.MapsDigest != "" && len(l.MapsDigest) != 16 {
		return fmt.Errorf("maps_digest must be 16 hex characters")
	}
	return nil
}

// E2EPublicKey decodes the advertised E2E public key.
func (l *LSA) E2EPublicKey() ([]byte, bool) {
	if l.E2EPub == "" {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(l.E2EPub)
	if err != nil || len(raw) != 32 {
		return nil, false
	}
	return raw, true
}

// Validate checks a map_add record.
func (a *MapAdd) Validate() error {
	if a.Origin == "" || a.Epoch == "" {
		return fmt.Errorf("map_add requires origin and epoch")
	}
	if _, err := wire.ParseNodeID(a.Origin); err != nil {
		return fmt.Errorf("invalid origin: %w", err)
	}
	if a.Seq < 1 || a.IssuedAt.IsZero() {
		return fmt.Errorf("map_add requires seq and issued_at")
	}
	return validateMapRecord(&a.Mapping)
}

func validateMapRecord(r *MapRecord) error {
	if !validMappingID(r.ID) {
		return fmt.Errorf("invalid mapping id %q", r.ID)
	}
	if r.BindAddr == "" {
		return fmt.Errorf("bind_addr required")
	}
	if r.LocalPort == 0 || r.TargetPort == 0 {
		return fmt.Errorf("ports must be non-zero")
	}
	if !wire.ValidName(r.TargetName) {
		return fmt.Errorf("invalid target_name %q", r.TargetName)
	}
	if r.TargetHost == "" || len(r.TargetHost) > wire.MaxHostLen {
		return fmt.Errorf("invalid target_host")
	}
	return nil
}

// Validate checks a map_del record.
func (d *MapDel) Validate() error {
	if d.Origin == "" || d.Epoch == "" {
		return fmt.Errorf("map_del requires origin and epoch")
	}
	if _, err := wire.ParseNodeID(d.Origin); err != nil {
		return fmt.Errorf("invalid origin: %w", err)
	}
	if d.Seq < 1 || d.IssuedAt.IsZero() {
		return fmt.Errorf("map_del requires seq and issued_at")
	}
	if !validMappingID(d.MappingID) {
		return fmt.Errorf("invalid mapping id %q", d.MappingID)
	}
	return nil
}

// Validate checks a name_conflict record.
func (n *NameConflictRecord) Validate() error {
	if n.Origin == "" || n.Epoch == "" {
		return fmt.Errorf("name_conflict requires origin and epoch")
	}
	if _, err := wire.ParseNodeID(n.Origin); err != nil {
		return fmt.Errorf("invalid origin: %w", err)
	}
	if n.Seq < 1 || n.IssuedAt.IsZero() {
		return fmt.Errorf("name_conflict requires seq and issued_at")
	}
	if !wire.ValidName(n.Name) {
		return fmt.Errorf("invalid name %q", n.Name)
	}
	if _, err := wire.ParseNodeID(n.Winner); err != nil {
		return fmt.Errorf("invalid winner")
	}
	if _, err := wire.ParseNodeID(n.Loser); err != nil {
		return fmt.Errorf("invalid loser")
	}
	return nil
}

func validMappingID(id string) bool {
	if len(id) != 34 || !strings.HasPrefix(id, "m_") {
		return false
	}
	for _, c := range id[2:] {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidMappingID reports whether an id matches ^m_[0-9a-f]{32}$.
func ValidMappingID(id string) bool { return validMappingID(id) }

// ComputeMapsDigest returns the owner mapping set digest (00 C-23):
// SHA-256 over the (id, bind_addr, local_port, target_name, target_host,
// target_port, e2e) tuples sorted by mapping id, truncated to 8 bytes.
func ComputeMapsDigest(records []MapRecord) string {
	sorted := append([]MapRecord(nil), records...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	h := sha256.New()
	for _, r := range sorted {
		fmt.Fprintf(h, "%s\x00%s\x00%d\x00%s\x00%s\x00%d\x00%t\x00",
			r.ID, r.BindAddr, r.LocalPort, r.TargetName, r.TargetHost, r.TargetPort, r.E2E)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// dedupKey identifies one signed record for replay protection.
type dedupKey struct {
	origin string
	epoch  string
	kind   uint8
	seq    int64
}

// parseRecord decodes a signed record body and validates its structure.
// It returns the parsed record plus its origin and epoch.
func parseRecord(kind uint8, body []byte) (rec any, origin, epoch string, err error) {
	switch kind {
	case wire.KindLSA:
		if len(body) > MaxLSABody {
			return nil, "", "", fmt.Errorf("lsa body exceeds %d bytes", MaxLSABody)
		}
		var l LSA
		if err := strictUnmarshal(body, &l); err != nil {
			return nil, "", "", err
		}
		if err := l.Validate(); err != nil {
			return nil, "", "", err
		}
		return &l, l.Origin, l.Epoch, nil
	case wire.KindMapAdd:
		if len(body) > MaxRecordBody {
			return nil, "", "", fmt.Errorf("map_add body too large")
		}
		var a MapAdd
		if err := strictUnmarshal(body, &a); err != nil {
			return nil, "", "", err
		}
		if err := a.Validate(); err != nil {
			return nil, "", "", err
		}
		return &a, a.Origin, a.Epoch, nil
	case wire.KindMapDel:
		if len(body) > MaxRecordBody {
			return nil, "", "", fmt.Errorf("map_del body too large")
		}
		var d MapDel
		if err := strictUnmarshal(body, &d); err != nil {
			return nil, "", "", err
		}
		if err := d.Validate(); err != nil {
			return nil, "", "", err
		}
		return &d, d.Origin, d.Epoch, nil
	case wire.KindNameConflict:
		if len(body) > MaxRecordBody {
			return nil, "", "", fmt.Errorf("name_conflict body too large")
		}
		var n NameConflictRecord
		if err := strictUnmarshal(body, &n); err != nil {
			return nil, "", "", err
		}
		if err := n.Validate(); err != nil {
			return nil, "", "", err
		}
		return &n, n.Origin, n.Epoch, nil
	default:
		return nil, "", "", fmt.Errorf("kind %d is not a signed record", kind)
	}
}

// strictUnmarshal decodes JSON while tolerating unknown fields (control
// messages are forward compatible, 03 §1). A body must still be exactly one
// document: trailing data is rejected.
func strictUnmarshal(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data after the record")
	}
	return nil
}
