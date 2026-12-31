package wire

import (
	"encoding/hex"
	"time"
)

// Punch modes.
const (
	PunchOffer  = "offer"
	PunchAnswer = "answer"

	// MaxPunchCandidates bounds host plus reflexive candidate addresses in one
	// PunchMsg; MaxPunchHostCandidates bounds the host subset.
	MaxPunchCandidates     = 8
	MaxPunchHostCandidates = 6
	// PunchSessionHexLen is the hex length of a 16 byte session identifier.
	PunchSessionHexLen = 32
)

// PunchMsg coordinates UDP hole punching between two members. It is carried in
// a signed KindPunch envelope, relayed hop by hop along Path, and is never
// flooded into the LSA database.
type PunchMsg struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Session string   `json:"session"`
	Mode    string   `json:"mode"`
	Host    []string `json:"host,omitempty"`
	Srflx   []string `json:"srflx,omitempty"`
	// Candidates is populated by Validate/normalize; wire JSON uses host and
	// srflx so peers can try local candidates before reflexive ones.
	Candidates []string  `json:"-"`
	Path       []string  `json:"path"`
	IssuedAt   time.Time `json:"issued_at"`
}

// ValidSession reports whether s is a 32 character hex session id.
func ValidSession(s string) bool {
	if len(s) != PunchSessionHexLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Validate checks structural fields of a PunchMsg (cryptographic checks are
// performed by the receiver with the envelope signature and sender key) and
// fills Candidates in deterministic host-then-srflx order.
func (p *PunchMsg) Validate() error {
	if _, err := ParseNodeID(p.From); err != nil {
		return NewError(CodeProtocolError, "invalid punch from node id")
	}
	if _, err := ParseNodeID(p.To); err != nil {
		return NewError(CodeProtocolError, "invalid punch to node id")
	}
	if !ValidSession(p.Session) {
		return NewError(CodeProtocolError, "invalid punch session id")
	}
	if p.Mode != PunchOffer && p.Mode != PunchAnswer {
		return NewError(CodeProtocolError, "invalid punch mode %q", p.Mode)
	}
	total := len(p.Host) + len(p.Srflx)
	if total == 0 || total > MaxPunchCandidates || len(p.Host) > MaxPunchHostCandidates {
		return NewError(CodeProtocolError, "punch candidates count %d out of range", total)
	}
	p.Candidates = append(append([]string(nil), p.Host...), p.Srflx...)
	if len(p.Path) < 2 || len(p.Path) > MaxPathLen {
		return NewError(CodeTooManyHops, "punch path length %d out of range", len(p.Path))
	}
	if p.Path[0] != p.From || p.Path[len(p.Path)-1] != p.To {
		return NewError(CodeProtocolError, "punch path endpoints do not match from/to")
	}
	seen := make(map[string]bool, len(p.Path))
	for _, h := range p.Path {
		if _, err := ParseNodeID(h); err != nil || seen[h] {
			return NewError(CodeProtocolError, "invalid or repeated node in punch path")
		}
		seen[h] = true
	}
	if p.IssuedAt.IsZero() {
		return NewError(CodeProtocolError, "missing punch issued_at")
	}
	return nil
}

// PositionOf returns the index of id in the punch path, or -1 when absent.
func (p *PunchMsg) PositionOf(id string) int {
	for i, h := range p.Path {
		if h == id {
			return i
		}
	}
	return -1
}
