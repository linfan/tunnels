package wire

import (
	"encoding/json"
	"time"
)

// Feature names negotiated in HELLO / HELLO_ACK (03 §5.3).
const (
	FeatureSrcRoute = "srcroute"
	FeatureSignOpen = "sign-open"
	FeatureForward  = "forward"
	FeatureValidate = "validate"
	FeatureE2E      = "e2e-v1"
	FeatureFile     = "file-v1"
	FeatureP2P      = "p2p-v1"
)

// hello_ack status values.
const (
	StatusOK                    = "ok"
	StatusNameTaken             = "name_taken"
	StatusUnsupportedVersion    = "unsupported_version"
	StatusUnauthorized          = "unauthorized"
	StatusTooManyLinks          = "too_many_links"
	StatusShuttingDown          = "shutting_down"
	StatusBadHello              = "bad_hello"
	StatusNameConflictAmbiguous = "name_conflict_ambiguous"
	StatusMemberLimit           = "member_limit"
)

// Hello is the link-local identity and capability declaration.
type Hello struct {
	Proto               int       `json:"proto"`
	Name                string    `json:"name"`
	NodeID              string    `json:"node_id"`
	Fingerprint         string    `json:"fingerprint"`
	Epoch               string    `json:"epoch"`
	Mode                string    `json:"mode"`
	Isolated            bool      `json:"isolated"`
	Features            []string  `json:"features"`
	MaxStreams          uint32    `json:"max_streams"`
	InitialStreamWindow uint32    `json:"initial_stream_window"`
	ControlWindow       uint32    `json:"control_window"`
	ConnWindow          uint32    `json:"conn_window"`
	Endpoints           []string  `json:"endpoints"`
	Agent               string    `json:"agent"`
	StartedAt           time.Time `json:"started_at"`
	P2PPort             uint16    `json:"p2p_port,omitempty"`
	Direct              bool      `json:"direct,omitempty"`
}

// HasFeature reports whether the peer declared a feature.
func (h *Hello) HasFeature(name string) bool {
	for _, f := range h.Features {
		if f == name {
			return true
		}
	}
	return false
}

// HelloAck is the handshake result.
type HelloAck struct {
	Status              string   `json:"status"`
	Code                uint32   `json:"code"`
	Message             string   `json:"message"`
	Proto               int      `json:"proto"`
	Name                string   `json:"name"`
	NodeID              string   `json:"node_id"`
	Fingerprint         string   `json:"fingerprint"`
	Epoch               string   `json:"epoch"`
	Features            []string `json:"features"`
	MaxStreams          uint32   `json:"max_streams"`
	InitialStreamWindow uint32   `json:"initial_stream_window"`
	ControlWindow       uint32   `json:"control_window"`
	ConnWindow          uint32   `json:"conn_window"`
}

// HasFeature reports whether the peer declared a feature.
func (a *HelloAck) HasFeature(name string) bool {
	for _, f := range a.Features {
		if f == name {
			return true
		}
	}
	return false
}

// MarshalJSON is a helper so callers cannot accidentally emit a nil body.
func MarshalBody(v any) ([]byte, error) { return json.Marshal(v) }

// UnmarshalBody parses a control body, tolerating unknown fields.
func UnmarshalBody(b []byte, v any) error { return json.Unmarshal(b, v) }

// Notice is the link-local diagnostic message body.
type Notice struct {
	Level   string    `json:"level"`
	Code    uint32    `json:"code"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// SyncReq requests full or incremental synchronisation.
type SyncReq struct {
	Want     []string         `json:"want"`
	Origins  []string         `json:"origins,omitempty"`
	FromSeqs map[string]int64 `json:"from_seqs,omitempty"`
}

// SyncDone marks the end of a synchronisation phase.
type SyncDone struct {
	Records int `json:"records"`
}

// LSAReq requests missing or newer LSAs for one origin.
type LSAReq struct {
	Origin  string `json:"origin"`
	FromSeq int64  `json:"from_seq,omitempty"`
}

// FileDiscard asks the peer to delete the temporary files of one transfer.
type FileDiscard struct {
	TransferKey string    `json:"transfer_key"`
	Path        string    `json:"path"`
	Mode        uint8     `json:"mode"`
	At          time.Time `json:"at"`
}
