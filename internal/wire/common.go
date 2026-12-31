package wire

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
)

// NodeID is the 16 byte prefix of SHA-256(identity public key).
type NodeID [16]byte

// String renders the node id as 32 lowercase hex characters.
func (n NodeID) String() string { return hex.EncodeToString(n[:]) }

// IsZero reports whether the node id is unset.
func (n NodeID) IsZero() bool { return n == NodeID{} }

// ParseNodeID parses a 32 character hex node id.
func ParseNodeID(s string) (NodeID, error) {
	var id NodeID
	if len(s) != 32 {
		return id, NewError(CodeBadRequest, "node id must be 32 hex characters")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return id, NewError(CodeBadRequest, "node id must be hex")
	}
	copy(id[:], b)
	return id, nil
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidName reports whether s is a legal instance name (1..63 bytes,
// case sensitive).
func ValidName(s string) bool { return nameRe.MatchString(s) }

// MaxPathLen is the source route hop limit (16 hops).
const MaxPathLen = 16

// Protocol constants.
const (
	ProtoVersion uint8  = 1
	ALPN         string = "tun/1"

	MaxPathHops        = MaxPathLen
	MaxNameLen         = 63
	MaxHostLen         = 253
	MaxMetaBoxLen      = 2048
	MaxTransferPathLen = 1024

	// ProtoTCP and ProtoFile are the OpenReq proto values.
	ProtoTCP  uint8 = 1
	ProtoFile uint8 = 2

	// FileChunkSize is the fixed chunk size for file transfers (1 MiB).
	FileChunkSize uint32 = 1048576

	// FileModePush: initiator sends a local file to the target instance.
	FileModePush uint8 = 1
	// FileModePull: the target instance sends a file back to the initiator.
	FileModePull uint8 = 2
)

// Control envelope kinds (03 §5.2).
const (
	KindHello        uint8 = 0x01
	KindHelloAck     uint8 = 0x02
	KindLSA          uint8 = 0x03
	KindLSAReq       uint8 = 0x04
	KindMapAdd       uint8 = 0x05
	KindMapDel       uint8 = 0x06
	KindSyncReq      uint8 = 0x07
	KindSyncBatch    uint8 = 0x08
	KindSyncDone     uint8 = 0x09
	KindNameConflict uint8 = 0x0A
	KindNotice       uint8 = 0x0B
	KindFileDiscard  uint8 = 0x0C
	KindPunch        uint8 = 0x0D
)

// Envelope flag bits.
const (
	EnvelopeFlagSigned uint8 = 1 << 0
)

// Signature domain separation prefixes.
const (
	ControlSigPrefix = "tun-ctl-v1\x00"
	OpenSigPrefix    = "tun-open-v1\x00"
	NameHashPrefix   = "tun/v1/name"
	FileKeyPrefix    = "tun/v1/file"
)

// InitialTTL is the flood TTL for flooded control records.
const InitialTTL uint16 = 16

// MaxEnvelopeBody is the maximum control body length.
const MaxEnvelopeBody = 65536

// ErrShortRead is returned when a stream ends mid-frame.
var ErrShortRead = errors.New("wire: truncated frame")

func putU16(b []byte, v uint16) { binary.BigEndian.PutUint16(b, v) }
func putU32(b []byte, v uint32) { binary.BigEndian.PutUint32(b, v) }
func putU64(b []byte, v uint64) { binary.BigEndian.PutUint64(b, v) }

type reader struct {
	b   []byte
	off int
	err error
}

func newReader(b []byte) *reader { return &reader{b: b} }

func (r *reader) u8() uint8 {
	if r.err != nil {
		return 0
	}
	if r.off+1 > len(r.b) {
		r.err = ErrShortRead
		return 0
	}
	v := r.b[r.off]
	r.off++
	return v
}

func (r *reader) u16() uint16 {
	if r.err != nil {
		return 0
	}
	if r.off+2 > len(r.b) {
		r.err = ErrShortRead
		return 0
	}
	v := binary.BigEndian.Uint16(r.b[r.off:])
	r.off += 2
	return v
}

func (r *reader) u32() uint32 {
	if r.err != nil {
		return 0
	}
	if r.off+4 > len(r.b) {
		r.err = ErrShortRead
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

func (r *reader) u64() uint64 {
	if r.err != nil {
		return 0
	}
	if r.off+8 > len(r.b) {
		r.err = ErrShortRead
		return 0
	}
	v := binary.BigEndian.Uint64(r.b[r.off:])
	r.off += 8
	return v
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || r.off+n > len(r.b) {
		r.err = ErrShortRead
		return nil
	}
	out := make([]byte, n)
	copy(out, r.b[r.off:r.off+n])
	r.off += n
	return out
}

func (r *reader) fixed(n int) []byte { return r.bytes(n) }

func (r *reader) remaining() int { return len(r.b) - r.off }

// readFull reads exactly len(buf) bytes.
func readFull(r io.Reader, buf []byte) error {
	if _, err := io.ReadFull(r, buf); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return ErrShortRead
		}
		return err
	}
	return nil
}
