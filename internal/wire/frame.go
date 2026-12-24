package wire

import (
	"encoding/binary"
	"io"
)

// FrameType identifies a TCP carrier frame (03 §3.1).
type FrameType uint8

// Frame types. Any other value is UNKNOWN_FRAME and must tear the link down.
const (
	FrameOpen         FrameType = 0x01
	FrameOpenAck      FrameType = 0x02
	FrameData         FrameType = 0x03
	FrameWindowUpdate FrameType = 0x04
	FrameConnWindow   FrameType = 0x05
	FrameRST          FrameType = 0x06
	FramePing         FrameType = 0x07
	FramePong         FrameType = 0x08
	FrameGoaway       FrameType = 0x09
	FrameControl      FrameType = 0x10
)

// Frame header layout.
const (
	HeaderLen = 12

	MaxOpenPayload    = 4096
	MaxOpenAckPayload = 1024
	MaxDataPayload    = 32768
	MaxWindowPayload  = 4
	MaxPingPayload    = 16
	MaxRSTPayload     = 4 + 2 + 512
	MaxGoawayPayload  = 4 + 2 + 512
	MaxControlPayload = 65536
)

// Frame flag bits.
const (
	// OpenFlagValidateOnly marks a validation-only OPEN.
	OpenFlagValidateOnly uint8 = 1 << 0
	// DataFlagFin marks the final DATA frame of a stream.
	DataFlagFin uint8 = 1 << 0
)

// Frame is one logical unit on the TCP carrier.
type Frame struct {
	Type     FrameType
	Flags    uint8
	StreamID uint32
	Payload  []byte
}

// payloadLimit returns the maximum payload length for a frame type and
// whether stream_id must be non-zero.
func frameRule(t FrameType) (maxPayload int, needStream bool, known bool) {
	switch t {
	case FrameOpen:
		return MaxOpenPayload, true, true
	case FrameOpenAck:
		return MaxOpenAckPayload, true, true
	case FrameData:
		return MaxDataPayload, true, true
	case FrameWindowUpdate:
		return MaxWindowPayload, true, true
	case FrameConnWindow:
		return MaxWindowPayload, false, true
	case FrameRST:
		return MaxRSTPayload, false, true
	case FramePing, FramePong:
		return MaxPingPayload, false, true
	case FrameGoaway:
		return MaxGoawayPayload, false, true
	case FrameControl:
		return MaxControlPayload, false, true
	default:
		return 0, false, false
	}
}

// allowedFlags returns the mask of defined flag bits for a frame type.
func allowedFlags(t FrameType) uint8 {
	switch t {
	case FrameOpen:
		return OpenFlagValidateOnly
	case FrameData:
		return DataFlagFin
	default:
		return 0
	}
}

// Validate checks every header rule that does not need link state.
func (f *Frame) Validate() error {
	maxPayload, needStream, known := frameRule(f.Type)
	if !known {
		return NewError(CodeUnknownFrame, "unknown frame type 0x%02x", uint8(f.Type))
	}
	if f.Flags&^allowedFlags(f.Type) != 0 {
		return NewError(CodeBadFrame, "undefined flag bits set on frame type 0x%02x", uint8(f.Type))
	}
	if needStream && f.StreamID == 0 {
		return NewError(CodeBadFrame, "frame type 0x%02x requires non-zero stream id", uint8(f.Type))
	}
	if !needStream && f.StreamID != 0 && f.Type != FrameRST {
		return NewError(CodeBadFrame, "frame type 0x%02x requires stream id 0", uint8(f.Type))
	}
	if len(f.Payload) > maxPayload {
		return NewError(CodeBadFrame, "payload %d exceeds limit %d for frame type 0x%02x", len(f.Payload), maxPayload, uint8(f.Type))
	}
	switch f.Type {
	case FrameWindowUpdate, FrameConnWindow:
		if len(f.Payload) != 4 {
			return NewError(CodeBadFrame, "window frame payload must be 4 bytes")
		}
	case FramePing, FramePong:
		if len(f.Payload) != MaxPingPayload {
			return NewError(CodeBadFrame, "ping payload must be 16 bytes")
		}
	case FrameRST, FrameGoaway:
		if len(f.Payload) < 6 {
			return NewError(CodeBadFrame, "control payload too short")
		}
		msgLen := int(binary.BigEndian.Uint16(f.Payload[4:6]))
		if 6+msgLen != len(f.Payload) {
			return NewError(CodeBadFrame, "message length mismatch")
		}
	}
	return nil
}

// Encode serialises the frame including its 12 byte header.
func (f *Frame) Encode() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, HeaderLen+len(f.Payload))
	out[0] = uint8(f.Type)
	out[1] = f.Flags
	// out[2:4] reserved, already zero
	binary.BigEndian.PutUint32(out[4:8], f.StreamID)
	binary.BigEndian.PutUint32(out[8:12], uint32(len(f.Payload)))
	copy(out[HeaderLen:], f.Payload)
	return out, nil
}

// WriteFrame writes one frame to w.
func WriteFrame(w io.Writer, f *Frame) error {
	b, err := f.Encode()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadFrame reads and validates one frame. All length checks run before the
// payload buffer is allocated.
func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [HeaderLen]byte
	if err := readFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[2] != 0 || hdr[3] != 0 {
		return nil, NewError(CodeBadFrame, "reserved header bits must be zero")
	}
	f := &Frame{
		Type:     FrameType(hdr[0]),
		Flags:    hdr[1],
		StreamID: binary.BigEndian.Uint32(hdr[4:8]),
	}
	length := binary.BigEndian.Uint32(hdr[8:12])
	maxPayload, needStream, known := frameRule(f.Type)
	if !known {
		return nil, NewError(CodeUnknownFrame, "unknown frame type 0x%02x", uint8(f.Type))
	}
	if f.Flags&^allowedFlags(f.Type) != 0 {
		return nil, NewError(CodeBadFrame, "undefined flag bits set on frame type 0x%02x", uint8(f.Type))
	}
	if needStream && f.StreamID == 0 {
		return nil, NewError(CodeBadFrame, "frame type 0x%02x requires non-zero stream id", uint8(f.Type))
	}
	if !needStream && f.StreamID != 0 && f.Type != FrameRST {
		return nil, NewError(CodeBadFrame, "frame type 0x%02x requires stream id 0", uint8(f.Type))
	}
	if int64(length) > int64(maxPayload) {
		return nil, NewError(CodeBadFrame, "payload length %d exceeds limit %d", length, maxPayload)
	}
	if length > 0 {
		f.Payload = make([]byte, length)
		if err := readFull(r, f.Payload); err != nil {
			return nil, err
		}
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return f, nil
}

// NewDataFrame builds a DATA frame.
func NewDataFrame(streamID uint32, payload []byte, fin bool) *Frame {
	f := &Frame{Type: FrameData, StreamID: streamID, Payload: payload}
	if fin {
		f.Flags = DataFlagFin
	}
	return f
}

// NewWindowUpdate builds a per-stream WINDOW_UPDATE frame.
func NewWindowUpdate(streamID uint32, inc uint32) *Frame {
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, inc)
	return &Frame{Type: FrameWindowUpdate, StreamID: streamID, Payload: p}
}

// NewConnWindow builds a connection level window update frame.
func NewConnWindow(inc uint32) *Frame {
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, inc)
	return &Frame{Type: FrameConnWindow, Payload: p}
}

// WindowIncrement decodes a WINDOW_UPDATE / CONN_WINDOW payload.
func WindowIncrement(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, NewError(CodeBadFrame, "window payload must be 4 bytes")
	}
	return binary.BigEndian.Uint32(payload), nil
}

// NewPing builds a PING frame carrying nonce and monotonic timestamp.
func NewPing(nonce, tsMillis uint64) *Frame {
	p := make([]byte, 16)
	binary.BigEndian.PutUint64(p[0:8], nonce)
	binary.BigEndian.PutUint64(p[8:16], tsMillis)
	return &Frame{Type: FramePing, Payload: p}
}

// PingPayload decodes a PING / PONG payload.
func PingPayload(payload []byte) (nonce, tsMillis uint64, err error) {
	if len(payload) != 16 {
		return 0, 0, NewError(CodeBadFrame, "ping payload must be 16 bytes")
	}
	return binary.BigEndian.Uint64(payload[0:8]), binary.BigEndian.Uint64(payload[8:16]), nil
}

// NewCodedFrame builds an RST or GOAWAY frame from a code and message.
func NewCodedFrame(t FrameType, streamID uint32, code uint32, msg string) *Frame {
	if len(msg) > 512 {
		msg = msg[:512]
	}
	p := make([]byte, 6+len(msg))
	binary.BigEndian.PutUint32(p[0:4], code)
	binary.BigEndian.PutUint16(p[4:6], uint16(len(msg)))
	copy(p[6:], msg)
	return &Frame{Type: t, StreamID: streamID, Payload: p}
}

// NewRST builds an RST frame.
func NewRST(streamID uint32, code uint32, msg string) *Frame {
	return NewCodedFrame(FrameRST, streamID, code, msg)
}

// NewGoaway builds a GOAWAY frame.
func NewGoaway(code uint32, msg string) *Frame {
	return NewCodedFrame(FrameGoaway, 0, code, msg)
}

// CodedPayload decodes an RST / GOAWAY payload.
func CodedPayload(payload []byte) (code uint32, msg string, err error) {
	if len(payload) < 6 {
		return 0, "", NewError(CodeBadFrame, "coded payload too short")
	}
	msgLen := int(binary.BigEndian.Uint16(payload[4:6]))
	if 6+msgLen != len(payload) {
		return 0, "", NewError(CodeBadFrame, "message length mismatch")
	}
	return binary.BigEndian.Uint32(payload[0:4]), string(payload[6:]), nil
}

// NewControlFrame wraps a control envelope body in a CONTROL frame.
func NewControlFrame(env *Envelope) (*Frame, error) {
	b, err := env.Encode()
	if err != nil {
		return nil, err
	}
	return &Frame{Type: FrameControl, Payload: b}, nil
}
