// Package file implements file transfers over the mesh: path authorisation,
// chunked transfer with per chunk and whole file verification, resume state,
// rate limiting, pause and destructive cancel.
package file

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"

	"tun/internal/wire"
)

// In-stream record types (03 §4.8).
const (
	RecHeader    uint8 = 0x01
	RecAck       uint8 = 0x02
	RecChunk     uint8 = 0x03
	RecTrailer   uint8 = 0x04
	RecResult    uint8 = 0x05
	MaxRecordLen       = int(wire.FileChunkSize) + 128
)

// ErrShortRecord is returned when a stream ends inside a record.
var ErrShortRecord = errors.New("file: truncated record")

func writeRecord(w io.Writer, typ uint8, body []byte) error {
	if len(body) > MaxRecordLen {
		return wire.NewError(wire.CodeProtocolError, "file record too large")
	}
	hdr := make([]byte, 5)
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(body)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(body) == 0 {
		return nil
	}
	_, err := w.Write(body)
	return err
}

// readRecord reads one record, validating the length before allocating.
func readRecord(r io.Reader) (uint8, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, ErrShortRecord
		}
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(hdr[1:])
	if int(length) > MaxRecordLen {
		return 0, nil, wire.NewError(wire.CodeProtocolError, "file record length %d exceeds the limit", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, ErrShortRecord
		}
		return 0, nil, err
	}
	return hdr[0], body, nil
}

// Header is the FILE_HEADER record.
type Header struct {
	Size        uint64
	MtimeNs     uint64
	ChunkSize   uint32
	Offset      uint64
	RateLimit   uint64
	TransferKey [32]byte
}

// Encode serialises the header.
func (h Header) Encode() []byte {
	out := make([]byte, 8+8+4+8+8+32)
	binary.BigEndian.PutUint64(out[0:8], h.Size)
	binary.BigEndian.PutUint64(out[8:16], h.MtimeNs)
	binary.BigEndian.PutUint32(out[16:20], h.ChunkSize)
	binary.BigEndian.PutUint64(out[20:28], h.Offset)
	binary.BigEndian.PutUint64(out[28:36], h.RateLimit)
	copy(out[36:68], h.TransferKey[:])
	return out
}

// DecodeHeader parses a FILE_HEADER record.
func DecodeHeader(b []byte) (Header, error) {
	var h Header
	if len(b) != 68 {
		return h, wire.NewError(wire.CodeProtocolError, "malformed file header")
	}
	h.Size = binary.BigEndian.Uint64(b[0:8])
	h.MtimeNs = binary.BigEndian.Uint64(b[8:16])
	h.ChunkSize = binary.BigEndian.Uint32(b[16:20])
	h.Offset = binary.BigEndian.Uint64(b[20:28])
	h.RateLimit = binary.BigEndian.Uint64(b[28:36])
	copy(h.TransferKey[:], b[36:68])
	if h.ChunkSize != wire.FileChunkSize {
		return h, wire.NewError(wire.CodeProtocolError, "chunk size must be %d", wire.FileChunkSize)
	}
	return h, nil
}

// Ack is the FILE_ACK record.
type Ack struct {
	AcceptedOffset uint64
	ChunkSize      uint32
	Flags          uint8
}

// AckResumed marks an acknowledgement that resumed from existing state.
const AckResumed uint8 = 1 << 0

// Encode serialises the ack.
func (a Ack) Encode() []byte {
	out := make([]byte, 8+4+1)
	binary.BigEndian.PutUint64(out[0:8], a.AcceptedOffset)
	binary.BigEndian.PutUint32(out[8:12], a.ChunkSize)
	out[12] = a.Flags
	return out
}

// DecodeAck parses a FILE_ACK record.
func DecodeAck(b []byte) (Ack, error) {
	var a Ack
	if len(b) != 13 {
		return a, wire.NewError(wire.CodeProtocolError, "malformed file ack")
	}
	a.AcceptedOffset = binary.BigEndian.Uint64(b[0:8])
	a.ChunkSize = binary.BigEndian.Uint32(b[8:12])
	a.Flags = b[12]
	if a.ChunkSize != wire.FileChunkSize {
		return a, wire.NewError(wire.CodeProtocolError, "chunk size must be %d", wire.FileChunkSize)
	}
	return a, nil
}

// Chunk is the FILE_CHUNK record.
type Chunk struct {
	Index uint32
	Sum   [32]byte
	Data  []byte
}

// Encode serialises the chunk.
func (c Chunk) Encode() []byte {
	out := make([]byte, 4+32+len(c.Data))
	binary.BigEndian.PutUint32(out[0:4], c.Index)
	copy(out[4:36], c.Sum[:])
	copy(out[36:], c.Data)
	return out
}

// DecodeChunk parses a FILE_CHUNK record.
func DecodeChunk(b []byte) (Chunk, error) {
	var c Chunk
	if len(b) < 36 {
		return c, wire.NewError(wire.CodeProtocolError, "malformed file chunk")
	}
	c.Index = binary.BigEndian.Uint32(b[0:4])
	copy(c.Sum[:], b[4:36])
	c.Data = append([]byte(nil), b[36:]...)
	if uint32(len(c.Data)) > wire.FileChunkSize {
		return c, wire.NewError(wire.CodeProtocolError, "chunk payload exceeds the chunk size")
	}
	return c, nil
}

// Trailer is the FILE_TRAILER record.
type Trailer struct {
	TotalSize uint64
	Sum       [32]byte
	MtimeNs   uint64
}

// Encode serialises the trailer.
func (t Trailer) Encode() []byte {
	out := make([]byte, 8+32+8)
	binary.BigEndian.PutUint64(out[0:8], t.TotalSize)
	copy(out[8:40], t.Sum[:])
	binary.BigEndian.PutUint64(out[40:48], t.MtimeNs)
	return out
}

// DecodeTrailer parses a FILE_TRAILER record.
func DecodeTrailer(b []byte) (Trailer, error) {
	var t Trailer
	if len(b) != 48 {
		return t, wire.NewError(wire.CodeProtocolError, "malformed file trailer")
	}
	t.TotalSize = binary.BigEndian.Uint64(b[0:8])
	copy(t.Sum[:], b[8:40])
	t.MtimeNs = binary.BigEndian.Uint64(b[40:48])
	return t, nil
}

// Result is the FILE_RESULT record.
type Result struct {
	Status       uint8
	BytesWritten uint64
	Sum          [32]byte
}

// Encode serialises the result.
func (r Result) Encode() []byte {
	out := make([]byte, 1+8+32)
	out[0] = r.Status
	binary.BigEndian.PutUint64(out[1:9], r.BytesWritten)
	copy(out[9:41], r.Sum[:])
	return out
}

// DecodeResult parses a FILE_RESULT record.
func DecodeResult(b []byte) (Result, error) {
	var r Result
	if len(b) != 41 {
		return r, wire.NewError(wire.CodeProtocolError, "malformed file result")
	}
	r.Status = b[0]
	r.BytesWritten = binary.BigEndian.Uint64(b[1:9])
	copy(r.Sum[:], b[9:41])
	return r, nil
}

// ParseRateLimit parses a rate limit such as "1MiB/s", "512KiB", "1048576"
// or "0" (unlimited).
func ParseRateLimit(s string) (uint64, error) {
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := uint64(1)
	body := s
	if len(body) > 2 && body[len(body)-2:] == "/s" {
		body = body[:len(body)-2]
	}
	suffixes := []struct {
		suffix string
		mult   uint64
	}{
		{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
		{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10},
		{"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1},
	}
	for _, sfx := range suffixes {
		if len(body) > len(sfx.suffix) && body[len(body)-len(sfx.suffix):] == sfx.suffix {
			mult = sfx.mult
			body = body[:len(body)-len(sfx.suffix)]
			break
		}
	}
	// The digit loop must check before it multiplies: a long digit string can
	// wrap around 64 bits and land on a small value, which would silently
	// turn into an unlimited transfer.
	const maxValue = uint64(1) << 62
	var value uint64
	if body == "" {
		return 0, fmt.Errorf("rate limit has no value")
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid rate limit %q", s)
		}
		d := uint64(c - '0')
		if value > (maxValue-d)/10 {
			return 0, fmt.Errorf("rate limit is too large")
		}
		value = value*10 + d
	}
	// The suffix multiplier must not wrap either.
	if hi, lo := bits.Mul64(value, mult); hi != 0 || lo > maxValue {
		return 0, fmt.Errorf("rate limit is too large")
	}
	return value * mult, nil
}
