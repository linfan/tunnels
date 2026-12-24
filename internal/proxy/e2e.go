package proxy

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"tun/internal/wire"
)

// MaxE2ERecord is the largest plaintext a single E2E record may carry.
const MaxE2ERecord = 32768

// Direction tags used in the record nonce (03 §4.7).
var (
	dirUp   = [4]byte{0x01, 0x00, 0x00, 0x00}
	dirDown = [4]byte{0x02, 0x00, 0x00, 0x00}
)

// e2eSession holds the directional AEADs of one stream. "up" is source to
// target, "down" is target to source.
type e2eSession struct {
	writeAEAD cipher.AEAD
	writeDir  [4]byte
	readAEAD  cipher.AEAD
	readDir   [4]byte
	traceID   uint64
}

// wrap returns the record reader and writer for a stream.
func (s *e2eSession) wrap(st io.ReadWriter) (io.Reader, io.Writer) {
	return newRecordReader(st, s.readAEAD, s.readDir, s.traceID),
		newRecordWriter(st, s.writeAEAD, s.writeDir, s.traceID)
}

// deriveKeys derives the meta and stream keys from a shared secret (02 §5.3).
func deriveKeys(shared []byte, traceID uint64, src, dst wire.NodeID) (metaKey, streamKey []byte, err error) {
	salt := make([]byte, 8)
	binary.BigEndian.PutUint64(salt, traceID)

	metaInfo := append([]byte("tun/v1/e2e-meta"), src[:]...)
	metaInfo = append(metaInfo, dst[:]...)
	metaKey, err = hkdf.Key(sha256.New, shared, salt, string(metaInfo), 32)
	if err != nil {
		return nil, nil, err
	}
	streamInfo := append([]byte("tun/v1/e2e-stream"), src[:]...)
	streamInfo = append(streamInfo, dst[:]...)
	streamKey, err = hkdf.Key(sha256.New, shared, salt, string(streamInfo), 32)
	if err != nil {
		return nil, nil, err
	}
	return metaKey, streamKey, nil
}

func directionKey(streamKey []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, streamKey, nil, info, 32)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key)
}

// sealMeta encrypts the endpoint block into a meta_box.
func sealMeta(metaKey []byte, plaintext []byte, aad []byte) ([]byte, error) {
	aead, err := newAEAD(metaKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// openMeta decrypts a meta_box.
func openMeta(metaKey, box, aad []byte) ([]byte, error) {
	aead, err := newAEAD(metaKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	out, err := aead.Open(nil, nonce, box, aad)
	if err != nil {
		return nil, wire.NewError(wire.CodeE2EFailed, "meta box authentication failed")
	}
	return out, nil
}

// metaAAD builds the additional authenticated data of a meta_box:
// path || target_name || mapping_id || trace_id.
func metaAAD(path []wire.NodeID, targetName string, mappingID [16]byte, traceID uint64) []byte {
	out := make([]byte, 0, len(path)*16+len(targetName)+24)
	for _, p := range path {
		out = append(out, p[:]...)
	}
	out = append(out, targetName...)
	out = append(out, mappingID[:]...)
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], traceID)
	out = append(out, t[:]...)
	return out
}

// newE2ESession builds the directional AEADs for one stream.
func newE2ESession(shared []byte, traceID uint64, src, dst wire.NodeID, initiator bool) (*e2eSession, error) {
	_, streamKey, err := deriveKeys(shared, traceID, src, dst)
	if err != nil {
		return nil, err
	}
	upKey, err := directionKey(streamKey, "up")
	if err != nil {
		return nil, err
	}
	downKey, err := directionKey(streamKey, "down")
	if err != nil {
		return nil, err
	}
	up, err := newAEAD(upKey)
	if err != nil {
		return nil, err
	}
	down, err := newAEAD(downKey)
	if err != nil {
		return nil, err
	}
	s := &e2eSession{traceID: traceID}
	if initiator {
		s.writeAEAD, s.writeDir = up, dirUp
		s.readAEAD, s.readDir = down, dirDown
	} else {
		s.writeAEAD, s.writeDir = down, dirDown
		s.readAEAD, s.readDir = up, dirUp
	}
	return s, nil
}

// recordWriter wraps a stream in E2E records.
type recordWriter struct {
	w       io.Writer
	aead    cipher.AEAD
	dir     [4]byte
	traceID uint64

	mu      sync.Mutex
	counter uint64
	buf     []byte
}

func newRecordWriter(w io.Writer, aead cipher.AEAD, dir [4]byte, traceID uint64) *recordWriter {
	return &recordWriter{w: w, aead: aead, dir: dir, traceID: traceID, buf: make([]byte, 0, MaxE2ERecord+4)}
}

func (rw *recordWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > MaxE2ERecord {
			n = MaxE2ERecord
		}
		chunk := p[:n]
		nonce := make([]byte, rw.aead.NonceSize())
		copy(nonce[:4], rw.dir[:])
		binary.BigEndian.PutUint64(nonce[4:12], rw.counter)
		rw.counter++

		var aad [8]byte
		binary.BigEndian.PutUint64(aad[:], rw.traceID)

		sealed := rw.aead.Seal(nil, nonce, chunk, aad[:])
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(sealed)))
		if _, err := rw.w.Write(hdr[:]); err != nil {
			return written, err
		}
		if _, err := rw.w.Write(sealed); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// recordReader unwraps E2E records from a stream.
type recordReader struct {
	r       io.Reader
	aead    cipher.AEAD
	dir     [4]byte
	traceID uint64

	mu      sync.Mutex
	counter uint64
	pending []byte
}

func newRecordReader(r io.Reader, aead cipher.AEAD, dir [4]byte, traceID uint64) *recordReader {
	return &recordReader{r: r, aead: aead, dir: dir, traceID: traceID}
}

func (rr *recordReader) Read(p []byte) (int, error) {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	for len(rr.pending) == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(rr.r, hdr[:]); err != nil {
			return 0, err
		}
		length := binary.BigEndian.Uint32(hdr[:])
		if length > MaxE2ERecord+64 {
			return 0, wire.NewError(wire.CodeE2EFailed, "e2e record too large")
		}
		sealed := make([]byte, length)
		if _, err := io.ReadFull(rr.r, sealed); err != nil {
			return 0, err
		}
		nonce := make([]byte, rr.aead.NonceSize())
		copy(nonce[:4], rr.dir[:])
		binary.BigEndian.PutUint64(nonce[4:12], rr.counter)
		rr.counter++

		var aad [8]byte
		binary.BigEndian.PutUint64(aad[:], rr.traceID)

		plain, err := rr.aead.Open(nil, nonce, sealed, aad[:])
		if err != nil {
			return 0, wire.NewError(wire.CodeE2EFailed, "e2e record authentication failed")
		}
		rr.pending = plain
	}
	n := copy(p, rr.pending)
	rr.pending = rr.pending[n:]
	return n, nil
}

// generateEphemeral creates a source side ephemeral X25519 key pair.
func generateEphemeral() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// sharedSecret computes X25519(priv, peerPub).
func sharedSecret(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("invalid e2e public key: %w", err)
	}
	return priv.ECDH(pub)
}

var errNoE2E = errors.New("proxy: end to end encryption is not negotiated")
