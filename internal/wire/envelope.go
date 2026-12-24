package wire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
)

// Envelope is a control message envelope (03 §5.1).
type Envelope struct {
	Kind  uint8
	Flags uint8
	TTL   uint16
	Body  []byte
	Sig   []byte // 64 bytes when Flags&EnvelopeFlagSigned != 0
}

// envelopeHeaderLen is kind + flags + ttl + body_len.
const envelopeHeaderLen = 8

// SignatureLen is the Ed25519 signature length.
const SignatureLen = ed25519.SignatureSize

// Encode serialises the envelope.
func (e *Envelope) Encode() ([]byte, error) {
	if len(e.Body) > MaxEnvelopeBody {
		return nil, NewError(CodeLSAInvalid, "control body exceeds %d bytes", MaxEnvelopeBody)
	}
	signed := e.Flags&EnvelopeFlagSigned != 0
	if signed && len(e.Sig) != SignatureLen {
		return nil, NewError(CodeLSAInvalid, "signed envelope requires a %d byte signature", SignatureLen)
	}
	out := make([]byte, envelopeHeaderLen+len(e.Body)+len(e.Sig))
	out[0] = e.Kind
	out[1] = e.Flags
	binary.BigEndian.PutUint16(out[2:4], e.TTL)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(e.Body)))
	copy(out[envelopeHeaderLen:], e.Body)
	if signed {
		copy(out[envelopeHeaderLen+len(e.Body):], e.Sig)
	}
	return out, nil
}

// DecodeEnvelope parses one envelope from b and reports how many bytes were
// consumed. Length is validated before any allocation.
func DecodeEnvelope(b []byte) (*Envelope, int, error) {
	if len(b) < envelopeHeaderLen {
		return nil, 0, ErrShortRead
	}
	kind := b[0]
	flags := b[1]
	ttl := binary.BigEndian.Uint16(b[2:4])
	bodyLen := binary.BigEndian.Uint32(b[4:8])
	if bodyLen > MaxEnvelopeBody {
		return nil, 0, NewError(CodeLSAInvalid, "control body length %d exceeds limit", bodyLen)
	}
	signed := flags&EnvelopeFlagSigned != 0
	total := envelopeHeaderLen + int(bodyLen)
	if signed {
		total += SignatureLen
	}
	if total > len(b) {
		return nil, 0, ErrShortRead
	}
	env := &Envelope{
		Kind:  kind,
		Flags: flags,
		TTL:   ttl,
		Body:  make([]byte, bodyLen),
	}
	copy(env.Body, b[envelopeHeaderLen:envelopeHeaderLen+int(bodyLen)])
	if signed {
		env.Sig = make([]byte, SignatureLen)
		copy(env.Sig, b[envelopeHeaderLen+int(bodyLen):total])
	} else if flags&^EnvelopeFlagSigned != 0 {
		return nil, 0, NewError(CodeLSAInvalid, "undefined envelope flag bits")
	}
	return env, total, nil
}

// ControlSigBytes builds the signing input for a control record:
// "tun-ctl-v1\x00" || uint8(kind) || body.
func ControlSigBytes(kind uint8, body []byte) []byte {
	out := make([]byte, 0, len(ControlSigPrefix)+1+len(body))
	out = append(out, ControlSigPrefix...)
	out = append(out, kind)
	out = append(out, body...)
	return out
}

// SignControl signs a control record body.
func SignControl(kind uint8, body []byte, priv ed25519.PrivateKey) []byte {
	return ed25519.Sign(priv, ControlSigBytes(kind, body))
}

// VerifyControl verifies a control record signature.
func VerifyControl(kind uint8, body, sig []byte, pub ed25519.PublicKey) bool {
	if len(sig) != SignatureLen || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, ControlSigBytes(kind, body), sig)
}

// NewSignedEnvelope builds a signed envelope for a flooded record.
func NewSignedEnvelope(kind uint8, body []byte, priv ed25519.PrivateKey) *Envelope {
	return &Envelope{
		Kind:  kind,
		Flags: EnvelopeFlagSigned,
		TTL:   InitialTTL,
		Body:  body,
		Sig:   SignControl(kind, body, priv),
	}
}

// NewLinkLocalEnvelope builds an unsigned link-local envelope.
func NewLinkLocalEnvelope(kind uint8, body []byte) *Envelope {
	return &Envelope{Kind: kind, Body: body}
}

// DecodeBatch parses a sync_batch body: a sequence of complete envelopes.
// Malformed records are skipped and counted instead of failing the batch
// (03 §5.4).
func DecodeBatch(b []byte) (envs []*Envelope, dropped int) {
	off := 0
	for off < len(b) {
		env, n, err := DecodeEnvelope(b[off:])
		if err != nil {
			// A corrupt length field makes resynchronisation impossible, so the
			// unparseable tail is counted as one dropped record and the already
			// decoded records are kept.
			return envs, dropped + 1
		}
		envs = append(envs, env)
		off += n
	}
	return envs, dropped
}

// EncodeBatch concatenates encoded envelopes.
func EncodeBatch(envs []*Envelope) ([]byte, error) {
	var out []byte
	for _, e := range envs {
		b, err := e.Encode()
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

// NameHash is the certificate name commitment: SHA-256("tun/v1/name" || name).
func NameHash(name string) [32]byte {
	h := sha256.New()
	h.Write([]byte(NameHashPrefix))
	h.Write([]byte(name))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NodeIDFromPublicKey derives node_id = SHA-256(pub)[0:16].
func NodeIDFromPublicKey(pub ed25519.PublicKey) NodeID {
	sum := sha256.Sum256(pub)
	var id NodeID
	copy(id[:], sum[:16])
	return id
}

// FingerprintFromPublicKey returns the full hex SHA-256 of a public key.
func FingerprintFromPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, 64)
	for _, c := range sum {
		out = append(out, hexdigits[c>>4], hexdigits[c&0x0f])
	}
	return string(out)
}

// FileTransferKey derives the transfer key binding both endpoints and paths:
// SHA-256("tun/v1/file" || mode || src_node_id || dst_node_id || src_path || dst_path).
func FileTransferKey(mode uint8, src, dst NodeID, srcPath, dstPath string) [32]byte {
	h := sha256.New()
	h.Write([]byte(FileKeyPrefix))
	h.Write([]byte{mode})
	h.Write(src[:])
	h.Write(dst[:])
	h.Write([]byte(srcPath))
	h.Write([]byte{0})
	h.Write([]byte(dstPath))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
