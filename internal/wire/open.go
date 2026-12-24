package wire

import (
	"crypto/ed25519"
	"strings"
)

// FileReq is the proto=2 endpoint block (03 §4.2).
type FileReq struct {
	Mode        uint8
	Flags       uint8 // bit0 = resume
	Path        string
	Offset      uint64
	ChunkSize   uint32
	RateLimit   uint64
	TransferKey [32]byte
}

// FileReqResume is the resume flag bit of FileReq.Flags.
const FileReqResume uint8 = 1 << 0

// OpenReq is the OPEN payload (03 §4.2).
//
// The e2e_flags byte is always present after trace_id so the layout is
// unambiguous: when bit0 is set the plaintext endpoint block is replaced by
// the E2E block (ephemeral public key + meta_box) and the endpoint fields are
// left empty; otherwise the plaintext endpoint block follows.
type OpenReq struct {
	Version    uint8
	Flags      uint8
	Proto      uint8
	Path       []NodeID
	TargetName string
	MappingID  [16]byte
	OpenID     uint64
	TraceID    uint64

	E2EFlags uint8

	// Plaintext endpoint block (E2E off).
	TargetHost string
	TargetPort uint16
	File       *FileReq

	// E2E block (E2E on).
	E2EEphPub [32]byte
	MetaBox   []byte

	// Sig is the path[0] source signature over every preceding byte.
	Sig []byte
}

// E2EFlagPresent marks an OpenReq that carries an E2E block.
const E2EFlagPresent uint8 = 1 << 0

// E2EPresent reports whether the E2E block is present.
func (o *OpenReq) E2EPresent() bool { return o.E2EFlags&E2EFlagPresent != 0 }

// ValidTransferPath reports whether p is an acceptable absolute transfer path:
// non-empty, at most 1024 bytes, no NUL, absolute, and free of ".." components.
func ValidTransferPath(p string) bool {
	if p == "" || len(p) > MaxTransferPathLen {
		return false
	}
	if strings.ContainsRune(p, 0) {
		return false
	}
	if !isAbsPath(p) {
		return false
	}
	for _, comp := range strings.Split(normalizeSlashes(p), "/") {
		if comp == ".." {
			return false
		}
	}
	return true
}

func isAbsPath(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	// Windows drive-qualified absolute path, e.g. C:\srv\data.
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		c := p[0]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func normalizeSlashes(p string) string {
	if strings.ContainsRune(p, '\\') {
		return strings.ReplaceAll(p, "\\", "/")
	}
	return p
}

// EncodeEndpointBlock serialises the plaintext endpoint block for a proto.
func EncodeEndpointBlock(proto uint8, host string, port uint16, fr *FileReq) ([]byte, error) {
	switch proto {
	case ProtoTCP:
		if len(host) < 1 || len(host) > MaxHostLen {
			return nil, NewError(CodeTargetAddrInvalid, "target host length %d out of range", len(host))
		}
		if port == 0 {
			return nil, NewError(CodeProtocolError, "target port must be non-zero")
		}
		out := make([]byte, 0, 1+len(host)+2)
		out = append(out, uint8(len(host)))
		out = append(out, host...)
		out = append(out, byte(port>>8), byte(port))
		return out, nil
	case ProtoFile:
		if fr == nil {
			return nil, NewError(CodeProtocolError, "file request block missing")
		}
		if err := validateFileReq(fr); err != nil {
			return nil, err
		}
		out := make([]byte, 0, 2+2+len(fr.Path)+8+4+8+32)
		out = append(out, fr.Mode, fr.Flags)
		out = append(out, byte(len(fr.Path)>>8), byte(len(fr.Path)))
		out = append(out, fr.Path...)
		var tmp [8]byte
		putU64(tmp[:], fr.Offset)
		out = append(out, tmp[:]...)
		var t4 [4]byte
		putU32(t4[:], fr.ChunkSize)
		out = append(out, t4[:]...)
		putU64(tmp[:], fr.RateLimit)
		out = append(out, tmp[:]...)
		out = append(out, fr.TransferKey[:]...)
		return out, nil
	default:
		return nil, NewError(CodeProtocolError, "unsupported proto %d", proto)
	}
}

func validateFileReq(fr *FileReq) error {
	if fr.Mode != FileModePush && fr.Mode != FileModePull {
		return NewError(CodeProtocolError, "invalid file mode %d", fr.Mode)
	}
	if fr.Flags&^FileReqResume != 0 {
		return NewError(CodeProtocolError, "undefined file flag bits")
	}
	if !ValidTransferPath(fr.Path) {
		return NewError(CodeFilePathInvalid, "invalid transfer path")
	}
	if fr.ChunkSize != FileChunkSize {
		return NewError(CodeProtocolError, "chunk size must be %d", FileChunkSize)
	}
	if fr.Offset%uint64(FileChunkSize) != 0 {
		return NewError(CodeProtocolError, "file offset must be chunk aligned")
	}
	if fr.Flags&FileReqResume == 0 && fr.Offset != 0 {
		return NewError(CodeProtocolError, "offset requires the resume flag")
	}
	return nil
}

// DecodeEndpointBlock parses a plaintext endpoint block.
func DecodeEndpointBlock(proto uint8, b []byte) (host string, port uint16, fr *FileReq, err error) {
	r := newReader(b)
	switch proto {
	case ProtoTCP:
		hl := int(r.u8())
		if r.err != nil {
			return "", 0, nil, NewError(CodeProtocolError, "truncated target host")
		}
		if hl < 1 || hl > MaxHostLen {
			return "", 0, nil, NewError(CodeTargetAddrInvalid, "target host length %d out of range", hl)
		}
		host = string(r.fixed(hl))
		port = r.u16()
		if r.err != nil {
			return "", 0, nil, NewError(CodeProtocolError, "truncated endpoint block")
		}
		if port == 0 {
			return "", 0, nil, NewError(CodeProtocolError, "target port must be non-zero")
		}
		if r.remaining() != 0 {
			return "", 0, nil, NewError(CodeProtocolError, "trailing bytes in endpoint block")
		}
		return host, port, nil, nil
	case ProtoFile:
		fr = &FileReq{}
		fr.Mode = r.u8()
		fr.Flags = r.u8()
		pl := int(r.u16())
		if r.err != nil {
			return "", 0, nil, NewError(CodeProtocolError, "truncated file request")
		}
		if pl < 1 || pl > MaxTransferPathLen {
			return "", 0, nil, NewError(CodeFilePathInvalid, "file path length %d out of range", pl)
		}
		fr.Path = string(r.fixed(pl))
		fr.Offset = r.u64()
		fr.ChunkSize = r.u32()
		fr.RateLimit = r.u64()
		key := r.fixed(32)
		if r.err != nil {
			return "", 0, nil, NewError(CodeProtocolError, "truncated file request")
		}
		copy(fr.TransferKey[:], key)
		if r.remaining() != 0 {
			return "", 0, nil, NewError(CodeProtocolError, "trailing bytes in file request")
		}
		if err := validateFileReq(fr); err != nil {
			return "", 0, nil, err
		}
		return "", 0, fr, nil
	default:
		return "", 0, nil, NewError(CodeProtocolError, "unsupported proto %d", proto)
	}
}

// UnsignedBytes encodes the OpenReq without its signature.
func (o *OpenReq) UnsignedBytes() ([]byte, error) {
	if o.Version == 0 {
		o.Version = ProtoVersion
	}
	if o.Proto != ProtoTCP && o.Proto != ProtoFile {
		return nil, NewError(CodeProtocolError, "unsupported proto %d", o.Proto)
	}
	if len(o.Path) < 1 || len(o.Path) > MaxPathLen {
		return nil, NewError(CodeTooManyHops, "path length %d out of range", len(o.Path))
	}
	if !ValidName(o.TargetName) {
		return nil, NewError(CodeProtocolError, "invalid target name")
	}
	seen := make(map[NodeID]bool, len(o.Path))
	for _, n := range o.Path {
		if seen[n] {
			return nil, NewError(CodeProtocolError, "path contains a repeated node")
		}
		seen[n] = true
	}
	out := make([]byte, 0, 64+len(o.TargetName))
	out = append(out, o.Version, o.Flags, o.Proto, uint8(len(o.Path)))
	for _, n := range o.Path {
		out = append(out, n[:]...)
	}
	out = append(out, uint8(len(o.TargetName)))
	out = append(out, o.TargetName...)
	out = append(out, o.MappingID[:]...)
	var tmp [8]byte
	putU64(tmp[:], o.OpenID)
	out = append(out, tmp[:]...)
	putU64(tmp[:], o.TraceID)
	out = append(out, tmp[:]...)
	out = append(out, o.E2EFlags)

	if o.E2EPresent() {
		if len(o.MetaBox) > MaxMetaBoxLen {
			return nil, NewError(CodeProtocolError, "meta box exceeds %d bytes", MaxMetaBoxLen)
		}
		out = append(out, o.E2EEphPub[:]...)
		out = append(out, byte(len(o.MetaBox)>>8), byte(len(o.MetaBox)))
		out = append(out, o.MetaBox...)
	} else {
		block, err := EncodeEndpointBlock(o.Proto, o.TargetHost, o.TargetPort, o.File)
		if err != nil {
			return nil, err
		}
		out = append(out, block...)
	}
	if len(out) > MaxOpenPayload-SignatureLen {
		return nil, NewError(CodeProtocolError, "open request exceeds %d bytes", MaxOpenPayload)
	}
	return out, nil
}

// SignOpen signs an OpenReq with the source identity key.
func SignOpen(o *OpenReq, priv ed25519.PrivateKey) error {
	body, err := o.UnsignedBytes()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, append([]byte(OpenSigPrefix), body...))
	o.Sig = sig
	return nil
}

// Encode serialises the OpenReq including its signature.
func (o *OpenReq) Encode() ([]byte, error) {
	body, err := o.UnsignedBytes()
	if err != nil {
		return nil, err
	}
	if len(o.Sig) != SignatureLen {
		return nil, NewError(CodeOpenSigInvalid, "open request is unsigned")
	}
	return append(body, o.Sig...), nil
}

// VerifyOpenSig verifies the source signature of an encoded OpenReq against a
// candidate identity public key.
func VerifyOpenSig(unsigned, sig []byte, pub ed25519.PublicKey) bool {
	if len(sig) != SignatureLen || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, append([]byte(OpenSigPrefix), unsigned...), sig)
}

// DecodeOpenReq parses an OPEN payload and returns the request plus the
// unsigned prefix that the source signature covers.
func DecodeOpenReq(b []byte) (*OpenReq, []byte, error) {
	if len(b) > MaxOpenPayload {
		return nil, nil, NewError(CodeProtocolError, "open payload exceeds %d bytes", MaxOpenPayload)
	}
	if len(b) < SignatureLen+1 {
		return nil, nil, NewError(CodeProtocolError, "open payload too short")
	}
	unsigned := b[:len(b)-SignatureLen]
	sig := make([]byte, SignatureLen)
	copy(sig, b[len(b)-SignatureLen:])

	r := newReader(unsigned)
	o := &OpenReq{}
	o.Version = r.u8()
	o.Flags = r.u8()
	o.Proto = r.u8()
	pathLen := int(r.u8())
	if r.err != nil {
		return nil, nil, NewError(CodeProtocolError, "truncated open header")
	}
	if o.Version != ProtoVersion {
		return nil, nil, NewError(CodeProtocolError, "unsupported open version %d", o.Version)
	}
	if o.Flags&^OpenFlagValidateOnly != 0 {
		return nil, nil, NewError(CodeProtocolError, "undefined open flag bits")
	}
	if o.Proto != ProtoTCP && o.Proto != ProtoFile {
		return nil, nil, NewError(CodeProtocolError, "unsupported proto %d", o.Proto)
	}
	if pathLen < 1 {
		return nil, nil, NewError(CodeProtocolError, "path must not be empty")
	}
	if pathLen > MaxPathLen {
		return nil, nil, NewError(CodeTooManyHops, "path length %d exceeds %d", pathLen, MaxPathLen)
	}
	seen := make(map[NodeID]bool, pathLen)
	for i := 0; i < pathLen; i++ {
		raw := r.fixed(16)
		if r.err != nil {
			return nil, nil, NewError(CodeProtocolError, "truncated path")
		}
		var id NodeID
		copy(id[:], raw)
		if seen[id] {
			return nil, nil, NewError(CodeProtocolError, "path contains a repeated node")
		}
		seen[id] = true
		o.Path = append(o.Path, id)
	}
	nameLen := int(r.u8())
	if r.err != nil {
		return nil, nil, NewError(CodeProtocolError, "truncated target name")
	}
	if nameLen < 1 || nameLen > MaxNameLen {
		return nil, nil, NewError(CodeProtocolError, "target name length %d out of range", nameLen)
	}
	o.TargetName = string(r.fixed(nameLen))
	if r.err != nil {
		return nil, nil, NewError(CodeProtocolError, "truncated target name")
	}
	if !ValidName(o.TargetName) {
		return nil, nil, NewError(CodeProtocolError, "invalid target name")
	}
	copy(o.MappingID[:], r.fixed(16))
	o.OpenID = r.u64()
	o.TraceID = r.u64()
	o.E2EFlags = r.u8()
	if r.err != nil {
		return nil, nil, NewError(CodeProtocolError, "truncated open request")
	}
	if o.E2EFlags&^E2EFlagPresent != 0 {
		return nil, nil, NewError(CodeProtocolError, "undefined e2e flag bits")
	}

	if o.E2EPresent() {
		copy(o.E2EEphPub[:], r.fixed(32))
		boxLen := int(r.u16())
		if r.err != nil {
			return nil, nil, NewError(CodeProtocolError, "truncated e2e block")
		}
		if boxLen > MaxMetaBoxLen {
			return nil, nil, NewError(CodeProtocolError, "meta box exceeds %d bytes", MaxMetaBoxLen)
		}
		o.MetaBox = r.fixed(boxLen)
		if r.err != nil {
			return nil, nil, NewError(CodeProtocolError, "truncated meta box")
		}
	} else {
		rest := unsigned[r.off:]
		host, port, fr, err := DecodeEndpointBlock(o.Proto, rest)
		if err != nil {
			return nil, nil, err
		}
		o.TargetHost, o.TargetPort, o.File = host, port, fr
		r.off = len(unsigned)
	}
	if r.remaining() != 0 {
		return nil, nil, NewError(CodeProtocolError, "trailing bytes in open request")
	}
	if o.Proto == ProtoFile && o.Flags&OpenFlagValidateOnly != 0 {
		return nil, nil, NewError(CodeProtocolError, "file transfers must not use validate_only")
	}
	o.Sig = sig
	return o, unsigned, nil
}

// OpenAck is the OPEN_ACK payload (03 §4.3).
type OpenAck struct {
	Code          uint32
	Msg           string
	InitialWindow uint32
	E2EFlags      uint8
}

// AckE2EOK marks a successful E2E handshake in an OpenAck.
const AckE2EOK uint8 = 1 << 0

// Encode serialises the OpenAck.
func (a *OpenAck) Encode() ([]byte, error) {
	msg := a.Msg
	if len(msg) > 512 {
		msg = msg[:512]
	}
	out := make([]byte, 0, 4+2+len(msg)+4+1)
	var t4 [4]byte
	putU32(t4[:], a.Code)
	out = append(out, t4[:]...)
	out = append(out, byte(len(msg)>>8), byte(len(msg)))
	out = append(out, msg...)
	putU32(t4[:], a.InitialWindow)
	out = append(out, t4[:]...)
	out = append(out, a.E2EFlags)
	if len(out) > MaxOpenAckPayload {
		return nil, NewError(CodeProtocolError, "open ack exceeds %d bytes", MaxOpenAckPayload)
	}
	return out, nil
}

// DecodeOpenAck parses an OPEN_ACK payload.
func DecodeOpenAck(b []byte) (*OpenAck, error) {
	if len(b) > MaxOpenAckPayload {
		return nil, NewError(CodeProtocolError, "open ack exceeds %d bytes", MaxOpenAckPayload)
	}
	r := newReader(b)
	a := &OpenAck{}
	a.Code = r.u32()
	msgLen := int(r.u16())
	if r.err != nil {
		return nil, NewError(CodeProtocolError, "truncated open ack")
	}
	if msgLen > 512 {
		return nil, NewError(CodeProtocolError, "open ack message too long")
	}
	a.Msg = string(r.fixed(msgLen))
	a.InitialWindow = r.u32()
	a.E2EFlags = r.u8()
	if r.err != nil {
		return nil, NewError(CodeProtocolError, "truncated open ack")
	}
	if r.remaining() != 0 {
		return nil, NewError(CodeProtocolError, "trailing bytes in open ack")
	}
	if a.E2EFlags&^AckE2EOK != 0 {
		return nil, NewError(CodeProtocolError, "undefined e2e flag bits in open ack")
	}
	return a, nil
}
