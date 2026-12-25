package file

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/e2e"
	"tun/internal/identity"
	"tun/internal/mesh"
	"tun/internal/obs"
	"tun/internal/transport"
	"tun/internal/wire"
)

// initialWindow is the receive window advertised in OPEN_ACK for file streams.
const initialWindow = 512 << 10

// maxTrackedReceives bounds the receive registry used by file_discard.
const maxTrackedReceives = 256

// Direction is the transfer direction from the initiator's point of view.
type Direction string

// Transfer directions.
const (
	DirectionPush Direction = "push"
	DirectionPull Direction = "pull"
)

// State is the transfer state (05 §13.7).
type State string

// Transfer states.
const (
	StateRunning State = "running"
	StatePaused  State = "paused"
	StateDone    State = "done"
	StateFailed  State = "failed"
)

// TransferError is a redacted error attached to a transfer.
type TransferError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Transfer is the read only registry record of one transfer.
type Transfer struct {
	ID               string         `json:"transfer_id"`
	Direction        Direction      `json:"direction"`
	State            State          `json:"state"`
	Peer             string         `json:"peer"`
	LocalPath        string         `json:"local_path"`
	RemotePath       string         `json:"remote_path"`
	BytesTotal       uint64         `json:"bytes_total"`
	BytesTransferred uint64         `json:"bytes_transferred"`
	ResumedFrom      uint64         `json:"resumed_from"`
	RateLimit        uint64         `json:"rate_limit"`
	E2E              bool           `json:"e2e"`
	SHA256           string         `json:"sha256,omitempty"`
	Error            *TransferError `json:"error"`
	PartRetained     bool           `json:"part_retained"`
	StartedAt        time.Time      `json:"started_at"`
	FinishedAt       *time.Time     `json:"finished_at,omitempty"`
}

// entry is the mutable registry state of one transfer.
type entry struct {
	Transfer

	mu          sync.Mutex
	transferKey [32]byte
	mode        uint8
	peerID      wire.NodeID
	cancel      context.CancelFunc
	stream      transport.Stream
	localFinal  string
	lockToken   string
	bytesDone   atomic.Uint64
	resumedFrom uint64
}

// APIError carries an HTTP status and a stable API code.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

func apiErr(status int, code, format string, args ...any) *APIError {
	return &APIError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func fromWire(err error) error {
	code := wire.CodeOf(err)
	status := 409
	switch code {
	case wire.CodeUnauthorized:
		status = 401
	case wire.CodeForbidden, wire.CodeFileNotExported:
		status = 403
	case wire.CodeBadRequest, wire.CodeFilePathInvalid, wire.CodeFileRateLimitInvalid:
		status = 400
	case wire.CodeNotFound, wire.CodeFileNotFound, wire.CodeTargetNotFound:
		status = 404
	case wire.CodeFileTooLarge, wire.CodePayloadTooLarge:
		status = 413
	case wire.CodeFileNoSpace:
		status = 507
	case wire.CodeRateLimited, wire.CodeFileLimit:
		status = 429
	case wire.CodeDirectoryUnavailable, wire.CodeUnavailable:
		status = 503
	}
	return &APIError{Status: status, Code: wire.APICode(code), Message: err.Error()}
}

// Request is a push or pull request.
type Request struct {
	Target     string
	TargetPath string
	LocalPath  string
	RateLimit  string
	Resume     bool
	Wait       bool
}

// PauseResult reports a pause outcome.
type PauseResult struct {
	Paused       bool
	State        State
	PartRetained bool
}

// CancelResult reports a destructive cancel outcome.
type CancelResult struct {
	Cancelled        bool
	State            State
	TempFilesRemoved bool
	RecordRemoved    bool
	DiscardPending   bool
}

// Filter narrows a transfer listing.
type Filter struct {
	State     State
	Direction Direction
}

// MeshView is the read only mesh surface the file manager needs.
type MeshView interface {
	Resolve(name string) (wire.NodeID, bool)
	MemberByName(name string) (mesh.Member, bool)
	Route(dst wire.NodeID) ([]wire.NodeID, error)
	LinkTo(peer wire.NodeID) (transport.Link, bool)
	E2EPub(id wire.NodeID) ([]byte, bool)
	Stale() bool
}

// Config configures the file manager.
type Config struct {
	Self   *identity.Identity
	Mesh   MeshView
	Policy Policy

	MaxSize      uint64
	MaxTransfers int
	MaxRate      uint64
	Timeout      time.Duration
	OpenTimeout  time.Duration
	History      int

	// E2E is off, preferred or required. With E2E the FileReq travels inside
	// the sealed meta box and every file record is wrapped in an E2E record,
	// so a relay only ever forwards ciphertext.
	E2E string

	Logger  *slog.Logger
	Metrics *obs.Registry
}

type discardItem struct {
	peerID wire.NodeID
	body   wire.FileDiscard
}

// Manager owns the transfer registry and serves incoming file OPENs.
type Manager struct {
	cfg Config

	mu           sync.Mutex
	transfers    map[string]*entry
	order        []string
	pathLocks    map[string]string
	receives     map[[32]byte]string
	receiveOrder [][32]byte
	discards     []discardItem

	stopOnce sync.Once
	done     chan struct{}
}

// New builds a file manager.
func New(cfg Config) *Manager {
	if cfg.MaxSize == 0 {
		cfg.MaxSize = 10 << 30
	}
	if cfg.MaxTransfers <= 0 {
		cfg.MaxTransfers = 4
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if cfg.OpenTimeout <= 0 {
		cfg.OpenTimeout = 10 * time.Second
	}
	if cfg.History <= 0 {
		cfg.History = 64
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = obs.NewRegistry()
	}
	m := &Manager{
		cfg:       cfg,
		transfers: map[string]*entry{},
		pathLocks: map[string]string{},
		receives:  map[[32]byte]string{},
		done:      make(chan struct{}),
	}
	go m.flushDiscards()
	return m
}

// Close stops background work.
func (m *Manager) Close() { m.stopOnce.Do(func() { close(m.done) }) }

func newTransferID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "t_" + hex.EncodeToString([]byte(time.Now().String()))[:32]
	}
	return "t_" + hex.EncodeToString(b[:])
}

// newLockToken identifies the transfer attempt that owns a path lock.
func newLockToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().String()))[:32]
	}
	return hex.EncodeToString(b[:])
}

// ValidTransferID reports whether an id matches ^t_[0-9a-f]{32}$.
func ValidTransferID(id string) bool {
	if len(id) != 34 || id[:2] != "t_" {
		return false
	}
	for _, c := range id[2:] {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// snapshot copies a transfer for API responses without copying any lock.
func (t *entry) snapshot() Transfer {
	t.mu.Lock()
	out := t.Transfer
	t.mu.Unlock()
	out.BytesTransferred = t.bytesDone.Load()
	out.ResumedFrom = t.resumedFrom
	return out
}

// List returns transfers, newest first.
func (m *Manager) List(f Filter) []Transfer {
	m.mu.Lock()
	list := make([]*entry, 0, len(m.transfers))
	for _, t := range m.transfers {
		list = append(list, t)
	}
	m.mu.Unlock()

	out := make([]Transfer, 0, len(list))
	for _, t := range list {
		s := t.snapshot()
		if f.State != "" && s.State != f.State {
			continue
		}
		if f.Direction != "" && s.Direction != f.Direction {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

// Get returns one transfer.
func (m *Manager) Get(id string) (Transfer, bool) {
	m.mu.Lock()
	t, ok := m.transfers[id]
	m.mu.Unlock()
	if !ok {
		return Transfer{}, false
	}
	return t.snapshot(), true
}

// Push sends a local file to a target instance.
func (m *Manager) Push(ctx context.Context, req Request) (*Transfer, error) {
	return m.start(ctx, req, wire.FileModePush)
}

// Pull fetches a file from a target instance.
func (m *Manager) Pull(ctx context.Context, req Request) (*Transfer, error) {
	return m.start(ctx, req, wire.FileModePull)
}

func (m *Manager) start(ctx context.Context, req Request, mode uint8) (*Transfer, error) {
	if !wire.ValidName(req.Target) {
		return nil, apiErr(400, "invalid_name", "target must be a valid instance name")
	}
	if err := ValidatePath(req.LocalPath); err != nil {
		return nil, apiErr(400, "invalid_path", "%v", err)
	}
	if err := ValidatePath(req.TargetPath); err != nil {
		return nil, apiErr(400, "invalid_path", "%v", err)
	}
	needLocalWrite := mode == wire.FileModePull
	if !m.cfg.Policy.AuthorizeLocal(req.LocalPath, needLocalWrite) {
		return nil, apiErr(403, "file_local_not_allowed", "the local path is not authorised")
	}

	rate := uint64(0)
	if req.RateLimit != "" {
		parsed, err := ParseRateLimit(req.RateLimit)
		if err != nil {
			return nil, apiErr(400, "file_rate_limit_invalid", "%v", err)
		}
		rate = parsed
	}
	if m.cfg.MaxRate > 0 && (rate == 0 || rate > m.cfg.MaxRate) {
		rate = m.cfg.MaxRate
	}

	self := m.cfg.Self
	targetID, ok := m.cfg.Mesh.Resolve(req.Target)
	if !ok {
		return nil, apiErr(404, "target_not_found", "target %q is not a member", req.Target)
	}
	mem, ok := m.cfg.Mesh.MemberByName(req.Target)
	if !ok || mem.State != "online" {
		return nil, apiErr(409, "target_offline", "target %q is not online", req.Target)
	}
	if m.cfg.Mesh.Stale() {
		return nil, apiErr(503, "directory_unavailable", "the network view is still synchronising")
	}
	path, err := m.cfg.Mesh.Route(targetID)
	if err != nil {
		return nil, fromWire(err)
	}
	if len(path) < 2 {
		return nil, apiErr(409, "target_unreachable", "no route to the target")
	}

	var key [32]byte
	var size uint64
	var mtimeNs uint64
	var srcFile *os.File
	if mode == wire.FileModePush {
		// The source is resolved and opened once, so the bytes that are read
		// are the ones the rules authorised.
		resolved, err := ResolveFor(req.LocalPath, false)
		if err != nil {
			return nil, apiErr(404, "file_not_found", "local file does not exist")
		}
		if !m.cfg.Policy.AuthorizeLocal(resolved, false) {
			return nil, apiErr(403, "file_local_not_allowed", "the local path is not authorised")
		}
		f, err := OpenNoFollow(resolved, os.O_RDONLY, 0)
		if err != nil {
			return nil, apiErr(404, "file_not_found", "local file does not exist")
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, apiErr(404, "file_not_found", "local file does not exist")
		}
		if !info.Mode().IsRegular() {
			f.Close()
			return nil, apiErr(409, "file_not_regular", "the local path is not a regular file")
		}
		if uint64(info.Size()) > m.cfg.MaxSize {
			f.Close()
			return nil, apiErr(413, "file_too_large", "the file exceeds the maximum size")
		}
		srcFile = f
		size = uint64(info.Size())
		mtimeNs = uint64(info.ModTime().UnixNano())
		key = wire.FileTransferKey(mode, self.NodeID, targetID, req.LocalPath, req.TargetPath)
	} else {
		// A local write: the parent must resolve inside the rules. A missing
		// parent is left to the receiver, which reports the exact reason.
		if resolved, err := ResolveFor(req.LocalPath, true); err == nil {
			if !m.cfg.Policy.AuthorizeLocal(resolved, true) {
				return nil, apiErr(403, "file_local_not_allowed", "the local path is not authorised")
			}
		}
		key = wire.FileTransferKey(mode, targetID, self.NodeID, req.TargetPath, req.LocalPath)
	}

	token := newLockToken()
	if !m.acquireSlot(req.LocalPath, token) {
		if srcFile != nil {
			srcFile.Close()
		}
		return nil, apiErr(429, "file_limit", "too many concurrent transfers")
	}

	t := m.register(mode, req, targetID, key, size, rate)
	if t == nil {
		m.releaseSlot(req.LocalPath, token)
		if srcFile != nil {
			srcFile.Close()
		}
		return nil, apiErr(429, "file_limit", "the transfer history is full")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	t.mu.Lock()
	t.cancel = cancel
	t.lockToken = token
	t.mu.Unlock()

	run := func() {
		defer m.releaseSlot(req.LocalPath, token)
		if srcFile != nil {
			defer srcFile.Close()
		}
		err := m.runInitiator(runCtx, t, req, mode, path, targetID, key, size, mtimeNs, rate, srcFile)
		m.finish(t, err)
	}

	if req.Wait {
		run()
		snap := t.snapshot()
		if snap.State == StateFailed && snap.Error != nil {
			return &snap, &APIError{
				Status:  statusForAPICode(snap.Error.Code),
				Code:    snap.Error.Code,
				Message: snap.Error.Message,
			}
		}
		return &snap, nil
	}
	go run()
	snap := t.snapshot()
	return &snap, nil
}

// statusForAPICode maps a stable API code to an HTTP status.
func statusForAPICode(code string) int {
	switch code {
	case "unauthorized":
		return 401
	case "forbidden", "file_not_exported", "file_local_not_allowed":
		return 403
	case "invalid_request", "invalid_name", "invalid_path", "file_path_invalid", "file_rate_limit_invalid":
		return 400
	case "not_found", "target_not_found", "file_not_found":
		return 404
	case "file_too_large", "payload_too_large":
		return 413
	case "file_no_space":
		return 507
	case "rate_limited", "file_limit":
		return 429
	case "directory_unavailable", "unavailable":
		return 503
	default:
		return 409
	}
}

func (m *Manager) acquireSlot(path, owner string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, busy := m.pathLocks[path]; busy {
		return false
	}
	if m.runningCountLocked() >= m.cfg.MaxTransfers {
		return false
	}
	m.pathLocks[path] = owner
	return true
}

// releaseSlot frees a path only for the transfer that holds it, so an old
// record can never release the lock of a transfer that is still running.
func (m *Manager) releaseSlot(path, owner string) {
	m.mu.Lock()
	if m.pathLocks[path] == owner {
		delete(m.pathLocks, path)
	}
	m.mu.Unlock()
}

// claimPath returns whether owner still holds path, and takes it when it is
// free so a concurrent transfer cannot start writing while temporary files
// are being removed.
func (m *Manager) claimPath(path, owner string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if current, busy := m.pathLocks[path]; busy {
		return current == owner
	}
	m.pathLocks[path] = owner
	return true
}

func (m *Manager) runningCountLocked() int {
	n := 0
	for _, t := range m.transfers {
		t.mu.Lock()
		if t.State == StateRunning {
			n++
		}
		t.mu.Unlock()
	}
	return n
}

// register creates or reuses a registry record.
func (m *Manager) register(mode uint8, req Request, targetID wire.NodeID, key [32]byte, size, rate uint64) *entry {
	m.mu.Lock()
	defer m.mu.Unlock()

	// A paused or failed transfer with the same key is resumed under the same id.
	if req.Resume {
		for _, t := range m.transfers {
			t.mu.Lock()
			same := t.transferKey == key && (t.State == StatePaused || t.State == StateFailed)
			t.mu.Unlock()
			if same {
				t.mu.Lock()
				t.State = StateRunning
				t.Error = nil
				t.FinishedAt = nil
				t.StartedAt = time.Now().UTC()
				t.mu.Unlock()
				return t
			}
		}
	}

	m.evictLocked()
	if len(m.transfers) >= m.cfg.History {
		return nil
	}

	dir := DirectionPush
	if mode == wire.FileModePull {
		dir = DirectionPull
	}
	t := &entry{
		Transfer: Transfer{
			ID:         newTransferID(),
			Direction:  dir,
			State:      StateRunning,
			Peer:       req.Target,
			LocalPath:  req.LocalPath,
			RemotePath: req.TargetPath,
			BytesTotal: size,
			RateLimit:  rate,
			StartedAt:  time.Now().UTC(),
		},
		transferKey: key,
		mode:        mode,
		peerID:      targetID,
		localFinal:  req.LocalPath,
	}
	m.transfers[t.ID] = t
	m.order = append(m.order, t.ID)
	return t
}

// evictLocked drops the oldest terminal records, then the oldest paused ones.
func (m *Manager) evictLocked() {
	for len(m.transfers) >= m.cfg.History {
		victim := ""
		for _, id := range m.order {
			t, ok := m.transfers[id]
			if !ok {
				continue
			}
			t.mu.Lock()
			st := t.State
			t.mu.Unlock()
			if st == StateDone || st == StateFailed {
				victim = id
				break
			}
		}
		if victim == "" {
			for _, id := range m.order {
				t, ok := m.transfers[id]
				if !ok {
					continue
				}
				t.mu.Lock()
				st := t.State
				t.mu.Unlock()
				if st == StatePaused {
					victim = id
					break
				}
			}
		}
		if victim == "" {
			return
		}
		delete(m.transfers, victim)
		for i, id := range m.order {
			if id == victim {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
	}
}

func (m *Manager) finish(t *entry, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.State != StateRunning {
		return
	}
	now := time.Now().UTC()
	if err == nil {
		t.State = StateDone
		t.FinishedAt = &now
		t.PartRetained = false
		return
	}
	code := wire.CodeOf(err)
	if code == wire.CodeFileAborted {
		// Paused by the operator or interrupted by the link: resumable.
		t.State = StatePaused
		t.PartRetained = true
		t.FinishedAt = &now
		t.Error = &TransferError{Code: wire.APICode(code), Message: err.Error()}
		return
	}
	t.State = StateFailed
	t.PartRetained = true
	t.FinishedAt = &now
	t.Error = &TransferError{Code: wire.APICode(code), Message: err.Error()}
	m.cfg.Metrics.Counter("tun_file_transfer_failures_total", "code", wire.APICode(code)).Inc()
}

// runInitiator opens the file stream and drives one transfer.
func (m *Manager) runInitiator(ctx context.Context, t *entry, req Request, mode uint8, path []wire.NodeID,
	targetID wire.NodeID, key [32]byte, size, mtimeNs, rate uint64, srcFile *os.File) error {

	self := m.cfg.Self
	traceID := uint64(time.Now().UnixNano())
	open := &wire.OpenReq{
		Version:    wire.ProtoVersion,
		Proto:      wire.ProtoFile,
		Path:       path,
		TargetName: req.Target,
		MappingID:  transferIDBytes(t.ID),
		TraceID:    traceID,
		File: &wire.FileReq{
			Mode:        mode,
			Path:        req.TargetPath,
			Offset:      0,
			ChunkSize:   wire.FileChunkSize,
			RateLimit:   rate,
			TransferKey: key,
		},
	}
	if req.Resume {
		open.File.Flags = wire.FileReqResume
	}

	session, err := m.negotiateE2E(open, path, targetID, traceID)
	if err != nil {
		return err
	}

	if err := wire.SignOpen(open, self.Priv); err != nil {
		return err
	}
	payload, err := open.Encode()
	if err != nil {
		return err
	}
	link, ok := m.cfg.Mesh.LinkTo(path[1])
	if !ok {
		return wire.NewError(wire.CodeTargetUnreachable, "next hop is not a neighbour")
	}
	openCtx, cancel := context.WithTimeout(ctx, m.cfg.OpenTimeout)
	defer cancel()
	st, err := link.Open(openCtx, payload)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.stream = st
	t.Transfer.E2E = session != nil
	t.mu.Unlock()

	progress := func(done uint64) { t.bytesDone.Store(done) }

	var rw io.ReadWriter = st
	if session != nil {
		rw = session.Wrap(st)
	}

	if mode == wire.FileModePush {
		f := srcFile
		if f == nil {
			return wire.NewError(wire.CodeFileNotFound, "cannot open the local file")
		}
		hdr := Header{
			Size:        size,
			MtimeNs:     mtimeNs,
			ChunkSize:   wire.FileChunkSize,
			Offset:      0,
			RateLimit:   rate,
			TransferKey: key,
		}
		res, err := Send(ctx, rw, f, hdr, SendOptions{RateLimit: rate, Timeout: m.cfg.Timeout, Progress: progress})
		if err != nil {
			m.abortStream(t, st, err)
			return err
		}
		t.mu.Lock()
		t.SHA256 = hex.EncodeToString(res.Sum[:])
		t.BytesTotal = res.BytesWritten
		t.mu.Unlock()
		t.bytesDone.Store(res.BytesWritten)
		return nil
	}

	// Pull: we are the receiver.
	opts := RecvOptions{
		Resume:   req.Resume,
		MaxSize:  m.cfg.MaxSize,
		Timeout:  m.cfg.Timeout,
		Progress: progress,
	}
	res, err := Receive(ctx, rw, req.LocalPath, opts)
	if err != nil {
		m.abortStream(t, st, err)
		return err
	}
	t.mu.Lock()
	t.SHA256 = hex.EncodeToString(res.Sum[:])
	t.BytesTotal = res.BytesWritten
	t.mu.Unlock()
	t.bytesDone.Store(res.BytesWritten)
	return nil
}

// negotiateE2E seals the FileReq into the meta box when end to end encryption
// is enabled and the target advertises an E2E key. With --e2e=required a
// missing key is an error; there is no silent downgrade.
func (m *Manager) negotiateE2E(open *wire.OpenReq, path []wire.NodeID, targetID wire.NodeID, traceID uint64) (*e2e.Session, error) {
	if m.cfg.E2E == "" || m.cfg.E2E == "off" {
		return nil, nil
	}
	pub, ok := m.cfg.Mesh.E2EPub(targetID)
	if !ok {
		if m.cfg.E2E == "required" {
			return nil, wire.NewError(wire.CodeE2EUnsupported, "the target does not advertise an E2E key")
		}
		return nil, nil
	}
	self := m.cfg.Self
	eph, err := e2e.GenerateEphemeral()
	if err != nil {
		return nil, wire.NewError(wire.CodeE2EFailed, "cannot generate an ephemeral key")
	}
	shared, err := e2e.SharedSecret(eph, pub)
	if err != nil {
		return nil, wire.NewError(wire.CodeE2EFailed, "%v", err)
	}
	metaKey, _, err := e2e.DeriveKeys(shared, traceID, self.NodeID, targetID)
	if err != nil {
		return nil, wire.NewError(wire.CodeE2EFailed, "key derivation failed")
	}
	block, err := wire.EncodeEndpointBlock(wire.ProtoFile, "", 0, open.File)
	if err != nil {
		return nil, err
	}
	aad := e2e.MetaAAD(path, open.TargetName, open.MappingID, traceID)
	box, err := e2e.SealMeta(metaKey, block, aad)
	if err != nil {
		return nil, wire.NewError(wire.CodeE2EFailed, "cannot seal the file request")
	}
	open.E2EFlags = wire.E2EFlagPresent
	copy(open.E2EEphPub[:], eph.PublicKey().Bytes())
	open.MetaBox = box
	// The plaintext FileReq is replaced by the sealed block.
	open.File = nil

	session, err := e2e.NewSession(shared, traceID, self.NodeID, targetID, true)
	if err != nil {
		return nil, wire.NewError(wire.CodeE2EFailed, "cannot build the stream keys")
	}
	return session, nil
}

// transferIDBytes derives the fixed mapping id of a transfer.
func transferIDBytes(id string) [16]byte {
	var out [16]byte
	if len(id) != 34 {
		return out
	}
	raw, err := hex.DecodeString(id[2:])
	if err != nil || len(raw) != 16 {
		return out
	}
	copy(out[:], raw)
	return out
}

func (m *Manager) abortStream(t *entry, st transport.Stream, err error) {
	code := wire.CodeOf(err)
	if code == wire.CodeOK {
		code = wire.CodeFileAborted
	}
	_ = st.Reset(code, "file transfer aborted")
}

// Pause stops a running transfer, keeping its temporary files.
func (m *Manager) Pause(id string) (*PauseResult, error) {
	if !ValidTransferID(id) {
		return nil, apiErr(400, "invalid_request", "malformed transfer id")
	}
	m.mu.Lock()
	t, ok := m.transfers[id]
	m.mu.Unlock()
	if !ok {
		return nil, apiErr(404, "file_transfer_not_found", "no such transfer")
	}

	t.mu.Lock()
	if t.State != StateRunning {
		state := t.State
		t.mu.Unlock()
		return &PauseResult{Paused: false, State: state}, nil
	}
	t.State = StatePaused
	now := time.Now().UTC()
	t.FinishedAt = &now
	t.PartRetained = true
	cancel := t.cancel
	st := t.stream
	token := t.lockToken
	localFinal := t.localFinal
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if st != nil {
		_ = st.Reset(wire.CodeFileAborted, "paused")
	}
	// A paused transfer releases its path so a resume can start immediately.
	m.releaseSlot(localFinal, token)
	m.cfg.Logger.Info("file_transfer_paused", "transfer_id", id, "by", "api")
	return &PauseResult{Paused: true, State: StatePaused, PartRetained: true}, nil
}

// Cancel destroys a transfer: temporary files are deleted and the record is
// removed. It cannot be resumed afterwards.
func (m *Manager) Cancel(id string) (*CancelResult, error) {
	if !ValidTransferID(id) {
		return nil, apiErr(400, "invalid_request", "malformed transfer id")
	}
	m.mu.Lock()
	t, ok := m.transfers[id]
	m.mu.Unlock()
	if !ok {
		return nil, apiErr(404, "file_transfer_not_found", "no such transfer")
	}

	t.mu.Lock()
	if t.State == StateDone {
		state := t.State
		t.mu.Unlock()
		return &CancelResult{Cancelled: false, State: state}, nil
	}
	t.State = StateFailed
	cancel := t.cancel
	st := t.stream
	localFinal := t.localFinal
	peerID := t.peerID
	key := t.transferKey
	mode := t.mode
	remotePath := t.RemotePath
	token := t.lockToken
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if st != nil {
		_ = st.Reset(wire.CodeFileDiscard, "cancelled")
	}
	// Only touch the path while this transfer owns it: after a record became
	// terminal another transfer may have taken the path over, and its
	// temporary files must survive.
	removed := false
	if m.claimPath(localFinal, token) {
		removed = RemoveTemp(localFinal)
	}

	m.mu.Lock()
	delete(m.transfers, id)
	for i, oid := range m.order {
		if oid == id {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
	if m.pathLocks[localFinal] == token {
		delete(m.pathLocks, localFinal)
	}
	m.mu.Unlock()

	discard := wire.FileDiscard{
		TransferKey: hex.EncodeToString(key[:]),
		Path:        remotePath,
		Mode:        mode,
		At:          time.Now().UTC(),
	}
	pending := !m.sendDiscard(peerID, discard)
	if pending {
		m.queueDiscard(peerID, discard)
	}
	m.cfg.Logger.Info("file_transfer_cancelled",
		"transfer_id", id, "temp_files_removed", removed, "record_removed", true, "discard_pending", pending)

	return &CancelResult{
		Cancelled:        true,
		State:            StateFailed,
		TempFilesRemoved: removed,
		RecordRemoved:    true,
		DiscardPending:   pending,
	}, nil
}

func (m *Manager) sendDiscard(peer wire.NodeID, d wire.FileDiscard) bool {
	link, ok := m.cfg.Mesh.LinkTo(peer)
	if !ok {
		return false
	}
	body, err := wire.MarshalBody(d)
	if err != nil {
		return false
	}
	return link.SendControl(wire.NewLinkLocalEnvelope(wire.KindFileDiscard, body)) == nil
}

func (m *Manager) queueDiscard(peer wire.NodeID, d wire.FileDiscard) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.discards) >= 64 {
		m.discards = m.discards[1:]
	}
	m.discards = append(m.discards, discardItem{peerID: peer, body: d})
}

func (m *Manager) flushDiscards() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			m.mu.Lock()
			pending := m.discards
			m.discards = nil
			m.mu.Unlock()
			for _, item := range pending {
				if !m.sendDiscard(item.peerID, item.body) {
					m.queueDiscard(item.peerID, item.body)
				}
			}
		}
	}
}

// OnFileDiscard deletes the temporary files of a cancelled transfer. It only
// ever touches paths this instance registered as a receiver for the exact
// transfer key, so a forged message cannot delete arbitrary files (T-209).
func (m *Manager) OnFileDiscard(d wire.FileDiscard) {
	raw, err := hex.DecodeString(d.TransferKey)
	if err != nil || len(raw) != 32 {
		m.cfg.Metrics.Counter("tun_file_discard_ignored_total").Inc()
		return
	}
	var key [32]byte
	copy(key[:], raw)

	m.mu.Lock()
	path, ok := m.receives[key]
	if ok && d.Path != "" && d.Path != path {
		ok = false
	}
	if ok {
		delete(m.receives, key)
	}
	m.mu.Unlock()
	if !ok {
		// Nothing matches: ignore and count (idempotent).
		m.cfg.Metrics.Counter("tun_file_discard_ignored_total").Inc()
		return
	}
	if RemoveTemp(path) {
		m.cfg.Logger.Info("file_discard removed temporary files", "path", path)
	}
}

// ServeTarget implements proxy.FileHandler: it answers the OPEN and runs the
// receiving (push) or sending (pull) side of a transfer.
func (m *Manager) ServeTarget(ctx context.Context, st transport.Stream, req *wire.OpenReq, sourceName string) error {
	if req.Proto != wire.ProtoFile {
		return m.refuse(st, wire.CodeFileUnsupported, "not a file transfer")
	}
	self := m.cfg.Self

	fr := req.File
	var session *e2e.Session
	if req.E2EPresent() {
		// The FileReq only exists inside the sealed meta box.
		shared, err := e2e.SharedSecret(self.E2EPriv, req.E2EEphPub[:])
		if err != nil {
			return m.refuse(st, wire.CodeE2EFailed, "invalid ephemeral key")
		}
		metaKey, _, err := e2e.DeriveKeys(shared, req.TraceID, req.Path[0], self.NodeID)
		if err != nil {
			return m.refuse(st, wire.CodeE2EFailed, "key derivation failed")
		}
		aad := e2e.MetaAAD(req.Path, req.TargetName, req.MappingID, req.TraceID)
		block, err := e2e.OpenMeta(metaKey, req.MetaBox, aad)
		if err != nil {
			return m.refuse(st, wire.CodeE2EFailed, "file request authentication failed")
		}
		_, _, decoded, err := wire.DecodeEndpointBlock(wire.ProtoFile, block)
		if err != nil || decoded == nil {
			return m.refuse(st, wire.CodeE2EFailed, "malformed sealed file request")
		}
		fr = decoded
		session, err = e2e.NewSession(shared, req.TraceID, req.Path[0], self.NodeID, false)
		if err != nil {
			return m.refuse(st, wire.CodeE2EFailed, "cannot build the stream keys")
		}
	}
	if fr == nil {
		return m.refuse(st, wire.CodeFileUnsupported, "not a file transfer")
	}
	// --e2e=required is enforced on both ends: an initiator that sends a
	// plaintext FileReq must not be able to downgrade the target.
	if !req.E2EPresent() && m.cfg.E2E == "required" {
		return m.refuse(st, wire.CodeE2EUnsupported, "this instance requires end to end encryption")
	}

	if err := ValidatePath(fr.Path); err != nil {
		return m.refuse(st, wire.CodeFilePathInvalid, "invalid path")
	}
	needWrite := fr.Mode == wire.FileModePush
	if !m.cfg.Policy.AuthorizeRemote(fr.Path, needWrite, sourceName) {
		return m.refuse(st, wire.CodeFileNotExported, "path is not exported for this source")
	}
	resolved, err := ResolveFor(fr.Path, needWrite)
	if err != nil {
		if needWrite {
			return m.refuse(st, wire.CodeFilePathInvalid, "cannot resolve the parent directory")
		}
		return m.refuse(st, wire.CodeFileNotFound, "file does not exist")
	}
	if !m.cfg.Policy.AuthorizeRemote(resolved, needWrite, sourceName) {
		return m.refuse(st, wire.CodeFileNotExported, "resolved path escapes the exported prefix")
	}

	switch fr.Mode {
	case wire.FileModePush:
		return m.serveReceive(ctx, st, session, fr)
	case wire.FileModePull:
		return m.serveSend(ctx, st, session, fr, resolved)
	default:
		return m.refuse(st, wire.CodeProtocolError, "invalid file mode")
	}
}

// refuse answers a file OPEN with an error and half closes the stream so the
// initiator can always read the reason.
func (m *Manager) refuse(st transport.Stream, code uint32, msg string) error {
	_ = st.RespondOpen(&wire.OpenAck{Code: code, Msg: msg})
	_ = st.CloseWrite()
	return wire.NewError(code, "%s", msg)
}

func (m *Manager) serveReceive(ctx context.Context, st transport.Stream, session *e2e.Session, fr *wire.FileReq) error {
	owner := hex.EncodeToString(fr.TransferKey[:])
	m.mu.Lock()
	if _, busy := m.pathLocks[fr.Path]; busy {
		m.mu.Unlock()
		return m.refuse(st, wire.CodeFileExists, "another transfer is writing this path")
	}
	m.pathLocks[fr.Path] = owner
	m.receives[fr.TransferKey] = fr.Path
	m.receiveOrder = append(m.receiveOrder, fr.TransferKey)
	for len(m.receiveOrder) > maxTrackedReceives {
		oldest := m.receiveOrder[0]
		m.receiveOrder = m.receiveOrder[1:]
		delete(m.receives, oldest)
	}
	m.mu.Unlock()
	defer m.releaseSlot(fr.Path, owner)

	ack := &wire.OpenAck{Code: wire.CodeOK, InitialWindow: initialWindow}
	if session != nil {
		ack.E2EFlags = wire.AckE2EOK
	}
	if err := st.RespondOpen(ack); err != nil {
		return err
	}
	var rw io.ReadWriter = st
	if session != nil {
		rw = session.Wrap(st)
	}
	opts := RecvOptions{
		Resume:      fr.Flags&wire.FileReqResume != 0,
		MaxSize:     m.cfg.MaxSize,
		Timeout:     m.cfg.Timeout,
		HasKey:      true,
		ExpectedKey: fr.TransferKey,
	}
	if _, err := Receive(ctx, rw, fr.Path, opts); err != nil {
		code := wire.CodeOf(err)
		if code == wire.CodeFileDiscard {
			// A destructive cancel: drop the temporary files immediately.
			if RemoveTemp(fr.Path) {
				m.cfg.Logger.Info("file discard removed temporary files", "path", fr.Path)
			}
			m.mu.Lock()
			delete(m.receives, fr.TransferKey)
			m.mu.Unlock()
		}
		if code == wire.CodeOK {
			code = wire.CodeFileAborted
		}
		_ = st.Reset(code, "file transfer failed")
		return err
	}
	_ = st.Close()
	return nil
}

func (m *Manager) serveSend(ctx context.Context, st transport.Stream, session *e2e.Session, fr *wire.FileReq, path string) error {
	// The path is fully resolved and already authorised, so the file is opened
	// without following a final symlink and inspected through its handle.
	f, err := OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return m.refuse(st, wire.CodeFileNotFound, "file does not exist")
		}
		return m.refuse(st, wire.CodeFileIOError, "cannot open the file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return m.refuse(st, wire.CodeFileIOError, "cannot stat the file")
	}
	if !info.Mode().IsRegular() {
		return m.refuse(st, wire.CodeFileNotRegular, "not a regular file")
	}
	if uint64(info.Size()) > m.cfg.MaxSize {
		return m.refuse(st, wire.CodeFileTooLarge, "file exceeds the maximum size")
	}

	ack := &wire.OpenAck{Code: wire.CodeOK, InitialWindow: initialWindow}
	if session != nil {
		ack.E2EFlags = wire.AckE2EOK
	}
	if err := st.RespondOpen(ack); err != nil {
		return err
	}
	var rw io.ReadWriter = st
	if session != nil {
		rw = session.Wrap(st)
	}
	rate := fr.RateLimit
	if m.cfg.MaxRate > 0 && (rate == 0 || rate > m.cfg.MaxRate) {
		rate = m.cfg.MaxRate
	}
	hdr := Header{
		Size:        uint64(info.Size()),
		MtimeNs:     uint64(info.ModTime().UnixNano()),
		ChunkSize:   wire.FileChunkSize,
		Offset:      0,
		RateLimit:   rate,
		TransferKey: fr.TransferKey,
	}
	if _, err := Send(ctx, rw, f, hdr, SendOptions{RateLimit: rate, Timeout: m.cfg.Timeout}); err != nil {
		code := wire.CodeOf(err)
		if code == wire.CodeOK {
			code = wire.CodeFileAborted
		}
		_ = st.Reset(code, "file transfer failed")
		return err
	}
	_ = st.Close()
	return nil
}

// LocalFinalPath returns the local final path of a transfer, for diagnostics.
func (m *Manager) LocalFinalPath(id string) (string, bool) {
	m.mu.Lock()
	t, ok := m.transfers[id]
	m.mu.Unlock()
	if !ok {
		return "", false
	}
	return filepath.Clean(t.localFinal), true
}
