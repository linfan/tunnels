// Package api implements the tun HTTP control API: authentication, local
// browser defences, rate limiting, DTOs and the error envelope.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/file"
	"tun/internal/identity"
	"tun/internal/mapping"
	"tun/internal/mesh"
	"tun/internal/obs"
)

// MeshView is the read only mesh surface the API needs.
type MeshView interface {
	Members() []mesh.Member
	MemberByName(name string) (mesh.Member, bool)
	View() mesh.View
	LinkInfos() []mesh.LinkInfo
	NameConflict() *mesh.NameConflict
	Stale() bool
}

// MappingView is the mapping surface the API needs.
type MappingView interface {
	Create(ctx context.Context, req mapping.CreateRequest) (mapping.Mapping, bool, error)
	Delete(ctx context.Context, id string) (*mapping.DeleteResult, error)
	Get(id string) (mapping.Mapping, bool)
	List(scope mapping.Scope, f mapping.Filter) []mapping.Mapping
}

// FilesView is the file transfer surface the API needs.
type FilesView interface {
	Push(ctx context.Context, req file.Request) (*file.Transfer, error)
	Pull(ctx context.Context, req file.Request) (*file.Transfer, error)
	List(f file.Filter) []file.Transfer
	Get(id string) (file.Transfer, bool)
	Pause(id string) (*file.PauseResult, error)
	Cancel(id string) (*file.CancelResult, error)
}

// Config configures the API server.
type Config struct {
	Self      *identity.Identity
	Mode      string
	Admission string
	Version   string
	Mesh      MeshView
	Mappings  MappingView
	Files     FilesView

	BindAddr     string
	Port         uint16
	Token        string
	RequireToken bool
	TLSCert      string
	TLSKey       string

	StartedAt    time.Time
	ShuttingDown func() bool

	Logger  *slog.Logger
	Metrics *obs.Registry
}

// Server is the HTTP API server.
type Server struct {
	cfg Config
	log *slog.Logger

	concurrency chan struct{}
	limiter     *tokenBucket

	mu       sync.Mutex
	shutdown atomic.Bool
}

// New builds an API server.
func New(cfg Config) (*Server, error) {
	if cfg.Self == nil {
		return nil, errors.New("api: an identity is required")
	}
	if cfg.Mesh == nil || cfg.Mappings == nil {
		return nil, errors.New("api: mesh and mappings are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = obs.NewRegistry()
	}
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = time.Now()
	}
	loopback := isLoopback(cfg.BindAddr)
	if !loopback {
		if cfg.Token == "" {
			return nil, errors.New("api: a non loopback API requires a token")
		}
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			return nil, errors.New("api: a non loopback API requires TLS")
		}
	}
	if cfg.RequireToken && cfg.Token == "" {
		return nil, errors.New("api: --api-require-token needs a token")
	}
	return &Server{
		cfg:         cfg,
		log:         cfg.Logger,
		concurrency: make(chan struct{}, 32),
		limiter:     newTokenBucket(100, 200),
	}, nil
}

// SetShuttingDown marks the API as draining.
func (s *Server) SetShuttingDown(v bool) { s.shutdown.Store(v) }

// Handler returns the HTTP handler with all middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/healthz", s.handleHealthz)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/peers", s.handlePeers)
	mux.HandleFunc("/v1/links", s.handleLinks)
	mux.HandleFunc("/v1/mappings", s.handleMappings)
	mux.HandleFunc("/v1/mappings/", s.handleMappingByID)
	mux.HandleFunc("/v1/files/push", s.handleFilePush)
	mux.HandleFunc("/v1/files/pull", s.handleFilePull)
	mux.HandleFunc("/v1/files/transfers", s.handleTransfers)
	mux.HandleFunc("/v1/files/transfers/", s.handleTransferByID)
	mux.HandleFunc("/v1/metrics", s.handleMetrics)
	return s.middleware(mux)
}

// Serve runs the HTTP server until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
			err = srv.ServeTLS(ln, s.cfg.TLSCert, s.cfg.TLSKey)
		} else {
			err = srv.Serve(ln)
		}
		errCh <- err
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// middleware applies the shared request defences.
func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Method whitelist: no CORS, no OPTIONS.
		switch r.Method {
		case http.MethodGet, http.MethodPost, http.MethodDelete:
		default:
			writeError(w, 405, "method_not_allowed", "method not allowed", nil)
			return
		}
		if r.Header.Get("Origin") != "" {
			writeError(w, 403, "forbidden", "cross origin requests are not accepted", nil)
			return
		}
		if !s.hostAllowed(r.Host) {
			writeError(w, 403, "forbidden", "host header is not accepted", nil)
			return
		}
		if r.URL.Path != "/v1/healthz" && s.shutdown.Load() {
			writeError(w, 503, "unavailable", "this instance is shutting down", nil)
			return
		}
		if !s.authorized(r) {
			s.cfg.Metrics.Counter("tun_api_unauthorized_total").Inc()
			writeError(w, 401, "unauthorized", "a valid token is required", nil)
			return
		}
		if !s.limiter.allow() {
			w.Header().Set("Retry-After", "1")
			writeError(w, 429, "rate_limited", "too many requests", nil)
			return
		}
		select {
		case s.concurrency <- struct{}{}:
			defer func() { <-s.concurrency }()
		default:
			writeError(w, 503, "unavailable", "too many concurrent requests", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostAllowed(host string) bool {
	if host == "" {
		return false
	}
	h, portStr, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || uint16(port) != s.cfg.Port {
		return false
	}
	if isLoopback(s.cfg.BindAddr) {
		switch h {
		case "127.0.0.1", "localhost", "::1":
			return true
		}
		return h == s.cfg.BindAddr
	}
	return true
}

func (s *Server) authorized(r *http.Request) bool {
	if s.cfg.Token == "" {
		return true
	}
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := strings.TrimSpace(header[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Token)) == 1
}

func isLoopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// tokenBucket is a simple request rate limiter.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate, burst float64) *tokenBucket {
	return &tokenBucket{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (b *tokenBucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	b.last = now
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// errorEnvelope is the stable error shape.
type errorEnvelope struct {
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details,omitempty"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	var env errorEnvelope
	env.Error.Code = code
	env.Error.Message = message
	env.Error.Details = details
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(env)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeJSON strictly decodes a request body: unknown fields, trailing data and
// type errors are rejected.
func decodeJSON(r *http.Request, v any) error {
	// The media type must be exactly application/json: a prefix match would
	// also accept application/jsonp, and a case sensitive one would reject
	// Application/JSON.
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return errContentType
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64<<10))
	if err != nil {
		return errTooLarge
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the JSON body")
	}
	return nil
}

var (
	errContentType = errors.New("content type must be application/json")
	errTooLarge    = errors.New("request body is too large")
)

// requireMethod answers 405 unless the request uses the expected method.
func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	writeError(w, 405, "method_not_allowed", "method not allowed", nil)
	return false
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "name": s.cfg.Self.Name})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	view := s.cfg.Mesh.View()
	self := s.cfg.Self
	out := map[string]any{
		"name":        self.Name,
		"node_id":     self.NodeID.String(),
		"fingerprint": self.Fingerprint,
		"epoch":       self.Epoch,
		"mode":        s.cfg.Mode,
		"admission":   s.cfg.Admission,
		"version":     s.cfg.Version,
		"uptime_s":    int(time.Since(s.cfg.StartedAt).Seconds()),
		"isolated":    len(s.cfg.Mesh.LinkInfos()) == 0,
		"view": map[string]any{
			"members":   view.Members,
			"digest":    view.Digest,
			"syncing":   view.Syncing,
			"stale":     view.Stale,
			"lsdb_seqs": view.LSDBSeqs,
		},
		"links":     s.cfg.Mesh.LinkInfos(),
		"mappings":  len(s.cfg.Mappings.List(mapping.ScopeLocal, mapping.Filter{})),
		"transfers": 0,
	}
	if s.cfg.Files != nil {
		out["transfers"] = len(s.cfg.Files.List(file.Filter{}))
	}
	if conflict := s.cfg.Mesh.NameConflict(); conflict != nil {
		out["name_conflict"] = conflict
	}
	writeJSON(w, 200, out)
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	members := s.cfg.Mesh.Members()
	out := make([]map[string]any, 0, len(members))
	for _, m := range members {
		out = append(out, memberDTO(m))
	}
	writeJSON(w, 200, map[string]any{"peers": out})
}

func memberDTO(m mesh.Member) map[string]any {
	return map[string]any{
		"name":        m.Name,
		"node_id":     m.NodeID.String(),
		"fingerprint": m.Fingerprint,
		"epoch":       m.Epoch,
		"endpoints":   m.Endpoints,
		"forward":     m.Forward,
		"hop":         m.Hop,
		"direct":      m.Direct,
		"via":         m.Via.String(),
		"state":       m.State,
		"rtt_ms":      m.RTTMillis,
		"maps_digest": m.MapsDigest,
		"seq":         m.Seq,
	}
}

func (s *Server) handleLinks(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, 200, map[string]any{"links": s.cfg.Mesh.LinkInfos()})
}

func (s *Server) handleMappings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		scope := mapping.Scope(r.URL.Query().Get("scope"))
		if scope == "" {
			scope = mapping.ScopeLocal
		}
		if scope != mapping.ScopeLocal && scope != mapping.ScopeNetwork {
			writeError(w, 400, "invalid_request", "scope must be local or network", nil)
			return
		}
		f := mapping.Filter{
			Target: r.URL.Query().Get("target"),
			State:  mapping.State(r.URL.Query().Get("state")),
		}
		if f.State != "" && !knownMappingState(f.State) {
			writeError(w, 400, "invalid_request", "unknown mapping state", nil)
			return
		}
		writeJSON(w, 200, map[string]any{"mappings": s.cfg.Mappings.List(scope, f)})
	case http.MethodPost:
		var req createMappingRequest
		if err := decodeJSON(r, &req); err != nil {
			s.writeDecodeError(w, err)
			return
		}
		if req.Target == "" || req.LocalPort == nil || req.TargetPort == nil {
			writeError(w, 400, "invalid_request", "target, local_port and target_port are required", nil)
			return
		}
		if *req.LocalPort < 1 || *req.LocalPort > 65535 || *req.TargetPort < 1 || *req.TargetPort > 65535 {
			writeError(w, 400, "invalid_port", "ports must be between 1 and 65535", nil)
			return
		}
		mp, created, err := s.cfg.Mappings.Create(r.Context(), mapping.CreateRequest{
			Target:     req.Target,
			LocalPort:  uint16(*req.LocalPort),
			TargetPort: uint16(*req.TargetPort),
			BindAddr:   req.BindAddr,
			TargetHost: req.TargetHost,
			Validate:   req.Validate,
		})
		if err != nil {
			s.writeAPIError(w, err)
			return
		}
		status := 201
		if !created {
			status = 200
		}
		writeJSON(w, status, map[string]any{"created": created, "mapping": mp})
	default:
		writeError(w, 405, "method_not_allowed", "method not allowed", nil)
	}
}

type createMappingRequest struct {
	Target     string `json:"target"`
	LocalPort  *int   `json:"local_port"`
	TargetPort *int   `json:"target_port"`
	BindAddr   string `json:"bind_addr,omitempty"`
	TargetHost string `json:"target_host,omitempty"`
	Validate   *bool  `json:"validate,omitempty"`
}

func (s *Server) handleMappingByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/v1/mappings/")
	if !mesh.ValidMappingID(id) {
		writeError(w, 400, "invalid_request", "malformed mapping id", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		mp, ok := s.cfg.Mappings.Get(id)
		if !ok {
			writeError(w, 404, "mapping_not_found", "no such mapping", nil)
			return
		}
		writeJSON(w, 200, map[string]any{"mapping": mp})
	case http.MethodDelete:
		res, err := s.cfg.Mappings.Delete(r.Context(), id)
		if err != nil {
			s.writeAPIError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{
			"deleted": res.Deleted,
			"state":   res.State,
			"drained": res.Drained,
			"forced":  res.Forced,
		})
	default:
		writeError(w, 405, "method_not_allowed", "method not allowed", nil)
	}
}

type fileRequest struct {
	Target     string `json:"target"`
	TargetPath string `json:"target_path"`
	LocalPath  string `json:"local_path"`
	RateLimit  string `json:"rate_limit,omitempty"`
	Resume     bool   `json:"resume,omitempty"`
}

func (s *Server) fileHandler(w http.ResponseWriter, r *http.Request, push bool) {
	if s.cfg.Files == nil {
		writeError(w, 409, "file_unsupported", "file transfers are not enabled", nil)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "method not allowed", nil)
		return
	}
	var req fileRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDecodeError(w, err)
		return
	}
	if req.Target == "" || req.TargetPath == "" || req.LocalPath == "" {
		writeError(w, 400, "invalid_request", "target, target_path and local_path are required", nil)
		return
	}
	wait := r.URL.Query().Get("wait") != "false"
	fr := file.Request{
		Target:     req.Target,
		TargetPath: req.TargetPath,
		LocalPath:  req.LocalPath,
		RateLimit:  req.RateLimit,
		Resume:     req.Resume,
		Wait:       wait,
	}
	var tr *file.Transfer
	var err error
	if push {
		tr, err = s.cfg.Files.Push(r.Context(), fr)
	} else {
		tr, err = s.cfg.Files.Pull(r.Context(), fr)
	}
	if err != nil {
		s.writeAPIError(w, err)
		return
	}
	status := 200
	if !wait {
		status = 202
	}
	writeJSON(w, status, map[string]any{"transfer": tr})
}

func (s *Server) handleFilePush(w http.ResponseWriter, r *http.Request) { s.fileHandler(w, r, true) }
func (s *Server) handleFilePull(w http.ResponseWriter, r *http.Request) { s.fileHandler(w, r, false) }

func (s *Server) handleTransfers(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Files == nil {
		writeError(w, 409, "file_unsupported", "file transfers are not enabled", nil)
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, 405, "method_not_allowed", "method not allowed", nil)
		return
	}
	f := file.Filter{
		State:     file.State(r.URL.Query().Get("state")),
		Direction: file.Direction(r.URL.Query().Get("direction")),
	}
	// An unknown filter must be reported: silently answering with an empty
	// list would look exactly like "there is nothing".
	if f.State != "" && !knownTransferState(f.State) {
		writeError(w, 400, "invalid_request", "unknown transfer state", nil)
		return
	}
	if f.Direction != "" && !knownTransferDirection(f.Direction) {
		writeError(w, 400, "invalid_request", "unknown transfer direction", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"transfers": s.cfg.Files.List(f)})
}

func (s *Server) handleTransferByID(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Files == nil {
		writeError(w, 409, "file_unsupported", "file transfers are not enabled", nil)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/files/transfers/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	if !file.ValidTransferID(id) {
		writeError(w, 400, "invalid_request", "malformed transfer id", nil)
		return
	}
	if len(parts) == 2 && parts[1] == "pause" {
		if r.Method != http.MethodPost {
			writeError(w, 405, "method_not_allowed", "method not allowed", nil)
			return
		}
		res, err := s.cfg.Files.Pause(id)
		if err != nil {
			s.writeAPIError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{
			"paused":        res.Paused,
			"state":         res.State,
			"part_retained": res.PartRetained,
		})
		return
	}
	if len(parts) != 1 {
		writeError(w, 404, "not_found", "no such endpoint", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		tr, ok := s.cfg.Files.Get(id)
		if !ok {
			writeError(w, 404, "file_transfer_not_found", "no such transfer", nil)
			return
		}
		writeJSON(w, 200, map[string]any{"transfer": tr})
	case http.MethodDelete:
		res, err := s.cfg.Files.Cancel(id)
		if err != nil {
			s.writeAPIError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{
			"cancelled":          res.Cancelled,
			"state":              res.State,
			"temp_files_removed": res.TempFilesRemoved,
			"record_removed":     res.RecordRemoved,
			"discard_pending":    res.DiscardPending,
		})
	default:
		writeError(w, 405, "method_not_allowed", "method not allowed", nil)
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if !isLoopback(s.cfg.BindAddr) {
		writeError(w, 403, "forbidden", "metrics are only available on loopback", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"counters": s.cfg.Metrics.Snapshot()})
}

func knownMappingState(s mapping.State) bool {
	switch s {
	case mapping.StateCreating, mapping.StateReady, mapping.StateTargetUnavailable,
		mapping.StateListenerError, mapping.StateFailed, mapping.StateDraining:
		return true
	}
	return false
}

func knownTransferState(s file.State) bool {
	switch s {
	case file.StateRunning, file.StatePaused, file.StateDone, file.StateFailed:
		return true
	}
	return false
}

func knownTransferDirection(d file.Direction) bool {
	return d == file.DirectionPush || d == file.DirectionPull
}

func (s *Server) writeDecodeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errContentType):
		writeError(w, 415, "unsupported_media_type", "content type must be application/json", nil)
	case errors.Is(err, errTooLarge):
		writeError(w, 413, "payload_too_large", "request body is too large", nil)
	default:
		writeError(w, 400, "invalid_request", "the request body is not valid JSON for this endpoint", nil)
	}
}

func (s *Server) writeAPIError(w http.ResponseWriter, err error) {
	var mErr *mapping.APIError
	if errors.As(err, &mErr) {
		writeError(w, mErr.Status, mErr.Code, mErr.Message, mErr.Details)
		return
	}
	var fErr *file.APIError
	if errors.As(err, &fErr) {
		writeError(w, fErr.Status, fErr.Code, fErr.Message, nil)
		return
	}
	s.log.Error("api request failed", "error", err)
	writeError(w, 500, "internal", "the request could not be completed", nil)
}
