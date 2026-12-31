// Package mesh implements the link state mesh: LSA flooding, the LSDB, source
// routing, name uniqueness and phased synchronisation.
package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"tun/internal/identity"
	"tun/internal/obs"
	"tun/internal/transport"
	"tun/internal/wire"
)

// Config configures the mesh.
type Config struct {
	Identity *identity.Identity
	Auth     *identity.Auth
	Mode     string
	Agent    string
	Logger   *slog.Logger
	Metrics  *obs.Registry
	Now      func() time.Time

	Forward            bool
	Endpoints          []string
	MaxMembers         int
	MaxHops            int
	LSARefresh         time.Duration
	LSATTL             time.Duration
	SyncTimeout        time.Duration
	JoinTimeout        time.Duration
	NameConflictPolicy string
	MapPropagation     string
	OwnCertDER         []byte
	Pins               *identity.PinStore

	// LocalMaps returns the owner mapping set used for maps_digest.
	LocalMaps func() []MapRecord
	// MaxStreams and windows are advertised in HELLO.
	MaxStreams          uint32
	InitialStreamWindow uint32
	ControlWindow       uint32
	ConnWindow          uint32
}

// Defaults fills unset fields with the spec values.
func (c *Config) Defaults() {
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Metrics == nil {
		c.Metrics = obs.NewRegistry()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.MaxMembers == 0 {
		c.MaxMembers = DefaultMembers
	}
	if c.MaxHops == 0 {
		c.MaxHops = MaxHops
	}
	if c.LSARefresh <= 0 {
		c.LSARefresh = 60 * time.Second
	}
	if c.LSATTL <= 0 {
		c.LSATTL = 180 * time.Second
	}
	if c.SyncTimeout <= 0 {
		c.SyncTimeout = 30 * time.Second
	}
	if c.JoinTimeout <= 0 {
		c.JoinTimeout = 45 * time.Second
	}
	if c.NameConflictPolicy == "" {
		c.NameConflictPolicy = "incumbent-wins"
	}
	if c.MapPropagation == "" {
		c.MapPropagation = "network"
	}
	if c.Agent == "" {
		c.Agent = "tun/1"
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 8192
	}
	if c.InitialStreamWindow == 0 {
		c.InitialStreamWindow = 512 << 10
	}
	if c.ControlWindow == 0 {
		c.ControlWindow = 2 << 20
	}
	if c.ConnWindow == 0 {
		c.ConnWindow = 16 << 20
	}
	if c.LocalMaps == nil {
		c.LocalMaps = func() []MapRecord { return nil }
	}
}

// Member is a read only view of one network member.
type Member struct {
	Name        string
	NodeID      wire.NodeID
	Fingerprint string
	Epoch       string
	Endpoints   []string
	E2EPub      []byte
	Forward     bool
	Neighbors   []wire.NodeID
	Hop         int
	Via         wire.NodeID
	State       string
	LastSeen    time.Time
	RTTMillis   float64
	MapsDigest  string
	Seq         int64
	Features    []string
	Direct      bool
}

// View describes the local view of the network.
type View struct {
	Members  int
	Digest   string
	Syncing  bool
	Stale    bool
	LSDBSeqs map[string]int64
}

// Event is a mesh notification.
type Event struct {
	Type   string
	Name   string
	NodeID string
	Data   map[string]any
}

// NameConflict describes a lost name adjudication.
type NameConflict struct {
	Name         string    `json:"name"`
	WinnerNodeID string    `json:"winner_node_id"`
	LoserNodeID  string    `json:"loser_node_id"`
	Since        time.Time `json:"since"`
	Policy       string    `json:"policy"`
	Reason       string    `json:"reason"`
}

type mapEntry struct {
	rec MapRecord
	seq int64
	env *wire.Envelope
}

type origin struct {
	nodeID     wire.NodeID
	epoch      string
	lsa        *LSA
	lsaEnv     *wire.Envelope
	seq        int64
	lastIssued time.Time
	maps       map[string]*mapEntry
	certDER    []byte
	pub        ed25519.PublicKey
	seenAt     time.Time

	lastLSAReq  time.Time
	lastMapSync time.Time
	digestFails int
	gapSince    time.Time
}

func (o *origin) mapRecords() []MapRecord {
	out := make([]MapRecord, 0, len(o.maps))
	for _, e := range o.maps {
		out = append(out, e.rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

type linkEntry struct {
	link   transport.Link
	peer   transport.PeerInfo
	peerID wire.NodeID

	established bool
	closing     bool

	peerLSAs    map[wire.NodeID]*LSA
	peerOrigins map[wire.NodeID]bool
	pending     []*wire.Envelope

	ourLSASent  bool
	peerLSADone bool
	ourMapSent  bool
	peerMapDone bool
	mapStale    bool
	syncing     bool

	syncStart    time.Time
	mapSyncStart time.Time

	frameWindow    time.Time
	frames         int
	overLimitSince time.Time
	direct         bool
	punchWindow    time.Time
	punchFrames    int
}

// Mesh is the link state mesh.
type Mesh struct {
	cfg Config
	log *slog.Logger
	now func() time.Time

	inbox     chan func()
	done      chan struct{}
	stopOnce  sync.Once
	startOnce sync.Once
	events    chan Event
	startedAt time.Time

	// Everything below is owned by the event loop goroutine.
	origins     map[wire.NodeID]*origin
	dedup       map[dedupKey]struct{}
	dedupRing   []dedupKey
	links       map[*linkEntry]bool
	byLink      map[transport.Link]*linkEntry
	neighbors   map[wire.NodeID][]*linkEntry
	directLinks map[wire.NodeID][]*linkEntry
	members     map[wire.NodeID]*Member
	routes      map[wire.NodeID][]wire.NodeID
	seq         int64
	conflict    *NameConflict
	keyCache    map[wire.NodeID]ed25519.PublicKey

	routeDirty    bool
	lastRouteCalc time.Time
	fileDiscard   func(wire.FileDiscard)
	observer      LinkObserver

	directMu     sync.RWMutex
	directDialer DirectDialer
	punchInbox   chan<- *wire.PunchMsg
	p2pPort      atomic.Uint32
}

// New creates a mesh.
func New(cfg Config) *Mesh {
	cfg.Defaults()
	m := &Mesh{
		cfg:         cfg,
		log:         cfg.Logger,
		now:         cfg.Now,
		inbox:       make(chan func(), 2048),
		done:        make(chan struct{}),
		events:      make(chan Event, 256),
		startedAt:   cfg.Now(),
		origins:     map[wire.NodeID]*origin{},
		dedup:       map[dedupKey]struct{}{},
		links:       map[*linkEntry]bool{},
		byLink:      map[transport.Link]*linkEntry{},
		neighbors:   map[wire.NodeID][]*linkEntry{},
		directLinks: map[wire.NodeID][]*linkEntry{},
		members:     map[wire.NodeID]*Member{},
		routes:      map[wire.NodeID][]wire.NodeID{},
		keyCache:    map[wire.NodeID]ed25519.PublicKey{},
	}
	m.keyCache[cfg.Identity.NodeID] = cfg.Identity.Pub
	return m
}

// Start launches the event loop and publishes the initial (isolated) LSA.
func (m *Mesh) Start(ctx context.Context) error {
	m.startOnce.Do(func() {
		go m.loop(ctx)
		m.do(func() {
			m.issueOwnLSA("startup")
			m.recomputeRoutes()
		})
	})
	return nil
}

// Stop shuts the mesh down.
func (m *Mesh) Stop() {
	m.stopOnce.Do(func() { close(m.done) })
}

// Events returns the mesh event channel.
func (m *Mesh) Events() <-chan Event { return m.events }

func (m *Mesh) do(fn func()) {
	select {
	case m.inbox <- fn:
	case <-m.done:
	}
}

func (m *Mesh) query(fn func()) {
	ch := make(chan struct{})
	select {
	case m.inbox <- func() { fn(); close(ch) }:
	case <-m.done:
		return
	}
	select {
	case <-ch:
	case <-m.done:
	}
}

func (m *Mesh) emit(ev Event) {
	select {
	case m.events <- ev:
	default:
	}
}

func (m *Mesh) loop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	refresh := time.NewTicker(m.cfg.LSARefresh)
	defer refresh.Stop()

	for {
		select {
		case fn := <-m.inbox:
			fn()
		case <-tick.C:
			m.tick()
		case <-refresh.C:
			m.issueOwnLSA("refresh")
		case <-ctx.Done():
			return
		case <-m.done:
			return
		}
	}
}

// Hello returns this instance's HELLO (transport.Handshaker).
func (m *Mesh) Hello() *wire.Hello {
	self := m.cfg.Identity
	features := []string{wire.FeatureSrcRoute, wire.FeatureSignOpen, wire.FeatureValidate, wire.FeatureE2E, wire.FeatureFile}
	if m.cfg.Forward {
		features = append(features, wire.FeatureForward)
	}
	p2pPort := uint16(m.p2pPort.Load())
	if p2pPort != 0 {
		features = append(features, wire.FeatureP2P)
	}
	return &wire.Hello{
		Proto:               int(wire.ProtoVersion),
		Name:                self.Name,
		NodeID:              self.NodeID.String(),
		Fingerprint:         self.Fingerprint,
		Epoch:               self.Epoch,
		Mode:                m.cfg.Mode,
		Features:            features,
		MaxStreams:          m.cfg.MaxStreams,
		InitialStreamWindow: m.cfg.InitialStreamWindow,
		ControlWindow:       m.cfg.ControlWindow,
		ConnWindow:          m.cfg.ConnWindow,
		Endpoints:           m.cfg.Endpoints,
		Agent:               m.cfg.Agent,
		StartedAt:           m.startedAt,
		P2PPort:             p2pPort,
	}
}

// Admit applies mode specific admission (transport.Handshaker).
func (m *Mesh) Admit(peer *wire.Hello, id *identity.PeerIdentity) (string, error) {
	if m.cfg.Auth != nil && m.cfg.Auth.Mode == identity.ModeTrustList && m.cfg.Auth.Trust != nil {
		entry, ok := m.cfg.Auth.Trust.ByNodeID(id.NodeID)
		if !ok {
			return wire.StatusUnauthorized, errors.New("peer is not in the trust list")
		}
		if entry.Name != peer.Name {
			return wire.StatusUnauthorized, errors.New("claimed name does not match the trust list")
		}
	}
	if m.cfg.Pins != nil {
		allowed, _, err := m.cfg.Pins.Check(peer.Name, id.Fingerprint)
		if err != nil {
			return wire.StatusUnauthorized, err
		}
		if !allowed {
			return wire.StatusUnauthorized, errors.New("name is pinned to a different identity")
		}
	}
	m.do(func() { m.keyCache[id.NodeID] = id.Pub })
	return wire.StatusOK, nil
}

// OnLink takes ownership of a freshly handshaked link (transport.Handshaker).
func (m *Mesh) OnLink(l transport.Link) {
	m.do(func() { m.handleNewLink(l) })
}

// OnLinkClosed cleans up after a link (transport.Handshaker).
func (m *Mesh) OnLinkClosed(l transport.Link, err error) {
	m.do(func() { m.handleLinkClosed(l, err) })
}

// LinkObserver is notified when links become usable or go away.
type LinkObserver interface {
	OnLinkEstablished(l transport.Link)
	OnLinkClosed(l transport.Link)
}

// SetLinkObserver installs the data plane link observer. Links that are
// already established are delivered immediately.
func (m *Mesh) SetLinkObserver(o LinkObserver) {
	m.do(func() {
		m.observer = o
		if o == nil {
			return
		}
		for e := range m.links {
			if e.established && !e.closing {
				o.OnLinkEstablished(e.link)
			}
		}
	})
}

// SetLocalMaps installs the owner mapping set used for maps_digest. It must be
// called before Start.
func (m *Mesh) SetLocalMaps(fn func() []MapRecord) {
	m.cfg.LocalMaps = fn
}

// SetFileDiscardHandler installs the handler for file_discard control messages.
func (m *Mesh) SetFileDiscardHandler(fn func(wire.FileDiscard)) {
	m.do(func() { m.fileDiscard = fn })
}

func (m *Mesh) handleNewLink(l transport.Link) {
	peer := l.Peer()
	entry := &linkEntry{
		link:        l,
		peer:        peer,
		peerID:      peer.NodeID,
		peerLSAs:    map[wire.NodeID]*LSA{},
		peerOrigins: map[wire.NodeID]bool{},
		direct:      peer.Direct,
		syncing:     true,
		syncStart:   m.now(),
	}
	m.links[entry] = true
	m.byLink[l] = entry
	if peer.Pub != nil {
		m.keyCache[peer.NodeID] = peer.Pub
	}

	go m.pumpLink(entry)
	m.emit(Event{Type: "sync_started", Name: peer.Name, NodeID: peer.NodeID.String()})

	// LSA phase: both sides request the full LSDB.
	m.sendSyncReq(entry, []string{"lsa"}, nil)
}

func (m *Mesh) pumpLink(entry *linkEntry) {
	for {
		select {
		case env, ok := <-entry.link.Control():
			if !ok {
				return
			}
			m.do(func() { m.handleEnvelope(entry, env) })
		case <-entry.link.Done():
			return
		case <-m.done:
			return
		}
	}
}

func (m *Mesh) handleLinkClosed(l transport.Link, err error) {
	entry, ok := m.byLink[l]
	if !ok {
		return
	}
	delete(m.byLink, l)
	delete(m.links, entry)
	entry.closing = true

	if entry.direct {
		removeLinkEntry(m.directLinks, entry)
	} else {
		removeLinkEntry(m.neighbors, entry)
	}
	wasEstablished := entry.established
	if m.observer != nil && wasEstablished {
		m.observer.OnLinkClosed(l)
	}
	m.emit(Event{Type: "link_down", Name: entry.peer.Name, NodeID: entry.peerID.String(), Data: map[string]any{"error": errString(err)}})
	if wasEstablished && !entry.direct {
		m.issueOwnLSA("link down")
	}
	m.markRoutesDirty()
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (m *Mesh) sendSyncReq(entry *linkEntry, want []string, origins []string) {
	req := wire.SyncReq{Want: want, Origins: origins}
	body, err := wire.MarshalBody(req)
	if err != nil {
		return
	}
	_ = entry.link.SendControl(wire.NewLinkLocalEnvelope(wire.KindSyncReq, body))
}

// handleEnvelope processes one control envelope from a link.
func (m *Mesh) handleEnvelope(entry *linkEntry, env *wire.Envelope) {
	switch env.Kind {
	case wire.KindSyncReq:
		var req wire.SyncReq
		if err := wire.UnmarshalBody(env.Body, &req); err != nil {
			return
		}
		m.respondSync(entry, &req)
	case wire.KindSyncBatch:
		envs, dropped := wire.DecodeBatch(env.Body)
		if dropped > 0 {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "sync_batch").Add(uint64(dropped))
		}
		for _, e := range envs {
			m.handleSignedOrBuffered(entry, e)
		}
	case wire.KindLSAReq:
		var req wire.LSAReq
		if err := wire.UnmarshalBody(env.Body, &req); err != nil {
			return
		}
		m.respondLSAReq(entry, &req)
	case wire.KindSyncDone:
		var done wire.SyncDone
		_ = wire.UnmarshalBody(env.Body, &done)
		if !entry.established {
			entry.peerLSADone = true
			m.tryFinishLSAPhase(entry)
		} else {
			entry.peerMapDone = true
			m.finishMapPhase(entry, true)
		}
	case wire.KindLSA, wire.KindMapAdd, wire.KindMapDel, wire.KindNameConflict:
		m.handleSignedOrBuffered(entry, env)
	case wire.KindNotice:
		var n wire.Notice
		if err := wire.UnmarshalBody(env.Body, &n); err == nil && n.Level == "warn" {
			m.log.Warn("peer notice", "peer", entry.peer.Name, "code", n.Code, "message", n.Message)
		}
	case wire.KindPunch:
		m.handlePunchEnvelope(entry, env)
	case wire.KindFileDiscard:
		var d wire.FileDiscard
		if err := wire.UnmarshalBody(env.Body, &d); err != nil {
			return
		}
		if m.fileDiscard != nil {
			m.fileDiscard(d)
		}
	case wire.KindHello, wire.KindHelloAck:
		// Handshake messages are consumed by the transport layer.
	default:
		// Unknown control kinds are dropped and counted, never fatal.
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "unknown_kind").Inc()
	}
}

// handleSignedOrBuffered buffers records during synchronisation and applies
// them once the link is established.
func (m *Mesh) handleSignedOrBuffered(entry *linkEntry, env *wire.Envelope) {
	if env.Flags&wire.EnvelopeFlagSigned == 0 {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "unsigned").Inc()
		return
	}
	if !entry.established {
		// Track the peer's LSDB content: isolation is decided from what the
		// peer actually synced, never from its self reported flag.
		if rec, originStr, _, err := parseRecord(env.Kind, env.Body); err == nil {
			if id, err := wire.ParseNodeID(originStr); err == nil {
				entry.peerOrigins[id] = true
				if lsa, ok := rec.(*LSA); ok {
					entry.peerLSAs[id] = lsa
				}
			}
		}
		if len(entry.pending) >= MaxPendingRecords {
			// Keep the newest state and drop the oldest buffered record; a gap
			// is repaired by the sequence and digest checks after the sync.
			copy(entry.pending, entry.pending[1:])
			entry.pending[len(entry.pending)-1] = env
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "pending_limit").Inc()
			return
		}
		entry.pending = append(entry.pending, env)
		return
	}
	if m.applyRecord(env, entry) {
		m.flood(env, entry)
	}
}

func (m *Mesh) respondSync(entry *linkEntry, req *wire.SyncReq) {
	wantLSA, wantMap := false, false
	for _, w := range req.Want {
		switch w {
		case "lsa":
			wantLSA = true
		case "map":
			wantMap = true
		}
	}
	originFilter := map[string]bool{}
	for _, o := range req.Origins {
		originFilter[o] = true
	}

	var envs []*wire.Envelope
	if wantLSA {
		for _, o := range m.origins {
			if o.lsaEnv == nil {
				continue
			}
			if len(originFilter) > 0 && !originFilter[o.nodeID.String()] {
				continue
			}
			envs = append(envs, o.lsaEnv)
		}
	}
	if wantMap {
		for _, o := range m.origins {
			if len(originFilter) > 0 && !originFilter[o.nodeID.String()] {
				continue
			}
			for _, e := range o.maps {
				if e.env != nil {
					envs = append(envs, e.env)
				}
			}
		}
	}
	m.sendBatches(entry, envs)

	done := wire.SyncDone{Records: len(envs)}
	body, err := wire.MarshalBody(done)
	if err == nil {
		_ = entry.link.SendControl(wire.NewLinkLocalEnvelope(wire.KindSyncDone, body))
	}
	if wantLSA {
		entry.ourLSASent = true
		m.tryFinishLSAPhase(entry)
	}
	if wantMap {
		entry.ourMapSent = true
		if entry.peerMapDone {
			m.finishMapPhase(entry, true)
		}
	}
}

// respondLSAReq replays the newest LSA we hold for the requested origin.
func (m *Mesh) respondLSAReq(entry *linkEntry, req *wire.LSAReq) {
	var envs []*wire.Envelope
	if req.Origin == "*" {
		for _, o := range m.origins {
			if o.lsaEnv != nil {
				envs = append(envs, o.lsaEnv)
			}
		}
	} else if id, err := wire.ParseNodeID(req.Origin); err == nil {
		if o, ok := m.origins[id]; ok && o.lsaEnv != nil {
			envs = append(envs, o.lsaEnv)
		}
	}
	m.sendBatches(entry, envs)
	done := wire.SyncDone{Records: len(envs)}
	if body, err := wire.MarshalBody(done); err == nil {
		_ = entry.link.SendControl(wire.NewLinkLocalEnvelope(wire.KindSyncDone, body))
	}
}

// sendBatches packs signed envelopes into sync_batch frames of at most 64 KiB.
func (m *Mesh) sendBatches(entry *linkEntry, envs []*wire.Envelope) {
	var batch []*wire.Envelope
	size := 0
	flush := func() {
		if len(batch) == 0 {
			return
		}
		body, err := wire.EncodeBatch(batch)
		if err != nil {
			return
		}
		_ = entry.link.SendControl(&wire.Envelope{Kind: wire.KindSyncBatch, Body: body})
		batch = nil
		size = 0
	}
	for _, e := range envs {
		raw, err := e.Encode()
		if err != nil {
			continue
		}
		if size+len(raw) > wire.MaxEnvelopeBody {
			flush()
		}
		batch = append(batch, e)
		size += len(raw)
	}
	flush()
}

// tryFinishLSAPhase adjudicates once both directions completed.
func (m *Mesh) tryFinishLSAPhase(entry *linkEntry) {
	if entry.established || entry.closing {
		return
	}
	if !entry.ourLSASent || !entry.peerLSADone {
		return
	}
	m.adjudicate(entry)
}

// adjudicate merges the peer's records and decides whether the link may be
// established (04 §5.2).
func (m *Mesh) adjudicate(entry *linkEntry) {
	self := m.cfg.Identity
	isolatedSelf := len(m.origins) <= 1
	isolatedPeer := len(entry.peerOrigins) == 0 || (len(entry.peerOrigins) == 1 && entry.peerOrigins[entry.peerID])

	// Mismatching self reports are logged; the synced content decides.
	if entry.peer.Isolated != isolatedPeer {
		m.cfg.Metrics.Counter("tun_isolated_claim_mismatch_total").Inc()
		m.log.Warn("peer isolated claim does not match its synced LSDB",
			"peer", entry.peer.Name, "claimed", entry.peer.Isolated, "actual", isolatedPeer)
	}

	selfParty := party{id: self.NodeID, name: self.Name, online: !isolatedSelf}
	peerParty := party{id: entry.peerID, name: entry.peer.Name, online: !isolatedPeer}

	// Collect every member that shares a name with us or with the peer.
	var conflicts []candidate
	addConflict := func(id wire.NodeID, name string, online bool) {
		if id == self.NodeID || id == entry.peerID {
			return
		}
		if name != self.Name && name != entry.peer.Name {
			return
		}
		for _, c := range conflicts {
			if c.id == id {
				return
			}
		}
		conflicts = append(conflicts, candidate{id: id, name: name, online: online})
	}
	for id, o := range m.origins {
		if o.lsa == nil {
			continue
		}
		addConflict(id, o.lsa.Name, !isolatedSelf)
	}
	for id, lsa := range entry.peerLSAs {
		addConflict(id, lsa.Name, !isolatedPeer)
	}

	// The peer itself may claim our name.
	directPeerConflict := entry.peer.Name == self.Name && entry.peerID != self.NodeID

	rejectPeer := false
	weLose := false
	lostTo := entry.peerID
	var evict []wire.NodeID
	reason := ""

	decide := func(a, b party) (winner wire.NodeID, why string) {
		if m.cfg.NameConflictPolicy == "tie-break" {
			return smallerID(a.id, b.id), "tie-break"
		}
		if a.online != b.online {
			if a.online {
				return a.id, "incumbent"
			}
			return b.id, "incumbent"
		}
		return smallerID(a.id, b.id), "tie-break"
	}

	if directPeerConflict {
		winner, why := decide(selfParty, peerParty)
		reason = why
		if winner == self.NodeID {
			rejectPeer = true
		} else {
			weLose = true
			lostTo = entry.peerID
		}
	}

	for _, c := range conflicts {
		memberParty := party{id: c.id, name: c.name, online: c.online}
		if c.name == entry.peer.Name {
			winner, why := decide(peerParty, memberParty)
			if reason == "" {
				reason = why
			}
			if winner == memberParty.id {
				rejectPeer = true
			} else if _, inOurLSDB := m.origins[c.id]; inOurLSDB {
				evict = append(evict, c.id)
			}
		}
		if c.name == self.Name {
			winner, why := decide(selfParty, memberParty)
			if reason == "" {
				reason = why
			}
			if winner == memberParty.id {
				weLose = true
				lostTo = memberParty.id
			} else if _, inOurLSDB := m.origins[c.id]; inOurLSDB {
				evict = append(evict, c.id)
			}
		}
	}

	if weLose {
		m.enterConflict(self.Name, lostTo, self.NodeID, reason)
		m.rejectLink(entry, wire.StatusNameTaken, wire.CodeNameConflictEvicted, "name conflict: we lost")
		return
	}
	if rejectPeer {
		m.rejectLink(entry, wire.StatusNameTaken, wire.CodeNameTaken, "name already taken in this network")
		return
	}

	// Accept: merge the buffered records, then establish.
	for _, env := range entry.pending {
		if m.applyRecord(env, entry) {
			// Records synced over a new link are already known to the peer, so
			// they are not flooded back to it.
			m.flood(env, entry)
		}
	}
	entry.pending = nil
	entry.syncing = false
	entry.established = true
	if entry.direct {
		m.directLinks[entry.peerID] = append(m.directLinks[entry.peerID], entry)
	} else {
		m.neighbors[entry.peerID] = append(m.neighbors[entry.peerID], entry)
	}
	entry.link.SetEstablished()
	if m.observer != nil {
		m.observer.OnLinkEstablished(entry.link)
	}

	for _, id := range evict {
		m.evictMember(id, self.NodeID, reason)
	}

	if !entry.direct {
		m.issueOwnLSA("link up")
	}
	m.emit(Event{Type: "link_up", Name: entry.peer.Name, NodeID: entry.peerID.String(), Data: map[string]any{"direct": entry.direct}})
	m.emit(Event{Type: "sync_done", Name: entry.peer.Name, NodeID: entry.peerID.String()})

	// Map phase: deferred, never fatal.
	if m.cfg.MapPropagation == "owner-only" {
		entry.mapStale = false
	} else {
		entry.mapStale = true
		entry.mapSyncStart = m.now()
		m.sendSyncReq(entry, []string{"map"}, nil)
	}
	m.markRoutesDirty()
}

// candidate is a member that may collide with our name or the peer's.
type candidate struct {
	id     wire.NodeID
	name   string
	online bool
}

func conflictsWinner(conflicts []candidate, self wire.NodeID) wire.NodeID {
	if len(conflicts) == 0 {
		return self
	}
	return conflicts[0].id
}

func smallerID(a, b wire.NodeID) wire.NodeID {
	if a.String() < b.String() {
		return a
	}
	return b
}

func (m *Mesh) rejectLink(entry *linkEntry, status string, code uint32, msg string) {
	ack := wire.HelloAck{
		Status:              status,
		Code:                code,
		Message:             msg,
		Proto:               int(wire.ProtoVersion),
		Name:                m.cfg.Identity.Name,
		NodeID:              m.cfg.Identity.NodeID.String(),
		Fingerprint:         m.cfg.Identity.Fingerprint,
		Epoch:               m.cfg.Identity.Epoch,
		MaxStreams:          m.cfg.MaxStreams,
		InitialStreamWindow: m.cfg.InitialStreamWindow,
		ControlWindow:       m.cfg.ControlWindow,
		ConnWindow:          m.cfg.ConnWindow,
	}
	if body, err := wire.MarshalBody(ack); err == nil {
		_ = entry.link.SendControl(wire.NewLinkLocalEnvelope(wire.KindHelloAck, body))
	}
	m.cfg.Metrics.Counter("tun_name_conflicts_total").Inc()
	m.emit(Event{Type: "name_conflict", Name: entry.peer.Name, NodeID: entry.peerID.String(), Data: map[string]any{"status": status}})
	entry.closing = true
	delete(m.links, entry)
	delete(m.byLink, entry.link)
	_ = entry.link.Close(code, msg)
}

func (m *Mesh) enterConflict(name string, winner, loser wire.NodeID, reason string) {
	m.conflict = &NameConflict{
		Name:         name,
		WinnerNodeID: winner.String(),
		LoserNodeID:  loser.String(),
		Since:        m.now(),
		Policy:       m.cfg.NameConflictPolicy,
		Reason:       reason,
	}
	m.log.Error("name conflict: this instance lost",
		"name", name, "winner", winner.String(), "loser", loser.String(),
		"reason", reason, "policy", m.cfg.NameConflictPolicy)
	m.emit(Event{Type: "name_conflict", Name: name, NodeID: loser.String(), Data: map[string]any{"winner": winner.String(), "reason": reason}})
}

// evictMember removes a member that lost a name adjudication.
func (m *Mesh) evictMember(id, winner wire.NodeID, reason string) {
	o, ok := m.origins[id]
	if !ok {
		return
	}
	name := ""
	if o.lsa != nil {
		name = o.lsa.Name
	}
	delete(m.origins, id)
	for _, e := range m.neighbors[id] {
		e.closing = true
		delete(m.links, e)
		delete(m.byLink, e.link)
		_ = e.link.Close(wire.CodeNameConflictEvicted, "evicted by name adjudication")
	}
	delete(m.neighbors, id)
	m.emit(Event{Type: "member_left", Name: name, NodeID: id.String(), Data: map[string]any{"reason": "evicted"}})

	rec := &NameConflictRecord{
		Origin:   m.cfg.Identity.NodeID.String(),
		Epoch:    m.cfg.Identity.Epoch,
		Seq:      m.nextSeq(),
		IssuedAt: m.now(),
		Name:     name,
		Winner:   winner.String(),
		Loser:    id.String(),
		Reason:   reason,
		Policy:   m.cfg.NameConflictPolicy,
	}
	if body, err := json.Marshal(rec); err == nil {
		env := wire.NewSignedEnvelope(wire.KindNameConflict, body, m.cfg.Identity.Priv)
		m.flood(env, nil)
	}
	m.markRoutesDirty()
}

func (m *Mesh) nextSeq() int64 {
	m.seq++
	return m.seq
}

func (m *Mesh) finishMapPhase(entry *linkEntry, ok bool) {
	if !ok {
		entry.mapStale = true
		return
	}
	if entry.ourMapSent && entry.peerMapDone {
		entry.mapStale = false
		m.emit(Event{Type: "sync_done", Name: entry.peer.Name, NodeID: entry.peerID.String(), Data: map[string]any{"phase": "map"}})
	}
}

// issueOwnLSA signs and floods this instance's LSA.
func (m *Mesh) issueOwnLSA(reason string) {
	self := m.cfg.Identity
	neighbors := make([]LSANeighbor, 0, len(m.neighbors))
	for id, entries := range m.neighbors {
		if len(entries) == 0 {
			continue
		}
		neighbors = append(neighbors, LSANeighbor{NodeID: id.String(), Cost: 1, Since: m.now()})
	}
	sort.Slice(neighbors, func(i, j int) bool { return neighbors[i].NodeID < neighbors[j].NodeID })

	lsa := &LSA{
		Origin:    self.NodeID.String(),
		Epoch:     self.Epoch,
		Seq:       m.nextSeq(),
		IssuedAt:  m.now(),
		ExpiresAt: m.now().Add(m.cfg.LSATTL),
		Name:      self.Name,
		Endpoints: m.cfg.Endpoints,
		E2EPub:    base64.StdEncoding.EncodeToString(self.E2EPub.Bytes()),
		Forward:   m.cfg.Forward,
		Neighbors: neighbors,
	}
	if m.cfg.MapPropagation != "owner-only" {
		lsa.MapsDigest = ComputeMapsDigest(m.cfg.LocalMaps())
	}
	if len(m.cfg.OwnCertDER) > 0 {
		lsa.IdentityCert = base64.StdEncoding.EncodeToString(m.cfg.OwnCertDER)
	}
	body, err := json.Marshal(lsa)
	if err != nil {
		m.log.Error("cannot encode own LSA", "error", err)
		return
	}
	env := wire.NewSignedEnvelope(wire.KindLSA, body, self.Priv)
	m.applyRecord(env, nil)
	m.flood(env, nil)
	m.log.Debug("issued own LSA", "seq", lsa.Seq, "reason", reason, "neighbors", len(neighbors))
}

// PublishMapAdd floods a new mapping record for this instance.
func (m *Mesh) PublishMapAdd(rec MapRecord) {
	m.do(func() {
		add := &MapAdd{
			Origin:   m.cfg.Identity.NodeID.String(),
			Epoch:    m.cfg.Identity.Epoch,
			Seq:      m.nextSeq(),
			IssuedAt: m.now(),
			Mapping:  rec,
		}
		body, err := json.Marshal(add)
		if err != nil {
			return
		}
		env := wire.NewSignedEnvelope(wire.KindMapAdd, body, m.cfg.Identity.Priv)
		m.applyRecord(env, nil)
		m.flood(env, nil)
	})
}

// PublishMapDel floods a mapping withdrawal for this instance.
func (m *Mesh) PublishMapDel(id string) {
	m.do(func() {
		del := &MapDel{
			Origin:    m.cfg.Identity.NodeID.String(),
			Epoch:     m.cfg.Identity.Epoch,
			Seq:       m.nextSeq(),
			IssuedAt:  m.now(),
			MappingID: id,
		}
		body, err := json.Marshal(del)
		if err != nil {
			return
		}
		env := wire.NewSignedEnvelope(wire.KindMapDel, body, m.cfg.Identity.Priv)
		m.applyRecord(env, nil)
		m.flood(env, nil)
	})
}

// applyRecord runs the flood algorithm (03 §5.5) and reports whether the
// record should be forwarded.
func (m *Mesh) applyRecord(env *wire.Envelope, from *linkEntry) bool {
	rec, originStr, epoch, err := parseRecord(env.Kind, env.Body)
	if err != nil {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "lsa_invalid").Inc()
		m.log.Debug("dropped malformed record", "kind", env.Kind, "error", err)
		return false
	}
	originID, err := wire.ParseNodeID(originStr)
	if err != nil {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "lsa_invalid").Inc()
		return false
	}

	// A network-key LSA may carry the identity certificate that lets us verify
	// the origin's signature.
	if lsa, ok := rec.(*LSA); ok && lsa.IdentityCert != "" {
		if err := m.learnCert(originID, lsa); err != nil {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "untrusted_origin").Inc()
			m.log.Debug("dropped record with an unverifiable identity certificate", "origin", originStr, "error", err)
			return false
		}
	}

	pub, ok := m.publicKey(originID)
	if !ok {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "untrusted_origin").Inc()
		m.log.Debug("dropped record from an unknown origin", "origin", originStr)
		return false
	}
	if wire.NodeIDFromPublicKey(pub) != originID {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "untrusted_origin").Inc()
		return false
	}
	if !wire.VerifyControl(env.Kind, env.Body, env.Sig, pub) {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "untrusted_origin").Inc()
		m.log.Debug("dropped record with an invalid signature", "origin", originStr, "kind", env.Kind)
		return false
	}

	// Name binding (N1): the record name must match the identity.
	if lsa, ok := rec.(*LSA); ok && !m.nameMatchesIdentity(originID, lsa.Name) {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "untrusted_origin").Inc()
		return false
	}

	issued, seq := recordMeta(rec)
	now := m.now()
	if now.Sub(issued) > TimeWindow || issued.Sub(now) > TimeWindow {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "stale").Inc()
		m.log.Warn("dropped record outside the time window", "origin", originStr, "kind", env.Kind, "issued_at", issued)
		return false
	}
	if lsa, ok := rec.(*LSA); ok && now.After(lsa.ExpiresAt) {
		m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "stale").Inc()
		m.log.Warn("dropped expired LSA", "origin", originStr)
		return false
	}

	// Member limit: direct neighbours are always accepted.
	if _, known := m.origins[originID]; !known && len(m.origins) >= m.cfg.MaxMembers {
		if _, neighbour := m.neighbors[originID]; !neighbour {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "member_limit").Inc()
			return false
		}
	}

	// Dedup with lazy epoch validation (00 C-32).
	key := dedupKey{origin: originStr, epoch: epoch, kind: env.Kind, seq: seq}
	if m.dedupHit(key, originID) {
		return false
	}
	m.recordDedup(key)

	if !m.applyToLSDB(rec, originID, epoch, issued, seq, env) {
		return false
	}

	if lsa, ok := rec.(*LSA); ok {
		m.checkMapsDigest(originID, lsa, from)
		m.checkSeqGap(originID, epoch, seq, from)
	}
	m.markRoutesDirty()
	return true
}

func recordMeta(rec any) (issued time.Time, seq int64) {
	switch r := rec.(type) {
	case *LSA:
		return r.IssuedAt, r.Seq
	case *MapAdd:
		return r.IssuedAt, r.Seq
	case *MapDel:
		return r.IssuedAt, r.Seq
	case *NameConflictRecord:
		return r.IssuedAt, r.Seq
	}
	return time.Time{}, 0
}

func (m *Mesh) publicKey(id wire.NodeID) (ed25519.PublicKey, bool) {
	if k, ok := m.keyCache[id]; ok {
		return k, true
	}
	if m.cfg.Auth != nil && m.cfg.Auth.Mode == identity.ModeTrustList && m.cfg.Auth.Trust != nil {
		if p, ok := m.cfg.Auth.Trust.ByNodeID(id); ok {
			if pub, err := p.PublicKeyBytes(); err == nil {
				m.keyCache[id] = pub
				return pub, true
			}
		}
	}
	return nil, false
}

// learnCert verifies an LSA carried identity certificate against the derived
// network CA and caches the origin public key.
func (m *Mesh) learnCert(id wire.NodeID, lsa *LSA) error {
	if m.cfg.Auth == nil || m.cfg.Auth.Mode != identity.ModeNetworkKey || m.cfg.Auth.CA == nil {
		return errors.New("identity certificates are only used in network-key mode")
	}
	der, err := base64.StdEncoding.DecodeString(lsa.IdentityCert)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     m.cfg.Auth.CA.Pool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return errors.New("identity certificate is not Ed25519")
	}
	if wire.NodeIDFromPublicKey(pub) != id {
		return errors.New("identity certificate does not match the origin")
	}
	nameHash, ok := identity.CertNameHash(cert)
	if !ok || nameHash != wire.NameHash(lsa.Name) {
		return errors.New("identity certificate name_hash does not match the LSA name")
	}
	m.keyCache[id] = pub
	return nil
}

// nameMatchesIdentity enforces N1: a record name must match the identity that
// signed it.
func (m *Mesh) nameMatchesIdentity(id wire.NodeID, name string) bool {
	if m.cfg.Auth != nil && m.cfg.Auth.Mode == identity.ModeTrustList && m.cfg.Auth.Trust != nil {
		p, ok := m.cfg.Auth.Trust.ByNodeID(id)
		return ok && p.Name == name
	}
	if m.cfg.Auth != nil && m.cfg.Auth.Mode == identity.ModeNetworkKey {
		// The certificate name_hash was verified when the key was learned.
		_, ok := m.keyCache[id]
		return ok
	}
	return true
}

// dedupHit reports whether a record was already seen. Keys belonging to an
// older generation of an origin are treated as a miss and evicted, so they can
// neither occupy the cache nor suppress a new record (00 C-32).
func (m *Mesh) dedupHit(key dedupKey, id wire.NodeID) bool {
	if _, ok := m.dedup[key]; !ok {
		return false
	}
	if o, ok := m.origins[id]; ok && o.epoch != key.epoch {
		delete(m.dedup, key)
		return false
	}
	return true
}

func (m *Mesh) recordDedup(key dedupKey) {
	if _, ok := m.dedup[key]; ok {
		return
	}
	m.dedup[key] = struct{}{}
	m.dedupRing = append(m.dedupRing, key)
	if len(m.dedupRing) > DedupCacheLimit {
		oldest := m.dedupRing[0]
		m.dedupRing = m.dedupRing[1:]
		delete(m.dedup, oldest)
	}
}

// applyToLSDB applies a verified record, enforcing epoch rollover and the
// per kind ordering rules. It reports whether the record changed state.
func (m *Mesh) applyToLSDB(rec any, id wire.NodeID, epoch string, issued time.Time, seq int64, env *wire.Envelope) bool {
	o, exists := m.origins[id]
	if exists && o.epoch != epoch {
		if !issued.After(o.lastIssued) {
			// A new epoch that is not newer must not clear current state.
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "stale").Inc()
			m.log.Warn("dropped record from a non newer epoch", "origin", id.String(), "epoch", epoch)
			return false
		}
		// Epoch rollover: drop the old LSA and all of its mapping records.
		name := ""
		if o.lsa != nil {
			name = o.lsa.Name
		}
		m.origins[id] = &origin{
			nodeID:     id,
			epoch:      epoch,
			maps:       map[string]*mapEntry{},
			seenAt:     m.now(),
			lastIssued: issued,
		}
		o = m.origins[id]
		m.emit(Event{Type: "member_restarted", Name: name, NodeID: id.String()})
	} else if !exists {
		o = &origin{nodeID: id, epoch: epoch, maps: map[string]*mapEntry{}, seenAt: m.now()}
		m.origins[id] = o
	}
	if issued.After(o.lastIssued) {
		o.lastIssued = issued
	}
	o.seenAt = m.now()

	switch r := rec.(type) {
	case *LSA:
		if r.Seq <= o.seq {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "stale").Inc()
			return false
		}
		isNew := o.lsa == nil
		o.lsa = r
		o.lsaEnv = env
		o.seq = r.Seq
		o.digestFails = 0
		o.gapSince = time.Time{}
		if isNew {
			m.emit(Event{Type: "member_joined", Name: r.Name, NodeID: id.String()})
		}
		m.checkNameConflictOnApply(id, r)
		return true
	case *MapAdd:
		if cur, ok := o.maps[r.Mapping.ID]; ok && cur.seq >= r.Seq {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "stale").Inc()
			return false
		}
		if _, known := o.maps[r.Mapping.ID]; !known && len(o.maps) >= MaxMapsPerOrigin {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "map_limit").Inc()
			m.log.Warn("dropped a mapping record beyond the per origin limit",
				"origin", id.String(), "limit", MaxMapsPerOrigin)
			return false
		}
		o.maps[r.Mapping.ID] = &mapEntry{rec: r.Mapping, seq: r.Seq, env: env}
		return true
	case *MapDel:
		cur, ok := o.maps[r.MappingID]
		if !ok {
			return false
		}
		if cur.seq >= r.Seq {
			m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "stale").Inc()
			return false
		}
		delete(o.maps, r.MappingID)
		return true
	case *NameConflictRecord:
		m.applyNameConflictRecord(r)
		return true
	}
	return false
}

// checkNameConflictOnApply detects a name collision introduced by a new LSA.
func (m *Mesh) checkNameConflictOnApply(id wire.NodeID, lsa *LSA) {
	self := m.cfg.Identity
	for otherID, o := range m.origins {
		if otherID == id || o.lsa == nil || o.lsa.Name != lsa.Name {
			continue
		}
		// Two different node ids claim the same name: adjudicate.
		a := party{id: id, online: true}
		b := party{id: otherID, online: true}
		winner := smallerID(a.id, b.id)
		if m.cfg.NameConflictPolicy != "tie-break" {
			// Both are members of our view, so both count as online.
			winner = smallerID(a.id, b.id)
		}
		loser := otherID
		if winner == otherID {
			loser = id
		}
		if loser == id {
			// The freshly applied record lost: drop it.
			delete(m.origins, id)
			m.emit(Event{Type: "member_left", Name: lsa.Name, NodeID: id.String(), Data: map[string]any{"reason": "name_conflict"}})
			if loser == self.NodeID {
				m.enterConflict(self.Name, winner, self.NodeID, "tie-break")
			}
			return
		}
		if loser == otherID {
			m.evictMember(otherID, winner, "tie-break")
		}
	}
}

type party struct {
	id     wire.NodeID
	name   string
	online bool
}

func (m *Mesh) applyNameConflictRecord(r *NameConflictRecord) {
	loser, err := wire.ParseNodeID(r.Loser)
	if err != nil {
		return
	}
	winner, err := wire.ParseNodeID(r.Winner)
	if err != nil {
		return
	}
	if loser == m.cfg.Identity.NodeID {
		m.enterConflict(r.Name, winner, loser, r.Reason)
		return
	}
	if _, ok := m.origins[loser]; ok {
		m.evictMember(loser, winner, r.Reason)
	}
}

func (m *Mesh) checkMapsDigest(id wire.NodeID, lsa *LSA, from *linkEntry) {
	if lsa.MapsDigest == "" {
		return
	}
	o, ok := m.origins[id]
	if !ok {
		return
	}
	local := ComputeMapsDigest(o.mapRecords())
	if local == lsa.MapsDigest {
		o.digestFails = 0
		return
	}
	if m.now().Sub(o.lastMapSync) < 5*time.Second {
		return
	}
	o.lastMapSync = m.now()
	o.digestFails++
	m.cfg.Metrics.Counter("tun_ctl_digest_mismatch_total").Inc()
	if o.digestFails >= 3 {
		m.log.Warn("maps digest keeps mismatching, stopping automatic repair",
			"origin", id.String(), "local", local, "advertised", lsa.MapsDigest)
		return
	}
	target := from
	if target == nil || !target.established {
		target = m.anyEstablishedLink()
	}
	if target == nil {
		return
	}
	m.sendSyncReq(target, []string{"map"}, []string{id.String()})
}

func (m *Mesh) checkSeqGap(id wire.NodeID, epoch string, seq int64, from *linkEntry) {
	o, ok := m.origins[id]
	if !ok || o.epoch != epoch {
		// A new epoch replaces everything: gaps are meaningless.
		return
	}
	if seq <= o.seq+1 {
		return
	}
	o.gapSince = m.now()
	if m.now().Sub(o.lastLSAReq) < 5*time.Second {
		return
	}
	o.lastLSAReq = m.now()
	target := from
	if target == nil || !target.established {
		target = m.anyEstablishedLink()
	}
	if target == nil {
		return
	}
	req := wire.LSAReq{Origin: id.String(), FromSeq: o.seq + 1}
	if body, err := wire.MarshalBody(req); err == nil {
		_ = target.link.SendControl(wire.NewLinkLocalEnvelope(wire.KindLSAReq, body))
	}
}

func (m *Mesh) anyEstablishedLink() *linkEntry {
	for e := range m.links {
		if e.established && !e.closing {
			return e
		}
	}
	return nil
}

// flood forwards a record to every established link except its source.
func (m *Mesh) flood(env *wire.Envelope, from *linkEntry) {
	if env.TTL <= 1 {
		return
	}
	fwd := *env
	fwd.TTL = env.TTL - 1
	for entry := range m.links {
		if !entry.established || entry.closing || entry == from {
			continue
		}
		if !m.allowFrame(entry) {
			continue
		}
		_ = entry.link.SendControl(&fwd)
	}
}

// allowFrame enforces the per link control frame rate limit (200/s).
func (m *Mesh) allowFrame(entry *linkEntry) bool {
	now := m.now()
	if now.Sub(entry.frameWindow) >= time.Second {
		entry.frameWindow = now
		entry.frames = 0
	}
	entry.frames++
	if entry.frames <= 200 {
		entry.overLimitSince = time.Time{}
		return true
	}
	m.cfg.Metrics.Counter("tun_ctl_rejected_total", "reason", "rate_limit").Inc()
	if entry.overLimitSince.IsZero() {
		entry.overLimitSince = now
	} else if now.Sub(entry.overLimitSince) >= 10*time.Second {
		m.log.Warn("link exceeded the control frame rate for 10s, sending GOAWAY", "peer", entry.peer.Name)
		entry.closing = true
		delete(m.links, entry)
		delete(m.byLink, entry.link)
		_ = entry.link.Close(wire.CodeGoaway, "control frame rate exceeded")
	}
	return false
}

// tick runs periodic maintenance: expiry, sync deadlines and route recompute.
func (m *Mesh) tick() {
	now := m.now()

	// Expire LSAs and their mapping records.
	for id, o := range m.origins {
		if id == m.cfg.Identity.NodeID || o.lsa == nil {
			continue
		}
		if now.After(o.lsa.ExpiresAt) {
			name := o.lsa.Name
			delete(m.origins, id)
			m.emit(Event{Type: "member_left", Name: name, NodeID: id.String(), Data: map[string]any{"reason": "expired"}})
			m.markRoutesDirty()
		}
	}

	// Synchronisation deadlines.
	for entry := range m.links {
		if entry.closing {
			continue
		}
		if !entry.established {
			if now.Sub(entry.syncStart) > m.cfg.SyncTimeout {
				m.log.Warn("LSA synchronisation timed out, closing link", "peer", entry.peer.Name)
				entry.closing = true
				delete(m.links, entry)
				delete(m.byLink, entry.link)
				_ = entry.link.Close(wire.CodeSyncTimeout, "LSA synchronisation timeout")
			}
			continue
		}
		if entry.mapStale && now.Sub(entry.mapSyncStart) > m.cfg.SyncTimeout {
			// The map phase never tears a link down: it is retried in the
			// background through maps_digest comparison.
			entry.mapSyncStart = now
			m.sendSyncReq(entry, []string{"map"}, nil)
		}
	}

	if m.routeDirty && now.Sub(m.lastRouteCalc) >= 100*time.Millisecond {
		m.recomputeRoutes()
	}
}

// markRoutesDirty schedules a route recompute. The 100ms minimum interval
// prevents a recompute storm when the topology flaps (04 §3.1).
func (m *Mesh) markRoutesDirty() {
	if m.routeDirty {
		return
	}
	m.routeDirty = true
	// Read the loop owned timestamp before leaving the event loop.
	delay := 100*time.Millisecond - m.now().Sub(m.lastRouteCalc)
	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		m.do(func() {
			if m.routeDirty {
				m.recomputeRoutes()
			}
		})
	}()
}

// Isolated reports whether this instance has no established neighbour.
func (m *Mesh) Isolated() bool {
	out := false
	m.query(func() { out = len(m.neighbors) == 0 })
	return out
}

// removeLinkEntry removes one specific link from a per-peer link index map.
// Caller must be on the mesh event loop.
func removeLinkEntry(m map[wire.NodeID][]*linkEntry, target *linkEntry) {
	list := m[target.peerID]
	for i, e := range list {
		if e == target {
			m[target.peerID] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(m[target.peerID]) == 0 {
		delete(m, target.peerID)
	}
}
