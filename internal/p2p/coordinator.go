// Package p2p establishes on demand point to point QUIC tunnels between mesh
// members: local host candidates first, then UDP hole punching with a mesh
// neighbour acting as STUN reflector and signed punch signalling relay. It never
// falls back to relaying data itself; fallback to the mesh source route happens
// in mesh.Route when EnsureDirect returns false.
package p2p

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"tun/internal/identity"
	"tun/internal/mesh"
	"tun/internal/obs"
	"tun/internal/transport"
	"tun/internal/wire"
)

// Config tunes point to point establishment. Zero fields use defaults.
type Config struct {
	Port                  int
	OfferTimeout          time.Duration
	HostWindow            time.Duration
	PunchWindow           time.Duration
	Cooldown              time.Duration
	STUNTimeout           time.Duration
	DisableHostCandidates bool // test hook: force reflexive/hole punching path
	Logger                *slog.Logger
	Metrics               *obs.Registry
}

func (c *Config) defaults() {
	if c.OfferTimeout <= 0 {
		c.OfferTimeout = 1500 * time.Millisecond
	}
	if c.HostWindow <= 0 {
		c.HostWindow = 800 * time.Millisecond
	}
	if c.PunchWindow <= 0 {
		c.PunchWindow = 3 * time.Second
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 60 * time.Second
	}
	if c.STUNTimeout <= 0 {
		c.STUNTimeout = 600 * time.Millisecond
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Metrics == nil {
		c.Metrics = obs.NewRegistry()
	}
}

type attempt struct {
	done chan struct{}
	ok   bool
}

type pendingAnswer struct {
	expectFrom string
	ch         chan *wire.PunchMsg
}

// Coordinator manages P2P socket lifetime, punch sessions, deduplicated
// on-demand attempts and failure cooldowns.
type Coordinator struct {
	cfg     Config
	self    *identity.Identity
	mesh    *mesh.Mesh
	sock    *transport.P2PSocket
	punchIn chan *wire.PunchMsg

	ctx    context.Context
	cancel context.CancelFunc
	doneCh chan struct{}
	once   sync.Once

	responderSem chan struct{}

	mu             sync.Mutex
	closed         bool
	inflight       map[wire.NodeID]*attempt
	cooldown       map[wire.NodeID]time.Time
	answers        map[string]*pendingAnswer
	activeSessions map[string]time.Time
	observed       map[string][]string // session -> extra source addrs seen in punch packets
	responded      map[string]time.Time
	srflxCache     []string
	srflxAt        time.Time
}

// New binds the shared P2P UDP socket, registers the coordinator on the mesh
// (HELLO p2p_port, KindPunch inbox and Route direct dialer hook).
func New(tcfg *transport.Config, m *mesh.Mesh, self *identity.Identity, cfg Config) (*Coordinator, error) {
	cfg.defaults()
	sock, err := transport.NewP2PSocket(tcfg, cfg.Port)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Coordinator{
		cfg:            cfg,
		self:           self,
		mesh:           m,
		sock:           sock,
		punchIn:        make(chan *wire.PunchMsg, 512),
		ctx:            ctx,
		cancel:         cancel,
		doneCh:         make(chan struct{}),
		responderSem:   make(chan struct{}, 16),
		inflight:       map[wire.NodeID]*attempt{},
		cooldown:       map[wire.NodeID]time.Time{},
		answers:        map[string]*pendingAnswer{},
		activeSessions: map[string]time.Time{},
		observed:       map[string][]string{},
		responded:      map[string]time.Time{},
	}
	port := sock.LocalPort()
	tcfg.P2PPort = port
	m.SetP2PPort(port)
	m.SetPunchInbox(c.punchIn)
	m.SetDirectDialer(c)
	return c, nil
}

// Start launches the inbound QUIC accept loop and coordinator loop.
func (c *Coordinator) Start(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			c.Close()
		case <-c.doneCh:
		}
	}()
	c.sock.Start(c.ctx)
	go c.run()
}

// Close stops all sockets, goroutines and unblocks pending attempts.
func (c *Coordinator) Close() {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		close(c.doneCh)
		c.cancel()
		_ = c.sock.Close()
	})
}

// LocalPort returns the shared UDP port.
func (c *Coordinator) LocalPort() uint16 { return c.sock.LocalPort() }

func (c *Coordinator) run() {
	punchCh := c.sock.PunchPackets()
	for {
		select {
		case <-c.ctx.Done():
			return
		case msg := <-c.punchIn:
			c.handleMsg(msg)
		case pd := <-punchCh:
			c.handlePunchDatagram(pd)
		}
	}
}

func (c *Coordinator) handlePunchDatagram(pd transport.PunchDatagram) {
	sess := hex.EncodeToString(pd.Session[:])
	from := pd.From.String()
	if !validCandidateAddr(from) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, active := c.activeSessions[sess]; !active {
		return
	}
	list := c.observed[sess]
	for _, a := range list {
		if a == from {
			return
		}
	}
	if len(list) < 8 {
		c.observed[sess] = append(list, from)
	}
}

func (c *Coordinator) handleMsg(msg *wire.PunchMsg) {
	switch msg.Mode {
	case wire.PunchAnswer:
		c.mu.Lock()
		pa := c.answers[msg.Session]
		c.mu.Unlock()
		if pa == nil || pa.expectFrom != msg.From {
			return
		}
		cp := *msg
		select {
		case pa.ch <- &cp:
		default:
		}
	case wire.PunchOffer:
		now := time.Now()
		c.mu.Lock()
		if last, dup := c.responded[msg.Session]; dup && now.Sub(last) < 8*time.Second {
			c.mu.Unlock()
			return
		}
		c.responded[msg.Session] = now
		if len(c.responded) > 256 {
			for k, t := range c.responded {
				if now.Sub(t) > 8*time.Second {
					delete(c.responded, k)
				}
			}
		}
		c.mu.Unlock()
		select {
		case c.responderSem <- struct{}{}:
		default:
			c.cfg.Metrics.Counter("tun_p2p_offer_dropped_total").Inc()
			return
		}
		cp := *msg
		go func() {
			defer func() { <-c.responderSem }()
			c.respondToOffer(&cp)
		}()
	}
}

// EnsureDirect implements mesh.DirectDialer. Concurrent callers for the same
// target share one in-flight attempt; failures arm a per-peer cooldown.
func (c *Coordinator) EnsureDirect(ctx context.Context, dst wire.NodeID) bool {
	if dst == c.self.NodeID {
		return false
	}
	if c.mesh.HasDirect(dst) {
		return true
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	if until, ok := c.cooldown[dst]; ok && time.Now().Before(until) {
		c.mu.Unlock()
		return false
	}
	if att, ok := c.inflight[dst]; ok {
		c.mu.Unlock()
		select {
		case <-att.done:
			return att.ok
		case <-ctx.Done():
			return false
		case <-c.doneCh:
			return false
		}
	}
	att := &attempt{done: make(chan struct{})}
	c.inflight[dst] = att
	c.mu.Unlock()

	attCtx, cancelAtt := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(c.ctx, cancelAtt)
	ok := c.runAttempt(attCtx, dst)
	stopAfter()
	cancelAtt()

	c.mu.Lock()
	delete(c.inflight, dst)
	if ok {
		delete(c.cooldown, dst)
	} else {
		c.cooldown[dst] = time.Now().Add(c.cfg.Cooldown)
	}
	att.ok = ok
	close(att.done)
	c.mu.Unlock()
	return ok
}

// runAttempt executes host phase then reflexive/hole punch phase.
func (c *Coordinator) runAttempt(ctx context.Context, dst wire.NodeID) bool {
	budget := c.cfg.OfferTimeout + c.cfg.HostWindow + c.cfg.PunchWindow + 2*time.Second
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	host := c.localCandidates()
	srflx := c.discoverAll(ctx, c.cfg.STUNTimeout)

	session, rawSession := newSession()
	ansCh := make(chan *wire.PunchMsg, 4)
	pa := &pendingAnswer{expectFrom: dst.String(), ch: ansCh}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	c.answers[session] = pa
	c.activeSessions[session] = time.Now()
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.answers, session)
		delete(c.activeSessions, session)
		delete(c.observed, session)
		c.mu.Unlock()
	}()

	offer := &wire.PunchMsg{
		Session: session,
		Mode:    wire.PunchOffer,
		Host:    host,
		Srflx:   srflx,
	}
	c.cfg.Logger.Debug("p2p attempt starting", "dst", dst.String(), "host", host, "srflx", srflx, "session", session)
	if err := c.mesh.SendPunch(dst, offer); err != nil {
		c.cfg.Logger.Debug("p2p SendPunch offer failed", "dst", dst.String(), "error", err)
		c.cfg.Logger.Debug("p2p offer failed to send", "peer", dst.String(), "error", err)
		return false
	}

	var answer *wire.PunchMsg
	resend := time.NewTicker(400 * time.Millisecond)
	defer resend.Stop()
	offerTimer := time.NewTimer(c.cfg.OfferTimeout)
	defer offerTimer.Stop()

waitOffer:
	for {
		select {
		case answer = <-ansCh:
			break waitOffer
		case <-resend.C:
			_ = c.mesh.SendPunch(dst, offer)
		case <-offerTimer.C:
			c.cfg.Metrics.Counter("tun_p2p_attempt_total", "outcome", "offer_timeout").Inc()
			return false
		case <-ctx.Done():
			return false
		}
	}

	c.cfg.Logger.Debug("p2p offer answered", "dst", dst.String(), "host", answer.Host, "srflx", answer.Srflx)
	// Warm the outbound UDP NAT mapping right away (tiny fixed datagrams) so both
	// holes open early, while stream dials still try host candidates first.
	punchTargets := dedupStrings(append(append([]string(nil), answer.Srflx...), answer.Host...))
	c.mu.Lock()
	punchTargets = append(punchTargets, c.observed[session]...)
	c.mu.Unlock()
	punchTargets = dedupStrings(punchTargets)

	punchCtx, stopPunch := context.WithCancel(ctx)
	punchDone := make(chan struct{})
	go func() {
		defer close(punchDone)
		c.sendPunchLoop(punchCtx, punchTargets, rawSession, c.cfg.HostWindow+c.cfg.PunchWindow+500*time.Millisecond)
	}()
	defer func() {
		stopPunch()
		<-punchDone
	}()

	started := time.Now()
	if len(answer.Host) > 0 && !c.cfg.DisableHostCandidates {
		if c.dialPhase(ctx, dst, answer.Host, c.cfg.HostWindow) {
			c.cfg.Metrics.Counter("tun_p2p_attempt_total", "outcome", "host").Inc()
			c.cfg.Logger.Info("p2p direct tunnel established", "peer", dst.String(), "method", "host", "elapsed", time.Since(started).Round(time.Millisecond).String())
			return true
		}
	}

	// Both directions' NAT mappings are being opened concurrently; try the
	// reflexive addresses and also retry host addresses inside the punch budget.
	targets := dedupStrings(append(append([]string(nil), answer.Srflx...), answer.Host...))
	c.cfg.Logger.Debug("p2p host phase failed, starting punch", "dst", dst.String(), "targets", targets)
	if c.dialPhase(ctx, dst, targets, c.cfg.PunchWindow) {
		c.cfg.Metrics.Counter("tun_p2p_attempt_total", "outcome", "punch").Inc()
		c.cfg.Logger.Info("p2p direct tunnel established", "peer", dst.String(), "method", "hole-punch", "elapsed", time.Since(started).Round(time.Millisecond).String())
		return true
	}
	c.cfg.Metrics.Counter("tun_p2p_attempt_total", "outcome", "failed").Inc()
	return false
}

// respondToOffer answers a peer's punch offer and sends hole punching packets
// to the peer's candidates so its NAT permits our inbound QUIC packets.
func (c *Coordinator) respondToOffer(offer *wire.PunchMsg) {
	fromID, err := wire.ParseNodeID(offer.From)
	if err != nil || fromID == c.self.NodeID {
		return
	}
	_, rawSession, ok := sessionBytes(offer.Session)
	if !ok {
		return
	}

	c.mu.Lock()
	c.activeSessions[offer.Session] = time.Now()
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.activeSessions, offer.Session)
		delete(c.observed, offer.Session)
		c.mu.Unlock()
	}()

	host := c.localCandidates()
	srflx := c.discoverAll(c.ctx, c.cfg.STUNTimeout)
	answer := &wire.PunchMsg{
		Session: offer.Session,
		Mode:    wire.PunchAnswer,
		Host:    host,
		Srflx:   srflx,
	}
	c.cfg.Logger.Debug("p2p sending offer answer", "peer", fromID.String(), "host", host, "srflx", srflx)
	if err := c.mesh.SendPunch(fromID, answer); err != nil {
		c.cfg.Logger.Debug("p2p SendPunch answer failed", "peer", fromID.String(), "error", err)
	}

	ctx, cancel := context.WithTimeout(c.ctx, c.cfg.PunchWindow+500*time.Millisecond)
	defer cancel()
	resend := time.NewTicker(600 * time.Millisecond)
	defer resend.Stop()
	go c.sendPunchLoop(ctx, offer.Candidates, rawSession, c.cfg.PunchWindow+500*time.Millisecond)
	for {
		select {
		case <-ctx.Done():
			return
		case <-resend.C:
			_ = c.mesh.SendPunch(fromID, answer)
		}
	}
}

func (c *Coordinator) sendPunchLoop(ctx context.Context, addrs []string, rawSession [16]byte, maxDur time.Duration) {
	c.cfg.Logger.Debug("p2p sendPunchLoop start", "targets", addrs)
	targets := filterCandidateAddrs(addrs)
	if len(targets) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, maxDur)
	defer cancel()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	send := func() {
		for _, addr := range targets {
			_ = c.sock.SendPunchPacket(addr, rawSession)
		}
	}
	send()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}

// dialPhase tries candidates concurrently for window duration and returns true
// once one connection to dst is marked established by the mesh. Redundant links
// to dst are closed asynchronously after success.
func (c *Coordinator) dialPhase(ctx context.Context, dst wire.NodeID, candidates []string, window time.Duration) bool {
	addrs := filterCandidateAddrs(candidates)
	if len(addrs) == 0 || window <= 0 {
		return false
	}
	if c.mesh.HasDirect(dst) {
		return true
	}
	phaseCtx, cancel := context.WithTimeout(ctx, window)
	defer cancel()

	type result struct{ link transport.Link }
	resCh := make(chan result, len(addrs))
	for _, addr := range addrs {
		go func(addr string) {
			l, err := c.sock.DialDirect(phaseCtx, addr)
			if err != nil || l == nil {
				c.cfg.Logger.Debug("p2p candidate dial failed", "addr", addr, "error", err)
				return
			}
			c.cfg.Logger.Debug("p2p candidate QUIC handshake ok, waiting mesh establish", "addr", addr, "peer", l.Peer().Name)
			if l.Peer().NodeID != dst {
				go func() { _ = l.Close(wire.CodeAuthFailed, "unexpected peer for candidate") }()
				return
			}
			select {
			case resCh <- result{link: l}:
			case <-phaseCtx.Done():
				go func() { _ = l.Close(wire.CodeGoaway, "candidate window expired") }()
			}
		}(addr)
	}

	var opened []transport.Link
	defer func() {
		kept := false
		for _, l := range opened {
			if l.State() == transport.StateEstablished && !kept && c.mesh.HasDirect(dst) {
				kept = true
				continue
			}
			go func(l transport.Link) { _ = l.Close(wire.CodeGoaway, "unused candidate link") }(l)
		}
	}()

	check := time.NewTicker(25 * time.Millisecond)
	defer check.Stop()
	for {
		select {
		case <-phaseCtx.Done():
			return c.mesh.HasDirect(dst)
		case r := <-resCh:
			opened = append(opened, r.link)
		case <-check.C:
			if c.mesh.HasDirect(dst) {
				return true
			}
		}
	}
}

func (c *Coordinator) discoverAll(ctx context.Context, timeout time.Duration) []string {
	c.mu.Lock()
	if len(c.srflxCache) > 0 && time.Since(c.srflxAt) < 10*time.Second {
		out := append([]string(nil), c.srflxCache...)
		c.mu.Unlock()
		return out
	}
	c.mu.Unlock()

	servers := c.reflexServers(4)
	if len(servers) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type res struct{ addr string }
	ch := make(chan res, len(servers))
	for _, srv := range servers {
		go func(s string) {
			a, err := c.sock.DiscoverReflexive(ctx, s, timeout)
			if err == nil && validCandidateAddr(a) {
				ch <- res{addr: a}
			}
		}(srv)
	}
	var out []string
	var wgDone = len(servers)
	for i := 0; i < wgDone; i++ {
		select {
		case r := <-ch:
			out = append(out, r.addr)
		case <-ctx.Done():
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	out = dedupStrings(out)
	if len(out) > 4 {
		out = out[:4]
	}
	if len(out) > 0 {
		c.mu.Lock()
		c.srflxCache = out
		c.srflxAt = time.Now()
		c.mu.Unlock()
	}
	return out
}

func (c *Coordinator) reflexServers(maxServers int) []string {
	var servers []string
	seen := map[string]bool{}
	for _, nid := range c.mesh.Neighbors() {
		l, ok := c.mesh.LinkTo(nid)
		if !ok {
			continue
		}
		p := l.Peer()
		if p.P2PPort == 0 || len(p.Features) == 0 {
			continue
		}
		hasP2P := false
		for _, f := range p.Features {
			if f == wire.FeatureP2P {
				hasP2P = true
				break
			}
		}
		if !hasP2P {
			continue
		}
		host, _, err := net.SplitHostPort(p.Addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			ipAddr, err := net.ResolveIPAddr("ip", host)
			if err != nil || ipAddr == nil {
				continue
			}
			ip = ipAddr.IP
		}
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		srv := net.JoinHostPort(ip.String(), strconv.Itoa(int(p.P2PPort)))
		if !seen[srv] {
			seen[srv] = true
			servers = append(servers, srv)
		}
	}
	sort.Strings(servers)
	if len(servers) > maxServers {
		servers = servers[:maxServers]
	}
	return servers
}

func (c *Coordinator) localCandidates() []string {
	if c.cfg.DisableHostCandidates {
		return nil
	}
	port := int(c.sock.LocalPort())
	var ips []string
	seen := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() {
				continue
			}
			s := ip4.String()
			if !seen[s] {
				seen[s] = true
				ips = append(ips, s)
			}
		}
	}
	sort.Strings(ips)
	if len(ips) == 0 {
		ips = []string{"127.0.0.1"}
	}
	if len(ips) > wire.MaxPunchHostCandidates {
		ips = ips[:wire.MaxPunchHostCandidates]
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip, strconv.Itoa(port)))
	}
	return out
}

func newSession() (string, [16]byte) {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:]), raw
}

func sessionBytes(s string) (string, [16]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return "", [16]byte{}, false
	}
	var raw [16]byte
	copy(raw[:], b)
	return s, raw, true
}

func filterCandidateAddrs(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if !validCandidateAddr(s) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func validCandidateAddr(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p > 0 && p <= 65535
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
