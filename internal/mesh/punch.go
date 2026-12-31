package mesh

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"tun/internal/wire"
)

// DirectDialer establishes point to point links on demand. Implementations must
// not call back into public mesh methods while holding locks that the mesh event
// loop needs, and must bound their own attempt duration even when ctx is loose.
type DirectDialer interface {
	EnsureDirect(ctx context.Context, dst wire.NodeID) bool
}

// SetP2PPort advertises this instance's shared P2P UDP port in HELLO.
func (m *Mesh) SetP2PPort(port uint16) {
	m.p2pPort.Store(uint32(port))
}

// SetPunchInbox registers the channel that receives KindPunch messages addressed
// to this instance. Set before Start. A nil channel drops deliveries.
func (m *Mesh) SetPunchInbox(ch chan<- *wire.PunchMsg) {
	m.directMu.Lock()
	m.punchInbox = ch
	m.directMu.Unlock()
}

// SetDirectDialer installs the on demand point to point dialer used by Route.
func (m *Mesh) SetDirectDialer(d DirectDialer) {
	m.directMu.Lock()
	m.directDialer = d
	m.directMu.Unlock()
}

// SendPunch signs msg and sends it along the current best path to dst. Path and
// TTL are derived from the mesh routing table so a sender cannot forge them.
func (m *Mesh) SendPunch(dst wire.NodeID, msg *wire.PunchMsg) error {
	if dst == m.cfg.Identity.NodeID {
		return wire.NewError(wire.CodeTargetUnreachable, "punch destination is this instance")
	}
	var sendErr error
	m.query(func() {
		path, err := m.routeLocked(dst)
		if err != nil {
			sendErr = err
			return
		}
		if len(path) < 2 {
			sendErr = wire.NewError(wire.CodeTargetUnreachable, "no relay path for punch signalling")
			return
		}
		link, ok := m.linkToLocked(path[1])
		if !ok {
			sendErr = wire.NewError(wire.CodeTargetUnreachable, "next hop is not reachable for punch signalling")
			return
		}
		out := *msg
		out.From = m.cfg.Identity.NodeID.String()
		out.To = dst.String()
		out.Path = make([]string, len(path))
		for i, id := range path {
			out.Path[i] = id.String()
		}
		out.IssuedAt = m.now()
		body, err := json.Marshal(&out)
		if err != nil || len(body) > 16384 {
			sendErr = wire.NewError(wire.CodeProtocolError, "cannot encode punch message")
			return
		}
		env := wire.NewSignedEnvelope(wire.KindPunch, body, m.cfg.Identity.Priv)
		env.TTL = uint16(len(out.Path) + 2)
		sendErr = link.SendControl(env)
	})
	return sendErr
}

// handlePunchEnvelope verifies and forwards or delivers a KindPunch envelope.
// Runs on the mesh event loop. Messages are never flooded or merged into LSDB.
func (m *Mesh) handlePunchEnvelope(entry *linkEntry, env *wire.Envelope) {
	if !entry.established || entry.closing {
		return
	}
	if env.Flags&wire.EnvelopeFlagSigned == 0 || env.TTL < 1 || len(env.Body) == 0 || len(env.Body) > 16384 {
		return
	}
	// Dedicated per link punch rate limit (30 msg/s) independent of LSA flooding.
	now := m.now()
	if now.Sub(entry.punchWindow) >= time.Second {
		entry.punchWindow = now
		entry.punchFrames = 0
	}
	entry.punchFrames++
	if entry.punchFrames > 30 {
		m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "rate_limit").Inc()
		return
	}

	var msg wire.PunchMsg
	if err := wire.UnmarshalBody(env.Body, &msg); err != nil {
		return
	}
	if err := msg.Validate(); err != nil {
		m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "invalid").Inc()
		return
	}
	nowUnix := now.Unix()
	issuedUnix := msg.IssuedAt.Unix()
	diff := nowUnix - issuedUnix
	if diff < -300 || diff > 300 {
		m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "stale").Inc()
		return
	}
	for _, c := range msg.Candidates {
		if !validCandidateAddr(c) {
			m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "candidate").Inc()
			return
		}
	}

	self := m.cfg.Identity.NodeID
	pos := msg.PositionOf(self.String())
	if pos <= 0 {
		return
	}
	// The previous hop on the pinned path must be the link peer that delivered
	// this frame, preventing arbitrary source route injection.
	if msg.Path[pos-1] != entry.peerID.String() {
		m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "path").Inc()
		return
	}

	fromID, _ := wire.ParseNodeID(msg.From)
	toID, _ := wire.ParseNodeID(msg.To)
	if _, known := m.origins[fromID]; !known && fromID != entry.peerID {
		m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "unknown_origin").Inc()
		return
	}
	pub, ok := m.publicKey(fromID)
	if !ok || wire.NodeIDFromPublicKey(pub) != fromID ||
		!wire.VerifyControl(wire.KindPunch, env.Body, env.Sig, pub) {
		m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "bad_sig").Inc()
		return
	}

	if toID == self {
		m.directMu.RLock()
		ch := m.punchInbox
		m.directMu.RUnlock()
		if ch == nil {
			return
		}
		deliver := msg
		select {
		case ch <- &deliver:
		default:
			m.cfg.Metrics.Counter("tun_p2p_punch_rejected_total", "reason", "inbox_full").Inc()
		}
		return
	}

	if env.TTL <= 1 || pos >= len(msg.Path)-1 {
		return
	}
	next, err := wire.ParseNodeID(msg.Path[pos+1])
	if err != nil {
		return
	}
	link, ok := m.linkToLocked(next)
	if !ok {
		return
	}
	fwd := *env
	fwd.TTL = env.TTL - 1
	_ = link.SendControl(&fwd)
	m.cfg.Metrics.Counter("tun_p2p_punch_forwarded_total").Inc()
}

func validCandidateAddr(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return port != "" && port != "0"
}
