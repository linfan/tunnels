package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"time"

	"tun/internal/transport"
	"tun/internal/wire"
)

type routeEntry struct {
	hops int
	rtt  float64
	path []wire.NodeID
}

func betterRoute(a, b routeEntry) bool {
	if a.hops != b.hops {
		return a.hops < b.hops
	}
	if a.rtt != b.rtt {
		return a.rtt < b.rtt
	}
	return pathLess(a.path, b.path)
}

func pathLess(a, b []wire.NodeID) bool {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return a[i].String() < b[i].String()
		}
	}
	return len(a) < len(b)
}

// linkRTT returns the measured RTT to a direct neighbour in milliseconds.
func (m *Mesh) linkRTT(id wire.NodeID) float64 {
	entries := m.neighbors[id]
	if len(entries) == 0 {
		return 0
	}
	return float64(entries[0].link.Stats().RTTMicros) / 1000
}

// recomputeRoutes runs BFS over the LSDB (04 §3.1).
func (m *Mesh) recomputeRoutes() {
	m.routeDirty = false
	m.lastRouteCalc = m.now()

	self := m.cfg.Identity.NodeID
	best := map[wire.NodeID]routeEntry{
		self: {hops: 0, path: []wire.NodeID{self}},
	}
	queue := []wire.NodeID{self}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		ce := best[cur]
		if len(ce.path) >= m.cfg.MaxHops {
			continue
		}
		o, ok := m.origins[cur]
		if !ok || o.lsa == nil {
			continue
		}
		// A node that does not forward may be a destination but never an
		// intermediate hop. The source itself always expands.
		if cur != self && !o.lsa.Forward {
			continue
		}
		for _, n := range o.lsa.Neighbors {
			nid, err := wire.ParseNodeID(n.NodeID)
			if err != nil {
				continue
			}
			no, ok := m.origins[nid]
			if !ok || no.lsa == nil {
				continue
			}
			cand := routeEntry{
				hops: ce.hops + 1,
				rtt:  ce.rtt + m.linkRTT(nid),
				path: append(append([]wire.NodeID{}, ce.path...), nid),
			}
			if cur2, exists := best[nid]; !exists || betterRoute(cand, cur2) {
				best[nid] = cand
				queue = append(queue, nid)
			}
		}
	}

	routes := make(map[wire.NodeID][]wire.NodeID, len(best))
	for id, r := range best {
		if id == self {
			continue
		}
		routes[id] = r.path
	}
	m.routes = routes
	m.rebuildMembers(best)
}

func (m *Mesh) rebuildMembers(best map[wire.NodeID]routeEntry) {
	self := m.cfg.Identity.NodeID
	members := make(map[wire.NodeID]*Member, len(m.origins))
	for id, o := range m.origins {
		if o.lsa == nil {
			continue
		}
		mem := &Member{
			Name:       o.lsa.Name,
			NodeID:     id,
			Epoch:      o.epoch,
			Endpoints:  append([]string(nil), o.lsa.Endpoints...),
			Forward:    o.lsa.Forward,
			MapsDigest: o.lsa.MapsDigest,
			Seq:        o.seq,
			LastSeen:   o.seenAt,
		}
		if pub, ok := m.keyCache[id]; ok {
			mem.Fingerprint = wire.FingerprintFromPublicKey(pub)
		}
		if raw, ok := o.lsa.E2EPublicKey(); ok {
			mem.E2EPub = raw
		}
		for _, n := range o.lsa.Neighbors {
			if nid, err := wire.ParseNodeID(n.NodeID); err == nil {
				mem.Neighbors = append(mem.Neighbors, nid)
			}
		}
		for _, e := range m.neighbors[id] {
			mem.Features = append(mem.Features, e.peer.Features...)
			break
		}
		if id == self {
			mem.State = "online"
			mem.Hop = 0
			mem.Features = m.Hello().Features
		} else if r, ok := best[id]; ok && r.hops <= m.cfg.MaxHops {
			mem.State = "online"
			mem.Hop = r.hops
			mem.RTTMillis = r.rtt
			if len(r.path) > 1 {
				mem.Via = r.path[1]
			}
		} else {
			mem.State = "unreachable"
		}
		if m.hasDirectLocked(id) {
			mem.Direct = true
		}
		if m.conflict != nil && m.conflict.LoserNodeID == id.String() {
			mem.State = "conflict"
		}
		members[id] = mem
	}
	m.members = members
}

// Members returns every known member, including this instance.
func (m *Mesh) Members() []Member {
	var out []Member
	m.query(func() {
		out = make([]Member, 0, len(m.members))
		for _, mem := range m.members {
			out = append(out, *mem)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// MemberByName resolves a name to a member.
func (m *Mesh) MemberByName(name string) (Member, bool) {
	var out Member
	found := false
	m.query(func() {
		for _, mem := range m.members {
			if mem.Name == name {
				out = *mem
				found = true
				return
			}
		}
	})
	return out, found
}

// MemberByID resolves a node id to a member.
func (m *Mesh) MemberByID(id wire.NodeID) (Member, bool) {
	var out Member
	found := false
	m.query(func() {
		if mem, ok := m.members[id]; ok {
			out = *mem
			found = true
		}
	})
	return out, found
}

// Resolve maps a name to a node id.
func (m *Mesh) Resolve(name string) (wire.NodeID, bool) {
	mem, ok := m.MemberByName(name)
	if !ok {
		return wire.NodeID{}, false
	}
	return mem.NodeID, true
}

// Route returns the best data path from this instance to dst. An established
// point to point direct link yields the two node path [self, dst]; when the
// overlay route is relayed (more than one hop) and a direct dialer is installed,
// Route first gives the dialer one bounded chance to establish a direct link.
func (m *Mesh) Route(dst wire.NodeID) ([]wire.NodeID, error) {
	path, err := m.routeOnce(dst)
	if err != nil || dst == m.cfg.Identity.NodeID || len(path) <= 2 {
		return path, err
	}
	m.directMu.RLock()
	dd := m.directDialer
	m.directMu.RUnlock()
	if dd == nil {
		return path, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = dd.EnsureDirect(ctx, dst)
	return m.routeOnce(dst)
}

func (m *Mesh) routeOnce(dst wire.NodeID) ([]wire.NodeID, error) {
	var path []wire.NodeID
	var err error
	m.query(func() { path, err = m.routeLocked(dst) })
	return path, err
}

// routeLocked computes the route without invoking the direct dialer. Caller
// must be on the mesh event loop (inside m.query/m.do).
func (m *Mesh) routeLocked(dst wire.NodeID) ([]wire.NodeID, error) {
	if dst == m.cfg.Identity.NodeID {
		return []wire.NodeID{dst}, nil
	}
	if m.hasDirectLocked(dst) {
		return []wire.NodeID{m.cfg.Identity.NodeID, dst}, nil
	}
	if _, ok := m.origins[dst]; !ok {
		return nil, wire.NewError(wire.CodeTargetNotFound, "target is not a member")
	}
	p, ok := m.routes[dst]
	if !ok {
		return nil, wire.NewError(wire.CodeTargetUnreachable, "no route to target")
	}
	if len(p) > m.cfg.MaxHops {
		return nil, wire.NewError(wire.CodeTooManyHops, "route exceeds %d hops", m.cfg.MaxHops)
	}
	return append([]wire.NodeID(nil), p...), nil
}

// LinkTo returns an established link to a node, preferring a point to point
// direct link when one exists.
func (m *Mesh) LinkTo(peer wire.NodeID) (transport.Link, bool) {
	var out transport.Link
	var found bool
	m.query(func() { out, found = m.linkToLocked(peer) })
	return out, found
}

// linkToLocked runs on the mesh event loop.
func (m *Mesh) linkToLocked(peer wire.NodeID) (transport.Link, bool) {
	for _, e := range m.directLinks[peer] {
		if e.established && !e.closing {
			return e.link, true
		}
	}
	for _, e := range m.neighbors[peer] {
		if e.established && !e.closing {
			return e.link, true
		}
	}
	return nil, false
}

// HasDirect reports whether an established point to point link to peer exists.
func (m *Mesh) HasDirect(peer wire.NodeID) bool {
	var out bool
	m.query(func() { out = m.hasDirectLocked(peer) })
	return out
}

func (m *Mesh) hasDirectLocked(peer wire.NodeID) bool {
	for _, e := range m.directLinks[peer] {
		if e.established && !e.closing {
			return true
		}
	}
	return false
}

// IsNeighbor reports whether a node has an established link with this instance
// (either an LSA neighbour link or a point to point direct link). Source route
// validation in proxy relies on this to accept Path=[src, dst] over a direct link.
func (m *Mesh) IsNeighbor(id wire.NodeID) bool {
	var out bool
	m.query(func() { out = m.isNeighborLocked(id) })
	return out
}

func (m *Mesh) isNeighborLocked(id wire.NodeID) bool {
	if m.hasDirectLocked(id) {
		return true
	}
	for _, e := range m.neighbors[id] {
		if e.established && !e.closing {
			return true
		}
	}
	return false
}

// Neighbors returns the direct neighbour node ids.
func (m *Mesh) Neighbors() []wire.NodeID {
	var out []wire.NodeID
	m.query(func() {
		for id, entries := range m.neighbors {
			for _, e := range entries {
				if e.established && !e.closing {
					out = append(out, id)
					break
				}
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// PublicKey returns the identity public key of a member.
func (m *Mesh) PublicKey(id wire.NodeID) (ed25519.PublicKey, bool) {
	var out ed25519.PublicKey
	found := false
	m.query(func() {
		out, found = m.publicKey(id)
	})
	return out, found
}

// E2EPub returns the advertised E2E public key of a member.
func (m *Mesh) E2EPub(id wire.NodeID) ([]byte, bool) {
	var out []byte
	found := false
	m.query(func() {
		if o, ok := m.origins[id]; ok && o.lsa != nil {
			out, found = o.lsa.E2EPublicKey()
		}
	})
	return out, found
}

// Features returns the features a neighbour advertised.
func (m *Mesh) Features(id wire.NodeID) ([]string, bool) {
	var out []string
	found := false
	m.query(func() {
		for _, e := range m.neighbors[id] {
			if e.established {
				out = append([]string(nil), e.peer.Features...)
				found = true
				return
			}
		}
	})
	return out, found
}

// Maps returns every mapping record known in the network.
func (m *Mesh) Maps() []MapRecord {
	var out []MapRecord
	m.query(func() {
		for _, o := range m.origins {
			out = append(out, o.mapRecords()...)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// OwnedMap is a mapping record together with its owner.
type OwnedMap struct {
	Record       MapRecord
	OwnerNodeID  wire.NodeID
	OwnerName    string
	OwnerState   string
	OwnerIsLocal bool
}

// MapsWithOwner returns every known mapping record with owner information.
func (m *Mesh) MapsWithOwner() []OwnedMap {
	var out []OwnedMap
	m.query(func() {
		for id, o := range m.origins {
			name := ""
			state := "online"
			if o.lsa != nil {
				name = o.lsa.Name
			}
			if mem, ok := m.members[id]; ok {
				state = mem.State
			}
			for _, rec := range o.mapRecords() {
				out = append(out, OwnedMap{
					Record:       rec,
					OwnerNodeID:  id,
					OwnerName:    name,
					OwnerState:   state,
					OwnerIsLocal: id == m.cfg.Identity.NodeID,
				})
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Record.ID < out[j].Record.ID })
	return out
}

// MapsByOwner returns the mapping records of one owner.
func (m *Mesh) MapsByOwner(id wire.NodeID) []MapRecord {
	var out []MapRecord
	m.query(func() {
		if o, ok := m.origins[id]; ok {
			out = o.mapRecords()
		}
	})
	return out
}

// NameConflict returns the current conflict state, if any.
func (m *Mesh) NameConflict() *NameConflict {
	var out *NameConflict
	m.query(func() {
		if m.conflict != nil {
			c := *m.conflict
			out = &c
		}
	})
	return out
}

// View returns the local view summary (04 §2.5).
func (m *Mesh) View() View {
	v := View{LSDBSeqs: map[string]int64{}}
	m.query(func() {
		v.Members = len(m.members)
		v.Digest = m.viewDigest()
		for id, o := range m.origins {
			v.LSDBSeqs[id.String()] = o.seq
			if !o.gapSince.IsZero() {
				v.Stale = true
			}
		}
		for e := range m.links {
			if e.syncing {
				v.Syncing = true
			}
			if e.mapStale {
				v.Stale = true
			}
		}
	})
	return v
}

func (m *Mesh) viewDigest() string {
	type entry struct {
		id  string
		seq int64
	}
	entries := make([]entry, 0, len(m.origins))
	for id, o := range m.origins {
		entries = append(entries, entry{id: id.String(), seq: o.seq})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].id < entries[j].id })
	h := sha256.New()
	for _, e := range entries {
		h.Write([]byte(e.id))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatInt(e.seq, 10)))
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Stale reports whether the remote mapping view is incomplete.
func (m *Mesh) Stale() bool {
	stale := false
	m.query(func() {
		for e := range m.links {
			if e.mapStale {
				stale = true
				return
			}
		}
		for _, o := range m.origins {
			if !o.gapSince.IsZero() {
				stale = true
				return
			}
		}
	})
	return stale
}

// Self returns this instance's member record.
func (m *Mesh) Self() Member {
	mem, _ := m.MemberByID(m.cfg.Identity.NodeID)
	return mem
}

// LinkInfo describes one established link.
type LinkInfo struct {
	Peer      string    `json:"peer"`
	NodeID    string    `json:"node_id"`
	Carrier   string    `json:"carrier"`
	Addr      string    `json:"addr"`
	State     string    `json:"state"`
	RTTMicros int64     `json:"rtt_micros"`
	BytesIn   uint64    `json:"bytes_in"`
	BytesOut  uint64    `json:"bytes_out"`
	Streams   int       `json:"streams"`
	Sessions  int       `json:"sessions"`
	Since     time.Time `json:"since"`
	Direct    bool      `json:"direct"`
}

// LinkInfos returns every established link.
func (m *Mesh) LinkInfos() []LinkInfo {
	var out []LinkInfo
	m.query(func() {
		for e := range m.links {
			if !e.established || e.closing {
				continue
			}
			st := e.link.Stats()
			out = append(out, LinkInfo{
				Peer:      e.peer.Name,
				NodeID:    e.peerID.String(),
				Carrier:   e.link.Carrier(),
				Addr:      e.peer.Addr,
				State:     st.State.String(),
				RTTMicros: st.RTTMicros,
				BytesIn:   st.BytesIn,
				BytesOut:  st.BytesOut,
				Streams:   st.StreamsOpen,
				Sessions:  st.Sessions,
				Since:     st.Since,
				Direct:    e.direct,
			})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	return out
}

// CloseLinks sends GOAWAY on every established link and closes it once its
// streams have drained. It is used during shutdown and must never block on a
// busy event loop: the link snapshot is taken with a timeout, and a link that
// cannot be closed gracefully is left to die with the process.
func (m *Mesh) CloseLinks(code uint32, msg string) {
	links := make(chan []transport.Link, 1)
	go func() {
		var out []transport.Link
		m.query(func() {
			for e := range m.links {
				if e.established && !e.closing {
					e.closing = true
					out = append(out, e.link)
				}
			}
		})
		links <- out
	}()

	select {
	case out := <-links:
		for _, l := range out {
			_ = l.Close(code, msg)
		}
	case <-time.After(2 * time.Second):
		m.log.Warn("link snapshot timed out during shutdown")
	}
}

// Disconnect closes every link to a neighbour.
func (m *Mesh) Disconnect(peer wire.NodeID) error {
	var err error
	m.query(func() {
		for _, e := range m.neighbors[peer] {
			e.closing = true
			delete(m.links, e)
			delete(m.byLink, e.link)
			if cerr := e.link.Close(wire.CodeGoaway, "operator disconnect"); cerr != nil && err == nil {
				err = cerr
			}
		}
		delete(m.neighbors, peer)
		m.issueOwnLSA("disconnect")
		m.markRoutesDirty()
	})
	return err
}

// Links returns the number of established links.
func (m *Mesh) Links() int {
	n := 0
	m.query(func() {
		for e := range m.links {
			if e.established {
				n++
			}
		}
	})
	return n
}

// WaitMember blocks until a member name is routable or the timeout expires.
func (m *Mesh) WaitMember(name string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if mem, ok := m.MemberByName(name); ok && mem.State == "online" {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

// CloseDirectLinks closes established point to point direct links to peer and
// returns how many links were closed. LSA neighbour links are left untouched.
func (m *Mesh) CloseDirectLinks(peer wire.NodeID) int {
	var links []transport.Link
	m.query(func() {
		for _, e := range m.directLinks[peer] {
			if !e.closing {
				e.closing = true
				links = append(links, e.link)
			}
		}
	})
	for _, l := range links {
		go func(l transport.Link) { _ = l.Close(wire.CodeGoaway, "direct links closed") }(l)
	}
	return len(links)
}
