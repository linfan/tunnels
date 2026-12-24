package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"tun/internal/wire"
)

// Peer is one entry of the trust list, keyed by node_id.
type Peer struct {
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"`
	NodeID    string    `json:"node_id"`
	AddedAt   time.Time `json:"added_at"`
	Comment   string    `json:"comment"`
}

// TrustList is the trust-list admission database (02 §2.2).
type TrustList struct {
	Version int    `json:"version"`
	Peers   []Peer `json:"peers"`

	byNodeID map[wire.NodeID]*Peer
	byName   map[string]*Peer
}

// LoadTrustList reads and validates a trust list file.
func LoadTrustList(path string) (*TrustList, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tl TrustList
	if err := json.Unmarshal(b, &tl); err != nil {
		return nil, fmt.Errorf("trust list %s is not valid JSON: %w", path, err)
	}
	if err := tl.Validate(); err != nil {
		return nil, fmt.Errorf("trust list %s: %w", path, err)
	}
	return &tl, nil
}

// Validate checks every entry and builds the lookup indexes. All problems are
// reported at once.
func (t *TrustList) Validate() error {
	if t.Version != 1 {
		return fmt.Errorf("unsupported trust list version %d", t.Version)
	}
	t.byNodeID = make(map[wire.NodeID]*Peer, len(t.Peers))
	t.byName = make(map[string]*Peer, len(t.Peers))
	var problems []string
	for i := range t.Peers {
		p := &t.Peers[i]
		if !wire.ValidName(p.Name) {
			problems = append(problems, fmt.Sprintf("peer %d: invalid name %q", i, p.Name))
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(p.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			problems = append(problems, fmt.Sprintf("peer %q: public_key must be %d base64 bytes", p.Name, ed25519.PublicKeySize))
			continue
		}
		id := wire.NodeIDFromPublicKey(ed25519.PublicKey(pub))
		if p.NodeID != id.String() {
			problems = append(problems, fmt.Sprintf("peer %q: node_id %q does not match its public key (expected %s)", p.Name, p.NodeID, id))
			continue
		}
		if _, dup := t.byNodeID[id]; dup {
			problems = append(problems, fmt.Sprintf("peer %q: duplicate node_id %s", p.Name, p.NodeID))
			continue
		}
		if _, dup := t.byName[p.Name]; dup {
			problems = append(problems, fmt.Sprintf("duplicate peer name %q", p.Name))
			continue
		}
		t.byNodeID[id] = p
		t.byName[p.Name] = p
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d problem(s): %v", len(problems), problems)
	}
	return nil
}

// ByNodeID returns the peer registered for a node id.
func (t *TrustList) ByNodeID(id wire.NodeID) (*Peer, bool) {
	if t == nil || t.byNodeID == nil {
		return nil, false
	}
	p, ok := t.byNodeID[id]
	return p, ok
}

// ByName returns the peer registered under a name.
func (t *TrustList) ByName(name string) (*Peer, bool) {
	if t == nil || t.byName == nil {
		return nil, false
	}
	p, ok := t.byName[name]
	return p, ok
}

// PublicKey decodes a peer public key.
func (p *Peer) PublicKeyBytes() (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(p.PublicKey)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(b), nil
}

// AddPeer appends a peer to an in-memory trust list.
func (t *TrustList) AddPeer(p Peer) error {
	t.Peers = append(t.Peers, p)
	return t.Validate()
}

// Save writes the trust list.
func (t *TrustList) Save(path string) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
