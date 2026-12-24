package identity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// PinMode is the --pin-names tri-state (02 §2.3).
type PinMode string

// Pin modes.
const (
	PinOff      PinMode = "off"
	PinOn       PinMode = "on"
	PinReadonly PinMode = "readonly"
)

// PinFile is the on-disk name pin database. Pins bind a name to the
// fingerprint of a persistent identity public key, so a restarted instance is
// never rejected by its own pin.
type PinFile struct {
	Version int               `json:"version"`
	Pins    map[string]string `json:"pins"`
}

// PinStore enforces and maintains name pins.
type PinStore struct {
	mode PinMode
	path string

	mu        sync.Mutex
	pins      map[string]string
	unpinned  uint64
	conflicts uint64
}

// OpenPinStore loads (and for mode on, probes the writability of) the pin
// database in stateDir.
func OpenPinStore(mode PinMode, stateDir string) (*PinStore, error) {
	if mode == PinOff || mode == "" {
		return nil, nil
	}
	if mode != PinOn && mode != PinReadonly {
		return nil, fmt.Errorf("invalid --pin-names value %q (want off|on|readonly)", mode)
	}
	if stateDir == "" {
		return nil, fmt.Errorf("--pin-names=%s requires --state-dir", mode)
	}
	if mode == PinOn {
		if err := ensureWritableDir(stateDir); err != nil {
			return nil, fmt.Errorf("--pin-names=on requires a writable --state-dir: %w", err)
		}
	}
	p := &PinStore{mode: mode, path: filepath.Join(stateDir, "pins.json"), pins: map[string]string{}}
	b, err := os.ReadFile(p.path)
	if err != nil {
		if os.IsNotExist(err) {
			return p, nil
		}
		return nil, err
	}
	var pf PinFile
	if err := json.Unmarshal(b, &pf); err != nil {
		// A corrupt pin file must never be silently cleared (T-16).
		return nil, fmt.Errorf("pin file %s is corrupt: %w", p.path, err)
	}
	if pf.Version != 1 {
		return nil, fmt.Errorf("pin file %s: unsupported version %d", p.path, pf.Version)
	}
	if pf.Pins == nil {
		pf.Pins = map[string]string{}
	}
	p.pins = pf.Pins
	return p, nil
}

func ensureWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	probe, err := os.CreateTemp(dir, ".tun-write-probe-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	probe.Close()
	return os.Remove(name)
}

// Mode returns the configured pin mode.
func (p *PinStore) Mode() PinMode {
	if p == nil {
		return PinOff
	}
	return p.mode
}

// Check validates a claimed name against the pin database. It returns whether
// the connection is allowed and whether a new pin was recorded.
func (p *PinStore) Check(name, fingerprint string) (allowed bool, pinned bool, err error) {
	if p == nil || p.mode == PinOff {
		return true, false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.pins[name]; ok {
		if existing == fingerprint {
			return true, false, nil
		}
		p.conflicts++
		return false, false, nil
	}
	switch p.mode {
	case PinOn:
		p.pins[name] = fingerprint
		if err := p.saveLocked(); err != nil {
			delete(p.pins, name)
			return false, false, err
		}
		return true, true, nil
	default: // readonly
		p.unpinned++
		return true, false, nil
	}
}

// UnpinnedCount returns how many unpinned names were accepted in readonly mode.
func (p *PinStore) UnpinnedCount() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.unpinned
}

// ConflictCount returns how many pin conflicts were rejected.
func (p *PinStore) ConflictCount() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conflicts
}

// Save writes the pin database.
func (p *PinStore) Save() error {
	if p == nil || p.mode != PinOn {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.saveLocked()
}

func (p *PinStore) saveLocked() error {
	pf := PinFile{Version: 1, Pins: p.pins}
	b, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.path)
}
