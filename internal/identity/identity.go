package identity

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	"tun/internal/wire"
)

// KeyFile is the on-disk identity key file (02 §2.2). It is used by both
// admission modes so that node_id and the E2E key stay stable across restarts.
type KeyFile struct {
	Version       int       `json:"version"`
	Name          string    `json:"name"`
	Algorithm     string    `json:"algorithm"`
	PrivateKey    string    `json:"private_key"`
	PublicKey     string    `json:"public_key"`
	E2EPrivateKey string    `json:"e2e_private_key"`
	E2EPublicKey  string    `json:"e2e_public_key"`
	NodeID        string    `json:"node_id"`
	CreatedAt     time.Time `json:"created_at"`
}

// Identity is a loaded instance identity plus the per-process epoch.
type Identity struct {
	Name        string
	Priv        ed25519.PrivateKey
	Pub         ed25519.PublicKey
	NodeID      wire.NodeID
	Fingerprint string
	Epoch       string
	E2EPriv     *ecdh.PrivateKey
	E2EPub      *ecdh.PublicKey
}

// Generate creates a fresh identity for name.
func Generate(name string) (*Identity, *KeyFile, error) {
	if !wire.ValidName(name) {
		return nil, nil, fmt.Errorf("invalid instance name %q", name)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	e2ePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	kf := &KeyFile{
		Version:       1,
		Name:          name,
		Algorithm:     "ed25519",
		PrivateKey:    base64.StdEncoding.EncodeToString(priv),
		PublicKey:     base64.StdEncoding.EncodeToString(pub),
		E2EPrivateKey: base64.StdEncoding.EncodeToString(e2ePriv.Bytes()),
		E2EPublicKey:  base64.StdEncoding.EncodeToString(e2ePriv.PublicKey().Bytes()),
		NodeID:        wire.NodeIDFromPublicKey(pub).String(),
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
	}
	id, err := identityFromKeyFile(kf)
	if err != nil {
		return nil, nil, err
	}
	return id, kf, nil
}

// Save writes the key file with 0600 permissions.
func (k *KeyFile) Save(path string) error {
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

// LoadKeyFile reads and validates an identity key file.
func LoadKeyFile(path string, allowInsecurePerms bool) (*Identity, *KeyFile, error) {
	if err := CheckSecretPerms(path, allowInsecurePerms); err != nil {
		return nil, nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var kf KeyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, nil, fmt.Errorf("key file %s is not valid JSON: %w", path, err)
	}
	id, err := identityFromKeyFile(&kf)
	if err != nil {
		return nil, nil, fmt.Errorf("key file %s: %w", path, err)
	}
	return id, &kf, nil
}

func identityFromKeyFile(kf *KeyFile) (*Identity, error) {
	if kf.Version != 1 {
		return nil, fmt.Errorf("unsupported key file version %d", kf.Version)
	}
	if kf.Algorithm != "ed25519" {
		return nil, fmt.Errorf("unsupported key algorithm %q", kf.Algorithm)
	}
	if !wire.ValidName(kf.Name) {
		return nil, fmt.Errorf("invalid instance name %q", kf.Name)
	}
	priv, err := base64.StdEncoding.DecodeString(kf.PrivateKey)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private_key must be %d base64 bytes", ed25519.PrivateKeySize)
	}
	pub, err := base64.StdEncoding.DecodeString(kf.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public_key must be %d base64 bytes", ed25519.PublicKeySize)
	}
	private := ed25519.PrivateKey(priv)
	derived := private.Public().(ed25519.PublicKey)
	if !ed25519.PublicKey(pub).Equal(derived) {
		return nil, fmt.Errorf("public_key does not match private_key")
	}
	e2ePrivRaw, err := base64.StdEncoding.DecodeString(kf.E2EPrivateKey)
	if err != nil || len(e2ePrivRaw) != 32 {
		return nil, fmt.Errorf("e2e_private_key must be 32 base64 bytes")
	}
	e2ePubRaw, err := base64.StdEncoding.DecodeString(kf.E2EPublicKey)
	if err != nil || len(e2ePubRaw) != 32 {
		return nil, fmt.Errorf("e2e_public_key must be 32 base64 bytes")
	}
	e2ePriv, err := ecdh.X25519().NewPrivateKey(e2ePrivRaw)
	if err != nil {
		return nil, fmt.Errorf("e2e_private_key is not a valid X25519 key: %w", err)
	}
	if !bytesEqual(e2ePriv.PublicKey().Bytes(), e2ePubRaw) {
		return nil, fmt.Errorf("e2e_public_key does not match e2e_private_key")
	}
	nodeID := wire.NodeIDFromPublicKey(derived)
	if kf.NodeID != nodeID.String() {
		return nil, fmt.Errorf("node_id %q does not match the public key (expected %s)", kf.NodeID, nodeID)
	}
	epoch, err := NewEpoch()
	if err != nil {
		return nil, err
	}
	return &Identity{
		Name:        kf.Name,
		Priv:        private,
		Pub:         derived,
		NodeID:      nodeID,
		Fingerprint: wire.FingerprintFromPublicKey(derived),
		Epoch:       epoch,
		E2EPriv:     e2ePriv,
		E2EPub:      e2ePriv.PublicKey(),
	}, nil
}

// NewEpoch generates a 128 bit random epoch identifier.
func NewEpoch() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// KeyID returns the loggable key fingerprint: hex(SHA-256("tun/v1/key-id" ||
// key)[0:8]). Private material never leaves this function.
func KeyID(key []byte) string {
	h := sha256.New()
	h.Write([]byte("tun/v1/key-id"))
	h.Write(key)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// CheckSecretPerms refuses key material that group or other can read.
func CheckSecretPerms(path string, allowInsecure bool) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		// ACL inspection is not portable; the deployment guide requires a
		// user-only directory instead.
		return nil
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if allowInsecure {
		return nil
	}
	return fmt.Errorf("secret file %s is readable by group or other (mode %04o); run: chmod 600 %s", path, fi.Mode().Perm(), path)
}

// PermsAreInsecure reports whether a path would trigger the permissive warning.
func PermsAreInsecure(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || runtime.GOOS == "windows" {
		return false
	}
	return fi.Mode().Perm()&0o077 != 0
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
