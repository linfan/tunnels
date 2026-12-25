package identity

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"tun/internal/wire"
)

// oidNameHash is the private X.509 extension carrying the name commitment.
var oidNameHash = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 1, 1}

// certNotBefore and certNotAfter avoid clock skew rejections on devices with
// a wrong clock (02 §2.3).
var (
	certNotBefore = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	certNotAfter  = time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
)

// tunSAN is the fixed DNS name carried by every network-key leaf certificate.
// Hostname verification is not meaningful for this protocol (02 §2.3 step 5);
// the library still needs a syntactically valid name to run chain validation.
const tunSAN = "tun.invalid"

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// selfSignedCert builds the trust-list mode certificate: an Ed25519 self
// signed certificate that carries only the name_hash commitment.
func selfSignedCert(id *Identity) ([]byte, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	nameHash := wire.NameHash(id.Name)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "tun1:" + hex.EncodeToString(nameHash[:])},
		NotBefore:             certNotBefore,
		NotAfter:              certNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtraExtensions:       []pkix.Extension{{Id: oidNameHash, Value: nameHash[:]}},
	}
	return x509.CreateCertificate(rand.Reader, tpl, tpl, id.Pub, id.Priv)
}

// NetworkCA is the CA derived from a shared network key (02 §2.3).
type NetworkCA struct {
	Cert    *x509.Certificate
	CertDER []byte
	Priv    ed25519.PrivateKey
	Pub     ed25519.PublicKey
}

// ParseNetworkKey parses a 32 byte network key from 64 hex characters. A
// single trailing newline is tolerated.
func ParseNetworkKey(text string) ([]byte, error) {
	s := strings.TrimRight(text, "\r\n")
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return nil, fmt.Errorf("network key must be 64 hex characters (32 bytes), got %d characters", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("network key must be hex: %w", err)
	}
	return b, nil
}

// DeriveNetworkCA derives the deterministic network CA from a network key.
func DeriveNetworkCA(networkKey []byte) (*NetworkCA, error) {
	if len(networkKey) != 32 {
		return nil, fmt.Errorf("network key must be 32 bytes, got %d", len(networkKey))
	}
	seed, err := hkdf.Key(sha256.New, networkKey, []byte("tun/v1"), "network-ca-seed", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "tun-network-ca"},
		NotBefore:             certNotBefore,
		NotAfter:              certNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &NetworkCA{Cert: cert, CertDER: der, Priv: priv, Pub: pub}, nil
}

// ForgetKey drops the derived CA private key from memory. It is called right
// after the leaf certificate has been issued so the key does not stay in the
// running process; any key holder can re-derive it, so this is hygiene rather
// than a security boundary.
func (ca *NetworkCA) ForgetKey() { ca.Priv = nil }

// IssueLeaf signs a leaf certificate for a persistent identity public key. The
// leaf never contains the plaintext instance name.
func (ca *NetworkCA) IssueLeaf(id *Identity) ([]byte, error) {
	if ca.Priv == nil {
		return nil, fmt.Errorf("the network CA key has already been discarded")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	nameHash := wire.NameHash(id.Name)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "tun1:" + hex.EncodeToString(nameHash[:])},
		NotBefore:             certNotBefore,
		NotAfter:              certNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{tunSAN},
		ExtraExtensions:       []pkix.Extension{{Id: oidNameHash, Value: nameHash[:]}},
	}
	return x509.CreateCertificate(rand.Reader, tpl, ca.Cert, id.Pub, ca.Priv)
}

// Pool returns a certificate pool containing only the derived CA.
func (ca *NetworkCA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// CertNameHash extracts the name_hash commitment from a certificate.
func CertNameHash(cert *x509.Certificate) ([32]byte, bool) {
	var out [32]byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidNameHash) && len(ext.Value) == 32 {
			copy(out[:], ext.Value)
			return out, true
		}
	}
	// Fall back to the CN encoding tun1:<hex>.
	cn := cert.Subject.CommonName
	if strings.HasPrefix(cn, "tun1:") {
		if b, err := hex.DecodeString(strings.TrimPrefix(cn, "tun1:")); err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, true
		}
	}
	return out, false
}
