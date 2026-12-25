package identity

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"tun/internal/wire"
)

// Mode is the admission mode of an instance.
type Mode string

// Admission modes.
const (
	ModeTrustList  Mode = "trust-list"
	ModeNetworkKey Mode = "network-key"
)

// Auth holds everything needed to build a tls.Config for one instance.
type Auth struct {
	Mode  Mode
	Trust *TrustList
	CA    *NetworkCA

	// LeafDER, when set, is this instance's already issued leaf certificate.
	// It lets the caller issue the certificate once and then discard the
	// derived CA key before the process starts serving.
	LeafDER []byte
}

// PeerIdentity is the identity proven by a completed TLS handshake.
type PeerIdentity struct {
	Pub         ed25519.PublicKey
	NodeID      wire.NodeID
	Fingerprint string
	NameHash    [32]byte
	Cert        *x509.Certificate
}

// ErrAuthFailed is returned for every admission failure. The reason is logged
// locally and never sent to the peer.
type ErrAuthFailed struct{ Reason string }

func (e *ErrAuthFailed) Error() string { return "authentication failed: " + e.Reason }

// certificate builds this instance's certificate for the configured mode.
func (a *Auth) certificate(id *Identity) (tls.Certificate, error) {
	var der []byte
	var err error
	switch a.Mode {
	case ModeTrustList:
		der, err = selfSignedCert(id)
	case ModeNetworkKey:
		if a.CA == nil {
			return tls.Certificate{}, fmt.Errorf("network-key mode requires a derived CA")
		}
		if len(a.LeafDER) > 0 {
			der = a.LeafDER
			break
		}
		der, err = a.CA.IssueLeaf(id)
	default:
		return tls.Certificate{}, fmt.Errorf("unknown admission mode %q", a.Mode)
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.Priv,
		Leaf:        leaf,
	}, nil
}

// baseConfig returns the shared TLS 1.3 parameters (02 §3.1).
func (a *Auth) baseConfig(id *Identity) (*tls.Config, error) {
	cert, err := a.certificate(id)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{wire.ALPN},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{cert},
	}, nil
}

// ClientConfig builds the dialing side configuration.
func (a *Auth) ClientConfig(id *Identity) (*tls.Config, error) {
	cfg, err := a.baseConfig(id)
	if err != nil {
		return nil, err
	}
	if err := a.applyAuth(cfg); err != nil {
		return nil, err
	}
	if a.Mode == ModeNetworkKey {
		cfg.ServerName = tunSAN
	}
	return cfg, nil
}

// ServerConfig builds the listening side configuration.
func (a *Auth) ServerConfig(id *Identity) (*tls.Config, error) {
	cfg, err := a.baseConfig(id)
	if err != nil {
		return nil, err
	}
	if err := a.applyAuth(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyAuth installs the admission checks for the configured mode.
func (a *Auth) applyAuth(cfg *tls.Config) error {
	switch a.Mode {
	case ModeTrustList:
		if a.Trust == nil {
			return fmt.Errorf("trust-list mode requires a trust list")
		}
		// The library chain and hostname checks are meaningless without a CA or
		// DNS names; a stricter pin check in VerifyConnection replaces them
		// (02 §3.2). This is the only site in the repository where the library
		// verifier is bypassed.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = a.verifyConnection
		cfg.ClientAuth = tls.RequireAnyClientCert
		if cfg.InsecureSkipVerify != true || cfg.VerifyConnection == nil {
			panic("identity: trust-list verification must stay enabled")
		}
	case ModeNetworkKey:
		if a.CA == nil {
			return fmt.Errorf("network-key mode requires a derived CA")
		}
		pool := a.CA.Pool()
		cfg.RootCAs = pool
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.VerifyPeerCertificate = verifyLeafShape
		cfg.VerifyConnection = a.verifyConnection
	default:
		return fmt.Errorf("unknown admission mode %q", a.Mode)
	}
	return nil
}

// verifyLeafShape performs the additional leaf checks for network-key mode:
// Ed25519 keys, not a CA, digital signature usage, both EKUs and a name_hash
// commitment.
func verifyLeafShape(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) != 1 {
		return &ErrAuthFailed{Reason: "certificate chain length must be 1"}
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return &ErrAuthFailed{Reason: "unparsable peer certificate"}
	}
	if err := checkLeaf(cert); err != nil {
		return err
	}
	if _, ok := CertNameHash(cert); !ok {
		return &ErrAuthFailed{Reason: "certificate carries no name_hash commitment"}
	}
	return nil
}

func checkLeaf(cert *x509.Certificate) error {
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
		return &ErrAuthFailed{Reason: "peer key is not Ed25519"}
	}
	if cert.IsCA {
		return &ErrAuthFailed{Reason: "peer certificate must not be a CA"}
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return &ErrAuthFailed{Reason: "peer certificate lacks digitalSignature"}
	}
	var client, server bool
	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageClientAuth:
			client = true
		case x509.ExtKeyUsageServerAuth:
			server = true
		}
	}
	if !client || !server {
		return &ErrAuthFailed{Reason: "peer certificate lacks client/server auth EKUs"}
	}
	return nil
}

// verifyConnection runs on both sides after the library handshake.
func (a *Auth) verifyConnection(cs tls.ConnectionState) error {
	if cs.NegotiatedProtocol != wire.ALPN {
		return &ErrAuthFailed{Reason: "ALPN mismatch"}
	}
	if len(cs.PeerCertificates) != 1 {
		return &ErrAuthFailed{Reason: "certificate chain length must be 1"}
	}
	cert := cs.PeerCertificates[0]
	if err := checkLeaf(cert); err != nil {
		return err
	}
	nameHash, ok := CertNameHash(cert)
	if !ok {
		return &ErrAuthFailed{Reason: "certificate carries no name_hash commitment"}
	}
	pub := cert.PublicKey.(ed25519.PublicKey)
	id := wire.NodeIDFromPublicKey(pub)

	switch a.Mode {
	case ModeTrustList:
		peer, found := a.Trust.ByNodeID(id)
		if !found {
			return &ErrAuthFailed{Reason: "peer node id is not in the trust list"}
		}
		if wire.NameHash(peer.Name) != nameHash {
			return &ErrAuthFailed{Reason: "certificate name_hash does not match the trusted name"}
		}
	case ModeNetworkKey:
		// Chain validation is performed by the library against the derived CA.
		if len(cs.VerifiedChains) != 1 {
			return &ErrAuthFailed{Reason: "peer chain was not verified"}
		}
	default:
		return &ErrAuthFailed{Reason: "unknown admission mode"}
	}
	return nil
}

// PeerFromState extracts the verified peer identity from a connection state.
func PeerFromState(cs tls.ConnectionState) (*PeerIdentity, error) {
	if len(cs.PeerCertificates) != 1 {
		return nil, &ErrAuthFailed{Reason: "certificate chain length must be 1"}
	}
	cert := cs.PeerCertificates[0]
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, &ErrAuthFailed{Reason: "peer key is not Ed25519"}
	}
	nameHash, ok := CertNameHash(cert)
	if !ok {
		return nil, &ErrAuthFailed{Reason: "certificate carries no name_hash commitment"}
	}
	return &PeerIdentity{
		Pub:         pub,
		NodeID:      wire.NodeIDFromPublicKey(pub),
		Fingerprint: wire.FingerprintFromPublicKey(pub),
		NameHash:    nameHash,
		Cert:        cert,
	}, nil
}
