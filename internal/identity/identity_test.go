package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tun/internal/wire"
)

func newIdentity(t *testing.T, name string) *Identity {
	t.Helper()
	id, _, err := Generate(name)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return id
}

func writeKeyFile(t *testing.T, dir, name string, mode os.FileMode) (*Identity, string) {
	t.Helper()
	id, kf, err := Generate(name)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".key.json")
	if err := kf.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return id, path
}

// T-01 / T-144: key files are 0600, self consistent, and stable across loads.
func TestKeyFileSelfConsistentAndStable(t *testing.T) {
	dir := t.TempDir()
	id, path := writeKeyFile(t, dir, "client-a", 0o600)

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %04o, want 0600", fi.Mode().Perm())
	}

	loaded, kf, err := LoadKeyFile(path, false)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.NodeID != id.NodeID || loaded.Fingerprint != id.Fingerprint {
		t.Fatal("node_id / fingerprint must be stable across loads")
	}
	if !loaded.E2EPub.Equal(id.E2EPub) {
		t.Fatal("e2e public key must be stable across loads")
	}
	if loaded.Epoch == id.Epoch {
		t.Fatal("epoch must be regenerated per process start")
	}
	// every field must be derivable from the stored material
	if kf.NodeID != wire.NodeIDFromPublicKey(loaded.Pub).String() {
		t.Fatal("node_id must derive from the public key")
	}
	if wire.NameHash(loaded.Name) == [32]byte{} {
		t.Fatal("name hash must be computable")
	}
}

// T-02 / T-03: permissive key file modes are rejected unless explicitly allowed.
func TestKeyFilePermissions(t *testing.T) {
	dir := t.TempDir()
	_, path := writeKeyFile(t, dir, "client-a", 0o644)

	_, _, err := LoadKeyFile(path, false)
	if err == nil {
		t.Fatal("expected a permission error")
	}
	if !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("error must suggest chmod 600, got: %v", err)
	}
	if !PermsAreInsecure(path) {
		t.Fatal("PermsAreInsecure must report the file as insecure")
	}
	if _, _, err := LoadKeyFile(path, true); err != nil {
		t.Fatalf("allow-insecure must downgrade to a warning: %v", err)
	}
}

func TestKeyFileRejectsInconsistentMaterial(t *testing.T) {
	dir := t.TempDir()
	id, kf, err := Generate("client-a")
	if err != nil {
		t.Fatal(err)
	}
	_ = id
	path := filepath.Join(dir, "k.json")
	if err := kf.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var mutated KeyFile
	if err := json.Unmarshal(raw, &mutated); err != nil {
		t.Fatal(err)
	}
	mutated.NodeID = strings.Repeat("0", 32)
	b, _ := json.Marshal(mutated)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKeyFile(path, false); err == nil {
		t.Fatal("expected node_id mismatch to be rejected")
	}
}

// T-04: trust list problems are all reported.
func TestTrustListValidation(t *testing.T) {
	a := newIdentity(t, "a")
	b := newIdentity(t, "b")
	pub := func(id *Identity) string { return base64.StdEncoding.EncodeToString(id.Pub) }

	good := &TrustList{Version: 1, Peers: []Peer{
		{Name: "a", PublicKey: pub(a), NodeID: a.NodeID.String()},
		{Name: "b", PublicKey: pub(b), NodeID: b.NodeID.String()},
	}}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	if p, ok := good.ByNodeID(a.NodeID); !ok || p.Name != "a" {
		t.Fatal("lookup by node id failed")
	}
	if _, ok := good.ByName("b"); !ok {
		t.Fatal("lookup by name failed")
	}

	cases := map[string]*TrustList{
		"duplicate node id": {Version: 1, Peers: []Peer{
			{Name: "a", PublicKey: pub(a), NodeID: a.NodeID.String()},
			{Name: "a2", PublicKey: pub(a), NodeID: a.NodeID.String()},
		}},
		"duplicate name": {Version: 1, Peers: []Peer{
			{Name: "a", PublicKey: pub(a), NodeID: a.NodeID.String()},
			{Name: "a", PublicKey: pub(b), NodeID: b.NodeID.String()},
		}},
		"node id mismatch": {Version: 1, Peers: []Peer{
			{Name: "a", PublicKey: pub(a), NodeID: b.NodeID.String()},
		}},
		"invalid name": {Version: 1, Peers: []Peer{
			{Name: "bad name", PublicKey: pub(a), NodeID: a.NodeID.String()},
		}},
		"bad version": {Version: 2, Peers: nil},
	}
	for name, tl := range cases {
		if err := tl.Validate(); err == nil {
			t.Fatalf("%s: expected validation failure", name)
		}
	}
}

// handshake runs a real TLS 1.3 handshake over loopback TCP.
func handshake(t *testing.T, cc, sc *tls.Config) (clientErr, serverErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srv <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		ts := tls.Server(conn, sc)
		if err := ts.Handshake(); err != nil {
			srv <- err
			return
		}
		// wait for the client to finish so the handshake result is unambiguous
		buf := make([]byte, 1)
		ts.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = ts.Read(buf)
		srv <- nil
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	tc := tls.Client(conn, cc)
	clientErr = tc.Handshake()
	if clientErr == nil {
		tc.Close()
	} else {
		conn.Close()
	}
	return clientErr, <-srv
}

func trustAuth(peers ...*Identity) *Auth {
	tl := &TrustList{Version: 1}
	for _, p := range peers {
		tl.Peers = append(tl.Peers, Peer{
			Name:      p.Name,
			PublicKey: base64.StdEncoding.EncodeToString(p.Pub),
			NodeID:    p.NodeID.String(),
		})
	}
	if err := tl.Validate(); err != nil {
		panic(err)
	}
	return &Auth{Mode: ModeTrustList, Trust: tl}
}

func TestTrustListHandshakeSuccess(t *testing.T) {
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")
	authA := trustAuth(a, b)
	authB := trustAuth(a, b)

	cc, err := authA.ClientConfig(a)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := authB.ServerConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	cerr, serr := handshake(t, cc, sc)
	if cerr != nil || serr != nil {
		t.Fatalf("handshake failed: client=%v server=%v", cerr, serr)
	}
}

// T-05: a peer outside the trust list cannot complete the handshake.
func TestTrustListRejectsUntrustedPeer(t *testing.T) {
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")
	intruder := newIdentity(t, "intruder")

	cc, _ := trustAuth(a, b).ClientConfig(a)
	sc, _ := trustAuth(a, b).ServerConfig(intruder)
	if cerr, _ := handshake(t, cc, sc); cerr == nil {
		t.Fatal("client must reject an untrusted server certificate")
	}

	// and the reverse direction
	cc2, _ := trustAuth(a, b).ClientConfig(intruder)
	sc2, _ := trustAuth(a, b).ServerConfig(b)
	if cerr, serr := handshake(t, cc2, sc2); cerr == nil && serr == nil {
		t.Fatal("server must reject an untrusted client certificate")
	}
}

// T-06 / T-11: a certificate whose name_hash does not match the trusted name
// is rejected at the TLS layer.
func TestTrustListRejectsNameHashMismatch(t *testing.T) {
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")

	auth := trustAuth(a, b)
	// The trust list claims this node id belongs to a different name.
	auth.Trust.Peers[1].Name = "other-name"
	if err := auth.Trust.Validate(); err != nil {
		t.Fatal(err)
	}
	cc, _ := auth.ClientConfig(a)
	sc, _ := trustAuth(a, b).ServerConfig(b)
	if cerr, _ := handshake(t, cc, sc); cerr == nil {
		t.Fatal("name_hash mismatch must fail the handshake")
	}
}

func serverConfigForCert(t *testing.T, chain [][]byte, key any) *tls.Config {
	t.Helper()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{wire.ALPN},
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		ClientAuth:   tls.RequestClientCert,
	}
}

func ecdsaCert(t *testing.T) (der []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nameHash := wire.NameHash("db-host")
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tun1:" + hex.EncodeToString(nameHash[:])},
		NotBefore:             certNotBefore,
		NotAfter:              certNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{{Id: oidNameHash, Value: nameHash[:]}},
	}
	der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

// T-07: non-Ed25519 peer keys are rejected.
func TestRejectsNonEd25519Peer(t *testing.T) {
	a := newIdentity(t, "client-a")
	der, key := ecdsaCert(t)
	cc, _ := trustAuth(a).ClientConfig(a)
	if cerr, _ := handshake(t, cc, serverConfigForCert(t, [][]byte{der}, key)); cerr == nil {
		t.Fatal("ECDSA peer certificate must be rejected")
	}
}

// T-08: certificate chains longer than one certificate are rejected.
func TestRejectsLongChain(t *testing.T) {
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")
	auth := trustAuth(a, b)
	leafDER, err := selfSignedCert(b)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := selfSignedCert(a)
	if err != nil {
		t.Fatal(err)
	}
	cc, _ := auth.ClientConfig(a)
	sc := serverConfigForCert(t, [][]byte{leafDER, caDER}, b.Priv)
	if cerr, _ := handshake(t, cc, sc); cerr == nil {
		t.Fatal("a two certificate chain must be rejected")
	}
}

// T-09: ALPN mismatch fails the handshake.
func TestRejectsALPNMismatch(t *testing.T) {
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")
	cc, _ := trustAuth(a, b).ClientConfig(a)
	cc.NextProtos = []string{"other/1"}
	sc, _ := trustAuth(a, b).ServerConfig(b)
	if cerr, serr := handshake(t, cc, sc); cerr == nil && serr == nil {
		t.Fatal("ALPN mismatch must fail the handshake")
	}
}

// T-10: TLS 1.2 clients are rejected.
func TestRejectsTLS12(t *testing.T) {
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")
	cc, _ := trustAuth(a, b).ClientConfig(a)
	cc.MinVersion = tls.VersionTLS12
	cc.MaxVersion = tls.VersionTLS12
	sc, _ := trustAuth(a, b).ServerConfig(b)
	if cerr, serr := handshake(t, cc, sc); cerr == nil && serr == nil {
		t.Fatal("TLS 1.2 must be rejected")
	}
}

// T-17: certificates must not leak the plaintext instance name.
func TestCertificateCarriesNoPlaintextName(t *testing.T) {
	id := newIdentity(t, "secret-name")
	der, err := selfSignedCert(id)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cert.Subject.String(), "secret-name") || len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 {
		t.Fatal("certificate must not contain the instance name")
	}
	if _, ok := CertNameHash(cert); !ok {
		t.Fatal("certificate must carry a name_hash commitment")
	}
	if h := wire.NameHash("secret-name"); CertNameHashMust(t, cert) != h {
		t.Fatal("name_hash must equal SHA-256(\"tun/v1/name\" || name)")
	}
}

func nameHashBytes(name string) []byte {
	h := wire.NameHash(name)
	return h[:]
}

func CertNameHashMust(t *testing.T, cert *x509.Certificate) [32]byte {
	t.Helper()
	h, ok := CertNameHash(cert)
	if !ok {
		t.Fatal("no name hash")
	}
	return h
}

func TestNetworkKeyHandshake(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	ca, err := DeriveNetworkCA(key)
	if err != nil {
		t.Fatal(err)
	}
	a := newIdentity(t, "client-a")
	b := newIdentity(t, "db-host")
	authA := &Auth{Mode: ModeNetworkKey, CA: ca}
	authB := &Auth{Mode: ModeNetworkKey, CA: ca}

	cc, err := authA.ClientConfig(a)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := authB.ServerConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if cerr, serr := handshake(t, cc, sc); cerr != nil || serr != nil {
		t.Fatalf("network-key handshake failed: client=%v server=%v", cerr, serr)
	}

	// T-13: a different network key must not authenticate.
	other := make([]byte, 32)
	other[0] = 1
	caOther, err := DeriveNetworkCA(other)
	if err != nil {
		t.Fatal(err)
	}
	ccBad, _ := (&Auth{Mode: ModeNetworkKey, CA: caOther}).ClientConfig(a)
	if cerr, _ := handshake(t, ccBad, sc); cerr == nil {
		t.Fatal("a wrong network key must fail the handshake")
	}

	// the same network key must always derive the same CA
	ca2, _ := DeriveNetworkCA(key)
	if !ca.Pub.Equal(ca2.Pub) {
		t.Fatal("CA derivation must be deterministic")
	}
}

// T-14: leaf certificates must not be CAs and must carry both EKUs.
func TestNetworkKeyLeafShape(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	ca, err := DeriveNetworkCA(key)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t, "db-host")
	client := newIdentity(t, "client-a")
	cc, _ := (&Auth{Mode: ModeNetworkKey, CA: ca}).ClientConfig(client)

	build := func(mut func(*x509.Certificate)) []byte {
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(7),
			Subject:               pkix.Name{CommonName: "tun1:x"},
			NotBefore:             certNotBefore,
			NotAfter:              certNotAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{tunSAN},
			ExtraExtensions:       []pkix.Extension{{Id: oidNameHash, Value: nameHashBytes(id.Name)}},
		}
		mut(tpl)
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, id.Pub, ca.Priv)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	t.Run("is CA", func(t *testing.T) {
		der := build(func(c *x509.Certificate) { c.IsCA = true; c.KeyUsage |= x509.KeyUsageCertSign })
		if cerr, _ := handshake(t, cc, serverConfigForCert(t, [][]byte{der}, id.Priv)); cerr == nil {
			t.Fatal("a CA leaf must be rejected")
		}
	})
	t.Run("missing EKU", func(t *testing.T) {
		der := build(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })
		if cerr, _ := handshake(t, cc, serverConfigForCert(t, [][]byte{der}, id.Priv)); cerr == nil {
			t.Fatal("a leaf without clientAuth EKU must be rejected")
		}
	})
}

// A pre-issued leaf must work after the derived CA key has been discarded.
func TestPreIssuedLeafReusesCertificate(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	ca, err := DeriveNetworkCA(key)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t, "db-host")
	leaf, err := ca.IssueLeaf(id)
	if err != nil {
		t.Fatal(err)
	}
	ca.ForgetKey()

	auth := &Auth{Mode: ModeNetworkKey, CA: ca, LeafDER: leaf}
	cfg, err := auth.ClientConfig(id)
	if err != nil {
		t.Fatalf("client config with a discarded CA key: %v", err)
	}
	if len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) != 1 {
		t.Fatal("expected exactly one certificate")
	}
	if !bytes.Equal(cfg.Certificates[0].Certificate[0], leaf) {
		t.Fatal("the pre-issued leaf must be reused verbatim")
	}
	// Issuing again must fail loudly rather than panic.
	if _, err := ca.IssueLeaf(id); err == nil {
		t.Fatal("issuing after the key was discarded must fail")
	}
}

func TestParseNetworkKey(t *testing.T) {
	raw := make([]byte, 32)
	rand.Read(raw)
	text := hex.EncodeToString(raw)
	for _, in := range []string{text, strings.ToUpper(text), text + "\n", text + "\r\n"} {
		got, err := ParseNetworkKey(in)
		if err != nil {
			t.Fatalf("parse %q: %v", in, err)
		}
		if hex.EncodeToString(got) != text {
			t.Fatal("parsed key mismatch")
		}
	}
	for _, bad := range []string{"", "zz", text[:63], text + "00", "not-hex-at-all"} {
		if _, err := ParseNetworkKey(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

// T-15 / T-146 / T-147: pins bind names to persistent identity fingerprints.
func TestPinStore(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenPinStore(PinOn, dir)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t, "db-host")

	allowed, pinned, err := store.Check("db-host", id.Fingerprint)
	if err != nil || !allowed || !pinned {
		t.Fatalf("first sight must pin: allowed=%v pinned=%v err=%v", allowed, pinned, err)
	}
	// same identity again (a restart keeps the fingerprint): still allowed
	allowed, pinned, err = store.Check("db-host", id.Fingerprint)
	if err != nil || !allowed || pinned {
		t.Fatalf("restarted instance must not be rejected by its own pin: %v %v %v", allowed, pinned, err)
	}
	// a different identity claiming the pinned name is rejected
	other := newIdentity(t, "db-host")
	if allowed, _, _ := store.Check("db-host", other.Fingerprint); allowed {
		t.Fatal("a different identity must not take over a pinned name")
	}
	if store.ConflictCount() != 1 {
		t.Fatalf("conflict count = %d", store.ConflictCount())
	}

	// pins survive a reload
	reloaded, err := OpenPinStore(PinOn, dir)
	if err != nil {
		t.Fatal(err)
	}
	if allowed, _, _ := reloaded.Check("db-host", id.Fingerprint); !allowed {
		t.Fatal("pin must persist across restarts")
	}
	if allowed, _, _ := reloaded.Check("db-host", other.Fingerprint); allowed {
		t.Fatal("persisted pin must still reject the impostor")
	}
}

func TestPinStoreReadonlyAndOff(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenPinStore(PinOn, dir); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenPinStore(PinReadonly, dir)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity(t, "new-name")
	allowed, pinned, err := ro.Check("new-name", id.Fingerprint)
	if err != nil || !allowed || pinned {
		t.Fatalf("readonly must accept unpinned names: %v %v %v", allowed, pinned, err)
	}
	if ro.UnpinnedCount() != 1 {
		t.Fatal("readonly must count unpinned names")
	}
	if _, err := os.Stat(filepath.Join(dir, "pins.json")); !os.IsNotExist(err) {
		t.Fatal("readonly must not have written pins")
	}
	if store, err := OpenPinStore(PinOff, dir); err != nil || store != nil {
		t.Fatal("off must be a no-op")
	}
}

// T-16: a corrupt pin file must fail startup instead of being cleared.
func TestPinStoreCorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pins.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPinStore(PinOn, dir); err == nil {
		t.Fatal("corrupt pin file must fail startup")
	}
}

// T-169: --pin-names=on requires a writable state dir.
func TestPinStoreRequiresWritableStateDir(t *testing.T) {
	if _, err := OpenPinStore(PinOn, ""); err == nil {
		t.Fatal("pin-names=on without state-dir must fail")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if os.Geteuid() == 0 {
		t.Skip("running as root: write protection does not apply")
	}
	if _, err := OpenPinStore(PinOn, dir); err == nil {
		t.Fatal("read-only state dir must fail for pin-names=on")
	}
}

func TestPeerFromState(t *testing.T) {
	a := newIdentity(t, "client-a")
	der, err := selfSignedCert(a)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := PeerFromState(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	if peer.NodeID != a.NodeID || peer.Fingerprint != a.Fingerprint {
		t.Fatal("peer identity mismatch")
	}
	if peer.NameHash != wire.NameHash("client-a") {
		t.Fatal("name hash mismatch")
	}
	if _, err := PeerFromState(tls.ConnectionState{}); err == nil {
		t.Fatal("empty peer certificates must fail")
	}
}

// T-18: InsecureSkipVerify may only appear in internal/identity/tls.go, next
// to a VerifyConnection assignment.
func TestInsecureSkipVerifyGuard(t *testing.T) {
	root := repoRoot(t)
	var hits, testHits []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if info.Name() == ".git" || info.Name() == "note" || info.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), "InsecureSkipVerify") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if strings.HasSuffix(rel, "_test.go") {
			// Only this guard may name the field; no other test may bypass the
			// library verifier either.
			if rel != filepath.Join("internal", "identity", "identity_test.go") {
				testHits = append(testHits, rel)
			}
			return nil
		}
		hits = append(hits, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(testHits) != 0 {
		t.Fatalf("only the guard test may mention InsecureSkipVerify, found: %v", testHits)
	}
	if len(hits) != 1 || hits[0] != filepath.Join("internal", "identity", "tls.go") {
		t.Fatalf("InsecureSkipVerify must appear only in internal/identity/tls.go, found: %v", hits)
	}

	b, err := os.ReadFile(filepath.Join(root, "internal", "identity", "tls.go"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	skipLine, verifyLine := -1, -1
	for i, l := range lines {
		if strings.Contains(l, "InsecureSkipVerify = true") && skipLine < 0 {
			skipLine = i
		}
		if strings.Contains(l, "cfg.VerifyConnection =") && verifyLine < 0 {
			verifyLine = i
		}
	}
	if skipLine < 0 || verifyLine < 0 || verifyLine-skipLine > 3 || verifyLine < skipLine {
		t.Fatalf("InsecureSkipVerify (line %d) must be adjacent to VerifyConnection (line %d)", skipLine+1, verifyLine+1)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func TestKeyIDDoesNotLeakKey(t *testing.T) {
	id := newIdentity(t, "a")
	kid := KeyID(id.Priv)
	if len(kid) != 16 {
		t.Fatalf("key id must be 16 hex chars, got %q", kid)
	}
	if strings.Contains(kid, base64.StdEncoding.EncodeToString(id.Priv)[:8]) {
		t.Fatal("key id must not embed key material")
	}
}

var _ = sync.Once{}
