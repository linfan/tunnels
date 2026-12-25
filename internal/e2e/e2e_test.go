package e2e

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"testing"

	"tun/internal/wire"
)

// pipePair returns two connected in-memory streams.
func pipePair() (io.ReadWriter, io.ReadWriter) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	a := &rw{r: r1, w: w2}
	b := &rw{r: r2, w: w1}
	return a, b
}

type rw struct {
	r io.Reader
	w io.Writer
}

func (s *rw) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *rw) Write(p []byte) (int, error) { return s.w.Write(p) }

func newKeyPair(t *testing.T) (*ecdh.PrivateKey, *ecdh.PrivateKey) {
	t.Helper()
	a, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestSessionRoundTrip(t *testing.T) {
	privA, privB := newKeyPair(t)
	sharedA, err := SharedSecret(privA, privB.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sharedB, err := SharedSecret(privB, privA.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sharedA, sharedB) {
		t.Fatal("both sides must derive the same secret")
	}

	src := wire.NodeID{1}
	dst := wire.NodeID{2}
	const traceID = 42

	initiator, err := NewSession(sharedA, traceID, src, dst, true)
	if err != nil {
		t.Fatal(err)
	}
	target, err := NewSession(sharedB, traceID, src, dst, false)
	if err != nil {
		t.Fatal(err)
	}

	a, b := pipePair()
	wa := initiator.Wrap(a)
	rb := target.Wrap(b)

	payload := bytes.Repeat([]byte("record payload "), 6000) // spans several records
	done := make(chan error, 1)
	go func() {
		_, err := wa.Write(payload)
		done <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(rb, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}

	// The reverse direction must work too.
	go func() {
		_, err := rb.Write([]byte("downstream"))
		done <- err
	}()
	back := make([]byte, len("downstream"))
	if _, err := io.ReadFull(wa, back); err != nil {
		t.Fatalf("reverse read: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if string(back) != "downstream" {
		t.Fatalf("reverse payload = %q", back)
	}
}

func TestRecordTamperingIsDetected(t *testing.T) {
	privA, privB := newKeyPair(t)
	shared, _ := SharedSecret(privA, privB.PublicKey().Bytes())
	src := wire.NodeID{1}
	dst := wire.NodeID{2}

	initiator, err := NewSession(shared, 7, src, dst, true)
	if err != nil {
		t.Fatal(err)
	}
	target, err := NewSession(shared, 7, src, dst, false)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if _, err := initiator.Writer(&buf).Write([]byte("secret bytes")); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(nil), buf.Bytes()...)
	// Flip a ciphertext byte: the reader must fail authentication.
	raw[len(raw)-1] ^= 0xff

	if _, err := target.Reader(bytes.NewReader(raw)).Read(make([]byte, 32)); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED, got %v", err)
	}

	// A reader with a different trace id must not accept the record either.
	other, err := NewSession(shared, 8, src, dst, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Reader(bytes.NewReader(buf.Bytes())).Read(make([]byte, 32)); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for a replayed trace, got %v", err)
	}
}

func TestMetaBoxSealAndOpen(t *testing.T) {
	privA, privB := newKeyPair(t)
	shared, _ := SharedSecret(privA, privB.PublicKey().Bytes())
	src := wire.NodeID{1}
	dst := wire.NodeID{2}
	const traceID = 99

	metaKey, _, err := DeriveKeys(shared, traceID, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	path := []wire.NodeID{src, dst}
	var mappingID [16]byte
	mappingID[0] = 9
	aad := MetaAAD(path, "db-host", mappingID, traceID)

	plaintext := []byte("target-host-and-port")
	box, err := SealMeta(metaKey, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, plaintext) {
		t.Fatal("the meta box must not contain plaintext")
	}

	got, err := OpenMeta(metaKey, box, aad)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("meta box round trip mismatch: %q", got)
	}

	// T-107: a tampered box fails.
	tampered := append([]byte(nil), box...)
	tampered[0] ^= 0xff
	if _, err := OpenMeta(metaKey, tampered, aad); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for a tampered box, got %v", err)
	}

	// T-108: replaying the box under another mapping or trace fails.
	var otherMapping [16]byte
	otherMapping[0] = 10
	if _, err := OpenMeta(metaKey, box, MetaAAD(path, "db-host", otherMapping, traceID)); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for another mapping, got %v", err)
	}
	if _, err := OpenMeta(metaKey, box, MetaAAD(path, "db-host", mappingID, traceID+1)); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for another trace, got %v", err)
	}
	if _, err := OpenMeta(metaKey, box, MetaAAD(path, "other-name", mappingID, traceID)); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for another target name, got %v", err)
	}

	// A different key must not open the box.
	otherKey, _, err := DeriveKeys(shared, traceID, dst, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenMeta(otherKey, box, aad); wire.CodeOf(err) != wire.CodeE2EFailed {
		t.Fatalf("want E2E_FAILED for a mismatched key, got %v", err)
	}
}

func TestSharedSecretRejectsBadKeys(t *testing.T) {
	priv, _ := newKeyPair(t)
	if _, err := SharedSecret(priv, []byte("too short")); err == nil {
		t.Fatal("an invalid public key must be rejected")
	}
}
