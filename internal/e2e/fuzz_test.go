package e2e

import (
	"testing"
)

// Opening a meta box must reject arbitrary input without panicking.
func FuzzOpenMeta(f *testing.F) {
	f.Add(make([]byte, 32), []byte("box"), []byte("aad"))
	f.Add(make([]byte, 32), []byte{}, []byte{})
	f.Add([]byte("short"), []byte("box"), []byte("aad"))
	f.Fuzz(func(t *testing.T, key, box, aad []byte) {
		k := make([]byte, 32)
		copy(k, key)
		_, _ = OpenMeta(k, box, aad)
	})
}

// Sealing must never panic, must round trip, and must not open with different
// associated data.
func FuzzSealMetaRoundTrip(f *testing.F) {
	f.Add([]byte("plaintext"), []byte("aad"))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, plain, aad []byte) {
		k := make([]byte, 32)
		for i := range k {
			k[i] = byte(i)
		}
		box, err := SealMeta(k, plain, aad)
		if err != nil {
			t.Fatalf("SealMeta: %v", err)
		}
		got, err := OpenMeta(k, box, aad)
		if err != nil {
			t.Fatalf("OpenMeta after SealMeta: %v", err)
		}
		if string(got) != string(plain) {
			t.Fatal("the round trip changed the plaintext")
		}
		if _, err := OpenMeta(k, box, append(append([]byte(nil), aad...), 'x')); err == nil {
			t.Fatal("a box opened with different associated data")
		}
	})
}
