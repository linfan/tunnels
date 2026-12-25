package transport

import (
	"context"
	"net"
	"testing"
	"time"
)

// A peer that answers with something that is not a tun handshake must be
// rejected on the handshake, not after the whole dial budget.
func TestDialAgainstGarbagePeerFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\nnot a tun peer"))
				_ = conn.Close()
			}()
		}
	}()

	cfg, _ := newTestNode(t, "client-a")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := NewTCPCarrier(cfg).Dial(ctx, ln.Addr().String()); err == nil {
		t.Fatal("a garbage peer must be rejected")
	}
	if elapsed := time.Since(start); elapsed > 8*time.Second {
		t.Fatalf("the dial took %s, it must fail on the handshake", elapsed)
	}
}

// A peer that closes at once must be rejected without hanging.
func TestDialAgainstSilentCloseFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	cfg, _ := newTestNode(t, "client-a")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := NewTCPCarrier(cfg).Dial(ctx, ln.Addr().String()); err == nil {
		t.Fatal("a peer that closes at once must be rejected")
	}
}

// A UDP peer that does not speak QUIC must be rejected.
func TestQUICDialAgainstGarbagePeerFails(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo([]byte("this is not a QUIC packet"), addr)
		}
	}()

	cfg, _ := newTestNode(t, "client-a")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if _, err := NewQUICCarrier(cfg).Dial(ctx, pc.LocalAddr().String()); err == nil {
		t.Fatal("a peer that does not speak QUIC must be rejected")
	}
}
