package obs

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRedactionMasksSecrets(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, slog.LevelDebug)
	log.Info("startup",
		slog.String("token", "super-secret-token"),
		slog.String("private_key", "abc"),
		slog.String("authorization", "Bearer xyz"),
		slog.String("key_fingerprint", "0123456789abcdef"),
		slog.String("blob", "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJz"),
	)
	out := buf.String()
	for _, secret := range []string{"super-secret-token", "Bearer xyz", "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJz"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("expected redaction markers: %s", out)
	}
	if !strings.Contains(out, "0123456789abcdef") {
		t.Fatalf("non-secret fields must survive: %s", out)
	}
}

func TestRepeatedMessagesAreRateLimited(t *testing.T) {
	var buf bytes.Buffer
	log := NewLoggerWithInterval(&buf, slog.LevelDebug, 50*time.Millisecond)
	for i := 0; i < 5; i++ {
		log.Warn("auth failed", slog.String("remote", "10.0.0.1"))
	}
	if n := strings.Count(buf.String(), `"msg":"auth failed"`); n != 1 {
		t.Fatalf("expected exactly one record inside the window, got %d: %s", n, buf.String())
	}
	time.Sleep(80 * time.Millisecond)
	log.Warn("auth failed", slog.String("remote", "10.0.0.1"))
	out := buf.String()
	if n := strings.Count(out, `"msg":"auth failed"`); n != 2 {
		t.Fatalf("expected a second record after the window, got %d: %s", n, out)
	}
	if !strings.Contains(out, `"suppressed":4`) {
		t.Fatalf("expected an aggregated count: %s", out)
	}
}

func TestCounters(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("tun_auth_failures_total")
	c.Inc()
	c.Add(2)
	if c.Value() != 3 {
		t.Fatalf("counter = %d", c.Value())
	}
	labelled := r.Counter("tun_ctl_rejected_total", "reason", "stale")
	labelled.Inc()
	snap := r.Snapshot()
	if snap["tun_auth_failures_total{}"] != 3 {
		t.Fatalf("snapshot = %v", snap)
	}
	if snap[`tun_ctl_rejected_total{reason,stale}`] != 1 {
		t.Fatalf("labelled snapshot = %v", snap)
	}
	// the same name and labels must resolve to the same counter
	if r.Counter("tun_auth_failures_total") != c {
		t.Fatal("counter lookup must be stable")
	}
}

func TestBusDeliversAndUnsubscribes(t *testing.T) {
	b := NewBus()
	ch, cancel := b.Subscribe(4)
	b.Publish(Event{Type: "link_up", Data: map[string]any{"peer": "db-host"}})
	select {
	case ev := <-ch:
		if ev.Type != "link_up" || ev.Data["peer"] != "db-host" {
			t.Fatalf("unexpected event %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no event delivered")
	}
	cancel()
	if _, ok := <-ch; ok {
		t.Fatal("unsubscribe must close the channel")
	}
	// publishing with no subscribers must not block or panic
	b.Publish(Event{Type: "ignored"})
}

func TestBusDropsWhenSubscriberIsFull(t *testing.T) {
	b := NewBus()
	_, cancel := b.Subscribe(1)
	defer cancel()
	b.Publish(Event{Type: "a"})
	b.Publish(Event{Type: "b"})
}
