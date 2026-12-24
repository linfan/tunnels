// Package obs provides structured logging with redaction and rate limiting,
// atomic counters and a small event bus.
package obs

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var redactedFields = map[string]bool{
	"private_key":   true,
	"token":         true,
	"passphrase":    true,
	"secret":        true,
	"authorization": true,
	"network_key":   true,
	"api_token":     true,
	"e2e_private":   true,
}

var longBase64 = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)

// RedactValue masks a value that must never reach the log.
func RedactValue(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	if longBase64.MatchString(s) {
		if len(s) > 8 {
			return s[:8] + "…"
		}
	}
	return s
}

type redactHandler struct{ inner slog.Handler }

func (h *redactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, out)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		red[i] = redactAttr(a)
	}
	return &redactHandler{inner: h.inner.WithAttrs(red)}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{inner: h.inner.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	key := strings.ToLower(a.Key)
	if redactedFields[key] {
		return slog.String(a.Key, "[redacted]")
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, RedactValue(a.Value.String()).(string))
	case slog.KindGroup:
		attrs := a.Value.Group()
		out := make([]any, 0, len(attrs))
		for _, g := range attrs {
			out = append(out, redactAttr(g))
		}
		return slog.Group(a.Key, out...)
	default:
		return a
	}
}

// NewLogger builds the standard logger: JSON output, redaction and per-class
// rate limiting of repeated messages (10s window).
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	return NewLoggerWithInterval(w, level, 10*time.Second)
}

// NewLoggerWithInterval is NewLogger with a custom rate limit window.
func NewLoggerWithInterval(w io.Writer, level slog.Level, interval time.Duration) *slog.Logger {
	base := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(&rateLimitHandler{inner: &redactHandler{inner: base}, interval: interval})
}

// rateLimitHandler emits at most one record per message class per interval and
// reports how many records were suppressed.
type rateLimitHandler struct {
	inner    slog.Handler
	interval time.Duration

	mu     sync.Mutex
	last   map[string]time.Time
	counts map[string]uint64
}

func (h *rateLimitHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *rateLimitHandler) Handle(ctx context.Context, r slog.Record) error {
	key := r.Level.String() + "|" + r.Message
	now := r.Time
	if now.IsZero() {
		now = time.Now()
	}
	h.mu.Lock()
	if h.last == nil {
		h.last = map[string]time.Time{}
		h.counts = map[string]uint64{}
	}
	last, seen := h.last[key]
	if seen && now.Sub(last) < h.interval {
		h.counts[key]++
		h.mu.Unlock()
		return nil
	}
	suppressed := h.counts[key]
	h.last[key] = now
	h.counts[key] = 0
	h.mu.Unlock()

	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(a)
		return true
	})
	if suppressed > 0 {
		out.AddAttrs(slog.Uint64("suppressed", suppressed))
	}
	return h.inner.Handle(ctx, out)
}

func (h *rateLimitHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &rateLimitHandler{inner: h.inner.WithAttrs(attrs), interval: h.interval}
}

func (h *rateLimitHandler) WithGroup(name string) slog.Handler {
	return &rateLimitHandler{inner: h.inner.WithGroup(name), interval: h.interval}
}

// Counter is a monotonically increasing atomic counter with labels.
type Counter struct {
	name   string
	labels []string
	value  atomic.Uint64
}

// Name returns the counter name.
func (c *Counter) Name() string { return c.name }

// Labels returns the counter labels.
func (c *Counter) Labels() []string { return c.labels }

// Add increments the counter.
func (c *Counter) Add(n uint64) { c.value.Add(n) }

// Inc increments the counter by one.
func (c *Counter) Inc() { c.value.Add(1) }

// Value returns the current value.
func (c *Counter) Value() uint64 { return c.value.Load() }

// Registry holds named counters.
type Registry struct {
	mu       sync.RWMutex
	counters map[string]*Counter
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry { return &Registry{counters: map[string]*Counter{}} }

// Counter returns (creating if needed) a counter for name and labels.
func (r *Registry) Counter(name string, labels ...string) *Counter {
	key := name + "{" + strings.Join(labels, ",") + "}"
	r.mu.RLock()
	c, ok := r.counters[key]
	r.mu.RUnlock()
	if ok {
		return c
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok = r.counters[key]; ok {
		return c
	}
	c = &Counter{name: name, labels: labels}
	r.counters[key] = c
	return c
}

// Snapshot returns every counter value keyed by name{labels}.
func (r *Registry) Snapshot() map[string]uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]uint64, len(r.counters))
	for k, c := range r.counters {
		out[k] = c.Value()
	}
	return out
}

// Event is a control plane notification.
type Event struct {
	Type string
	Data map[string]any
}

// Bus is a non-blocking fan-out event bus.
type Bus struct {
	mu   sync.Mutex
	subs map[int]chan Event
	next int
}

// NewBus creates an event bus.
func NewBus() *Bus { return &Bus{subs: map[int]chan Event{}} }

// Subscribe registers a subscriber with a buffered channel.
func (b *Bus) Subscribe(buffer int) (<-chan Event, func()) {
	ch := make(chan Event, buffer)
	b.mu.Lock()
	id := b.next
	b.next++
	b.subs[id] = ch
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if c, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(c)
		}
		b.mu.Unlock()
	}
}

// Publish delivers an event to every subscriber, dropping it for subscribers
// that cannot keep up.
func (b *Bus) Publish(ev Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}
