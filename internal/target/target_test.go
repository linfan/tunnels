package target

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tun/internal/obs"
	"tun/internal/wire"
)

func TestValidateHost(t *testing.T) {
	good := []string{"127.0.0.1", "::1", "10.0.0.5", "example.com", "a.b.c.", "xn--bcher-kva.example", "host-1"}
	for _, h := range good {
		if err := ValidateHost(h); err != nil {
			t.Fatalf("%q must be valid: %v", h, err)
		}
	}
	bad := []string{
		"", " ", "1.2.3.4 ", "fe80::1%eth0", "http://x", "a/b", "a?b", "user@host",
		"-leading.example", "trailing-.example", "a..b", strings.Repeat("a", 254),
		"bad_label", "host\x00",
	}
	for _, h := range bad {
		if err := ValidateHost(h); err == nil {
			t.Fatalf("%q must be rejected", h)
		}
	}
}

func TestValidateBindAddr(t *testing.T) {
	if err := ValidateBindAddr("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBindAddr("::1"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "localhost", "127.0.0.1:80", "fe80::1%eth0"} {
		if err := ValidateBindAddr(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestParseExportRule(t *testing.T) {
	cases := []struct {
		spec     string
		from     []string
		wantFrom []string
		contains []string
	}{
		{spec: "127.0.0.1:5432", contains: []string{"127.0.0.1"}},
		{spec: "10.20.30.0/24:8000-8100", contains: []string{"10.20.30.5"}},
		{spec: "[::1]:8080", contains: []string{"::1"}},
		{spec: "::1:8080", contains: []string{"::1"}},
		{spec: "127.0.0.1:5432@client-a+client-b", wantFrom: []string{"client-a", "client-b"}, contains: []string{"127.0.0.1"}},
		{spec: "127.0.0.1:5432", from: []string{"client-a"}, wantFrom: []string{"client-a"}, contains: []string{"127.0.0.1"}},
	}
	for _, tc := range cases {
		rule, err := ParseExportRule(tc.spec, tc.from)
		if err != nil {
			t.Fatalf("ParseExportRule(%q): %v", tc.spec, err)
		}
		for _, addr := range tc.contains {
			if !rule.Prefix.Contains(netip.MustParseAddr(addr)) {
				t.Fatalf("%q must contain %s", tc.spec, addr)
			}
		}
		if len(rule.From) != len(tc.wantFrom) {
			t.Fatalf("%q from = %v, want %v", tc.spec, rule.From, tc.wantFrom)
		}
	}

	bad := []string{"", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:8100-8000",
		"not-an-addr:80", "127.0.0.1:80@bad name", "10.0.0.0/99:80", "[::1:80"}
	for _, spec := range bad {
		if _, err := ParseExportRule(spec, nil); err == nil {
			t.Fatalf("%q must be rejected", spec)
		}
	}
	if _, err := ParseExportRule("127.0.0.1:80@client-a", []string{"client-b"}); err == nil {
		t.Fatal("inline and flag sources must conflict")
	}
}

func TestExportRuleMatches(t *testing.T) {
	rule, err := ParseExportRule("10.0.0.0/24:8000-8100", []string{"client-a"})
	if err != nil {
		t.Fatal(err)
	}
	if !rule.Matches(netip.MustParseAddr("10.0.0.5"), 8000, "client-a") {
		t.Fatal("rule must match")
	}
	if rule.Matches(netip.MustParseAddr("10.0.1.5"), 8000, "client-a") {
		t.Fatal("address outside the prefix must not match")
	}
	if rule.Matches(netip.MustParseAddr("10.0.0.5"), 7999, "client-a") {
		t.Fatal("port below the range must not match")
	}
	if rule.Matches(netip.MustParseAddr("10.0.0.5"), 8000, "client-b") {
		t.Fatal("a different source must not match")
	}
}

func TestParseExportRulesReportsAllProblems(t *testing.T) {
	_, err := ParseExportRules([]string{"127.0.0.1:5432", "bad", "127.0.0.1:0"}, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "127.0.0.1:0") {
		t.Fatalf("all problems must be reported: %v", err)
	}
}

func TestPolicyAuthorize(t *testing.T) {
	rule, err := ParseExportRule("127.0.0.1:5432", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &Policy{Exports: []ExportRule{rule}}

	if ok, _, _ := p.Authorize(netip.MustParseAddr("127.0.0.1"), 5432, "client-a"); !ok {
		t.Fatal("exported target must be authorised")
	}
	if ok, code, stage := p.Authorize(netip.MustParseAddr("127.0.0.1"), 5433, "client-a"); ok || code != wire.CodePortNotExported || stage != "export" {
		t.Fatalf("unexported port: ok=%v code=%d stage=%s", ok, code, stage)
	}
	// T-75: metadata addresses are denied before any dial.
	if ok, code, stage := p.Authorize(netip.MustParseAddr("169.254.169.254"), 80, "client-a"); ok || code != wire.CodeTargetPolicyDenied || stage != "metadata" {
		t.Fatalf("metadata: ok=%v code=%d stage=%s", ok, code, stage)
	}
	// T-76: non unicast addresses are denied.
	for _, addr := range []string{"0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "0.1.2.3", "fe80::1"} {
		ok, code, stage := p.Authorize(netip.MustParseAddr(addr), 80, "client-a")
		if ok || code != wire.CodeTargetPolicyDenied || !strings.HasPrefix(stage, "unicast:") {
			t.Fatalf("%s: ok=%v code=%d stage=%s", addr, ok, code, stage)
		}
	}
	// --allow-metadata lifts only the metadata deny.
	p.AllowMetadata = true
	wide, err := ParseExportRule("169.254.169.254:80", nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Exports = []ExportRule{wide}
	if ok, _, _ := p.Authorize(netip.MustParseAddr("169.254.169.254"), 80, "client-a"); !ok {
		t.Fatal("metadata must be allowed when explicitly enabled")
	}
}

func TestDialSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	rule, err := ParseExportRule("127.0.0.1:"+itoa(int(port)), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(Policy{Exports: []ExportRule{rule}}, 5*time.Second, nil, obs.NewRegistry())
	conn, err := d.Dial(context.Background(), "127.0.0.1", port, "client-a")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
}

func TestDialDeniesWithoutDialling(t *testing.T) {
	var dialled atomic.Int32
	d := NewDialer(Policy{}, 2*time.Second, nil, obs.NewRegistry())
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialled.Add(1)
		return nil, errors.New("must not be called")
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1", 5432, "client-a"); wire.CodeOf(err) != wire.CodePortNotExported {
		t.Fatalf("want PORT_NOT_EXPORTED, got %v", err)
	}
	// T-75: metadata denial must not dial.
	wide, err := ParseExportRule("169.254.0.0/16:1-65535", nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Policy.Exports = []ExportRule{wide}
	if _, err := d.Dial(context.Background(), "169.254.169.254", 80, "client-a"); wire.CodeOf(err) != wire.CodeTargetPolicyDenied {
		t.Fatalf("want TARGET_POLICY_DENIED, got %v", err)
	}
	if dialled.Load() != 0 {
		t.Fatalf("denied targets must not be dialled (%d attempts)", dialled.Load())
	}
}

func TestDialErrors(t *testing.T) {
	d := NewDialer(Policy{Exports: ExportAllRules()}, 2*time.Second, nil, obs.NewRegistry())

	if _, err := d.Dial(context.Background(), "bad host", 80, "s"); wire.CodeOf(err) != wire.CodeTargetAddrInvalid {
		t.Fatalf("want TARGET_ADDR_INVALID, got %v", err)
	}
	if _, err := d.Dial(context.Background(), "127.0.0.1", 0, "s"); wire.CodeOf(err) != wire.CodeTargetAddrInvalid {
		t.Fatalf("want TARGET_ADDR_INVALID for port 0, got %v", err)
	}

	// T-79: DNS failure.
	d.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, errors.New("nxdomain")
	}
	if _, err := d.Dial(context.Background(), "nope.example", 80, "s"); wire.CodeOf(err) != wire.CodeTargetDNSFailed {
		t.Fatalf("want TARGET_DNS_FAILED, got %v", err)
	}

	// T-77: nothing listening.
	d.Lookup = nil
	if _, err := d.Dial(context.Background(), "127.0.0.1", 1, "s"); wire.CodeOf(err) != wire.CodeTargetConnectFailed {
		t.Fatalf("want TARGET_CONNECT_FAILED, got %v", err)
	}
}

// T-80 / T-81: only filtered addresses are dialled, and Happy Eyeballs tries
// the remaining candidates.
func TestHappyEyeballsAndFilteredDial(t *testing.T) {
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
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	rule, err := ParseExportRule("127.0.0.1:"+itoa(int(port)), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(Policy{Exports: []ExportRule{rule}}, 5*time.Second, nil, obs.NewRegistry())
	d.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		// A denied address first, then the reachable one.
		return []netip.Addr{
			netip.MustParseAddr("10.99.99.99"),
			netip.MustParseAddr("127.0.0.1"),
		}, nil
	}
	var dialled []string
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		return net.Dial(network, addr)
	}
	conn, err := d.Dial(context.Background(), "service.example", port, "client-a")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
	if len(dialled) == 0 {
		t.Fatal("nothing was dialled")
	}
	for _, addr := range dialled {
		if strings.HasPrefix(addr, "10.99.99.99") {
			t.Fatalf("a denied address must never be dialled: %v", dialled)
		}
	}

	// All candidates fail: the first address fails immediately, the rest are
	// tried after the 250ms delay.
	var attempts atomic.Int32
	d2 := NewDialer(Policy{Exports: ExportAllRules()}, 5*time.Second, nil, obs.NewRegistry())
	d2.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("127.0.0.2"),
			netip.MustParseAddr("127.0.0.3"),
			netip.MustParseAddr("127.0.0.4"),
		}, nil
	}
	d2.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		attempts.Add(1)
		return nil, errors.New("refused")
	}
	if _, err := d2.Dial(context.Background(), "svc.example", 9, "s"); wire.CodeOf(err) != wire.CodeTargetConnectFailed {
		t.Fatalf("want TARGET_CONNECT_FAILED, got %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("all candidates must be attempted, got %d", attempts.Load())
	}
}

func itoa(v int) string { return strconv.Itoa(v) }
