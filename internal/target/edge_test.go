package target

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tun/internal/obs"
	"tun/internal/wire"
)

// fakeConn records whether it was closed.
type fakeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *fakeConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestParseExportRuleRejectsNonDecimalPorts(t *testing.T) {
	for _, spec := range []string{
		"127.0.0.1:+80",
		"127.0.0.1: 80",
		"127.0.0.1:80 ",
		"127.0.0.1:0x50",
		"127.0.0.1:8_0",
		"127.0.0.1:",
		"127.0.0.1:80-",
		"127.0.0.1:-80",
		"127.0.0.1:80--90",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:99999999999999999999999",
	} {
		if rule, err := ParseExportRule(spec, nil); err == nil {
			t.Errorf("ParseExportRule(%q) = %+v, want an error", spec, rule)
		}
	}
	for _, spec := range []string{"127.0.0.1:80", "127.0.0.1:0080", "127.0.0.1:1-65535"} {
		if _, err := ParseExportRule(spec, nil); err != nil {
			t.Errorf("ParseExportRule(%q): %v", spec, err)
		}
	}
}

func TestParseExportRuleIPv6Forms(t *testing.T) {
	good := map[string]string{
		"[::1]:80":              "::1",
		"::1:80":                "::1",
		"[fd00::/64]:8000-8100": "fd00::/64",
	}
	for spec, host := range good {
		rule, err := ParseExportRule(spec, nil)
		if err != nil {
			t.Fatalf("ParseExportRule(%q): %v", spec, err)
		}
		if rule.Prefix.Addr().String() != host && rule.Prefix.String() != host {
			t.Fatalf("ParseExportRule(%q) prefix = %s, want %s", spec, rule.Prefix, host)
		}
	}
	for _, spec := range []string{
		"fe80::1%eth0:80", // a zone is never routable here
		"[::1",            // unterminated literal
		"[]:80",           // empty host
		"::1",             // no port
		"[::1]:80@bad name",
	} {
		if rule, err := ParseExportRule(spec, nil); err == nil {
			t.Errorf("ParseExportRule(%q) = %+v, want an error", spec, rule)
		}
	}
}

func TestExportRuleMatchesBoundaries(t *testing.T) {
	rule, err := ParseExportRule("10.0.0.0/24:8000-8100", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		addr string
		port uint16
		want bool
	}{
		{"10.0.0.0", 8000, true},
		{"10.0.0.255", 8100, true},
		{"10.0.0.1", 7999, false},
		{"10.0.0.1", 8101, false},
		{"10.0.1.1", 8000, false},
		{"::ffff:10.0.0.1", 8000, false}, // a mapped address is not an IPv4 match
	}
	for _, tc := range cases {
		got := rule.Matches(netip.MustParseAddr(tc.addr), tc.port, "anyone")
		if got != tc.want {
			t.Errorf("Matches(%s, %d) = %v, want %v", tc.addr, tc.port, got, tc.want)
		}
	}

	scoped, err := ParseExportRule("10.0.0.0/24:80", []string{"client-a", "client-b"})
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("10.0.0.1")
	for source, want := range map[string]bool{"client-a": true, "client-b": true, "client-c": false, "": false} {
		if got := scoped.Matches(addr, 80, source); got != want {
			t.Errorf("Matches with source %q = %v, want %v", source, got, want)
		}
	}
}

func TestPolicyDeniesEveryNonUnicastAddress(t *testing.T) {
	v4, err := ParseExportRule("0.0.0.0/0:1-65535", nil)
	if err != nil {
		t.Fatal(err)
	}
	v6, err := ParseExportRule("::/0:1-65535", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Exports: []ExportRule{v4, v6}}

	denied := []string{
		"0.0.0.0", "255.255.255.255", "224.0.0.1", "0.1.2.3",
		"::", "ff02::1", "fe80::1",
		"169.254.169.254", "fd00:ec2::254", "100.100.100.200",
	}
	for _, a := range denied {
		ok, code, stage := p.Authorize(netip.MustParseAddr(a), 80, "client-a")
		if ok {
			t.Errorf("%s must be denied", a)
			continue
		}
		if code != wire.CodeTargetPolicyDenied {
			t.Errorf("%s denied with code %d (stage %s), want TARGET_POLICY_DENIED", a, code, stage)
		}
	}
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "::1", "2001:db8::1"} {
		if ok, code, stage := p.Authorize(netip.MustParseAddr(a), 80, "client-a"); !ok {
			t.Errorf("%s must be allowed (code %d, stage %s)", a, code, stage)
		}
	}
}

func TestParseExportRulesRejectsTooManyRules(t *testing.T) {
	specs := make([]string, MaxExportRules+1)
	for i := range specs {
		specs[i] = "127.0.0.1:80"
	}
	if _, err := ParseExportRules(specs, nil); err == nil {
		t.Fatal("too many export rules must be rejected")
	}
}

// A connection that arrives after the dial budget expired must be closed, not
// leaked.
func TestDialTimeoutClosesLateConnections(t *testing.T) {
	rule, err := ParseExportRule("127.0.0.1:80", nil)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(Policy{Exports: []ExportRule{rule}}, 50*time.Millisecond, nil, obs.NewRegistry())
	late := &fakeConn{}
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// A dialer that ignores its context and answers too late.
		time.Sleep(300 * time.Millisecond)
		return late, nil
	}

	if _, err := d.Dial(context.Background(), "127.0.0.1", 80, "client-a"); wire.CodeOf(err) != wire.CodeTargetConnectFailed {
		t.Fatalf("want TARGET_CONNECT_FAILED, got %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if late.closed.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("a connection that arrived after the timeout was never closed")
}

// A zero timeout means the default budget, never an instantly expired one.
func TestDialWithZeroTimeoutUsesTheDefault(t *testing.T) {
	rule, err := ParseExportRule("127.0.0.1:80", nil)
	if err != nil {
		t.Fatal(err)
	}
	d := &Dialer{Policy: Policy{Exports: []ExportRule{rule}}, Metrics: obs.NewRegistry()}
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &fakeConn{}, nil
	}
	conn, err := d.Dial(context.Background(), "127.0.0.1", 80, "client-a")
	if err != nil {
		t.Fatalf("dial with a zero timeout: %v", err)
	}
	conn.Close()
}

func TestResolveCapsTheCandidateList(t *testing.T) {
	rule, err := ParseExportRule("10.0.0.0/8:80", nil)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(Policy{Exports: []ExportRule{rule}}, 2*time.Second, nil, obs.NewRegistry())
	d.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		out := make([]netip.Addr, 0, 100)
		for i := 1; i <= 100; i++ {
			out = append(out, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
		}
		return out, nil
	}
	var mu sync.Mutex
	dialled := 0
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialled++
		mu.Unlock()
		return nil, net.ErrClosed
	}
	if _, err := d.Dial(context.Background(), "service.example", 80, "client-a"); wire.CodeOf(err) != wire.CodeTargetConnectFailed {
		t.Fatalf("want TARGET_CONNECT_FAILED, got %v", err)
	}
	mu.Lock()
	got := dialled
	mu.Unlock()
	if got < 1 || got > MaxTargetAddrs {
		t.Fatalf("dialled %d addresses, want between 1 and %d", got, MaxTargetAddrs)
	}
}
