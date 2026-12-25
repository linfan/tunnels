// Package target implements target host validation, resolution, unicast and
// metadata filtering, export rule authorisation and Happy Eyeballs dialling.
package target

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"tun/internal/obs"
	"tun/internal/wire"
)

// MaxTargetAddrs bounds the number of resolved addresses kept per dial.
const MaxTargetAddrs = 32

// MaxExportRules bounds the number of export rules.
const MaxExportRules = 256

// ValidateHost checks target_host syntax: an IP literal (no zone) or a DNS
// name of 1..253 ASCII characters whose labels are 1..63 characters of
// [A-Za-z0-9-] and neither start nor end with a hyphen.
func ValidateHost(host string) error {
	if host == "" || len(host) > wire.MaxHostLen {
		return fmt.Errorf("host must be 1..%d characters", wire.MaxHostLen)
	}
	if strings.ContainsAny(host, " \t\r\n\x00/\\?#@") {
		return fmt.Errorf("host contains forbidden characters")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("host must not carry a zone")
		}
		return nil
	}
	name := host
	if strings.HasSuffix(name, ".") {
		name = name[:len(name)-1]
	}
	if name == "" {
		return fmt.Errorf("host must not be empty")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 {
			return fmt.Errorf("host label must be 1..63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("host label must not start or end with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return fmt.Errorf("host label contains an illegal character")
			}
		}
	}
	return nil
}

// ValidateBindAddr checks that addr is an IP literal without a zone.
func ValidateBindAddr(addr string) error {
	parsed, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("bind address must be an IP literal")
	}
	if parsed.Zone() != "" {
		return fmt.Errorf("bind address must not carry a zone")
	}
	return nil
}

// ExportRule authorises one (address prefix, port range, optional sources)
// tuple (02 §6.1).
type ExportRule struct {
	Prefix   netip.Prefix
	PortFrom uint16
	PortTo   uint16
	From     []string
	Spec     string
}

// String renders the rule for logs and the startup banner.
func (r ExportRule) String() string {
	s := r.Spec
	if len(r.From) > 0 {
		s += " from " + strings.Join(r.From, ",")
	}
	return s
}

// Matches reports whether the rule authorises an address, port and source.
func (r ExportRule) Matches(addr netip.Addr, port uint16, source string) bool {
	if !r.Prefix.Contains(addr) {
		return false
	}
	if port < r.PortFrom || port > r.PortTo {
		return false
	}
	if len(r.From) == 0 {
		return true
	}
	for _, f := range r.From {
		if f == source {
			return true
		}
	}
	return false
}

// ParseExportRule parses "addr:port", "cidr:port", "addr:from-to" and the
// inline source form "addr:port@name-a+name-b".
func ParseExportRule(spec string, from []string) (ExportRule, error) {
	rule := ExportRule{Spec: spec, From: append([]string(nil), from...)}
	body := spec
	if at := strings.LastIndex(body, "@"); at >= 0 {
		names := strings.Split(body[at+1:], "+")
		for _, n := range names {
			if !wire.ValidName(n) {
				return rule, fmt.Errorf("invalid source instance name %q", n)
			}
		}
		if len(rule.From) > 0 {
			return rule, fmt.Errorf("export rule has both inline and flag sources")
		}
		rule.From = names
		body = body[:at]
	}

	host, portSpec, err := splitHostPort(body)
	if err != nil {
		return rule, err
	}
	prefix, err := parsePrefix(host)
	if err != nil {
		return rule, err
	}
	rule.Prefix = prefix

	if dash := strings.Index(portSpec, "-"); dash >= 0 {
		from, err := parsePort(portSpec[:dash])
		if err != nil {
			return rule, err
		}
		to, err := parsePort(portSpec[dash+1:])
		if err != nil {
			return rule, err
		}
		if from > to {
			return rule, fmt.Errorf("port range %s is inverted", portSpec)
		}
		rule.PortFrom, rule.PortTo = from, to
	} else {
		p, err := parsePort(portSpec)
		if err != nil {
			return rule, err
		}
		rule.PortFrom, rule.PortTo = p, p
	}
	rule.Spec = host + ":" + portSpec
	for _, f := range rule.From {
		if !wire.ValidName(f) {
			return rule, fmt.Errorf("invalid source instance name %q", f)
		}
	}
	return rule, nil
}

// splitHostPort splits an export specification into host and port parts,
// accepting bracketed IPv6 literals.
func splitHostPort(spec string) (host, ports string, err error) {
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end < 0 {
			return "", "", fmt.Errorf("unterminated IPv6 literal")
		}
		host = spec[1:end]
		rest := spec[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", fmt.Errorf("missing port after IPv6 literal")
		}
		return host, rest[1:], nil
	}
	idx := strings.LastIndex(spec, ":")
	if idx < 0 {
		return "", "", fmt.Errorf("export rule must be addr:port")
	}
	return spec[:idx], spec[idx+1:], nil
}

func parsePrefix(host string) (netip.Prefix, error) {
	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", host)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", host)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("export address must not carry a zone")
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parsePort(s string) (uint16, error) {
	// Only plain decimal digits: a sign, a space or a radix prefix must not
	// slip through strconv.Atoi.
	if s == "" {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(v), nil
}

// ParseExportRules parses every rule and reports all problems at once.
func ParseExportRules(specs []string, from [][]string) ([]ExportRule, error) {
	if len(specs) > MaxExportRules {
		return nil, fmt.Errorf("too many export rules: %d (max %d)", len(specs), MaxExportRules)
	}
	out := make([]ExportRule, 0, len(specs))
	var problems []string
	for i, spec := range specs {
		var src []string
		if i < len(from) {
			src = from[i]
		}
		rule, err := ParseExportRule(spec, src)
		if err != nil {
			problems = append(problems, fmt.Sprintf("export %q: %v", spec, err))
			continue
		}
		out = append(out, rule)
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("%d invalid export rule(s): %s", len(problems), strings.Join(problems, "; "))
	}
	return out, nil
}

// ExportAllRules returns the dangerous --export-all rule set: every loopback
// port on every loopback address.
func ExportAllRules() []ExportRule {
	return []ExportRule{
		{Prefix: netip.MustParsePrefix("127.0.0.0/8"), PortFrom: 1, PortTo: 65535, Spec: "127.0.0.0/8:1-65535"},
		{Prefix: netip.MustParsePrefix("::1/128"), PortFrom: 1, PortTo: 65535, Spec: "::1/128:1-65535"},
	}
}

// metadataPrefixes are the cloud metadata addresses denied by default.
var metadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("100.100.100.200/32"),
}

// Policy holds the authorisation configuration of a target instance.
type Policy struct {
	Exports       []ExportRule
	AllowMetadata bool
}

// IsMetadata reports whether an address is a denied metadata address.
func IsMetadata(addr netip.Addr) bool {
	for _, p := range metadataPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// UnicastOK applies the mandatory unicast filter (02 §6.2 step 3).
func UnicastOK(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return false, "invalid"
	}
	if addr.IsUnspecified() {
		return false, "unspecified"
	}
	if addr.IsMulticast() {
		return false, "multicast"
	}
	if addr.Is4() {
		if addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return false, "broadcast"
		}
		if addr.As4()[0] == 0 {
			return false, "this-network"
		}
	}
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		return false, "link-local"
	}
	return true, ""
}

// Authorize applies unicast filtering, the built-in deny list and the export
// rules. It returns the error code and stage when an address is refused.
func (p *Policy) Authorize(addr netip.Addr, port uint16, source string) (bool, uint32, string) {
	if ok, why := UnicastOK(addr); !ok {
		return false, wire.CodeTargetPolicyDenied, "unicast:" + why
	}
	if !p.AllowMetadata && IsMetadata(addr) {
		return false, wire.CodeTargetPolicyDenied, "metadata"
	}
	for _, rule := range p.Exports {
		if rule.Matches(addr, port, source) {
			return true, wire.CodeOK, ""
		}
	}
	return false, wire.CodePortNotExported, "export"
}

// Dialer dials authorised targets.
type Dialer struct {
	Policy  Policy
	Timeout time.Duration
	Logger  *slog.Logger
	Metrics *obs.Registry

	// Lookup overrides DNS resolution (tests).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// DialContext overrides the transport dialer (tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewDialer builds a dialer with the spec defaults.
func NewDialer(policy Policy, timeout time.Duration, logger *slog.Logger, metrics *obs.Registry) *Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	if metrics == nil {
		metrics = obs.NewRegistry()
	}
	return &Dialer{Policy: policy, Timeout: timeout, Logger: logger, Metrics: metrics}
}

// Dial resolves, filters, authorises and dials target_host:port (05 §5.1).
func (d *Dialer) Dial(ctx context.Context, host string, port uint16, source string) (net.Conn, error) {
	if err := ValidateHost(host); err != nil {
		return nil, wire.NewError(wire.CodeTargetAddrInvalid, "%v", err)
	}
	if port == 0 {
		return nil, wire.NewError(wire.CodeTargetAddrInvalid, "port must be non-zero")
	}

	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addrs, err := d.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, wire.NewError(wire.CodeTargetDNSFailed, "no addresses for %q", host)
	}

	var allowed []netip.Addr
	var code uint32
	stage := ""
	for _, addr := range addrs {
		ok, c, why := d.Policy.Authorize(addr, port, source)
		if ok {
			allowed = append(allowed, addr)
			continue
		}
		if code == wire.CodeOK {
			code, stage = c, why
		}
	}
	if len(allowed) == 0 {
		d.Metrics.Counter("tun_export_denied_total", "source", source, "port", strconv.Itoa(int(port))).Inc()
		d.Logger.Warn("target denied",
			"source", source, "target_host", host, "target_port", port, "stage", stage)
		return nil, wire.NewError(code, "target denied at stage %s", stage)
	}

	conn, err := d.happyEyeballs(ctx, allowed, port)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (d *Dialer) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	lookup := d.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	raw, err := lookup(ctx, host)
	if err != nil {
		return nil, wire.NewError(wire.CodeTargetDNSFailed, "cannot resolve %q", host)
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, a := range raw {
		if len(out) >= MaxTargetAddrs {
			break
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// happyEyeballs dials the first address immediately and the rest 250ms later,
// or as soon as the first attempt fails. The first success wins and the other
// attempts are cancelled.
func (d *Dialer) happyEyeballs(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, error) {
	dial := d.DialContext
	if dial == nil {
		nd := &net.Dialer{
			KeepAliveConfig: net.KeepAliveConfig{
				Idle:     30 * time.Second,
				Interval: 15 * time.Second,
				Count:    3,
			},
		}
		dial = nd.DialContext
	}

	dialCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(addrs))
	attempt := func(addr netip.Addr) {
		conn, err := dial(dialCtx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
		results <- result{conn: conn, err: err}
	}

	pending := 1
	started := 1
	go attempt(addrs[0])
	startRest := func() {
		for _, a := range addrs[started:] {
			pending++
			go attempt(a)
		}
		started = len(addrs)
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if len(addrs) > 1 {
		timer = time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		timerCh = timer.C
	}

	// reap closes the connections of attempts that are still in flight, so a
	// late answer can never leak a socket.
	reap := func(n int) {
		for i := 0; i < n; i++ {
			if late := <-results; late.conn != nil {
				late.conn.Close()
			}
		}
	}

	var lastErr error
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				// Cancel and reap the remaining attempts.
				cancelAll()
				go reap(pending)
				return r.conn, nil
			}
			lastErr = r.err
			if started < len(addrs) {
				startRest()
			}
		case <-timerCh:
			timerCh = nil
			if started < len(addrs) {
				startRest()
			}
		case <-ctx.Done():
			go reap(pending)
			return nil, wire.NewError(wire.CodeTargetConnectFailed, "dial timeout")
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no address could be dialled")
	}
	return nil, wire.NewError(wire.CodeTargetConnectFailed, "%v", lastErr)

}
