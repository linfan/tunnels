// Package config merges command line flags, environment variables and an
// optional JSONC configuration file (CLI > env > config > default) and
// validates every value, reporting all problems at once.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Kind is the value type of an option.
type Kind int

// Option kinds.
const (
	KindString Kind = iota
	KindInt
	KindBool
	KindDuration
	KindStrings
)

// Option describes one startup parameter. Every option has an equivalent
// TUN_* environment variable (00 C-33); the env-complete test enforces it.
type Option struct {
	Name    string
	Env     string
	Kind    Kind
	Default string
	Usage   string
	Secret  bool // never accepted as a flag value from the command line
}

// Options is the full parameter table.
var Options = []Option{
	// Identity and admission
	{Name: "name", Env: "TUN_NAME", Kind: KindString, Usage: "instance name (required)"},
	{Name: "key-file", Env: "TUN_KEY_FILE", Kind: KindString, Usage: "identity key file (required)"},
	{Name: "trust-file", Env: "TUN_TRUST_FILE", Kind: KindString, Usage: "trust list file (trust-list mode)"},
	{Name: "network-key-file", Env: "TUN_NETWORK_KEY_FILE", Kind: KindString, Usage: "file holding the 64 hex network key"},
	{Name: "network-key", Env: "TUN_NETWORK_KEY", Kind: KindString, Secret: true, Usage: "network key value (env only)"},
	{Name: "admission", Env: "TUN_ADMISSION", Kind: KindString, Default: "trust-list", Usage: "trust-list or network-key"},
	{Name: "allow-insecure-key-perms", Env: "TUN_ALLOW_INSECURE_KEY_PERMS", Kind: KindBool, Usage: "downgrade key permission errors to warnings"},
	{Name: "pin-names", Env: "TUN_PIN_NAMES", Kind: KindString, Default: "off", Usage: "off, on or readonly"},
	{Name: "state-dir", Env: "TUN_STATE_DIR", Kind: KindString, Usage: "writable directory for pins and state"},

	// Mode and endpoints
	{Name: "mode", Env: "TUN_MODE", Kind: KindString, Usage: "listen, connect or relay (derived when omitted)"},
	{Name: "listen", Env: "TUN_LISTEN", Kind: KindStrings, Usage: "tunnel endpoint to bind, e.g. tcp://0.0.0.0:7000 (repeatable)"},
	{Name: "connect", Env: "TUN_CONNECT", Kind: KindStrings, Usage: "tunnel endpoint to dial (repeatable)"},
	{Name: "forward", Env: "TUN_FORWARD", Kind: KindBool, Default: "true", Usage: "relay streams for other instances"},
	{Name: "endpoints", Env: "TUN_ENDPOINTS", Kind: KindStrings, Usage: "endpoints advertised in the LSA"},
	{Name: "p2p", Env: "TUN_P2P", Kind: KindBool, Default: "true", Usage: "establish direct point to point tunnels before relaying"},
	{Name: "p2p-port", Env: "TUN_P2P_PORT", Kind: KindInt, Default: "0", Usage: "UDP port for point to point tunnels and NAT traversal (0 = ephemeral)"},

	// Mesh
	{Name: "name-conflict-policy", Env: "TUN_NAME_CONFLICT_POLICY", Kind: KindString, Default: "incumbent-wins", Usage: "incumbent-wins or tie-break"},
	{Name: "map-propagation", Env: "TUN_MAP_PROPAGATION", Kind: KindString, Default: "network", Usage: "network or owner-only"},
	{Name: "max-members", Env: "TUN_MAX_MEMBERS", Kind: KindInt, Default: "256", Usage: "maximum network members"},
	{Name: "max-hops", Env: "TUN_MAX_HOPS", Kind: KindInt, Default: "16", Usage: "maximum source route hops"},
	{Name: "lsa-refresh", Env: "TUN_LSA_REFRESH", Kind: KindDuration, Default: "60s", Usage: "LSA refresh interval"},
	{Name: "lsa-ttl", Env: "TUN_LSA_TTL", Kind: KindDuration, Default: "180s", Usage: "LSA lifetime"},
	{Name: "pool-size", Env: "TUN_POOL_SIZE", Kind: KindInt, Default: "4", Usage: "TCP sessions per link"},
	{Name: "keepalive", Env: "TUN_KEEPALIVE", Kind: KindDuration, Default: "15s", Usage: "keepalive interval"},
	{Name: "drain-timeout", Env: "TUN_DRAIN_TIMEOUT", Kind: KindDuration, Default: "30s", Usage: "drain timeout for links and mappings"},

	// Mapping and target
	{Name: "export", Env: "TUN_EXPORT", Kind: KindStrings, Usage: "export rule addr:port[-port] (repeatable)"},
	{Name: "export-from", Env: "TUN_EXPORT_FROM", Kind: KindStrings, Usage: "source instances for the preceding --export"},
	{Name: "export-all", Env: "TUN_EXPORT_ALL", Kind: KindBool, Usage: "export every loopback port (dangerous)"},
	{Name: "allow-metadata-address", Env: "TUN_ALLOW_METADATA_ADDRESS", Kind: KindBool, Usage: "allow cloud metadata target addresses"},
	{Name: "allow-public-bind", Env: "TUN_ALLOW_PUBLIC_BIND", Kind: KindBool, Usage: "allow non loopback mapping bind addresses"},
	{Name: "max-mappings", Env: "TUN_MAX_MAPPINGS", Kind: KindInt, Default: "128", Usage: "maximum local mappings"},
	{Name: "max-conns-per-mapping", Env: "TUN_MAX_CONNS_PER_MAPPING", Kind: KindInt, Default: "1024", Usage: "maximum connections per mapping"},
	{Name: "max-connections", Env: "TUN_MAX_CONNECTIONS", Kind: KindInt, Default: "16384", Usage: "maximum connections per instance"},
	{Name: "target-dial-timeout", Env: "TUN_TARGET_DIAL_TIMEOUT", Kind: KindDuration, Default: "10s", Usage: "target dial budget including DNS"},

	// End to end encryption
	{Name: "e2e", Env: "TUN_E2E", Kind: KindString, Default: "off", Usage: "off, preferred or required"},

	// API
	{Name: "api-addr", Env: "TUN_API_ADDR", Kind: KindString, Default: "127.0.0.1", Usage: "API bind address"},
	{Name: "api-port", Env: "TUN_API_PORT", Kind: KindInt, Usage: "API port (required)"},
	{Name: "api-token-file", Env: "TUN_API_TOKEN_FILE", Kind: KindString, Usage: "file holding the API token"},
	{Name: "api-token", Env: "TUN_API_TOKEN", Kind: KindString, Secret: true, Usage: "API token value (env only)"},
	{Name: "api-require-token", Env: "TUN_API_REQUIRE_TOKEN", Kind: KindBool, Usage: "require a token even on loopback"},
	{Name: "api-tls-cert", Env: "TUN_API_TLS_CERT", Kind: KindString, Usage: "API TLS certificate"},
	{Name: "api-tls-key", Env: "TUN_API_TLS_KEY", Kind: KindString, Usage: "API TLS private key"},

	// File transfer
	{Name: "file-export", Env: "TUN_FILE_EXPORT", Kind: KindStrings, Usage: "file export rule prefix:ro|rw (repeatable)"},
	{Name: "file-export-from", Env: "TUN_FILE_EXPORT_FROM", Kind: KindStrings, Usage: "source instances for the preceding --file-export"},
	{Name: "file-local-root", Env: "TUN_FILE_LOCAL_ROOT", Kind: KindStrings, Usage: "local path rule prefix:ro|rw (repeatable)"},
	{Name: "file-max-size", Env: "TUN_FILE_MAX_SIZE", Kind: KindInt, Default: "10737418240", Usage: "maximum file size in bytes"},
	{Name: "max-transfers", Env: "TUN_MAX_TRANSFERS", Kind: KindInt, Default: "4", Usage: "maximum concurrent transfers"},
	{Name: "max-file-rate", Env: "TUN_MAX_FILE_RATE", Kind: KindInt, Default: "0", Usage: "instance file rate cap in bytes per second"},
	{Name: "file-timeout", Env: "TUN_FILE_TIMEOUT", Kind: KindDuration, Default: "60s", Usage: "no progress timeout"},
	{Name: "transfer-history", Env: "TUN_TRANSFER_HISTORY", Kind: KindInt, Default: "64", Usage: "retained transfer records"},

	// Client commands
	{Name: "api", Env: "TUN_API", Kind: KindString, Default: "http://127.0.0.1:7801", Usage: "API base URL for client commands"},
	{Name: "scope", Env: "TUN_SCOPE", Kind: KindString, Default: "local", Usage: "mapping query scope: local or network"},
	{Name: "target", Env: "TUN_TARGET", Kind: KindString, Usage: "target instance name"},
	{Name: "local-port", Env: "TUN_LOCAL_PORT", Kind: KindInt, Usage: "local mapping port"},
	{Name: "target-port", Env: "TUN_TARGET_PORT", Kind: KindInt, Usage: "target service port"},
	{Name: "bind-addr", Env: "TUN_BIND_ADDR", Kind: KindString, Usage: "local bind address for a mapping"},
	{Name: "target-host", Env: "TUN_TARGET_HOST", Kind: KindString, Usage: "target host for a mapping"},
	{Name: "target-path", Env: "TUN_TARGET_PATH", Kind: KindString, Usage: "remote file path"},
	{Name: "local-path", Env: "TUN_LOCAL_PATH", Kind: KindString, Usage: "local file path"},
	{Name: "rate-limit", Env: "TUN_RATE_LIMIT", Kind: KindString, Usage: "file transfer rate limit, e.g. 1MiB/s"},
	{Name: "resume", Env: "TUN_RESUME", Kind: KindBool, Usage: "resume an interrupted file transfer"},
	{Name: "wait", Env: "TUN_WAIT", Kind: KindBool, Default: "true", Usage: "wait for a file transfer to finish"},
	{Name: "config", Env: "TUN_CONFIG", Kind: KindString, Usage: "JSONC configuration file"},
	{Name: "log-level", Env: "TUN_LOG_LEVEL", Kind: KindString, Default: "info", Usage: "debug, info, warn or error"},
}

var optionIndex = func() map[string]Option {
	m := make(map[string]Option, len(Options))
	for _, o := range Options {
		m[o.Name] = o
	}
	return m
}()

// Lookup returns an option by name.
func Lookup(name string) (Option, bool) {
	o, ok := optionIndex[name]
	return o, ok
}

// Source records where a value came from.
type Source string

// Value sources.
const (
	SourceFlag    Source = "flag"
	SourceEnv     Source = "env"
	SourceConfig  Source = "config"
	SourceDefault Source = "default"
)

// Config holds resolved option values.
type Config struct {
	values  map[string][]string
	sources map[string]Source
	flagSet map[string]bool
}

// New returns an empty configuration.
func New() *Config {
	return &Config{
		values:  map[string][]string{},
		sources: map[string]Source{},
		flagSet: map[string]bool{},
	}
}

// Parse resolves options from args (flags), an environment lookup and an
// optional JSONC file. Precedence is CLI > env > config > default.
func Parse(args []string, getenv func(string) string) (*Config, error) {
	c := New()

	// 1. flags
	flagValues, err := parseFlags(args)
	if err != nil {
		return nil, err
	}
	for name, vals := range flagValues {
		c.values[name] = vals
		c.sources[name] = SourceFlag
		c.flagSet[name] = true
	}

	// 2. environment
	for _, o := range Options {
		if c.flagSet[o.Name] {
			continue
		}
		raw := getenv(o.Env)
		if raw == "" {
			continue
		}
		c.values[o.Name] = splitEnv(o, raw)
		c.sources[o.Name] = SourceEnv
	}

	// 3. configuration file
	path := ""
	if vals, ok := c.values["config"]; ok && len(vals) > 0 {
		path = vals[0]
	}
	if path != "" {
		fileValues, err := loadFile(path)
		if err != nil {
			return nil, err
		}
		for name, vals := range fileValues {
			if _, known := optionIndex[name]; !known {
				return nil, fmt.Errorf("unknown option %q in %s", name, path)
			}
			if c.flagSet[name] || c.sources[name] == SourceEnv {
				continue
			}
			c.values[name] = vals
			c.sources[name] = SourceConfig
		}
	}

	// 4. defaults
	for _, o := range Options {
		if _, ok := c.values[o.Name]; ok {
			continue
		}
		if o.Default == "" {
			continue
		}
		c.values[o.Name] = splitEnv(o, o.Default)
		c.sources[o.Name] = SourceDefault
	}
	return c, nil
}

// parseFlags reads --name=value and --name value pairs. Unknown options are an
// error: there is no silent fallback (T-175).
func parseFlags(args []string) (map[string][]string, error) {
	out := map[string][]string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			return nil, fmt.Errorf("unexpected argument %q", arg)
		}
		body := strings.TrimPrefix(arg, "--")
		name, value, hasValue := strings.Cut(body, "=")
		opt, ok := optionIndex[name]
		if !ok {
			return nil, fmt.Errorf("unknown option --%s", name)
		}
		if opt.Secret {
			return nil, fmt.Errorf("option --%s is only available through %s", name, opt.Env)
		}
		if opt.Kind == KindBool && !hasValue {
			out[name] = append(out[name], "true")
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("option --%s needs a value", name)
			}
			i++
			value = args[i]
		}
		if opt.Kind != KindStrings {
			out[name] = []string{value}
			continue
		}
		out[name] = append(out[name], value)
	}
	return out, nil
}

// splitEnv splits an environment value into option values. List options accept
// a comma separated list so that a single variable can carry several entries.
func splitEnv(o Option, raw string) []string {
	if o.Kind != KindStrings {
		return []string{raw}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadFile reads a JSONC file into option values.
func loadFile(path string) (map[string][]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	stripped := StripJSONC(raw)
	var doc map[string]any
	if err := json.Unmarshal(stripped, &doc); err != nil {
		return nil, fmt.Errorf("config file %s is not valid JSONC: %w", path, err)
	}
	out := map[string][]string{}
	for key, value := range doc {
		name := strings.ReplaceAll(key, "_", "-")
		switch v := value.(type) {
		case string:
			out[name] = []string{v}
		case bool:
			out[name] = []string{strconv.FormatBool(v)}
		case float64:
			out[name] = []string{strconv.FormatFloat(v, 'f', -1, 64)}
		case []any:
			for _, item := range v {
				out[name] = append(out[name], fmt.Sprint(item))
			}
		default:
			return nil, fmt.Errorf("config option %q has an unsupported type", key)
		}
	}
	return out, nil
}

// StripJSONC removes // and /* */ comments from a JSON document, leaving
// comment markers inside strings untouched.
func StripJSONC(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) {
					out = append(out, '\n')
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					i++
				}
				i++
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

// Validate reports every value that does not parse as its declared kind. A
// value that cannot be parsed must never fall back to a zero value, which
// would silently turn a typo into a disabled feature or an unlimited cap.
func (c *Config) Validate() []string {
	var problems []string
	for _, o := range Options {
		for _, v := range c.values[o.Name] {
			if err := validateValue(o, v); err != nil {
				problems = append(problems, fmt.Sprintf("--%s: %v", o.Name, err))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

func validateValue(o Option, v string) error {
	switch o.Kind {
	case KindInt:
		if _, err := strconv.Atoi(v); err != nil {
			return fmt.Errorf("%q is not an integer", v)
		}
	case KindBool:
		if _, err := strconv.ParseBool(v); err != nil {
			return fmt.Errorf("%q is not a boolean (use true or false)", v)
		}
	case KindDuration:
		if _, err := time.ParseDuration(v); err != nil {
			return fmt.Errorf("%q is not a duration such as 30s or 2m", v)
		}
	}
	return nil
}

// Has reports whether a value is present.
func (c *Config) Has(name string) bool {
	vals, ok := c.values[name]
	return ok && len(vals) > 0
}

// Source returns where a value came from.
func (c *Config) Source(name string) Source { return c.sources[name] }

// String returns a single value.
func (c *Config) String(name string) string {
	vals := c.values[name]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// Strings returns a list value.
func (c *Config) Strings(name string) []string { return append([]string(nil), c.values[name]...) }

// Int returns an integer value.
func (c *Config) Int(name string) int {
	v, err := strconv.Atoi(c.String(name))
	if err != nil {
		return 0
	}
	return v
}

// Bool returns a boolean value.
func (c *Config) Bool(name string) bool {
	v, err := strconv.ParseBool(c.String(name))
	if err != nil {
		return false
	}
	return v
}

// Duration returns a duration value.
func (c *Config) Duration(name string) time.Duration {
	v, err := time.ParseDuration(c.String(name))
	if err != nil {
		return 0
	}
	return v
}

// Names returns every option name in sorted order.
func Names() []string {
	out := make([]string, 0, len(Options))
	for _, o := range Options {
		out = append(out, o.Name)
	}
	sort.Strings(out)
	return out
}
