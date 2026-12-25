package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envFrom(pairs map[string]string) func(string) string {
	return func(key string) string { return pairs[key] }
}

// T-172: every option must have an equivalent TUN_* environment variable, and
// setting it must change the resolved value.
func TestEveryOptionHasEnvironmentVariable(t *testing.T) {
	seen := map[string]string{}
	for _, o := range Options {
		if o.Env == "" {
			t.Fatalf("option --%s has no environment variable", o.Name)
		}
		if !strings.HasPrefix(o.Env, "TUN_") {
			t.Fatalf("option --%s env %s must start with TUN_", o.Name, o.Env)
		}
		if prev, dup := seen[o.Env]; dup {
			t.Fatalf("env %s is shared by --%s and --%s", o.Env, prev, o.Name)
		}
		seen[o.Env] = o.Name

		value := sampleValue(o)
		cfg, err := Parse(nil, envFrom(map[string]string{o.Env: value}))
		if err != nil {
			t.Fatalf("parsing with %s: %v", o.Env, err)
		}
		if cfg.Source(o.Name) != SourceEnv {
			t.Fatalf("option --%s did not come from the environment (source %s)", o.Name, cfg.Source(o.Name))
		}
		if !cfg.Has(o.Name) {
			t.Fatalf("option --%s has no value from %s", o.Name, o.Env)
		}
		if got := cfg.String(o.Name); o.Kind != KindStrings && got != value {
			t.Fatalf("option --%s from %s = %q, want %q", o.Name, o.Env, got, value)
		}
	}
}

func sampleValue(o Option) string {
	if o.Name == "config" {
		// The config option points at a file, so the sample must be readable.
		dir := os.TempDir()
		path := filepath.Join(dir, "tun-env-sample.jsonc")
		_ = os.WriteFile(path, []byte("{}"), 0o600)
		return path
	}
	switch o.Kind {
	case KindBool:
		return "true"
	case KindInt:
		return "7"
	case KindDuration:
		return "3s"
	case KindStrings:
		return "alpha,beta"
	default:
		return "sample-value"
	}
}

// T-173: CLI beats env, env beats config, config beats default.
func TestPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tun.jsonc")
	body := `{
	// a comment
	"api_port": 7000,
	"e2e": "required",
	"listen": ["tcp://0.0.0.0:1"]
}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Parse(
		[]string{"--config", path, "--api-port", "9000"},
		envFrom(map[string]string{"TUN_API_PORT": "8000", "TUN_E2E": "preferred"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Int("api-port"); got != 9000 {
		t.Fatalf("flag must win: api-port = %d", got)
	}
	if cfg.Source("api-port") != SourceFlag {
		t.Fatalf("api-port source = %s", cfg.Source("api-port"))
	}
	if got := cfg.String("e2e"); got != "preferred" {
		t.Fatalf("env must beat config: e2e = %q", got)
	}
	if cfg.Source("e2e") != SourceEnv {
		t.Fatalf("e2e source = %s", cfg.Source("e2e"))
	}
	if got := cfg.Strings("listen"); len(got) != 1 || got[0] != "tcp://0.0.0.0:1" {
		t.Fatalf("config value lost: listen = %v", got)
	}
	if cfg.Source("listen") != SourceConfig {
		t.Fatalf("listen source = %s", cfg.Source("listen"))
	}
	if got := cfg.String("name-conflict-policy"); got != "incumbent-wins" {
		t.Fatalf("default lost: policy = %q", got)
	}
	if cfg.Source("name-conflict-policy") != SourceDefault {
		t.Fatalf("policy source = %s", cfg.Source("name-conflict-policy"))
	}
}

// T-175: unknown options are rejected, and secrets cannot be passed as flags.
func TestUnknownAndSecretOptions(t *testing.T) {
	if _, err := Parse([]string{"--api-allow-plaintext"}, envFrom(nil)); err == nil {
		t.Fatal("--api-allow-plaintext must be rejected")
	}
	if _, err := Parse([]string{"--api-token", "secret"}, envFrom(nil)); err == nil {
		t.Fatal("--api-token must not be accepted as a flag")
	}
	if _, err := Parse([]string{"--network-key", "deadbeef"}, envFrom(nil)); err == nil {
		t.Fatal("--network-key must not be accepted as a flag")
	}
	if _, err := Parse([]string{"--api-port"}, envFrom(nil)); err == nil {
		t.Fatal("a flag without a value must be rejected")
	}
	if _, err := Parse([]string{"positional"}, envFrom(nil)); err == nil {
		t.Fatal("positional arguments must be rejected")
	}
}

func TestSecretOptionsFromEnvironment(t *testing.T) {
	cfg, err := Parse(nil, envFrom(map[string]string{
		"TUN_API_TOKEN":   "token-value",
		"TUN_NETWORK_KEY": "abc",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.String("api-token") != "token-value" || cfg.String("network-key") != "abc" {
		t.Fatalf("secrets from the environment were lost: %v", cfg.values)
	}
}

func TestListOptionsFromEnvironment(t *testing.T) {
	cfg, err := Parse(nil, envFrom(map[string]string{
		"TUN_EXPORT":     "127.0.0.1:5432,10.0.0.0/24:8000-8100",
		"TUN_LISTEN":     "tcp://0.0.0.0:7000",
		"TUN_EXPORT_ALL": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	exports := cfg.Strings("export")
	if len(exports) != 2 || exports[0] != "127.0.0.1:5432" {
		t.Fatalf("exports = %v", exports)
	}
	if !cfg.Bool("export-all") {
		t.Fatal("export-all must be true")
	}
	if len(cfg.Strings("listen")) != 1 {
		t.Fatalf("listen = %v", cfg.Strings("listen"))
	}
}

func TestRepeatableFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"--export", "127.0.0.1:1",
		"--export", "127.0.0.1:2",
		"--forward=false",
	}, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Strings("export"); len(got) != 2 {
		t.Fatalf("repeated flags = %v", got)
	}
	if cfg.Bool("forward") {
		t.Fatal("--forward=false must disable forwarding")
	}
}

func TestJSONCStripping(t *testing.T) {
	src := []byte(`{
	// line comment with "quotes" and // slashes
	"a": "http://example.com//not-a-comment", /* block
	comment */
	"b": 1
}`)
	out := string(StripJSONC(src))
	if strings.Contains(out, "line comment") || strings.Contains(out, "block") {
		t.Fatalf("comments were not stripped: %s", out)
	}
	if !strings.Contains(out, "http://example.com//not-a-comment") {
		t.Fatalf("comment markers inside strings must survive: %s", out)
	}
}

func TestConfigFileErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.jsonc")
	if err := os.WriteFile(bad, []byte(`{"unknown_option": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]string{"--config", bad}, envFrom(nil)); err == nil {
		t.Fatal("an unknown option in the config file must be rejected")
	}
	missing := filepath.Join(dir, "missing.jsonc")
	if _, err := Parse([]string{"--config", missing}, envFrom(nil)); err == nil {
		t.Fatal("a missing config file must be rejected")
	}
}

func TestAccessors(t *testing.T) {
	cfg, err := Parse([]string{"--api-port", "7801", "--lsa-refresh", "45s", "--forward"}, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Int("api-port") != 7801 {
		t.Fatalf("api-port = %d", cfg.Int("api-port"))
	}
	if cfg.Duration("lsa-refresh") != 45*time.Second {
		t.Fatalf("lsa-refresh = %s", cfg.Duration("lsa-refresh"))
	}
	if !cfg.Bool("forward") {
		t.Fatal("forward must default to true")
	}
	if _, ok := Lookup("api-port"); !ok {
		t.Fatal("Lookup must find api-port")
	}
	if _, ok := Lookup("nope"); ok {
		t.Fatal("Lookup must not invent options")
	}
	if len(Names()) != len(Options) {
		t.Fatalf("Names() = %d, want %d", len(Names()), len(Options))
	}
}

// A value that does not parse as its declared kind must be reported, never
// silently turned into false or zero.
func TestValidateRejectsUnparsableValues(t *testing.T) {
	cfg, err := Parse([]string{
		"--forward=maybe",
		"--pool-size", "abc",
		"--keepalive", "soon",
		"--api-port=",
		"--export-all=yes",
	}, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	problems := cfg.Validate()
	for _, want := range []string{"--forward", "--pool-size", "--keepalive", "--api-port", "--export-all"} {
		found := false
		for _, p := range problems {
			if strings.Contains(p, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("problem for %s missing: %v", want, problems)
		}
	}
}

func TestValidateAcceptsValidValuesAndDefaults(t *testing.T) {
	cfg, err := Parse([]string{
		"--forward=false",
		"--pool-size", "2",
		"--keepalive", "5s",
		"--api-port", "1",
		"--max-file-rate", "0",
	}, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if problems := cfg.Validate(); len(problems) != 0 {
		t.Fatalf("valid values reported problems: %v", problems)
	}

	// Every built-in default must parse as its own kind.
	defaults, err := Parse(nil, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if problems := defaults.Validate(); len(problems) != 0 {
		t.Fatalf("defaults reported problems: %v", problems)
	}
}

// A secret may live in the configuration file; it must then be protected
// exactly like a token file.
func TestSecretOptionFromConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tun.jsonc")
	body := `{"api_token": "token-value", "api_port": 7801}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]string{"--config", path}, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.String("api-token") != "token-value" {
		t.Fatalf("api-token = %q", cfg.String("api-token"))
	}
	if cfg.Source("api-token") != SourceConfig {
		t.Fatalf("source = %s", cfg.Source("api-token"))
	}
}
