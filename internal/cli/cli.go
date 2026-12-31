// Package cli implements the tun subcommands: instance modes, key management
// and the HTTP API client commands.
package cli

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tun/internal/api"
	"tun/internal/app"
	"tun/internal/config"
	"tun/internal/file"
	"tun/internal/identity"
	"tun/internal/target"
	"tun/internal/transport"
	"tun/internal/wire"
)

// Exit codes.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitConfig  = 2
	ExitBind    = 3
	ExitSignal  = 130
	ExitFailure = 70
)

// Version is injected at build time.
var Version = "dev"

// Env is the process environment used by the CLI.
type Env struct {
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	Args   []string
}

// Run dispatches a subcommand and returns the exit code.
func Run(env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	if env.Getenv == nil {
		env.Getenv = os.Getenv
	}
	if len(env.Args) == 0 {
		printUsage(env.Stdout)
		return ExitOK
	}

	cmd := env.Args[0]
	rest := env.Args[1:]
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		topic := ""
		if len(rest) > 0 {
			topic = resolveHelpTopic(rest[0], rest[1:])
		}
		printHelp(env.Stdout, topic)
		return ExitOK
	}
	if isKnownCommand(cmd) && hasHelpFlag(rest) {
		printHelp(env.Stdout, resolveHelpTopic(cmd, rest))
		return ExitOK
	}
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(env.Stdout, "tun %s\n", Version)
		return ExitOK
	case "keygen":
		return runKeygen(env, rest)
	case "id":
		return runID(env, rest)
	case "listen", "connect", "relay":
		return runInstance(env, cmd, rest)
	case "map", "peers", "status", "links", "files":
		return runClient(env, cmd, rest)
	case "doctor":
		return runDoctor(env, rest)
	default:
		fmt.Fprintf(env.Stderr, "unknown command %q\n\n", cmd)
		printUsage(env.Stderr)
		return ExitConfig
	}
}

func isKnownCommand(cmd string) bool {
	switch cmd {
	case "keygen", "id", "listen", "connect", "relay", "map", "peers", "status", "links", "files", "doctor":
		return true
	}
	return false
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			return true
		}
	}
	return false
}

func resolveHelpTopic(cmd string, args []string) string {
	switch cmd {
	case "map", "files":
		pos, _ := splitArgs(args)
		if len(pos) > 0 {
			return cmd + " " + pos[0]
		}
		return cmd
	case "keygen", "id", "listen", "connect", "relay", "peers", "status", "links", "doctor":
		return cmd
	}
	return ""
}

const usageText = `tun - a self organising tunnel mesh

Instance modes:
  tun listen   --name NAME --key-file FILE --trust-file FILE --listen tcp://0.0.0.0:7000 --api-port 7801
  tun connect  --name NAME --key-file FILE --trust-file FILE --connect tcp://host:7000 --api-port 7801
  tun relay    --name NAME --key-file FILE --trust-file FILE --listen ... --connect ... --api-port 7801

Key management:
  tun keygen   --name NAME --key-file FILE [--network-key]
  tun id       --key-file FILE

Diagnostics:
  tun doctor   [options]

Client commands (use --api and TUN_API_TOKEN):
  tun map list | create --target NAME --local-port N --target-port M | delete ID
  tun peers | status | links
  tun files push --target NAME --target-path PATH --local-path PATH
  tun files pull --target NAME --target-path PATH --local-path PATH
  tun files list | get ID | pause ID | cancel ID
`

func printUsage(w io.Writer) {
	fmt.Fprint(w, usageText)
	fmt.Fprint(w, `
Every option has an equivalent TUN_* environment variable; run
"tun --help" for the full list, or "tun <command> --help" for one command.
`)
}

const configHelpText = `
Configuration:
  Precedence is flag > environment > config file (--config) > default.
  Unknown options are rejected. List options may be repeated on the command
  line and are comma separated in the environment or config file. Boolean
  flags accept --flag and --flag=false.
`

var clientOnlyOptions = map[string]bool{
	"api":         true,
	"scope":       true,
	"target":      true,
	"local-port":  true,
	"target-port": true,
	"bind-addr":   true,
	"target-host": true,
	"target-path": true,
	"local-path":  true,
	"rate-limit":  true,
	"resume":      true,
	"wait":        true,
}

func instanceOptionNames() []string {
	var names []string
	for _, o := range config.Options {
		if !clientOnlyOptions[o.Name] {
			names = append(names, o.Name)
		}
	}
	return names
}

var apiClientOptions = []string{"api", "api-token-file", "api-token", "config"}

func withOptions(base []string, extra ...string) []string {
	out := append([]string{}, base...)
	return append(out, extra...)
}

func printHelp(w io.Writer, topic string) {
	if topic == "" {
		fmt.Fprint(w, usageText)
		printOptions(w, nil)
		fmt.Fprint(w, configHelpText)
		return
	}
	title, usage, notes, options, ok := helpEntry(topic)
	if !ok {
		fmt.Fprintf(w, "unknown help topic %q\n\n", topic)
		printHelp(w, "")
		return
	}
	fmt.Fprintf(w, "%s\n\nUsage:\n", title)
	for _, line := range usage {
		fmt.Fprintf(w, "  %s\n", line)
	}
	if notes != "" {
		fmt.Fprintf(w, "\n%s\n", strings.TrimRight(notes, "\n"))
	}
	printOptions(w, options)
	fmt.Fprint(w, configHelpText)
}

func helpEntry(topic string) (title string, usage []string, notes string, options []string, ok bool) {
	switch topic {
	case "listen":
		return "tun listen - run an instance that accepts inbound tunnel links",
			[]string{
				"tun listen --name NAME --key-file FILE --trust-file FILE --listen tcp://0.0.0.0:7000 --api-port 7801",
				"tun listen --name NAME --key-file FILE --admission network-key --network-key-file FILE --listen ... --api-port 7801",
			},
			"listen mode needs at least one --listen and rejects --connect.",
			instanceOptionNames(), true
	case "connect":
		return "tun connect - run an instance that dials a peer",
			[]string{
				"tun connect --name NAME --key-file FILE --trust-file FILE --connect tcp://host:7000 --api-port 7801",
				"tun connect --name NAME --key-file FILE --admission network-key --network-key-file FILE --connect ... --api-port 7801",
			},
			"connect mode needs at least one --connect and rejects --listen.",
			instanceOptionNames(), true
	case "relay":
		return "tun relay - run an instance that listens and dials",
			[]string{
				"tun relay --name NAME --key-file FILE --trust-file FILE --listen tcp://0.0.0.0:7000 --connect tcp://host:7001 --api-port 7801",
			},
			"relay mode needs both --listen and --connect. It forwards streams for\nother instances unless --forward=false.",
			instanceOptionNames(), true
	case "keygen":
		return "tun keygen - create a new identity key file",
			[]string{"tun keygen --name NAME --key-file FILE [--network-key]"},
			"  --network-key\n      also generate and print a 64 hex network key",
			[]string{"name", "key-file", "config"}, true
	case "id":
		return "tun id - print the identity stored in a key file",
			[]string{"tun id --key-file FILE"},
			"",
			[]string{"key-file", "allow-insecure-key-perms", "config"}, true
	case "doctor":
		return "tun doctor - print the resolved configuration and identity",
			[]string{"tun doctor [--key-file FILE] [--api-port PORT]"},
			"",
			[]string{"key-file", "allow-insecure-key-perms", "admission", "e2e", "api-addr", "api-port", "config"}, true
	case "status":
		return "tun status - show instance status through the API",
			[]string{"tun status [--api URL]"}, "", apiClientOptions, true
	case "peers":
		return "tun peers - list network members through the API",
			[]string{"tun peers [--api URL]"}, "", apiClientOptions, true
	case "links":
		return "tun links - list established links through the API",
			[]string{"tun links [--api URL]"}, "", apiClientOptions, true
	case "map":
		return "tun map - manage port mappings through the API",
			[]string{
				"tun map list [--scope local|network]",
				"tun map create --target NAME --local-port N --target-port M [--bind-addr IP] [--target-host HOST]",
				"tun map delete ID",
			},
			"Subcommands:\n  list    list mappings (default)\n  create  create a mapping\n  delete  delete a mapping by id",
			apiClientOptions, true
	case "map list":
		return "tun map list - list mappings through the API",
			[]string{"tun map list [--scope local|network]"}, "",
			withOptions(apiClientOptions, "scope"), true
	case "map create":
		return "tun map create - open a local port and tunnel it to a target",
			[]string{"tun map create --target NAME --local-port N --target-port M [--bind-addr IP] [--target-host HOST]"}, "",
			withOptions(apiClientOptions, "target", "local-port", "target-port", "bind-addr", "target-host"), true
	case "map delete":
		return "tun map delete - delete a mapping and release its local port",
			[]string{"tun map delete ID"}, "", apiClientOptions, true
	case "files":
		return "tun files - push, pull and manage file transfers through the API",
			[]string{
				"tun files push --target NAME --local-path PATH --target-path PATH",
				"tun files pull --target NAME --local-path PATH --target-path PATH",
				"tun files list | get ID | pause ID | cancel ID",
			},
			"Subcommands:\n  push    push a local file to a target instance\n  pull    pull a remote file from a target instance\n  list    list transfers (default)\n  get     show one transfer\n  pause   pause a transfer, keeping temporary files\n  cancel  destructively cancel a transfer",
			apiClientOptions, true
	case "files push", "files pull":
		verb := "push a local file to a target instance"
		if topic == "files pull" {
			verb = "pull a remote file from a target instance"
		}
		return "tun " + topic + " - " + verb,
			[]string{"tun " + topic + " --target NAME --local-path PATH --target-path PATH"},
			"",
			withOptions(apiClientOptions, "target", "target-path", "local-path", "rate-limit", "resume", "wait"), true
	case "files list":
		return "tun files list - list file transfers",
			[]string{"tun files list"}, "", apiClientOptions, true
	case "files get":
		return "tun files get - show one file transfer",
			[]string{"tun files get ID"}, "", apiClientOptions, true
	case "files pause":
		return "tun files pause - pause a file transfer",
			[]string{"tun files pause ID"}, "", apiClientOptions, true
	case "files cancel":
		return "tun files cancel - destructively cancel a file transfer",
			[]string{"tun files cancel ID"}, "", apiClientOptions, true
	}
	if strings.HasPrefix(topic, "map ") {
		return helpEntry("map")
	}
	if strings.HasPrefix(topic, "files ") {
		return helpEntry("files")
	}
	return "", nil, "", nil, false
}

func printOptions(w io.Writer, names []string) {
	fmt.Fprint(w, "\nOptions (flag, environment variable, default):\n")
	if names != nil {
		for _, name := range names {
			if o, ok := config.Lookup(name); ok {
				printOption(w, o)
			}
		}
		return
	}
	for _, o := range config.Options {
		printOption(w, o)
	}
}

func printOption(w io.Writer, o config.Option) {
	var head, meta string
	if o.Secret {
		head = "  " + o.Env
		meta = "environment only, no flag"
	} else {
		if o.Kind == config.KindBool {
			head = "  --" + o.Name + "[=BOOL]"
		} else {
			head = "  --" + o.Name + " " + optionKindLabel(o.Kind)
		}
		meta = "env: " + o.Env
	}
	fmt.Fprintln(w, head)
	if o.Default != "" {
		meta += ", default: " + o.Default
	}
	fmt.Fprintf(w, "      %s [%s]\n", o.Usage, meta)
}

func optionKindLabel(kind config.Kind) string {
	switch kind {
	case config.KindInt:
		return "N"
	case config.KindDuration:
		return "DURATION"
	case config.KindStrings:
		return "VALUE..."
	default:
		return "VALUE"
	}
}

func parse(env Env, args []string) (*config.Config, error) {
	return config.Parse(args, env.Getenv)
}

// reportValues prints every option value that does not parse as its kind and
// reports whether the command may continue.
func reportValues(env Env, cmd string, cfg *config.Config) bool {
	problems := cfg.Validate()
	for _, p := range problems {
		fmt.Fprintf(env.Stderr, "tun %s: %s\n", cmd, p)
	}
	return len(problems) == 0
}

// ---------------------------------------------------------------- keygen / id

func runKeygen(env Env, args []string) int {
	// --network-key is a switch here (it generates a key), not the secret
	// option of the same name used by the instance modes.
	wantNetworkKey := false
	filtered := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--network-key" {
			wantNetworkKey = true
			continue
		}
		filtered = append(filtered, a)
	}
	cfg, err := parse(env, filtered)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun keygen: %v\n", err)
		return ExitConfig
	}
	if !reportValues(env, "keygen", cfg) {
		return ExitConfig
	}
	name := cfg.String("name")
	path := cfg.String("key-file")
	var problems []string
	if !wire.ValidName(name) {
		problems = append(problems, "--name must be a valid instance name")
	}
	if path == "" {
		problems = append(problems, "--key-file is required")
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(env.Stderr, "tun keygen: %s\n", p)
		}
		return ExitConfig
	}

	if _, err := os.Stat(path); err == nil {
		fmt.Fprintf(env.Stderr, "tun keygen: %s already exists\n", path)
		return ExitConfig
	}

	id, kf, err := identity.Generate(name)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun keygen: %v\n", err)
		return ExitError
	}
	if err := kf.Save(path); err != nil {
		fmt.Fprintf(env.Stderr, "tun keygen: %v\n", err)
		return ExitError
	}
	fmt.Fprintf(env.Stdout, "wrote %s (mode 0600)\n", path)
	fmt.Fprintf(env.Stdout, "name:        %s\n", id.Name)
	fmt.Fprintf(env.Stdout, "node_id:     %s\n", id.NodeID)
	fmt.Fprintf(env.Stdout, "fingerprint: %s\n", id.Fingerprint)

	if wantNetworkKey {
		key := make([]byte, 32)
		if _, err := cryptorand.Read(key); err != nil {
			fmt.Fprintf(env.Stderr, "tun keygen: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(env.Stdout, "network_key: %s\n", hex.EncodeToString(key))
	}
	return ExitOK
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

func runID(env Env, args []string) int {
	cfg, err := parse(env, args)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun id: %v\n", err)
		return ExitConfig
	}
	if !reportValues(env, "id", cfg) {
		return ExitConfig
	}
	path := cfg.String("key-file")
	if path == "" {
		fmt.Fprintln(env.Stderr, "tun id: --key-file is required")
		return ExitConfig
	}
	id, _, err := identity.LoadKeyFile(path, cfg.Bool("allow-insecure-key-perms"))
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun id: %v\n", err)
		return ExitConfig
	}
	out := map[string]string{
		"name":        id.Name,
		"node_id":     id.NodeID.String(),
		"fingerprint": id.Fingerprint,
		"public_key":  base64.StdEncoding.EncodeToString(id.Pub),
		"e2e_pub":     hex.EncodeToString(id.E2EPub.Bytes()),
	}
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	return ExitOK
}

// ---------------------------------------------------------------- instance

func runInstance(env Env, mode string, args []string) int {
	cfg, err := parse(env, args)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitConfig
	}
	problems := validateInstance(cfg, mode)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(env.Stderr, "tun %s: %s\n", mode, p)
		}
		return ExitConfig
	}

	logger := newLogger(env.Stderr, cfg.String("log-level"))

	id, _, err := identity.LoadKeyFile(cfg.String("key-file"), cfg.Bool("allow-insecure-key-perms"))
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitConfig
	}
	if id.Name != cfg.String("name") {
		fmt.Fprintf(env.Stderr, "tun %s: key file belongs to %q, not %q\n", mode, id.Name, cfg.String("name"))
		return ExitConfig
	}
	if identity.PermsAreInsecure(cfg.String("key-file")) {
		logger.Warn("key file permissions are wider than 0600", "file", cfg.String("key-file"))
	}

	admission := cfg.String("admission")
	var auth *identity.Auth
	var ownCert []byte
	switch admission {
	case "trust-list":
		tl, err := identity.LoadTrustList(cfg.String("trust-file"))
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
			return ExitConfig
		}
		auth = &identity.Auth{Mode: identity.ModeTrustList, Trust: tl}
	case "network-key":
		ca, err := networkCA(cfg, env)
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
			return ExitConfig
		}
		ownCert, err = ca.IssueLeaf(id)
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
			return ExitConfig
		}
		// The leaf is issued once here; the derived CA key is then dropped and
		// the instance reuses this certificate for TLS.
		auth = &identity.Auth{Mode: identity.ModeNetworkKey, CA: ca, LeafDER: ownCert}
		ca.ForgetKey()
	}

	var pins *identity.PinStore
	if mode := cfg.String("pin-names"); mode != "off" {
		pins, err = identity.OpenPinStore(identity.PinMode(mode), cfg.String("state-dir"))
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
			return ExitConfig
		}
	}

	exports, err := parseExports(cfg)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitConfig
	}
	filePolicy, err := parseFilePolicy(cfg)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitConfig
	}

	token, err := readSecret(cfg, "api-token-file", "api-token")
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitConfig
	}

	reserved := map[uint16]string{}
	apiPort := uint16(cfg.Int("api-port"))
	reserved[apiPort] = "the API"
	for _, ep := range cfg.Strings("listen") {
		if _, addr, err := transport.ParseAddr(ep); err == nil {
			if _, portStr, err := net.SplitHostPort(addr); err == nil {
				if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
					reserved[uint16(p)] = "a tunnel listener"
				}
			}
		}
	}

	appCfg := app.Config{
		Identity:           id,
		Auth:               auth,
		Mode:               mode,
		Agent:              "tun/" + Version,
		Logger:             logger,
		Forward:            cfg.Bool("forward"),
		P2P:                cfg.Bool("p2p"),
		P2PPort:            cfg.Int("p2p-port"),
		Endpoints:          advertisedEndpoints(cfg),
		E2E:                cfg.String("e2e"),
		NameConflictPolicy: cfg.String("name-conflict-policy"),
		MapPropagation:     cfg.String("map-propagation"),
		MaxMembers:         cfg.Int("max-members"),
		MaxHops:            cfg.Int("max-hops"),
		LSARefresh:         cfg.Duration("lsa-refresh"),
		LSATTL:             cfg.Duration("lsa-ttl"),
		PoolSize:           cfg.Int("pool-size"),
		Keepalive:          cfg.Duration("keepalive"),
		DrainTimeout:       cfg.Duration("drain-timeout"),
		HandshakeTimeout:   10 * time.Second,
		Exports:            exports,
		AllowMetadata:      cfg.Bool("allow-metadata-address"),
		TargetDialTimeout:  cfg.Duration("target-dial-timeout"),
		MaxMappings:        cfg.Int("max-mappings"),
		MaxConnsPerMapping: cfg.Int("max-conns-per-mapping"),
		MaxConnections:     cfg.Int("max-connections"),
		AllowPublicBind:    cfg.Bool("allow-public-bind"),
		ReservedPorts:      reserved,
		Pins:               pins,
		OwnCertDER:         ownCert,
		FilePolicy:         filePolicy,
		FileMaxSize:        uint64(cfg.Int("file-max-size")),
		FileMaxTransfers:   cfg.Int("max-transfers"),
		FileMaxRate:        uint64(cfg.Int("max-file-rate")),
		FileTimeout:        cfg.Duration("file-timeout"),
		FileHistory:        cfg.Int("transfer-history"),
	}

	instance, err := app.New(appCfg)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitConfig
	}
	defer instance.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := instance.Start(ctx); err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", mode, err)
		return ExitError
	}

	var bound []string
	for _, ep := range cfg.Strings("listen") {
		addr, err := instance.Listen(ctx, ep)
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun %s: cannot bind %s: %v\n", mode, ep, err)
			return ExitBind
		}
		bound = append(bound, addr)
	}

	apiAddr, err := instance.StartAPI(ctx, apiConfigFrom(cfg, mode, token))
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: cannot start the API: %v\n", mode, err)
		return ExitBind
	}

	for _, ep := range cfg.Strings("connect") {
		go supervise(ctx, instance, ep, logger)
	}

	printBanner(env.Stdout, cfg, id, mode, admission, bound, apiAddr, exports, filePolicy)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	// A second signal breaks out of a shutdown that is blocked anywhere.
	go watchForceExit(sig, env.Stderr, os.Exit)
	logger.Info("shutting down")
	if instance.API != nil {
		instance.API.SetShuttingDown(true)
	}
	cancel()
	instance.Close()
	return ExitOK
}

// watchForceExit exits the process as soon as a second termination signal
// arrives, so an operator can always break out of a shutdown that is stuck.
func watchForceExit(sig <-chan os.Signal, w io.Writer, exit func(int)) {
	<-sig
	fmt.Fprintln(w, "second signal received, exiting immediately")
	exit(ExitSignal)
}

func validateInstance(cfg *config.Config, mode string) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	problems = append(problems, cfg.Validate()...)

	if declared := cfg.String("mode"); declared != "" && declared != mode {
		add("--mode %s does not match the %s subcommand", declared, mode)
	}

	if !wire.ValidName(cfg.String("name")) {
		add("--name must be a valid instance name (1..63 characters)")
	}
	if cfg.String("key-file") == "" {
		add("--key-file is required")
	}
	apiPort := cfg.Int("api-port")
	if apiPort < 1 || apiPort > 65535 {
		add("--api-port must be between 1 and 65535")
	}
	if err := target.ValidateBindAddr(cfg.String("api-addr")); err != nil {
		add("--api-addr must be an IP literal")
	}

	listen := cfg.Strings("listen")
	connect := cfg.Strings("connect")
	switch mode {
	case "listen":
		if len(listen) == 0 {
			add("listen mode needs at least one --listen")
		}
		if len(connect) > 0 {
			add("listen mode must not use --connect")
		}
	case "connect":
		if len(connect) == 0 {
			add("connect mode needs at least one --connect")
		}
		if len(listen) > 0 {
			add("connect mode must not use --listen")
		}
	case "relay":
		if len(listen) == 0 || len(connect) == 0 {
			add("relay mode needs both --listen and --connect")
		}
	}
	for _, ep := range append(append([]string{}, listen...), connect...) {
		if _, _, err := transport.ParseAddr(ep); err != nil {
			add("endpoint %q must start with tcp:// or udp://", ep)
		}
	}

	switch cfg.String("admission") {
	case "trust-list":
		if cfg.String("trust-file") == "" {
			add("trust-list mode needs --trust-file")
		}
		if cfg.String("network-key") != "" || cfg.String("network-key-file") != "" {
			add("trust-list mode must not use a network key")
		}
	case "network-key":
		hasFile := cfg.String("network-key-file") != ""
		hasValue := cfg.String("network-key") != ""
		if !hasFile && !hasValue {
			add("network-key mode needs --network-key-file or TUN_NETWORK_KEY")
		}
		if hasFile && hasValue {
			add("network-key mode accepts either --network-key-file or TUN_NETWORK_KEY, not both")
		}
		if cfg.String("trust-file") != "" {
			add("network-key mode must not use --trust-file")
		}
	default:
		add("--admission must be trust-list or network-key")
	}

	switch cfg.String("e2e") {
	case "off", "preferred", "required":
	default:
		add("--e2e must be off, preferred or required")
	}
	switch cfg.String("name-conflict-policy") {
	case "incumbent-wins", "tie-break":
	default:
		add("--name-conflict-policy must be incumbent-wins or tie-break")
	}
	switch cfg.String("map-propagation") {
	case "network", "owner-only":
	default:
		add("--map-propagation must be network or owner-only")
	}
	switch cfg.String("pin-names") {
	case "off", "on", "readonly":
	default:
		add("--pin-names must be off, on or readonly")
	}
	if cfg.String("pin-names") != "off" && cfg.String("state-dir") == "" {
		add("--pin-names needs --state-dir")
	}

	for _, name := range []string{"lsa-refresh", "lsa-ttl", "keepalive", "target-dial-timeout", "file-timeout"} {
		if d := cfg.Duration(name); d <= 0 {
			add("--%s must be positive", name)
		}
	}
	if cfg.Duration("drain-timeout") < 0 {
		add("--drain-timeout must not be negative")
	}
	for _, name := range []string{"max-members", "max-hops", "pool-size", "max-mappings", "max-conns-per-mapping", "max-connections", "max-transfers", "transfer-history"} {
		if v := cfg.Int(name); v <= 0 {
			add("--%s must be positive", name)
		}
	}
	if cfg.Int("file-max-size") <= 0 {
		add("--file-max-size must be positive")
	}
	if cfg.Int("max-file-rate") < 0 {
		add("--max-file-rate must not be negative")
	}
	if p := cfg.Int("p2p-port"); p < 0 || p > 65535 {
		add("--p2p-port must be between 0 and 65535")
	}
	if _, err := parseExports(cfg); err != nil {
		add("%v", err)
	}
	if _, err := parseFilePolicy(cfg); err != nil {
		add("%v", err)
	}
	if !isLoopbackAddr(cfg.String("api-addr")) {
		if cfg.String("api-token") == "" && cfg.String("api-token-file") == "" {
			add("a non loopback API needs TUN_API_TOKEN or --api-token-file")
		}
		if cfg.String("api-tls-cert") == "" || cfg.String("api-tls-key") == "" {
			add("a non loopback API needs --api-tls-cert and --api-tls-key")
		}
	}
	return problems
}

func apiConfigFrom(cfg *config.Config, mode, token string) api.Config {
	return api.Config{
		Mode:         mode,
		Admission:    cfg.String("admission"),
		Version:      Version,
		BindAddr:     cfg.String("api-addr"),
		Port:         uint16(cfg.Int("api-port")),
		Token:        token,
		RequireToken: cfg.Bool("api-require-token"),
		TLSCert:      cfg.String("api-tls-cert"),
		TLSKey:       cfg.String("api-tls-key"),
	}
}

func isLoopbackAddr(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

func parseExports(cfg *config.Config) ([]target.ExportRule, error) {
	specs := cfg.Strings("export")
	from := cfg.Strings("export-from")
	if cfg.Bool("export-all") {
		if len(specs) > 0 || len(from) > 0 {
			return nil, errors.New("--export-all cannot be combined with --export or --export-from")
		}
		return target.ExportAllRules(), nil
	}
	pairs, err := pairFrom("export", specs, from)
	if err != nil {
		return nil, err
	}
	return target.ParseExportRules(specs, pairs)
}

// pairFrom attaches source instance names to rules. Each --<kind>-from entry
// may list several names separated by commas. With a single rule every listed
// source applies to it; with several rules the names are paired positionally,
// and any other combination is rejected instead of being guessed.
func pairFrom(kind string, specs, from []string) ([][]string, error) {
	var names []string
	for _, group := range from {
		for _, n := range strings.Split(group, ",") {
			n = strings.TrimSpace(n)
			if n == "" {
				continue
			}
			if !wire.ValidName(n) {
				return nil, fmt.Errorf("--%s-from: invalid instance name %q", kind, n)
			}
			names = append(names, n)
		}
	}
	out := make([][]string, len(specs))
	switch {
	case len(names) == 0:
		return out, nil
	case len(specs) == 0:
		return nil, fmt.Errorf("--%s-from was given without any --%s rule", kind, kind)
	case len(specs) == 1:
		out[0] = names
		return out, nil
	case len(names) == len(specs):
		for i := range specs {
			out[i] = []string{names[i]}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%d source names for %d --%s rules: repeat --%s-from once per rule, or use the inline form addr:port@name-a+name-b",
			len(names), len(specs), kind, kind)
	}
}

func parseFilePolicy(cfg *config.Config) (file.Policy, error) {
	var p file.Policy
	exports := cfg.Strings("file-export")
	from := cfg.Strings("file-export-from")
	pairs, err := pairFrom("file-export", exports, from)
	if err != nil {
		return p, err
	}
	for i, spec := range exports {
		rule, err := file.ParseRule(spec, pairs[i])
		if err != nil {
			return p, fmt.Errorf("file export %q: %w", spec, err)
		}
		p.Exports = append(p.Exports, rule)
	}
	for _, spec := range cfg.Strings("file-local-root") {
		rule, err := file.ParseRule(spec, nil)
		if err != nil {
			return p, fmt.Errorf("file local root %q: %w", spec, err)
		}
		p.Local = append(p.Local, rule)
	}
	return p, nil
}

func networkCA(cfg *config.Config, env Env) (*identity.NetworkCA, error) {
	var raw string
	if path := cfg.String("network-key-file"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	} else {
		raw = cfg.String("network-key")
	}
	key, err := identity.ParseNetworkKey(raw)
	if err != nil {
		return nil, err
	}
	return identity.DeriveNetworkCA(key)
}

func readSecret(cfg *config.Config, fileOpt, valueOpt string) (string, error) {
	if path := cfg.String(fileOpt); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return cfg.String(valueOpt), nil
}

func advertisedEndpoints(cfg *config.Config) []string {
	if eps := cfg.Strings("endpoints"); len(eps) > 0 {
		return eps
	}
	return cfg.Strings("listen")
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

func printBanner(w io.Writer, cfg *config.Config, id *identity.Identity, mode, admission string,
	bound []string, apiAddr string, exports []target.ExportRule, fp file.Policy) {

	fmt.Fprintf(w, "tun %s starting\n", Version)
	fmt.Fprintf(w, "  name:        %s\n", id.Name)
	fmt.Fprintf(w, "  node_id:     %s\n", id.NodeID)
	fmt.Fprintf(w, "  fingerprint: %s\n", id.Fingerprint)
	fmt.Fprintf(w, "  epoch:       %s\n", id.Epoch)
	fmt.Fprintf(w, "  mode:        %s\n", mode)
	fmt.Fprintf(w, "  admission:   %s\n", admission)
	fmt.Fprintf(w, "  listen:      %s\n", strings.Join(bound, ", "))
	fmt.Fprintf(w, "  connect:     %s\n", strings.Join(cfg.Strings("connect"), ", "))
	fmt.Fprintf(w, "  api:         http://%s\n", apiAddr)
	fmt.Fprintf(w, "  forward:     %t\n", cfg.Bool("forward"))
	fmt.Fprintf(w, "  e2e:         %s\n", cfg.String("e2e"))
	fmt.Fprintf(w, "  policy:      %s\n", cfg.String("name-conflict-policy"))
	if len(exports) == 0 {
		fmt.Fprintln(w, "  exports:     none (WARNING: this instance cannot be a mapping target)")
	} else {
		fmt.Fprintf(w, "  exports:     %d rule(s)\n", len(exports))
		for _, r := range exports {
			fmt.Fprintf(w, "    %s\n", r.String())
		}
	}
	if len(fp.Exports) == 0 && len(fp.Local) == 0 {
		fmt.Fprintln(w, "  files:       none (WARNING: file transfers are refused)")
	} else {
		fmt.Fprintf(w, "  files:       %d export rule(s), %d local rule(s)\n", len(fp.Exports), len(fp.Local))
	}
}

// supervise keeps a --connect endpoint dialled, with full jitter backoff.
func supervise(ctx context.Context, a *app.App, endpoint string, log *slog.Logger) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		peer, err := a.Connect(ctx, endpoint)
		if err != nil {
			log.Warn("connect failed", "endpoint", endpoint, "error", err, "retry_in", backoff)
			if !sleepCtx(ctx, jitter(backoff)) {
				return
			}
			if backoff < 60*time.Second {
				backoff *= 2
			}
			continue
		}
		upSince := time.Now()
		id, _ := a.Mesh.Resolve(peer)
		for {
			if ctx.Err() != nil {
				return
			}
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			if id != (wire.NodeID{}) && !a.Mesh.IsNeighbor(id) {
				break
			}
		}
		if time.Since(upSince) >= 30*time.Second {
			backoff = time.Second
		}
		log.Warn("link lost, reconnecting", "endpoint", endpoint, "peer", peer)
		if !sleepCtx(ctx, jitter(backoff)) {
			return
		}
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(mathrand.Int64N(int64(d)) + int64(d)/2)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ---------------------------------------------------------------- client

type apiClient struct {
	base  string
	token string
	http  *http.Client
	out   io.Writer
}

func newAPIClient(env Env, cfg *config.Config) (*apiClient, error) {
	token, err := readSecret(cfg, "api-token-file", "api-token")
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(cfg.String("api"), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	return &apiClient{
		base:  base,
		token: token,
		http:  &http.Client{Timeout: 60 * time.Second},
		out:   env.Stdout,
	}, nil
}

func (c *apiClient) do(method, path, body string) (int, map[string]any, error) {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out, nil
}

func (c *apiClient) print(v any) {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (c *apiClient) fail(status int, out map[string]any) int {
	c.print(out)
	if status == 0 {
		return ExitError
	}
	return ExitError
}

func runClient(env Env, cmd string, args []string) int {
	pos, flagArgs := splitArgs(args)
	cfg, err := parse(env, flagArgs)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", cmd, err)
		return ExitConfig
	}
	if !reportValues(env, cmd, cfg) {
		return ExitConfig
	}
	client, err := newAPIClient(env, cfg)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun %s: %v\n", cmd, err)
		return ExitConfig
	}

	switch cmd {
	case "status":
		status, out, err := client.do("GET", "/v1/status", "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun status: %v\n", err)
			return ExitError
		}
		client.print(out)
		return exitFor(status)
	case "peers":
		status, out, err := client.do("GET", "/v1/peers", "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun peers: %v\n", err)
			return ExitError
		}
		client.print(out)
		return exitFor(status)
	case "links":
		status, out, err := client.do("GET", "/v1/links", "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun links: %v\n", err)
			return ExitError
		}
		client.print(out)
		return exitFor(status)
	case "map":
		return runMap(env, client, cfg, pos)
	case "files":
		return runFiles(env, client, cfg, pos)
	}
	return ExitConfig
}

func exitFor(status int) int {
	if status >= 200 && status < 300 {
		return ExitOK
	}
	return ExitError
}

// splitArgs separates the positional words of a client command (its
// subcommand and ids) from the flags, so the strict option parser never sees
// a positional argument.
func splitArgs(args []string) (pos []string, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			i++
			flags = append(flags, args[i])
		}
	}
	return pos, flags
}

func runMap(env Env, c *apiClient, cfg *config.Config, pos []string) int {
	sub := "list"
	if len(pos) > 0 {
		sub = pos[0]
	}
	switch sub {
	case "list":
		scope := cfg.String("scope")
		if scope == "" {
			scope = "local"
		}
		status, out, err := c.do("GET", "/v1/mappings?scope="+scope, "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun map list: %v\n", err)
			return ExitError
		}
		c.print(out)
		return exitFor(status)
	case "create":
		body := map[string]any{
			"target":      cfg.String("target"),
			"local_port":  cfg.Int("local-port"),
			"target_port": cfg.Int("target-port"),
		}
		if v := cfg.String("bind-addr"); v != "" {
			body["bind_addr"] = v
		}
		if v := cfg.String("target-host"); v != "" {
			body["target_host"] = v
		}
		raw, _ := json.Marshal(body)
		status, out, err := c.do("POST", "/v1/mappings", string(raw))
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun map create: %v\n", err)
			return ExitError
		}
		c.print(out)
		return exitFor(status)
	case "delete":
		if len(pos) < 2 {
			fmt.Fprintln(env.Stderr, "tun map delete: a mapping id is required")
			return ExitConfig
		}
		status, out, err := c.do("DELETE", "/v1/mappings/"+pos[1], "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun map delete: %v\n", err)
			return ExitError
		}
		c.print(out)
		return exitFor(status)
	default:
		fmt.Fprintf(env.Stderr, "tun map: unknown subcommand %q\n", sub)
		return ExitConfig
	}
}

func runFiles(env Env, c *apiClient, cfg *config.Config, pos []string) int {
	sub := "list"
	if len(pos) > 0 {
		sub = pos[0]
	}
	switch sub {
	case "push", "pull":
		body := map[string]any{
			"target":      cfg.String("target"),
			"target_path": cfg.String("target-path"),
			"local_path":  cfg.String("local-path"),
		}
		if v := cfg.String("rate-limit"); v != "" {
			body["rate_limit"] = v
		}
		if cfg.Bool("resume") {
			body["resume"] = true
		}
		raw, _ := json.Marshal(body)
		path := "/v1/files/" + sub
		if !cfg.Bool("wait") {
			path += "?wait=false"
		}
		status, out, err := c.do("POST", path, string(raw))
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun files %s: %v\n", sub, err)
			return ExitError
		}
		c.print(out)
		return exitFor(status)
	case "list":
		status, out, err := c.do("GET", "/v1/files/transfers", "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun files list: %v\n", err)
			return ExitError
		}
		c.print(out)
		return exitFor(status)
	case "get", "pause", "cancel":
		if len(pos) < 2 {
			fmt.Fprintf(env.Stderr, "tun files %s: a transfer id is required\n", sub)
			return ExitConfig
		}
		id := pos[1]
		var method, path string
		switch sub {
		case "get":
			method, path = "GET", "/v1/files/transfers/"+id
		case "pause":
			method, path = "POST", "/v1/files/transfers/"+id+"/pause"
		case "cancel":
			method, path = "DELETE", "/v1/files/transfers/"+id
		}
		status, out, err := c.do(method, path, "")
		if err != nil {
			fmt.Fprintf(env.Stderr, "tun files %s: %v\n", sub, err)
			return ExitError
		}
		c.print(out)
		return exitFor(status)
	default:
		fmt.Fprintf(env.Stderr, "tun files: unknown subcommand %q\n", sub)
		return ExitConfig
	}
}

func runDoctor(env Env, args []string) int {
	cfg, err := parse(env, args)
	if err != nil {
		fmt.Fprintf(env.Stderr, "tun doctor: %v\n", err)
		return ExitConfig
	}
	if !reportValues(env, "doctor", cfg) {
		return ExitConfig
	}
	report := map[string]any{
		"version":   Version,
		"admission": cfg.String("admission"),
		"e2e":       cfg.String("e2e"),
		"api_addr":  cfg.String("api-addr"),
		"api_port":  cfg.Int("api-port"),
	}
	if path := cfg.String("key-file"); path != "" {
		if id, _, err := identity.LoadKeyFile(path, cfg.Bool("allow-insecure-key-perms")); err == nil {
			report["identity"] = map[string]string{
				"name":        id.Name,
				"node_id":     id.NodeID.String(),
				"fingerprint": id.Fingerprint,
			}
		} else {
			report["identity_error"] = err.Error()
		}
	}
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
	return ExitOK
}
