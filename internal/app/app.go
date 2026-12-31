// Package app is the composition root: it wires identity, mesh, transport,
// proxy and mappings into one running instance.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"tun/internal/api"
	"tun/internal/file"
	"tun/internal/identity"
	"tun/internal/mapping"
	"tun/internal/mesh"
	"tun/internal/obs"
	"tun/internal/p2p"
	"tun/internal/proxy"
	"tun/internal/target"
	"tun/internal/transport"
	"tun/internal/wire"
)

// Config configures one instance.
type Config struct {
	Identity *identity.Identity
	Auth     *identity.Auth
	Mode     string
	Agent    string
	Logger   *slog.Logger
	Metrics  *obs.Registry

	Forward            bool
	P2P                bool
	P2PPort            int
	P2PConfig          p2p.Config
	Endpoints          []string
	E2E                string
	NameConflictPolicy string
	MapPropagation     string
	MaxMembers         int
	MaxHops            int
	LSARefresh         time.Duration
	LSATTL             time.Duration
	PoolSize           int
	Keepalive          time.Duration
	DeadTimeout        time.Duration
	DrainTimeout       time.Duration
	HandshakeTimeout   time.Duration

	Exports           []target.ExportRule
	AllowMetadata     bool
	TargetDialTimeout time.Duration

	MaxMappings        int
	MaxConnsPerMapping int
	MaxConnections     int
	MaxStreamsPerLink  int
	AllowPublicBind    bool
	ReservedPorts      map[uint16]string

	Pins       *identity.PinStore
	OwnCertDER []byte

	// File transfer configuration; zero values disable file transfers.
	FilePolicy       file.Policy
	FileMaxSize      uint64
	FileMaxTransfers int
	FileMaxRate      uint64
	FileTimeout      time.Duration
	FileHistory      int
}

// App is a wired instance.
type App struct {
	Identity *identity.Identity
	Mesh     *mesh.Mesh
	Proxy    *proxy.Handler
	Mappings *mapping.Manager
	Dialer   *target.Dialer
	Files    *file.Manager
	API      *api.Server
	P2P      *p2p.Coordinator

	cfg      Config
	carriers map[string]transport.Carrier

	mu           sync.Mutex
	listeners    []transport.LinkListener
	apiListeners []net.Listener
	closed       bool
	closeOnce    sync.Once
}

// New wires an instance.
func New(cfg Config) (*App, error) {
	if cfg.Identity == nil {
		return nil, errors.New("app: an identity is required")
	}
	if cfg.Auth == nil {
		return nil, errors.New("app: an admission configuration is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = obs.NewRegistry()
	}
	if cfg.E2E == "" {
		cfg.E2E = proxy.E2EOff
	}

	a := &App{cfg: cfg, carriers: map[string]transport.Carrier{}}

	a.Mesh = mesh.New(mesh.Config{
		Identity:           cfg.Identity,
		Auth:               cfg.Auth,
		Mode:               cfg.Mode,
		Agent:              cfg.Agent,
		Logger:             cfg.Logger,
		Metrics:            cfg.Metrics,
		Forward:            cfg.Forward,
		Endpoints:          cfg.Endpoints,
		MaxMembers:         cfg.MaxMembers,
		MaxHops:            cfg.MaxHops,
		LSARefresh:         cfg.LSARefresh,
		LSATTL:             cfg.LSATTL,
		SyncTimeout:        30 * time.Second,
		NameConflictPolicy: cfg.NameConflictPolicy,
		MapPropagation:     cfg.MapPropagation,
		OwnCertDER:         cfg.OwnCertDER,
		Pins:               cfg.Pins,
	})

	a.Dialer = target.NewDialer(target.Policy{
		Exports:       cfg.Exports,
		AllowMetadata: cfg.AllowMetadata,
	}, cfg.TargetDialTimeout, cfg.Logger, cfg.Metrics)

	if len(cfg.FilePolicy.Exports) > 0 || len(cfg.FilePolicy.Local) > 0 {
		a.Files = file.New(file.Config{
			Self:         cfg.Identity,
			Mesh:         a.Mesh,
			Policy:       cfg.FilePolicy,
			MaxSize:      cfg.FileMaxSize,
			MaxTransfers: cfg.FileMaxTransfers,
			MaxRate:      cfg.FileMaxRate,
			Timeout:      cfg.FileTimeout,
			History:      cfg.FileHistory,
			E2E:          cfg.E2E,
			Logger:       cfg.Logger,
			Metrics:      cfg.Metrics,
		})
		a.Mesh.SetFileDiscardHandler(a.Files.OnFileDiscard)
	}

	a.Proxy = proxy.New(proxy.Config{
		Identity:          cfg.Identity,
		Mesh:              a.Mesh,
		Dialer:            a.Dialer,
		Forward:           cfg.Forward,
		E2E:               cfg.E2E,
		MaxStreamsPerLink: cfg.MaxStreamsPerLink,
		Logger:            cfg.Logger,
		Metrics:           cfg.Metrics,
		FileHandler:       fileHandler(a.Files),
	})

	a.Mappings = mapping.New(mapping.Config{
		Self:               cfg.Identity,
		Mesh:               a.Mesh,
		Endpoint:           a.Proxy,
		MaxMappings:        cfg.MaxMappings,
		MaxConnsPerMapping: cfg.MaxConnsPerMapping,
		MaxConnections:     cfg.MaxConnections,
		AllowPublicBind:    cfg.AllowPublicBind,
		DrainTimeout:       cfg.DrainTimeout,
		ReservedPorts:      cfg.ReservedPorts,
		RequestE2E:         cfg.E2E != proxy.E2EOff,
		Logger:             cfg.Logger,
		Metrics:            cfg.Metrics,
	})

	a.Mesh.SetLocalMaps(a.Mappings.LocalRecords)
	a.Mesh.SetLinkObserver(a.Proxy)

	tcfg := &transport.Config{
		Identity:            cfg.Identity,
		Auth:                cfg.Auth,
		Handshaker:          a.Mesh,
		Mode:                cfg.Mode,
		Endpoints:           cfg.Endpoints,
		Agent:               cfg.Agent,
		PoolSize:            cfg.PoolSize,
		Keepalive:           cfg.Keepalive,
		DeadTimeout:         cfg.DeadTimeout,
		DrainTimeout:        cfg.DrainTimeout,
		HandshakeTimeout:    cfg.HandshakeTimeout,
		Logger:              cfg.Logger,
		Metrics:             cfg.Metrics,
		MaxStreams:          8192,
		InitialStreamWindow: 512 << 10,
		ControlWindow:       2 << 20,
		ConnWindow:          16 << 20,
	}
	a.carriers["tcp"] = transport.NewTCPCarrier(tcfg)
	a.carriers["udp"] = transport.NewQUICCarrier(tcfg)

	if cfg.P2P {
		cfg.P2PConfig.Port = cfg.P2PPort
		if cfg.P2PConfig.Logger == nil {
			cfg.P2PConfig.Logger = cfg.Logger
		}
		if cfg.P2PConfig.Metrics == nil {
			cfg.P2PConfig.Metrics = cfg.Metrics
		}
		coord, err := p2p.New(tcfg, a.Mesh, cfg.Identity, cfg.P2PConfig)
		if err != nil {
			return nil, err
		}
		a.P2P = coord
	}

	return a, nil
}

func fileHandler(m *file.Manager) proxy.FileHandler {
	if m == nil {
		return nil
	}
	return m
}

// StartAPI binds the HTTP API and starts serving it. It returns the bound
// address.
func (a *App) StartAPI(ctx context.Context, cfg api.Config) (string, error) {
	cfg.Self = a.cfg.Identity
	cfg.Mode = a.cfg.Mode
	cfg.Mesh = a.Mesh
	cfg.Mappings = a.Mappings
	cfg.Files = a.Files
	if cfg.Admission == "" {
		cfg.Admission = string(a.cfg.Auth.Mode)
	}
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = time.Now()
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.BindAddr, strconv.Itoa(int(cfg.Port))))
	if err != nil {
		return "", err
	}
	if cfg.Port == 0 {
		cfg.Port = uint16(ln.Addr().(*net.TCPAddr).Port)
	}
	srv, err := api.New(cfg)
	if err != nil {
		ln.Close()
		return "", err
	}
	a.API = srv
	go func() { _ = srv.Serve(ctx, ln) }()
	a.mu.Lock()
	a.apiListeners = append(a.apiListeners, ln)
	a.mu.Unlock()
	return ln.Addr().String(), nil
}

// Start launches the mesh and the mapping state loop.
func (a *App) Start(ctx context.Context) error {
	if a.P2P != nil {
		a.P2P.Start(ctx)
	}
	if err := a.Mesh.Start(ctx); err != nil {
		return err
	}
	a.Mappings.Start(ctx)
	return nil
}

// Listen binds a tunnel endpoint and returns the bound address.
func (a *App) Listen(ctx context.Context, endpoint string) (string, error) {
	scheme, addr, err := transport.ParseAddr(endpoint)
	if err != nil {
		return "", err
	}
	carrier, ok := a.carriers[scheme]
	if !ok {
		return "", errors.New("app: unknown carrier " + scheme)
	}
	ln, err := carrier.Listen(ctx, addr)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		ln.Close()
		return "", errors.New("app: instance is closed")
	}
	a.listeners = append(a.listeners, ln)
	a.mu.Unlock()
	return scheme + "://" + ln.Addr(), nil
}

// Connect dials a tunnel endpoint once and returns the peer instance name.
func (a *App) Connect(ctx context.Context, endpoint string) (string, error) {
	scheme, addr, err := transport.ParseAddr(endpoint)
	if err != nil {
		return "", err
	}
	carrier, ok := a.carriers[scheme]
	if !ok {
		return "", errors.New("app: unknown carrier " + scheme)
	}
	link, err := carrier.Dial(ctx, addr)
	if err != nil {
		return "", err
	}
	return link.Peer().Name, nil
}

// Close stops the instance.
func (a *App) Close() {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		listeners := a.listeners
		a.listeners = nil
		a.mu.Unlock()
		for _, ln := range listeners {
			_ = ln.Close()
		}
		for _, ln := range a.apiListeners {
			_ = ln.Close()
		}
		// Shutdown order: refuse new API work, withdraw mappings, tell the
		// neighbours, drain streams, then stop.
		if a.API != nil {
			a.API.SetShuttingDown(true)
		}
		a.Mappings.Stop()
		a.Mesh.CloseLinks(wire.CodeGoaway, "shutting down")
		if a.P2P != nil {
			a.P2P.Close()
		}
		if a.Files != nil {
			a.Files.Close()
		}
		a.Mesh.Stop()
	})
}
