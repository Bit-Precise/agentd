package control

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"google.golang.org/grpc"

	"agentd/internal/identity"
	"agentd/internal/jobs"
	"agentd/internal/pki"
	"agentd/internal/pqc"
	"agentd/internal/store"
	"agentd/internal/tlsutil"
)

// DefaultTransports are the transport paths advertised when none are configured.
var DefaultTransports = map[string]string{"ws": "/ws", "httpupgrade": "/up", "xhttp": "/x"}

// Server is a stateless multi-replica agentserver process:
//   - gRPC ControlService listener (TLS 1.3 X25519MLKEM768 + ML-DSA-65 AuthN/Z)
//   - Admin / User / Join Discovery / Web Console HTTP listener
type Server struct {
	Config      *ServerConfig
	Store       *store.Store
	Coordinator *Coordinator
	Certs       *CertManager
	Jobs        *jobs.Runner
	ControlCA   *pqc.CA
	ControlGRPC *ControlGRPC
	TLS         *tlsutil.Source // dev self-signed CA pool for workspace certs

	log      *slog.Logger
	token    string
	ui       http.Handler
	grpcLn   net.Listener
	grpcSrv  *grpc.Server
	adminLn  net.Listener
	ownStore bool
}

// ServerOptions adjust NewServer for embedding (tests, sim).
type ServerOptions struct {
	Logger  *slog.Logger
	Store   *store.Store // use this store instead of opening Database
	UI      http.Handler // web console served at the admin root
	Issuers map[string]Issuer
}

// NewServer opens PostgreSQL, initializes the ML-DSA-65 control CA, builds
// Coordinator + ControlService gRPC server, and binds both listeners.
func NewServer(ctx context.Context, cfg *ServerConfig, o ServerOptions) (*Server, error) {
	lg := o.Logger
	if lg == nil {
		lg = slog.Default()
	}
	token, err := cfg.AdminToken()
	if err != nil {
		return nil, err
	}
	s := &Server{Config: cfg, log: lg, token: token, ui: o.UI, Store: o.Store}
	if s.Store == nil {
		u, err := cfg.DatabaseURL()
		if err != nil {
			return nil, err
		}
		if s.Store, err = openWithRetry(ctx, u, cfg.StateKey(), lg); err != nil {
			return nil, err
		}
		s.ownStore = true
	}
	settings, settingsErr := s.Store.GetInstanceSettings(ctx)
	if errors.Is(settingsErr, store.ErrNotFound) {
		if err := s.Store.SetInstanceSettings(ctx, store.InstanceSettings{Domain: cfg.Domain}); err != nil {
			return nil, err
		}
	} else if settingsErr != nil {
		return nil, settingsErr
	} else if settings.Domain != "" {
		cfg.Domain = settings.Domain
	}

	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()

	var key identity.PrivateKey
	if cfg.KeyFile != "" {
		var created bool
		if key, created, err = identity.LoadOrCreateKey(cfg.KeyFile); err != nil {
			return nil, err
		}
		if created {
			lg.Info("generated server key", "file", cfg.KeyFile)
		}
	} else if key, err = s.Store.ServerKey(ctx); err != nil {
		return nil, err
	}

	if c := cfg.SelfSignedCA; c.CertFile != "" {
		certPEM, err := os.ReadFile(c.CertFile)
		if err != nil {
			return nil, err
		}
		keyPEM, err := os.ReadFile(c.KeyFile)
		if err != nil {
			return nil, err
		}
		if _, _, err := pki.ParseCertKey(certPEM, keyPEM); err != nil {
			return nil, fmt.Errorf("selfsigned_ca: %w", err)
		}
		if err := s.Store.SetCA(ctx, certPEM, keyPEM); err != nil {
			return nil, err
		}
	}
	self := &SelfSignedIssuer{Store: s.Store}
	issuers := o.Issuers
	if issuers == nil {
		if issuers, err = dnsIssuers(cfg, s.Store, self); err != nil {
			return nil, err
		}
	}
	s.Certs = NewCertManager(s.Store, issuers, cfg.DNSZones(), cfg.DefaultDNSProvider, lg)
	s.Jobs = jobs.NewRunner(s.Store, jobs.Options{Logger: lg})
	RegisterAsyncJobs(s.Jobs, s.Store, s.Certs)

	bootstrap := ""
	if cfg.RelayJoinTokenEnv != "" {
		bootstrap = os.Getenv(cfg.RelayJoinTokenEnv)
		if bootstrap != "" && len(bootstrap) < 16 {
			return nil, fmt.Errorf("%s must be at least 16 characters", cfg.RelayJoinTokenEnv)
		}
	}
	s.Coordinator = New(Options{
		Store:               s.Store,
		ServerKey:           key,
		Certs:               s.Certs,
		Logger:              lg,
		RelayBootstrapToken: bootstrap,
		RelayCertTTL:        cfg.RelayCertTTL,
	})

	// Built-in post-quantum ML-DSA-65 control-plane CA (persisted sealed in PG).
	s.ControlCA, err = EnsureControlCA(ctx, s.Store, cfg.Domain)
	if err != nil {
		return nil, fmt.Errorf("control CA: %w", err)
	}
	s.ControlGRPC = NewControlGRPC(s.Coordinator, s.ControlCA, cfg.ControlAuth.CertTTL, cfg.ControlAuth.BearerTTL)

	hosts := []string{cfg.Domain, "localhost", "127.0.0.1", "::1"}
	hosts = append(hosts, cfg.ControlAuth.ServerNames...)
	hosts = append(hosts, cfg.TLS.Names...)
	if s.grpcSrv, err = s.ControlGRPC.NewGRPCServer(hosts); err != nil {
		return nil, fmt.Errorf("grpc server: %w", err)
	}

	// Keep dev self-signed CA accessible via s.TLS.CAPEM for workspace certs in tests/dev.
	s.TLS, err = tlsutil.New(cfg.TLS, tlsutil.Options{
		Names: []string{cfg.Domain},
		Cache: autocertCache{s.Store},
		SelfSigned: func(names []string) (tls.Certificate, []byte, error) {
			caPEM, caKey, err := self.CAPEM(ctx)
			if err != nil {
				return tls.Certificate{}, nil, err
			}
			var dns, ips []string
			for _, n := range names {
				if net.ParseIP(n) != nil {
					ips = append(ips, n)
				} else {
					dns = append(dns, n)
				}
			}
			certPEM, keyPEM, _, _, err := pki.SignLeaf(caPEM, caKey, dns, ips, 365*24*time.Hour)
			if err != nil {
				return tls.Certificate{}, nil, err
			}
			c, err := tls.X509KeyPair(append(certPEM, caPEM...), keyPEM)
			return c, caPEM, err
		},
	})
	if err != nil {
		return nil, err
	}

	if s.grpcLn, err = net.Listen("tcp", cfg.Listen); err != nil {
		return nil, err
	}
	if s.adminLn, err = net.Listen("tcp", cfg.AdminListen); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

func openWithRetry(ctx context.Context, url string, key []byte, lg *slog.Logger) (*store.Store, error) {
	deadline := time.Now().Add(2 * time.Minute)
	delay := time.Second
	for {
		st, err := store.Open(ctx, url, key)
		if err == nil {
			return st, nil
		}
		var ne *net.OpError
		retry := errors.As(err, &ne) || strings.Contains(err.Error(), "connect to postgres")
		if !retry || time.Now().After(deadline) {
			return nil, err
		}
		lg.Warn("waiting for the database", "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		if delay < 5*time.Second {
			delay *= 2
		}
	}
}

// GRPCAddr is the bound ControlService gRPC address.
func (s *Server) GRPCAddr() net.Addr { return s.grpcLn.Addr() }

// RelayAddr is an alias for GRPCAddr.
func (s *Server) RelayAddr() net.Addr { return s.grpcLn.Addr() }

// AdminAddr is the bound admin/user/join HTTP address.
func (s *Server) AdminAddr() net.Addr { return s.adminLn.Addr() }

// PublicKey is agentserver's ML-DSA-65 public key.
func (s *Server) PublicKey() []byte { return s.Coordinator.PublicKey() }

// ControlCAPEM returns the PEM-encoded ML-DSA-65 control-plane CA certificate.
func (s *Server) ControlCAPEM() []byte { return s.ControlCA.CertPEM }

// Close releases listeners and the store.
func (s *Server) Close() {
	if s.grpcSrv != nil {
		s.grpcSrv.Stop()
	}
	if s.grpcLn != nil {
		s.grpcLn.Close()
	}
	if s.adminLn != nil {
		s.adminLn.Close()
	}
	if s.ownStore && s.Store != nil {
		s.Store.Close()
	}
}

// Run serves ControlService gRPC and Admin/User/Join HTTP until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	defer s.Close()
	errLog := log.New(&slogWriter{s.log}, "", 0)
	oidc := NewOIDCAuth(s.Config.OIDC)
	admin := &Admin{C: s.Coordinator, Config: s.Config, Domain: s.Config.Domain, OIDC: oidc, ControlCAPEM: s.ControlCA.CertPEM, Jobs: s.Jobs}
	if oidc != nil {
		oidc.SetStore(s.Store)
		oidc.SetIdentityHook(admin.oidcIdentityHook)
	}
	adminSrv := &http.Server{Handler: admin.Handler(s.token, s.ui), ReadHeaderTimeout: 10 * time.Second, ErrorLog: errLog}

	go s.ControlGRPC.RunNotifyListener(ctx)
	go s.Jobs.Run(ctx)
	go s.Coordinator.RenewLoop(ctx)
	go s.Coordinator.PeerMeshLoop(ctx)
	go s.Certs.Loop(ctx)
	go s.maintenanceLoop(ctx)

	errc := make(chan error, 2)
	go func() { errc <- s.grpcSrv.Serve(s.grpcLn) }()
	go func() { errc <- adminSrv.Serve(s.adminLn) }()
	s.log.Info("agentserver running",
		"grpc_listen", s.grpcLn.Addr().String(),
		"admin_listen", s.adminLn.Addr().String(),
		"domain", s.Config.Domain,
		"control_auth", "tls13-X25519MLKEM768+ML-DSA-65")

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.grpcSrv.GracefulStop()
	_ = adminSrv.Shutdown(sctx)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, grpc.ErrServerStopped) {
		err = nil
	}
	return err
}

// maintenanceLoop periodically enqueues a globally deduplicated maintenance GC
// job into PostgreSQL so only one agentserver replica performs pruning per cycle.
func (s *Server) maintenanceLoop(ctx context.Context) {
	if s.Jobs == nil {
		return
	}
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _, _ = s.Jobs.Enqueue(ctx, store.EnqueueJobRequest{
				Kind:        JobKindMaintenanceGC,
				DedupeKey:   "maintenance:gc",
				MaxAttempts: 2,
			})
		}
	}
}

// autocertCache keeps agentserver's ACME state in Postgres.
type autocertCache struct{ st *store.Store }

func (a autocertCache) Get(ctx context.Context, key string) ([]byte, error) {
	b, err := a.st.CacheGet(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return nil, autocert.ErrCacheMiss
	}
	return b, err
}
func (a autocertCache) Put(ctx context.Context, key string, data []byte) error {
	return a.st.CachePut(ctx, key, data)
}
func (a autocertCache) Delete(ctx context.Context, key string) error {
	return a.st.CacheDelete(ctx, key)
}

type slogWriter struct{ l *slog.Logger }

func (w *slogWriter) Write(p []byte) (int, error) {
	w.l.Debug(string(trimNL(p)))
	return len(p), nil
}

func trimNL(p []byte) []byte {
	for len(p) > 0 && (p[len(p)-1] == '\n' || p[len(p)-1] == '\r') {
		p = p[:len(p)-1]
	}
	return p
}

// dnsIssuers builds the workspace certificate issuers named by
// dns_providers; "selfsigned" always exists.
func dnsIssuers(cfg *ServerConfig, st *store.Store, self Issuer) (map[string]Issuer, error) {
	issuers := map[string]Issuer{"selfsigned": self}
	for name, p := range cfg.DNSProviders {
		env := func(v string) (string, error) {
			if val := os.Getenv(v); val != "" {
				return val, nil
			}
			return "", fmt.Errorf("dns provider %s: %s is empty", name, v)
		}
		var dns DNSClient
		switch p.Provider {
		case "selfsigned":
			issuers[name] = self
			continue
		case "cloudflare":
			tok, err := env(p.TokenEnv)
			if err != nil {
				return nil, err
			}
			dns = &CloudflareClient{Token: tok}
		case "dnspod":
			id, err := env(p.SecretIDEnv)
			if err != nil {
				return nil, err
			}
			key, err := env(p.SecretKeyEnv)
			if err != nil {
				return nil, err
			}
			dns = &DNSPodClient{SecretID: id, SecretKey: key}
		default:
			return nil, fmt.Errorf("dns provider %s: unknown provider %q", name, p.Provider)
		}
		is := &ACMEIssuer{Store: st, Directory: p.Directory, Email: p.Email, DNS: dns, PropagationWait: p.PropagationWait}
		if p.EABKeyIDEnv != "" {
			kid, err := env(p.EABKeyIDEnv)
			if err != nil {
				return nil, err
			}
			hmacKey, err := env(p.EABHMACKeyEnv)
			if err != nil {
				return nil, err
			}
			key, err := DecodeEABKey(hmacKey)
			if err != nil {
				return nil, fmt.Errorf("dns provider %s: %s: %w", name, p.EABHMACKeyEnv, err)
			}
			is.EAB = &acme.ExternalAccountBinding{KID: kid, Key: key}
		}
		if p.AccountKeyEnv != "" {
			pemKey, err := env(p.AccountKeyEnv)
			if err != nil {
				return nil, err
			}
			if is.AccountKey, err = ParseACMEAccountKey([]byte(pemKey)); err != nil {
				return nil, fmt.Errorf("dns provider %s: %s: %w", name, p.AccountKeyEnv, err)
			}
		}
		issuers[name] = is
	}
	return issuers, nil
}
