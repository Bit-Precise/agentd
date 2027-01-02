package relay

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"google.golang.org/protobuf/proto"

	"agentd/internal/ctrlclient"
	"agentd/internal/identity"
	"agentd/internal/tlsutil"
	"agentd/internal/transport"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// Server is a pure-hub agentrelay process (design 4.3).
// It serves ONLY its own single-domain HTTPS endpoints (node/edge/peer
// transports, /.well-known/agentd, /healthz) and optional STUN.
// Workspace HTTP wildcard TLS termination lives exclusively in agentedge.
type Server struct {
	Config  *Config
	Key     identity.PrivateKey
	Backend *Backend
	Hub     *Hub
	TLS     *tlsutil.Source

	log      *slog.Logger
	certs    *certStore
	ln       net.Listener
	httpLn   net.Listener
	stunPC   net.PacketConn
	relaySrv *http.Server

	ownMu  sync.RWMutex
	domain string
	own    map[string]bool
}

// Options adjust NewServer for embedding (tests, sim).
type Options struct {
	Logger        *slog.Logger
	Key           identity.PrivateKey // instead of key_file
	ControlCAPEM  []byte              // ML-DSA-65 control CA PEM (overrides ca_file)
	ControlDialer func(ctx context.Context, addr string) (net.Conn, error)
	PeerDialOpts  transport.Options // used for SESSION_RELAY_PEER & Relay->Edge dials
}

// NewServer loads keys, configures ControlService gRPC client, prepares single-
// domain TLS, and binds listeners.
func NewServer(cfg *Config, o Options) (*Server, error) {
	lg := o.Logger
	if lg == nil {
		lg = slog.Default()
	}
	key := o.Key
	if key == nil && cfg.KeyEnv != "" && os.Getenv(cfg.KeyEnv) != "" {
		k, err := identity.ParseKey([]byte(os.Getenv(cfg.KeyEnv)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.KeyEnv, err)
		}
		key = k
	}
	if key == nil {
		var created bool
		var err error
		if err := os.MkdirAll(dirOf(cfg.KeyFile), 0o700); err != nil {
			return nil, err
		}
		if key, created, err = identity.LoadOrCreateKey(cfg.KeyFile); err != nil {
			return nil, err
		}
		if created {
			lg.Info("generated relay key", "file", cfg.KeyFile)
		}
	}
	var tlsNames []string
	if cfg.Domain != "" {
		tlsNames = []string{cfg.Domain}
	}
	src, err := tlsutil.New(cfg.TLS, tlsutil.Options{Names: tlsNames})
	if err != nil {
		return nil, err
	}
	peerDial := o.PeerDialOpts
	if peerDial.RootCAs == nil {
		pool, err := tlsutil.RootsWithExtra("AGENTD_EXTRA_ROOTS")
		if err != nil {
			return nil, err
		}
		peerDial.RootCAs = pool
	}
	stun := ""
	if cfg.STUN != "" && cfg.Domain != "" {
		_, port, _ := net.SplitHostPort(cfg.STUN)
		stun = net.JoinHostPort(cfg.Domain, port)
	}
	bootstrapTok := ""
	if cfg.Control.BootstrapTokenEnv != "" {
		bootstrapTok = os.Getenv(cfg.Control.BootstrapTokenEnv)
	}
	cc := ctrlclient.New(ctrlclient.Config{
		Kind:           pb.ComponentKind_COMPONENT_RELAY,
		Name:           cfg.Name,
		DataKey:        key,
		RelayReg:       &pb.RelayRegistration{Name: cfg.Name, Url: cfg.URL, Transports: cfg.Transports, Stun: stun},
		GRPCAddr:       cfg.Control.GRPCAddr,
		ServerName:     cfg.Control.ServerName,
		AuthMode:       cfg.Control.AuthMode,
		BootstrapToken: bootstrapTok,
		CAPEM:          o.ControlCAPEM,
		CAFile:         cfg.Control.CAFile,
		CAFetchURL:     cfg.Control.CAFetchURL,
		DialContext:    o.ControlDialer,
		Logger:         lg,
	})

	s := &Server{
		Config: cfg,
		Key:    key,
		TLS:    src,
		log:    lg,
		certs:  newCertStore(),
		domain: strings.ToLower(strings.TrimSuffix(cfg.Domain, ".")),
		own:    map[string]bool{},
	}
	for _, n := range src.Names {
		s.own[n] = true
	}
	if s.domain != "" {
		s.own[s.domain] = true
	}
	s.Backend = &Backend{
		Client:   cc,
		CacheTTL: cfg.Cache.TTL,
		Log:      lg,
		cache:    newAnswerCache(cfg.Cache.MaxEntries),
	}
	s.Hub = NewHub(cfg.Name, key, s.Backend, peerDial, lg)
	s.Backend.OnRelayCert = s.certs.putRelayCert
	s.Backend.OnEnrolled = func(resp *pb.EnrollResponse) {
		if resp == nil {
			return
		}
		if resp.RelayName != "" {
			s.Hub.SetName(resp.RelayName)
		}
		if resp.RelayDomain != "" {
			dom := strings.ToLower(strings.TrimSuffix(resp.RelayDomain, "."))
			s.ownMu.Lock()
			s.domain = dom
			s.own[dom] = true
			s.ownMu.Unlock()
		}
		s.Backend.TriggerLease()
	}
	s.Backend.OnRelayTLS = func(ev *pb.RelayTLSCertEvent) {
		if s.certs.putOwnTLSCert(ev) {
			dom := strings.ToLower(strings.TrimSuffix(ev.Host, "."))
			s.ownMu.Lock()
			if s.domain == "" {
				s.domain = dom
			}
			s.own[dom] = true
			s.ownMu.Unlock()
			s.log.Info("loaded relay TLS certificate from agentserver", "host", dom)
			s.Backend.TriggerLease()
		}
	}
	s.Backend.IsReady = s.IsReady

	mux := http.NewServeMux()
	if p := cfg.Transports["ws"]; p != "" {
		mux.Handle(p, transport.WSHandler(s.Hub.ServeConn))
	}
	if p := cfg.Transports["httpupgrade"]; p != "" {
		mux.Handle(p, transport.UpgradeHandler(s.Hub.ServeConn))
	}
	if p := cfg.Transports["xhttp"]; p != "" {
		mux.Handle(p+"/", transport.XHTTPHandler(p+"/", s.Hub.ServeConn))
	}
	mux.HandleFunc("/.well-known/agentd", s.wellKnown)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if !s.IsReady() {
			http.Error(w, "relay not ready (waiting for enrollment and valid TLS certificate)", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", http.NotFound)
	s.relaySrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	if s.ln, err = net.Listen("tcp", cfg.Listen); err != nil {
		return nil, err
	}
	if cfg.HTTPListen != "" {
		if s.httpLn, err = net.Listen("tcp", cfg.HTTPListen); err != nil {
			s.ln.Close()
			return nil, err
		}
	}
	if cfg.STUN != "" {
		if s.stunPC, err = net.ListenPacket("udp", cfg.STUN); err != nil {
			s.ln.Close()
			return nil, err
		}
	}
	return s, nil
}

func dirOf(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i <= 0 {
		return "."
	}
	return p[:i]
}

// Addr is the bound TLS address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// PublicKey is the relay's ML-DSA-65 public key.
func (s *Server) PublicKey() []byte { return identity.Public(s.Key) }

func (s *Server) wellKnown(w http.ResponseWriter, r *http.Request) {
	ws := strings.ToLower(r.URL.Query().Get("workspace"))
	c := s.certs.relayCert(ws)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	b, _ := proto.Marshal(c)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"relay_cert": base64.RawURLEncoding.EncodeToString(b),
		"protocol":   map[string]int{"major": 1, "min": wire.MinorVersion, "max": wire.MinorVersion},
		"transports": s.Config.Transports,
	})
}

// IsReady reports whether this relay is enrolled with agentserver AND holds a
// valid TLS certificate matching its bound domain.
func (s *Server) IsReady() bool {
	if s.Backend == nil || !s.Backend.Connected() {
		return false
	}
	s.ownMu.RLock()
	dom := s.domain
	s.ownMu.RUnlock()
	if dom == "" {
		return false
	}
	if s.Config.TLS.Mode == "none" {
		// Upstream Gateway/Ingress terminates public TLS (HTTPRoute); relay is
		// ready as soon as it is enrolled with agentserver and knows its domain.
		return true
	}
	if s.certs.hasValidCert(dom) {
		return true
	}
	// If explicitly configured with a local file or selfsigned cert (non-control mode),
	// treat it as ready when the local TLS source serves a certificate.
	if s.Config.TLS.Mode != "control" && s.TLS != nil {
		if cert, err := s.TLS.GetCertificate(&tls.ClientHelloInfo{ServerName: dom}); err == nil && cert != nil {
			return true
		}
	}
	return false
}

// tlsConfig serves ONLY this relay's own exact domain certificate (preferring
// the certificate pushed by agentserver over any local fallback).
func (s *Server) tlsConfig() *tls.Config {
	own := s.TLS.TLSConfig(func(h *tls.ClientHelloInfo) *tls.Certificate {
		name := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
		if name == "" {
			s.ownMu.RLock()
			name = s.domain
			s.ownMu.RUnlock()
		}
		return s.certs.exactCert(name)
	})
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: tlsutil.PreferredCurvePreferences,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
			s.ownMu.RLock()
			allowed := sni == "" || s.own[sni]
			s.ownMu.RUnlock()
			if allowed || s.TLS.IsChallenge(h) {
				return own, nil
			}
			return nil, errors.New("unknown server name on pure relay")
		},
	}
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	go s.Backend.Run(ctx)
	go s.Hub.StartPeerMesh(ctx)
	errc := make(chan error, 3)

	var serveLn net.Listener = s.ln
	if s.Config.TLS.Mode != "none" {
		serveLn = tls.NewListener(s.ln, s.tlsConfig())
	}
	go func() {
		err := s.relaySrv.Serve(serveLn)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errc <- err
		}
	}()

	var redirect *http.Server
	if s.httpLn != nil {
		redirect = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+hostOnly(r.Host)+r.URL.RequestURI(), http.StatusMovedPermanently)
		})}
		go func() { errc <- redirect.Serve(s.httpLn) }()
	}
	if s.stunPC != nil {
		go serveSTUN(s.stunPC)
	}
	s.log.Info("agentrelay running (pure hub)", "name", s.Config.Name, "listen", s.ln.Addr().String(), "url", s.Config.URL,
		"identity", identity.EncodeKey(s.PublicKey()), "control_grpc", s.Config.Control.GRPCAddr)
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	s.Hub.Shutdown()
	_ = s.relaySrv.Close()
	_ = s.ln.Close()
	if redirect != nil {
		_ = redirect.Close()
	}
	if s.stunPC != nil {
		_ = s.stunPC.Close()
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

var _ = acme.ALPNProto
