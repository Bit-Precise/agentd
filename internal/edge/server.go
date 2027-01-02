package edge

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"time"

	"agentd/internal/ctrlclient"
	"agentd/internal/identity"
	"agentd/internal/pqc"
	"agentd/internal/session"
	"agentd/internal/stream"
	"agentd/internal/tlsutil"
	"agentd/internal/transport"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

const (
	lookupTimeout = 5 * time.Second
	ackTimeout    = 15 * time.Second
)

type peerInfo struct {
	id     []byte
	name   string
	ws     string
	remote string
}

type peerCtxKey struct{}

// Server is a stateless agentedge replica (design 4.4).
type Server struct {
	Config  *Config
	Key     identity.PrivateKey
	pub     []byte
	Client  *ctrlclient.Client
	log     *slog.Logger
	dialOpt transport.Options

	httpsLn  net.Listener
	httpLn   net.Listener
	memberLn net.Listener
	opsLn    net.Listener

	chanLn *chanListener
	httpS  *http.Server
	opsS   *http.Server
	conns  sync.Map // net.Conn -> *peerInfo

	cmu   sync.RWMutex
	certs map[string]*tls.Certificate // workspace base domain -> wildcard cert

	rmu           sync.RWMutex
	relays        map[string]*pb.RelayPeerInfo // relay name -> info
	relayKeys     map[string]*pb.RelayPeerInfo // raw pubkey -> info
	relayMuxes    map[string]*session.Mux      // relay name -> unidirectional SESSION_EDGE mux
	relayRTTMs    map[string]uint32            // relay name -> measured yamux RTT (ms)
	relayFailures map[string]relayFailure
	relayDial     map[string]chan struct{}
	meshWake      chan struct{}

	cache *routeCache
	tmu   sync.Mutex
	pools map[string]*poolEntry
}

type poolEntry struct {
	rt   *http.Transport
	used time.Time
}

// Options adjust NewServer for tests/sim.
type Options struct {
	Logger        *slog.Logger
	Key           identity.PrivateKey
	ControlCAPEM  []byte
	ControlDialer func(ctx context.Context, addr string) (net.Conn, error)
	RelayDialOpts transport.Options
}

// NewServer initializes keys, listeners, and the system:edges ControlService client.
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
	if key == nil && cfg.KeyFile != "" {
		var err error
		if key, _, err = identity.LoadOrCreateKey(cfg.KeyFile); err != nil {
			return nil, err
		}
	}
	if key == nil {
		var err error
		if key, err = identity.GenerateKey(); err != nil {
			return nil, err
		}
	}
	relayDial := o.RelayDialOpts
	if relayDial.RootCAs == nil {
		pool, err := tlsutil.RootsWithExtra("AGENTD_EXTRA_ROOTS")
		if err != nil {
			return nil, err
		}
		relayDial.RootCAs = pool
	}

	s := &Server{
		Config:        cfg,
		Key:           key,
		pub:           identity.Public(key),
		log:           lg,
		dialOpt:       relayDial,
		chanLn:        newChanListener(),
		certs:         map[string]*tls.Certificate{},
		relays:        map[string]*pb.RelayPeerInfo{},
		relayKeys:     map[string]*pb.RelayPeerInfo{},
		relayMuxes:    map[string]*session.Mux{},
		relayRTTMs:    map[string]uint32{},
		relayFailures: map[string]relayFailure{},
		relayDial:     map[string]chan struct{}{},
		meshWake:      make(chan struct{}, 1),
		cache:         newRouteCache(cfg.Cache.MaxEntries),
		pools:         map[string]*poolEntry{},
	}

	var err error
	if s.httpsLn, err = net.Listen("tcp", cfg.ListenHTTPS); err != nil {
		return nil, err
	}
	if cfg.ListenHTTP != "" {
		if s.httpLn, err = net.Listen("tcp", cfg.ListenHTTP); err != nil {
			s.Close()
			return nil, err
		}
	}
	if s.memberLn, err = net.Listen("tcp", cfg.ListenMemberInternal); err != nil {
		s.Close()
		return nil, err
	}
	if cfg.ListenOps != "" {
		if s.opsLn, err = net.Listen("tcp", cfg.ListenOps); err != nil {
			s.Close()
			return nil, err
		}
	}

	internalURL := cfg.InternalURL
	if internalURL == "" {
		internalURL = s.memberLn.Addr().String()
	}
	bootstrapTok := ""
	if cfg.Control.BootstrapTokenEnv != "" {
		bootstrapTok = os.Getenv(cfg.Control.BootstrapTokenEnv)
	}
	s.Client = ctrlclient.New(ctrlclient.Config{
		Kind:           pb.ComponentKind_COMPONENT_EDGE,
		Name:           cfg.Name,
		DataKey:        key,
		EdgeReg:        &pb.EdgeRegistration{Name: cfg.Name, InternalUrl: internalURL},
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
	s.Client.OnWatchEvent = s.handleWatchEvent
	s.Client.PeerStatus = s.PeerStatus
	s.Client.OnEnrolled = func(resp *pb.EnrollResponse) {
		if resp == nil {
			return
		}
		if resp.EdgeName != "" || resp.EdgeInternalUrl != "" {
			s.log.Info("edge bound to control plane site", "edge", resp.EdgeName, "internal_url", resp.EdgeInternalUrl)
		}
	}

	s.httpS = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		TLSConfig:         &tls.Config{NextProtos: []string{"h2", "http/1.1"}},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if p, ok := s.conns.Load(c); ok {
				return context.WithValue(ctx, peerCtxKey{}, p)
			}
			return ctx
		},
		ConnState: func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				s.conns.Delete(c)
			}
		},
	}

	opsMux := http.NewServeMux()
	opsMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	opsMux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if !s.Client.Connected() {
			http.Error(w, "control plane not enrolled", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	opsMux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		s.cmu.RLock()
		certCount := len(s.certs)
		s.cmu.RUnlock()
		s.rmu.RLock()
		relayCount := len(s.relayMuxes)
		s.rmu.RUnlock()
		fmt.Fprintf(w, "agentedge_workspace_certs %d\nagentedge_relay_sessions %d\n", certCount, relayCount)
	})
	s.opsS = &http.Server{Handler: opsMux, ReadHeaderTimeout: 5 * time.Second}

	return s, nil
}

// HTTPSAddr returns the bound public HTTPS listener address.
func (s *Server) HTTPSAddr() net.Addr { return s.httpsLn.Addr() }

// MemberAddr returns the bound internal member HTTP listener address.
func (s *Server) MemberAddr() net.Addr { return s.memberLn.Addr() }

// OpsAddr returns the bound dedicated ops listener address (if enabled).
func (s *Server) OpsAddr() net.Addr {
	if s.opsLn == nil {
		return nil
	}
	return s.opsLn.Addr()
}

// PublicKey returns this edge's ML-DSA-65 data-plane public key.
func (s *Server) PublicKey() []byte { return s.pub }

func (s *Server) handleWatchEvent(ev *pb.WatchEvent) {
	if ev == nil {
		return
	}
	switch x := ev.Event.(type) {
	case *pb.WatchEvent_WorkspaceCerts:
		s.putCerts(x.WorkspaceCerts)
	case *pb.WatchEvent_Invalidate:
		s.cache.invalidate(x.Invalidate.Workspace)
	case *pb.WatchEvent_Roster:
		s.applyRoster(x.Roster)
	}
}

func (s *Server) putCerts(c *pb.WorkspaceCerts) {
	if c == nil {
		return
	}
	for _, wc := range c.Certs {
		pair, err := tls.X509KeyPair(wc.CertChainPem, wc.KeyPem)
		if err != nil {
			continue
		}
		s.cmu.Lock()
		s.certs[strings.ToLower(strings.TrimSuffix(wc.Workspace, "."))] = &pair
		s.cmu.Unlock()
	}
}

func (s *Server) applyRoster(r *pb.RosterUpdate) {
	if r == nil {
		return
	}
	var toClose []*session.Mux
	s.rmu.Lock()
	s.relays = map[string]*pb.RelayPeerInfo{}
	s.relayKeys = map[string]*pb.RelayPeerInfo{}
	active := make(map[string]*pb.RelayPeerInfo, len(r.Relays))
	for _, rp := range r.Relays {
		s.relays[rp.Name] = rp
		s.relayKeys[string(rp.PublicKey)] = rp
		active[rp.Name] = rp
	}
	for name, m := range s.relayMuxes {
		if _, exists := active[name]; !exists {
			toClose = append(toClose, m)
			delete(s.relayMuxes, name)
			delete(s.relayRTTMs, name)
			delete(s.relayFailures, name)
		}
	}
	for name, rf := range s.relayFailures {
		rp, exists := active[name]
		if !exists || !rp.Online || !rp.Ready || (rf.url != "" && rp.Url != "" && rf.url != rp.Url) {
			delete(s.relayFailures, name)
		}
	}
	s.rmu.Unlock()
	for _, m := range toClose {
		_ = m.Close()
	}
	s.triggerRelayScan()
}

func (s *Server) baseFor(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	_, base, ok := strings.Cut(host, ".")
	if !ok {
		return ""
	}
	s.cmu.RLock()
	_, exists := s.certs[base]
	s.cmu.RUnlock()
	if exists {
		return base
	}
	// On-demand CertLookup via ControlService (permitted for system:edges).
	if s.Client != nil && s.Client.Connected() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		a, err := s.Client.Lookup(ctx, &pb.RelayLookup{Query: &pb.RelayLookup_Cert{Cert: &pb.CertLookup{Workspace: base}}})
		cancel()
		if err == nil && a.Status == pb.Status_OK && a.GetCerts() != nil {
			s.putCerts(a.GetCerts())
			s.cmu.RLock()
			_, exists = s.certs[base]
			s.cmu.RUnlock()
			if exists {
				return base
			}
		}
	}
	return ""
}

func (s *Server) certFor(host string) *tls.Certificate {
	base := s.baseFor(host)
	if base == "" {
		return nil
	}
	s.cmu.RLock()
	defer s.cmu.RUnlock()
	return s.certs[base]
}

func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := s.certFor(h.ServerName); c != nil {
				return c, nil
			}
			return nil, errors.New("no workspace certificate for " + h.ServerName)
		},
	}
}

// Run serves public HTTPS, internal member HTTP, ops endpoints, and the
// ControlService client until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	go s.Client.Run(ctx)
	go s.runRelayMesh(ctx)
	go s.sweepPools(ctx)

	errc := make(chan error, 5)
	go func() {
		if err := s.httpS.Serve(s.chanLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errc <- err
		}
	}()

	// Public HTTPS listener.
	tlsCfg := s.tlsConfig()
	go func() {
		for {
			raw, err := s.httpsLn.Accept()
			if err != nil {
				errc <- err
				return
			}
			go s.handlePublicConn(raw, tlsCfg)
		}
	}()

	// Internal member HTTP listener (trusted Relay -> Edge over Noise_IK).
	go func() {
		for {
			raw, err := s.memberLn.Accept()
			if err != nil {
				errc <- err
				return
			}
			go s.handleMemberConn(raw, tlsCfg)
		}
	}()

	var redirect *http.Server
	if s.httpLn != nil {
		redirect = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+hostOnly(r.Host)+r.URL.RequestURI(), http.StatusMovedPermanently)
		})}
		go func() { errc <- redirect.Serve(s.httpLn) }()
	}
	if s.opsLn != nil {
		go func() {
			if err := s.opsS.Serve(s.opsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				errc <- err
			}
		}()
	}

	s.log.Info("agentedge running", "name", s.Config.Name, "https", s.httpsLn.Addr().String(),
		"member_internal", s.memberLn.Addr().String(), "control_grpc", s.Config.Control.GRPCAddr)

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	s.Close()
	if redirect != nil {
		_ = redirect.Close()
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func (s *Server) handlePublicConn(raw net.Conn, cfg *tls.Config) {
	c := tls.Server(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err := c.HandshakeContext(ctx)
	cancel()
	if err != nil {
		raw.Close()
		return
	}
	s.conns.Store(c, &peerInfo{remote: raw.RemoteAddr().String()})
	if !s.chanLn.push(c) {
		c.Close()
	}
}

// handleMemberConn accepts a post-quantum TLS 1.3 (X25519MLKEM768) + ML-DSA-65
// SPIFFE mTLS connection from a trusted agentrelay, reads the verified HttpPeer
// header, and terminates the member's end-to-end HTTPS TLS connection with
// authoritative member identity attached.
func (s *Server) handleMemberConn(raw net.Conn, cfg *tls.Config) {
	caPEM, serverCert, ok := s.Client.WorkloadTLS()
	if !ok {
		s.log.Warn("member internal conn rejected: edge not enrolled yet")
		raw.Close()
		return
	}
	mtlsCfg, err := pqc.InternalMTLSServerConfig(caPEM, serverCert, "relay")
	if err != nil {
		raw.Close()
		return
	}
	conn := tls.Server(raw, mtlsCfg)
	hctx, hcancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = conn.HandshakeContext(hctx)
	hcancel()
	if err != nil {
		s.log.Warn("member internal PQ mTLS handshake failed", "err", err)
		raw.Close()
		return
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var peer pb.HttpPeer
	if err := wire.ReadMsg(conn, &peer, 16384); err != nil {
		// Lightweight RTT probes from relays close immediately after PQ mTLS
		// handshake without writing an HttpPeer header; close quietly.
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})

	tc := tls.Server(conn, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		conn.Close()
		return
	}
	p := &peerInfo{id: peer.Identity, name: peer.Name, ws: peer.User, remote: "agentd:" + peer.Name}
	s.conns.Store(tc, p)
	if !s.chanLn.push(tc) {
		tc.Close()
	}
}

func (s *Server) lookupService(ctx context.Context, base, host string, from []byte, fresh bool) (*pb.RelayAnswer, error) {
	key := fmt.Sprintf("%s|%s|%x", base, host, from)
	now := time.Now()
	if !fresh {
		if a, ok := s.cache.get(key, now, true); ok {
			return a, nil
		}
	}
	if !s.Client.Connected() {
		if a, ok := s.cache.get(key, now, false); ok {
			return a, nil
		}
		return nil, errors.New("control plane unreachable")
	}
	lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	a, err := s.Client.Lookup(lctx, &pb.RelayLookup{
		RequestId: randomBytes(16),
		Query: &pb.RelayLookup_Stream{Stream: &pb.StreamLookup{
			Workspace: base, From: from, Kind: pb.Kind_KIND_TCP, Proto: pb.Proto_PROTO_TLS, Domain: host, Port: 443,
		}},
	})
	if err != nil {
		if stale, ok := s.cache.get(key, time.Now(), false); ok {
			return stale, nil
		}
		return nil, err
	}
	if a.TtlSeconds > 0 {
		s.cache.put(key, base, a, time.Duration(a.TtlSeconds)*time.Second, time.Now())
	}
	return a, nil
}

// ServeHTTP authorizes the HTTP request via ControlService and proxies it over
// a unidirectional SESSION_EDGE stream to target_relay -> service_node.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, _ := r.Context().Value(peerCtxKey{}).(*peerInfo)
	if p == nil {
		p = &peerInfo{}
	}
	host := hostOnly(r.Host)
	base := s.baseFor(host)
	if base == "" || (p.ws != "" && base != p.ws) {
		page(w, http.StatusMisdirectedRequest, "Misdirected request", "This host is not served on this connection.")
		return
	}
	a, err := s.lookupService(r.Context(), base, host, p.id, false)
	if err != nil {
		page(w, http.StatusServiceUnavailable, "Temporarily unavailable", "The control plane cannot be reached. Try again shortly.")
		return
	}
	route := a.GetRoute()
	switch {
	case a.Status == pb.Status_SERVICE_UNKNOWN:
		page(w, http.StatusNotFound, "Not found", "There is no service with this name.")
		return
	case a.Status == pb.Status_SERVICE_NOT_READY:
		page(w, http.StatusServiceUnavailable, "Not ready", "This service is not ready yet.")
		return
	case a.Status != pb.Status_OK || route == nil || route.TargetKind != pb.StreamRoute_EDGE:
		page(w, http.StatusForbidden, "Access denied", "You are not allowed to use this service.")
		return
	}
	if route.TargetRelay == "" {
		// Re-check once fresh in case node just came online.
		if a2, err2 := s.lookupService(r.Context(), base, host, p.id, true); err2 == nil && a2.Status == pb.Status_OK && a2.GetRoute() != nil {
			route = a2.GetRoute()
		}
	}
	if route.TargetRelay == "" {
		page(w, http.StatusBadGateway, "Service offline", "The node that provides this service is not connected.")
		return
	}

	rt := s.poolTransport(base, host, route, p)
	proxy := &httputil.ReverseProxy{
		Transport: rt,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = host
			pr.Out.Host = pr.In.Host
			// Always strip any caller-supplied X-Agentd-Peer* headers first.
			pr.Out.Header.Del("X-Agentd-Peer")
			pr.Out.Header.Del("X-Agentd-Peer-Key")
			pr.SetXForwarded()
			if len(p.id) > 0 {
				pr.Out.Header.Set("X-Agentd-Peer", p.name)
				pr.Out.Header.Set("X-Agentd-Peer-Key", identity.EncodeKey(p.id))
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.log.Debug("edge proxy error", "host", host, "err", err)
			// Never blindly replay a request whose body may already have been sent; return 502.
			page(w, http.StatusBadGateway, "Bad gateway", "The service did not respond.")
		},
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) poolTransport(base, fqdn string, route *pb.StreamRoute, p *peerInfo) *http.Transport {
	key := fmt.Sprintf("%s|%s|%s|%x|%x", fqdn, route.TargetRelay, strings.Join(route.RelayPath, ","), route.Target, p.id)
	s.tmu.Lock()
	defer s.tmu.Unlock()
	if e, ok := s.pools[key]; ok {
		e.used = time.Now()
		return e.rt
	}
	peer := *p
	initialRoute := route
	rt := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialServiceWithMigrationRetry(ctx, base, fqdn, initialRoute, &peer)
		},
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     false,
	}
	s.pools[key] = &poolEntry{rt: rt, used: time.Now()}
	return rt
}

// dialServiceWithMigrationRetry opens a stream to target_relay. Because this
// runs during connection establishment BEFORE any HTTP request body is sent, a
// TARGET_OFFLINE from a stale target_relay safely invalidates cache and retries
// once against the newly discovered target_relay.
func (s *Server) dialServiceWithMigrationRetry(ctx context.Context, base, fqdn string, route *pb.StreamRoute, p *peerInfo) (net.Conn, error) {
	c, status, err := s.dialService(ctx, base, fqdn, route, p)
	if err == nil {
		return c, nil
	}
	if status != pb.Status_TARGET_OFFLINE {
		return nil, err
	}
	s.cache.invalidate(base)
	a, lerr := s.lookupService(ctx, base, fqdn, p.id, true)
	if lerr != nil || a.Status != pb.Status_OK || a.GetRoute() == nil || a.GetRoute().TargetRelay == "" {
		return nil, err
	}
	r2 := a.GetRoute()
	if r2.TargetRelay == route.TargetRelay && strings.Join(r2.RelayPath, ",") == strings.Join(route.RelayPath, ",") {
		return nil, err
	}
	c2, _, err2 := s.dialService(ctx, base, fqdn, r2, p)
	return c2, err2
}

func (s *Server) dialService(ctx context.Context, base, fqdn string, route *pb.StreamRoute, p *peerInfo) (net.Conn, pb.Status, error) {
	relayPath := route.RelayPath
	if len(relayPath) == 0 {
		relayPath = []string{route.TargetRelay}
	}
	entryRelay := relayPath[0]
	fallbackURL := route.TargetRelayUrl
	fallbackKey := route.TargetRelayKey
	if entryRelay != route.TargetRelay {
		fallbackURL = ""
		fallbackKey = nil
	}
	mux, err := s.getRelayMux(ctx, entryRelay, fallbackURL, fallbackKey)
	if err != nil {
		return nil, pb.Status_TARGET_OFFLINE, err
	}
	st, err := mux.OpenStream(ctx)
	if err != nil {
		s.dropRelayMux(entryRelay, mux)
		return nil, pb.Status_TARGET_OFFLINE, err
	}
	body := &pb.OpenBody{
		Kind:      pb.Kind_KIND_TCP,
		Workspace: base,
		From:      s.pub,
		To:        route.Target,
		IssuedAt:  uint64(time.Now().Unix()),
		Nonce:     randomBytes(16),
		Tcp:       &pb.TcpOpen{Proto: pb.Proto_PROTO_HTTP, Domain: fqdn, Port: 443},
	}
	if len(p.id) > 0 {
		body.Tcp.HttpPeer = &pb.HttpPeer{Identity: p.id, Name: p.name}
	}
	open, err := wire.SignOpen(s.Key, body)
	if err != nil {
		st.Reset()
		return nil, pb.Status_BAD_REQUEST, err
	}
	ri := &pb.RelayInfo{
		TraceId:   randomBytes(16),
		RelayedAt: uint64(time.Now().UnixMilli()),
		Target:    route.Target,
		RelayPath: relayPath,
		HopIndex:  0,
	}
	if err := wire.WriteMsg(st, &pb.StreamOpen{Open: open, Relay: ri}); err != nil {
		st.Reset()
		return nil, pb.Status_TARGET_OFFLINE, err
	}
	ack, err := stream.ReadAck(st, ackTimeout)
	if err != nil {
		st.Reset()
		return nil, pb.Status_TIMEOUT, err
	}
	if ack.Status != pb.Status_OK {
		st.Reset()
		return nil, ack.Status, fmt.Errorf("service refused: %s %s", ack.Status, ack.Message)
	}
	return st, pb.Status_OK, nil
}

func (s *Server) dropRelayMux(name string, mux *session.Mux) {
	dropped := false
	s.rmu.Lock()
	if s.relayMuxes[name] == mux {
		delete(s.relayMuxes, name)
		delete(s.relayRTTMs, name)
		dropped = true
	}
	s.rmu.Unlock()
	mux.Close()
	if dropped {
		s.Client.TriggerLease()
		s.triggerRelayScan()
	}
}

// getRelayMux dials a unidirectional SESSION_EDGE Noise_IK + yamux session to
// the target relay on demand.
func (s *Server) getRelayMux(ctx context.Context, name, fallbackURL string, fallbackKey []byte) (*session.Mux, error) {
	s.rmu.Lock()
	if m := s.relayMuxes[name]; m != nil && !m.IsClosed() {
		s.rmu.Unlock()
		return m, nil
	}
	if wait, ok := s.relayDial[name]; ok {
		s.rmu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		s.rmu.Lock()
		m := s.relayMuxes[name]
		s.rmu.Unlock()
		if m == nil || m.IsClosed() {
			return nil, fmt.Errorf("relay %s unavailable", name)
		}
		return m, nil
	}
	wait := make(chan struct{})
	s.relayDial[name] = wait
	rp := s.relays[name]
	s.rmu.Unlock()

	defer func() {
		s.rmu.Lock()
		delete(s.relayDial, name)
		s.rmu.Unlock()
		close(wait)
	}()

	relayURL := fallbackURL
	relayKey := fallbackKey
	wsPath := "/ws"
	if rp != nil {
		if rp.Url != "" {
			relayURL = rp.Url
		}
		if len(rp.PublicKey) > 0 {
			relayKey = rp.PublicKey
		}
		if p := rp.Transports["ws"]; p != "" {
			wsPath = p
		}
	}
	if relayURL == "" || len(relayKey) == 0 {
		return nil, fmt.Errorf("relay %s unknown in roster", name)
	}
	raw, err := transport.Dial(ctx, transport.WebSocket, strings.TrimSuffix(relayURL, "/")+wsPath, s.dialOpt)
	if err != nil {
		return nil, err
	}
	conn, _, err := session.Client(raw, session.InitiatorConfig{
		Local:  s.Key,
		Remote: relayKey,
		Hello:  &pb.ClientHello{SessionKind: pb.SessionKind_SESSION_EDGE, ClientVersion: "agentedge " + Version},
	})
	if err != nil {
		raw.Close()
		return nil, err
	}
	mux, err := session.NewMux(conn, true)
	if err != nil {
		conn.Close()
		return nil, err
	}
	curve := ""
	if conn.ChannelBound() {
		curve = conn.OuterCurveID().String()
	}
	s.log.Info("edge relay session established", "relay", name, "channel_bound", conn.ChannelBound(), "curve", curve)
	s.rmu.Lock()
	s.relayMuxes[name] = mux
	delete(s.relayFailures, name)
	s.rmu.Unlock()
	// Watch for session close so PeerStatus & ControlPlane stay accurate.
	go func(rName string, m *session.Mux) {
		<-m.CloseChan()
		s.dropRelayMux(rName, m)
	}(name, mux)
	return mux, nil
}

func (s *Server) sweepPools(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.tmu.Lock()
		for k, e := range s.pools {
			if time.Since(e.used) > 5*time.Minute {
				e.rt.CloseIdleConnections()
				delete(s.pools, k)
			}
		}
		s.tmu.Unlock()
	}
}

// Close releases all listeners, relay sessions, and HTTP pools.
func (s *Server) Close() {
	if s.Client != nil {
		s.Client.Close()
	}
	if s.httpsLn != nil {
		_ = s.httpsLn.Close()
	}
	if s.httpLn != nil {
		_ = s.httpLn.Close()
	}
	if s.memberLn != nil {
		_ = s.memberLn.Close()
	}
	if s.opsLn != nil {
		_ = s.opsLn.Close()
	}
	if s.chanLn != nil {
		_ = s.chanLn.Close()
	}
	if s.httpS != nil {
		_ = s.httpS.Close()
	}
	if s.opsS != nil {
		_ = s.opsS.Close()
	}
	s.rmu.Lock()
	for _, m := range s.relayMuxes {
		m.Close()
	}
	s.relayMuxes = map[string]*session.Mux{}
	s.rmu.Unlock()
	s.tmu.Lock()
	for _, e := range s.pools {
		e.rt.CloseIdleConnections()
	}
	s.pools = map[string]*poolEntry{}
	s.tmu.Unlock()
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func page(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%[1]s</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}h1{font-size:1.4rem}p{color:#555}</style></head>
<body><h1>%[1]s</h1><p>%[2]s</p><p><small>%[3]d</small></p></body></html>`, html.EscapeString(title), html.EscapeString(msg), status)
}

type chanListener struct {
	ch     chan net.Conn
	done   chan struct{}
	closed sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn, 64), done: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closed.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

// routeCache is a bounded LRU cache for edge service Lookup answers.
type routeCache struct {
	mu    sync.Mutex
	max   int
	ll    *list.List
	items map[string]*list.Element
}

type routeCacheEntry struct {
	key     string
	ws      string
	answer  *pb.RelayAnswer
	expires time.Time
}

func newRouteCache(max int) *routeCache {
	return &routeCache{max: max, ll: list.New(), items: map[string]*list.Element{}}
}

func (c *routeCache) get(key string, now time.Time, fresh bool) (*pb.RelayAnswer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*routeCacheEntry)
	if fresh && now.After(e.expires) {
		return nil, false
	}
	c.ll.MoveToFront(el)
	return e.answer, true
}

func (c *routeCache) put(key, ws string, a *pb.RelayAnswer, ttl time.Duration, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		e := el.Value.(*routeCacheEntry)
		e.ws, e.answer, e.expires = ws, a, now.Add(ttl)
		c.ll.MoveToFront(el)
		return
	}
	c.items[key] = c.ll.PushFront(&routeCacheEntry{key: key, ws: ws, answer: a, expires: now.Add(ttl)})
	for c.max > 0 && c.ll.Len() > c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.items, old.Value.(*routeCacheEntry).key)
	}
}

func (c *routeCache) invalidate(ws string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, el := range c.items {
		e := el.Value.(*routeCacheEntry)
		if ws == "" || e.ws == ws || e.ws == "" {
			c.ll.Remove(el)
			delete(c.items, k)
		}
	}
}
