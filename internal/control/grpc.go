package control

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"agentd/internal/identity"
	"agentd/internal/pqc"
	"agentd/internal/store"
	"agentd/internal/wire/pb"
)

const (
	defaultLeaseTTL = 30 * time.Second
	minLeaseTTL     = 5 * time.Second
	maxLeaseTTL     = 120 * time.Second
)

// ControlGRPC implements the brand-new post-quantum Kubernetes-style
// ControlService gRPC server (design 6.2 & 7.2).
//
// Transport: TLS 1.3 + X25519MLKEM768.
// AuthN: ML-DSA-65 mTLS (SPIFFE URI SAN) or short-lived ML-DSA-65 Bearer Token.
// AuthZ: strict system:relays vs system:edges isolation (Node Authorizer model).
type ControlGRPC struct {
	pb.UnimplementedControlServiceServer

	C         *Coordinator
	CA        *pqc.CA
	CertTTL   time.Duration
	BearerTTL time.Duration

	mu       sync.Mutex
	watchers map[chan struct{}]struct{}
}

// NewControlGRPC constructs a ControlService gRPC server backed by Coordinator
// and the ML-DSA-65 control CA.
func NewControlGRPC(c *Coordinator, ca *pqc.CA, certTTL, bearerTTL time.Duration) *ControlGRPC {
	if certTTL <= 0 {
		certTTL = pqc.DefaultCertTTL
	}
	if bearerTTL <= 0 {
		bearerTTL = pqc.DefaultBearerTTL
	}
	g := &ControlGRPC{
		C:         c,
		CA:        ca,
		CertTTL:   certTTL,
		BearerTTL: bearerTTL,
		watchers:  map[chan struct{}]struct{}{},
	}
	c.setLocalWakeup(g.signalWatchers)
	return g
}

// NewGRPCServer builds the configured *grpc.Server with PQ TLS 1.3 + ML-DSA-65
// server credentials.
func (g *ControlGRPC) NewGRPCServer(hosts []string) (*grpc.Server, error) {
	srvCert, _, _, err := g.CA.SignServerCert(hosts, pqc.DefaultServerTTL)
	if err != nil {
		return nil, err
	}
	tlsCfg := g.CA.ServerTLSConfig(srvCert)
	s := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.MaxRecvMsgSize(32<<20),
		grpc.MaxSendMsgSize(32<<20),
	)
	pb.RegisterControlServiceServer(s, g)
	return s, nil
}

// RunNotifyListener subscribes to PostgreSQL LISTEN/NOTIFY so writes on ANY
// agentserver replica wake up Watch streams on this replica immediately.
func (g *ControlGRPC) RunNotifyListener(ctx context.Context) {
	for ctx.Err() == nil {
		err := g.C.st.ListenControlEvents(ctx, g.signalWatchers)
		if ctx.Err() != nil {
			return
		}
		g.C.log.Warn("control event LISTEN dropped; reconnecting", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (g *ControlGRPC) addWatcher() chan struct{} {
	ch := make(chan struct{}, 1)
	g.mu.Lock()
	g.watchers[ch] = struct{}{}
	g.mu.Unlock()
	return ch
}

func (g *ControlGRPC) removeWatcher(ch chan struct{}) {
	g.mu.Lock()
	delete(g.watchers, ch)
	g.mu.Unlock()
}

func (g *ControlGRPC) signalWatchers() {
	g.mu.Lock()
	for ch := range g.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	g.mu.Unlock()
}

// authenticate extracts a Principal from either ML-DSA-65 mTLS peer cert or
// short-lived ML-DSA-65 Bearer metadata.
func (g *ControlGRPC) authenticate(ctx context.Context) (pqc.Principal, error) {
	// Mode A: end-to-end ML-DSA-65 mTLS client certificate.
	if pr, ok := peer.FromContext(ctx); ok && pr.AuthInfo != nil {
		if ti, ok := pr.AuthInfo.(credentials.TLSInfo); ok && len(ti.State.PeerCertificates) > 0 {
			p, err := g.CA.VerifyClientCert(ti.State.PeerCertificates[0], nil)
			if err != nil {
				return pqc.Principal{}, status.Errorf(codes.Unauthenticated, "invalid mTLS certificate: %v", err)
			}
			return p, nil
		}
	}
	// Mode B: short-lived ML-DSA-65 signed Bearer Token (L7 GRPCRoute / CDN).
	if tok := extractBearer(ctx); tok != "" && strings.HasPrefix(tok, "mldsa65.") {
		p, err := g.CA.VerifyBearerToken(tok)
		if err != nil {
			return pqc.Principal{}, status.Errorf(codes.Unauthenticated, "invalid bearer token: %v", err)
		}
		return p, nil
	}
	return pqc.Principal{}, status.Error(codes.Unauthenticated, "missing ML-DSA-65 mTLS certificate or bearer token")
}

func extractBearer(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return ""
	}
	v := strings.TrimSpace(vals[0])
	if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return ""
}

func (g *ControlGRPC) checkBootstrapToken(ctx context.Context, tok string) bool {
	if tok == "" {
		return false
	}
	if g.C.bootstrap != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(g.C.bootstrap)) == 1 {
		return true
	}
	return g.C.st.ConsumeRelayToken(ctx, store.HashToken(tok)) == nil
}

// Enroll implements K8s kubelet-style Bootstrap Token -> ML-DSA-65 CSR
// enrollment and seamless credential rotation.
func (g *ControlGRPC) Enroll(ctx context.Context, req *pb.EnrollRequest) (*pb.EnrollResponse, error) {
	var kindStr string
	switch req.Kind {
	case pb.ComponentKind_COMPONENT_RELAY:
		kindStr = "relay"
	case pb.ComponentKind_COMPONENT_EDGE:
		kindStr = "edge"
	default:
		return nil, status.Error(codes.InvalidArgument, "component kind must be relay or edge")
	}
	if !identity.ValidLabel(req.Name) {
		return nil, status.Errorf(codes.InvalidArgument, "invalid component name %q", req.Name)
	}
	if _, err := identity.ParsePublicKey(req.DataPublicKey); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "data_public_key must be a valid ML-DSA-65 public key: %v", err)
	}

	// Authenticate via either existing valid workload credential (rotation) or
	// Bootstrap Token (first enrollment / re-bootstrap), or pre-registered relay key.
	authenticated := false
	if p, err := g.authenticate(ctx); err == nil {
		if p.Kind != kindStr || p.Name != req.Name {
			return nil, status.Errorf(codes.PermissionDenied, "credential %s cannot enroll %s/%s", p.SPIFFEID, kindStr, req.Name)
		}
		authenticated = true
	}
	if !authenticated {
		if g.checkBootstrapToken(ctx, extractBearer(ctx)) {
			authenticated = true
		} else if kindStr == "relay" {
			// Allow pre-registered relay public key registered via Admin API.
			if r, err := g.C.st.GetRelayByKey(ctx, req.DataPublicKey); err == nil && r.Name == req.Name {
				authenticated = true
			}
		}
	}
	if !authenticated {
		return nil, status.Error(codes.Unauthenticated, "valid bootstrap token or existing ML-DSA-65 workload credential required")
	}

	// Register or refresh component record in PostgreSQL.
	switch kindStr {
	case "relay":
		reg := req.GetRelay()
		if reg == nil {
			return nil, status.Error(codes.InvalidArgument, "relay registration payload required")
		}
		if u, err := url.Parse(reg.Url); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, status.Error(codes.InvalidArgument, "relay.url must be an https URL")
		}
		if existing, err := g.C.st.GetRelay(ctx, req.Name); err == nil {
			if string(existing.PublicKey) != string(req.DataPublicKey) {
				return nil, status.Errorf(codes.AlreadyExists, "relay %q is registered with a different public key", req.Name)
			}
			_ = g.C.st.UpsertRelayByKey(ctx, store.Relay{Name: req.Name, PublicKey: req.DataPublicKey, URL: reg.Url, Transports: reg.Transports, STUN: reg.Stun})
		} else {
			if err := g.C.st.CreateRelay(ctx, store.Relay{Name: req.Name, PublicKey: req.DataPublicKey, URL: reg.Url, Transports: reg.Transports, STUN: reg.Stun}); err != nil {
				return nil, status.Errorf(codes.AlreadyExists, "register relay: %v", err)
			}
			g.C.log.Info("relay enrolled", "relay", req.Name, "url", reg.Url)
		}
		_ = g.C.st.TouchRelay(ctx, req.Name)
		_ = g.C.st.RenewComponentLease(ctx, "relay", req.Name, defaultLeaseTTL)
		if g.C.certs != nil {
			if r, err := g.C.st.GetRelay(ctx, req.Name); err == nil {
				g.C.certs.EnsureRelay(ctx, r, false)
			}
		}
	case "edge":
		internalURL := ""
		if er := req.GetEdge(); er != nil {
			internalURL = er.InternalUrl
		}
		if err := g.C.st.UpsertEdge(ctx, store.Edge{Name: req.Name, PublicKey: req.DataPublicKey, InternalURL: internalURL}); err != nil {
			return nil, status.Errorf(codes.Internal, "register edge: %v", err)
		}
		_ = g.C.st.RenewComponentLease(ctx, "edge", req.Name, defaultLeaseTTL)
		g.C.log.Info("edge enrolled", "edge", req.Name, "internal_url", internalURL)
	}

	// Sign ML-DSA-65 CSR and optionally issue short-lived bearer token.
	resp := &pb.EnrollResponse{
		SpiffeId:  pqc.SPIFFEID(g.CA.Domain, kindStr, req.Name),
		CaCertPem: g.CA.CertPEM,
	}
	if len(req.CsrDer) > 0 {
		certPEM, spiffe, exp, err := g.CA.SignWorkloadCSR(req.CsrDer, kindStr, req.Name, g.CertTTL)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "sign ML-DSA-65 CSR: %v", err)
		}
		resp.SpiffeId = spiffe
		resp.CertPem = certPEM
		resp.CertExpiresAt = uint64(exp.Unix())
	}
	if req.IssueBearer || len(req.CsrDer) == 0 {
		tok, exp, err := g.CA.IssueBearerToken(kindStr, req.Name, g.BearerTTL)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "issue bearer token: %v", err)
		}
		resp.BearerToken = tok
		resp.BearerExpiresAt = uint64(exp.Unix())
	}

	// Broadcast updated roster to all connected relays and edges (and refresh
	// workspaces so nodes learn about new edge public keys).
	go g.C.BroadcastRoster(context.Background())
	if kindStr == "edge" {
		go g.C.NotifyAllWorkspacesChanged(context.Background())
	}
	return resp, nil
}

// Lookup serves stateless queries with strict K8s-style RBAC isolation:
//   - system:relays: node, join, stream (HARD-DENIED from CertLookup / workspace wildcard keys!)
//   - system:edges:  stream (HTTP service only) and cert (HARD-DENIED from join & node!)
func (g *ControlGRPC) Lookup(ctx context.Context, req *pb.RelayLookup) (*pb.RelayAnswer, error) {
	p, err := g.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	switch q := req.Query.(type) {
	case *pb.RelayLookup_Node:
		if p.Group != pqc.GroupRelays {
			return nil, status.Errorf(codes.PermissionDenied, "%s is not allowed to perform node lookup", p.Group)
		}
	case *pb.RelayLookup_Join:
		if p.Group != pqc.GroupRelays {
			return nil, status.Errorf(codes.PermissionDenied, "%s is hard-denied from consuming join tokens", p.Group)
		}
	case *pb.RelayLookup_Cert:
		if p.Group != pqc.GroupEdges {
			return nil, status.Errorf(codes.PermissionDenied, "%s is hard-denied from reading workspace wildcard private keys", p.Group)
		}
	case *pb.RelayLookup_Stream:
		if p.Group == pqc.GroupEdges {
			if q.Stream == nil || q.Stream.Kind != pb.Kind_KIND_TCP || q.Stream.Proto != pb.Proto_PROTO_TLS {
				return nil, status.Errorf(codes.PermissionDenied, "%s may only lookup HTTP services", p.Group)
			}
		}
	default:
		return nil, status.Error(codes.InvalidArgument, "missing lookup query")
	}
	return g.C.Lookup(ctx, p.Name, req), nil
}

// ReportNodeMessage forwards node control-stream messages (system:relays ONLY).
func (g *ControlGRPC) ReportNodeMessage(ctx context.Context, req *pb.NodeMessage) (*pb.ReportAck, error) {
	p, err := g.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	if p.Group != pqc.GroupRelays {
		return nil, status.Errorf(codes.PermissionDenied, "%s is hard-denied from reporting node messages", p.Group)
	}
	g.C.HandleNodeMessage(ctx, p.Name, req)
	return &pb.ReportAck{Status: pb.Status_OK}, nil
}

// RenewLease refreshes component liveness and (for relays) node-to-relay
// locations in PostgreSQL, enforcing Node Authorizer self-only scoping.
func (g *ControlGRPC) RenewLease(ctx context.Context, req *pb.LeaseRequest) (*pb.LeaseResponse, error) {
	p, err := g.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	reqKind := ""
	switch req.Kind {
	case pb.ComponentKind_COMPONENT_RELAY:
		reqKind = "relay"
	case pb.ComponentKind_COMPONENT_EDGE:
		reqKind = "edge"
	}
	if reqKind != p.Kind || req.Name != p.Name {
		return nil, status.Errorf(codes.PermissionDenied, "node authorizer: %s may only renew its own lease", p.SPIFFEID)
	}
	ttl := time.Duration(req.TtlSeconds) * time.Second
	if ttl < minLeaseTTL {
		ttl = defaultLeaseTTL
	}
	if ttl > maxLeaseTTL {
		ttl = maxLeaseTTL
	}
	if err := g.C.st.RenewComponentLease(ctx, p.Kind, p.Name, ttl); err != nil {
		return nil, status.Errorf(codes.Internal, "renew lease: %v", err)
	}
	if p.Kind == "relay" {
		_ = g.C.st.TouchRelay(ctx, p.Name)
		g.C.ApplyRelayLease(ctx, p.Name, ttl, req.FullSync, req.OnlineNodes, req.NewlyOnline, req.NewlyOffline)
	}
	return &pb.LeaseResponse{
		ServerTime:        uint64(time.Now().Unix()),
		GrantedTtlSeconds: uint32(ttl / time.Second),
	}, nil
}

// Watch streams declarative control-plane updates to a relay or edge,
// enforcing strict per-group event filtering and cross-replica replay via
// PostgreSQL control_events + LISTEN/NOTIFY.
func (g *ControlGRPC) Watch(req *pb.WatchRequest, stream grpc.ServerStreamingServer[pb.WatchEvent]) error {
	ctx := stream.Context()
	p, err := g.authenticate(ctx)
	if err != nil {
		return err
	}
	reqKind := ""
	switch req.Kind {
	case pb.ComponentKind_COMPONENT_RELAY:
		reqKind = "relay"
	case pb.ComponentKind_COMPONENT_EDGE:
		reqKind = "edge"
	}
	if reqKind != p.Kind || req.Name != p.Name {
		return status.Errorf(codes.PermissionDenied, "node authorizer: %s may only watch its own events", p.SPIFFEID)
	}

	// Register watcher channel BEFORE snapshotting so no event is missed.
	wake := g.addWatcher()
	defer g.removeWatcher(wake)

	cursor := req.SinceVersion
	if cursor == 0 {
		if latest, err := g.C.st.LatestControlEventVersion(ctx); err == nil {
			cursor = latest
		}
		// Send initial state snapshot scoped strictly to this component's group.
		if err := g.sendInitialSnapshot(ctx, p, stream); err != nil {
			return err
		}
	}

	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()

	flush := func() error {
		for {
			recs, err := g.C.st.ListControlEventsSince(ctx, cursor, p.Kind, p.Name, 256)
			if err != nil {
				return err
			}
			if len(recs) == 0 {
				return nil
			}
			for _, rec := range recs {
				cursor = rec.Version
				if !g.eventAllowedFor(p, rec.Event) {
					continue
				}
				if err := stream.Send(rec.Event); err != nil {
					return err
				}
			}
		}
	}

	if err := flush(); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
			if err := flush(); err != nil {
				return err
			}
		case <-poll.C:
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

// eventAllowedFor enforces defense-in-depth RBAC filtering on WatchEvent.
func (g *ControlGRPC) eventAllowedFor(p pqc.Principal, ev *pb.WatchEvent) bool {
	if ev == nil {
		return false
	}
	switch ev.Event.(type) {
	case *pb.WatchEvent_WorkspaceCerts:
		// Hard isolation: ONLY system:edges may receive workspace wildcard certs.
		return p.Group == pqc.GroupEdges
	case *pb.WatchEvent_Deliver, *pb.WatchEvent_RelayCert, *pb.WatchEvent_RelayTlsCert:
		// Only system:relays receive node Deliver, RelayCert, and single-domain relay TLS cert.
		return p.Group == pqc.GroupRelays
	case *pb.WatchEvent_Invalidate, *pb.WatchEvent_Roster:
		return true
	default:
		return false
	}
}

func (g *ControlGRPC) sendInitialSnapshot(ctx context.Context, p pqc.Principal, stream grpc.ServerStreamingServer[pb.WatchEvent]) error {
	// 1. Roster of all registered/online relays and edges.
	if roster, err := g.C.BuildRoster(ctx); err == nil {
		if err := stream.Send(&pb.WatchEvent{Event: &pb.WatchEvent_Roster{Roster: roster}}); err != nil {
			return err
		}
	}
	wss, err := g.C.st.ListWorkspaces(ctx)
	if err != nil {
		return err
	}

	switch p.Group {
	case pqc.GroupRelays:
		r, err := g.C.st.GetRelay(ctx, p.Name)
		if err != nil {
			return status.Errorf(codes.NotFound, "relay %q not found", p.Name)
		}
		// Send per-workspace RelayCert (for /.well-known/agentd).
		for _, ws := range wss {
			if cert, err := g.C.relayCert(ws, r); err == nil {
				if err := stream.Send(&pb.WatchEvent{Event: &pb.WatchEvent_RelayCert{RelayCert: cert}}); err != nil {
					return err
				}
			}
		}
		// Send this relay's own single-domain public TLS cert (never workspace wildcards!).
		if tc := g.C.relayTLSCertEvent(ctx, r); tc != nil {
			if err := stream.Send(&pb.WatchEvent{Event: &pb.WatchEvent_RelayTlsCert{RelayTlsCert: tc}}); err != nil {
				return err
			}
		}
	case pqc.GroupEdges:
		// Send all workspace wildcard TLS certs to Edge (memory only).
		certs := &pb.WorkspaceCerts{}
		for _, ws := range wss {
			if wc := g.C.workspaceCert(ctx, ws); wc != nil {
				certs.Certs = append(certs.Certs, wc)
			}
		}
		if len(certs.Certs) > 0 {
			if err := stream.Send(&pb.WatchEvent{Event: &pb.WatchEvent_WorkspaceCerts{WorkspaceCerts: certs}}); err != nil {
				return err
			}
		}
	}
	return nil
}

// EnsureControlCA loads or initializes the ML-DSA-65 control-plane CA in PostgreSQL.
func EnsureControlCA(ctx context.Context, st *store.Store, domain string) (*pqc.CA, error) {
	certPEM, seed, err := st.ControlCA(ctx)
	if err == nil {
		return pqc.LoadCA(domain, certPEM, seed)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	ca, seed, err := pqc.GenerateCA(domain)
	if err != nil {
		return nil, err
	}
	if err := st.SetControlCA(ctx, ca.CertPEM, seed); err != nil {
		return nil, err
	}
	// Re-read in case another replica raced us to insert id=1.
	certPEM, seed, err = st.ControlCA(ctx)
	if err != nil {
		return nil, err
	}
	return pqc.LoadCA(domain, certPEM, seed)
}
