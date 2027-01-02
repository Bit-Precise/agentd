package control

import (
	"context"
	"crypto/subtle"
	"errors"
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

func (g *ControlGRPC) checkEdgeBootstrapToken(tok string) bool {
	return tok != "" && g.C.bootstrap != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(g.C.bootstrap)) == 1
}

// Enroll implements K8s kubelet-style Bootstrap Token -> ML-DSA-65 CSR
// enrollment and seamless credential rotation.
//
//   - Relays enroll with a one-time relay_token strictly bound to a pre-registered
//     relay (created via POST /api/v1/admin/relays after domain readiness check).
//     agentserver atomically consumes the token, binds the relay's generated
//     ML-DSA-65 public key, and returns authoritative relay_name/relay_domain/relay_url.
//   - Edges (stateless control-plane sibling replicas) enroll with the cluster
//     bootstrap token or rotate with their existing ML-DSA-65 SPIFFE credential.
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
	if _, err := identity.ParsePublicKey(req.DataPublicKey); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "data_public_key must be a valid ML-DSA-65 public key: %v", err)
	}

	name := strings.TrimSpace(req.Name)
	var relayRec store.Relay
	var edgeRec store.Edge

	switch kindStr {
	case "relay":
		authenticated := false
		// 1. Existing valid SPIFFE credential (seamless rotation).
		if p, err := g.authenticate(ctx); err == nil {
			if p.Kind != "relay" {
				return nil, status.Errorf(codes.PermissionDenied, "credential %s cannot enroll relay", p.SPIFFEID)
			}
			if name != "" && p.Name != name {
				return nil, status.Errorf(codes.PermissionDenied, "credential %s cannot enroll relay/%s", p.SPIFFEID, name)
			}
			name = p.Name
			r, err := g.C.st.GetRelay(ctx, name)
			if err != nil {
				return nil, status.Errorf(codes.NotFound, "relay %q not found", name)
			}
			relayRec = r
			authenticated = true
		}
		// 2. Bound one-time relay join token (from POST /api/v1/admin/relays or /relays/{id}/tokens).
		if !authenticated {
			if bearer := extractBearer(ctx); bearer != "" {
				boundName, err := g.C.st.ConsumeRelayToken(ctx, store.HashToken(bearer))
				if err == nil {
					if name != "" && name != boundName {
						return nil, status.Errorf(codes.PermissionDenied, "join token is bound to relay %q, not %q", boundName, name)
					}
					name = boundName
					r, rerr := g.C.st.GetRelay(ctx, name)
					if rerr != nil {
						return nil, status.Errorf(codes.NotFound, "bound relay %q not found", name)
					}
					relayRec = r
					authenticated = true
				}
			}
		}
		// 3. Reconnect with already-bound ML-DSA-65 public key (e.g. pod restart
		//    keeping its persistent relay.key Secret without needing a new join token).
		if !authenticated {
			if r, err := g.C.st.GetRelayByKey(ctx, req.DataPublicKey); err == nil {
				if name == "" || r.Name == name {
					name = r.Name
					relayRec = r
					authenticated = true
				}
			}
		}
		if !authenticated {
			return nil, status.Error(codes.Unauthenticated, "valid bound relay join token or existing ML-DSA-65 workload credential required")
		}

		// Re-check that the relay's bound domain is still ready before issuing credentials
		// (only skip if already bound and active to avoid breaking rotation during transient DNS outage).
		domain := relayRec.Domain
		if domain == "" {
			domain = RelayHost(relayRec.URL)
		}
		if len(relayRec.PublicKey) == 0 && g.C.certs != nil {
			if err := g.C.certs.ValidateDomainReady(ctx, domain); err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "relay domain %q is not ready: %v", domain, err)
			}
		}

		// Bind ML-DSA-65 public key onto the pre-registered relay record (status -> cert_pending).
		var transports map[string]string
		var stun string
		if reg := req.GetRelay(); reg != nil {
			transports = reg.Transports
			stun = reg.Stun
		}
		if bound, err := g.C.st.BindRelayKey(ctx, name, req.DataPublicKey, transports, stun); err != nil {
			return nil, status.Errorf(codes.AlreadyExists, "bind relay key: %v", err)
		} else {
			relayRec = bound
		}
		_ = g.C.st.TouchRelay(ctx, name)
		_ = g.C.st.RenewComponentLease(ctx, "relay", name, defaultLeaseTTL, false)
		g.C.log.Info("relay enrolled", "relay", name, "domain", relayRec.Domain, "url", relayRec.URL)
		if g.C.certs != nil {
			g.C.certs.EnsureRelay(ctx, relayRec, false)
		}

	case "edge":
		internalURL := ""
		if er := req.GetEdge(); er != nil {
			internalURL = strings.TrimSpace(er.InternalUrl)
		}
		authenticated := false
		boundMode := false

		// 1. Existing valid SPIFFE credential (seamless rotation).
		if p, err := g.authenticate(ctx); err == nil {
			if p.Kind != "edge" {
				return nil, status.Errorf(codes.PermissionDenied, "credential %s cannot enroll edge", p.SPIFFEID)
			}
			if name != "" && p.Name != name {
				return nil, status.Errorf(codes.PermissionDenied, "credential %s cannot enroll edge/%s", p.SPIFFEID, name)
			}
			name = p.Name
			if existing, gerr := g.C.st.GetEdge(ctx, name); gerr == nil {
				edgeRec = existing
				boundMode = true
			}
			authenticated = true
		}

		// 2. Bound one-time edge join token (from POST /api/v1/admin/edges or /edges/{id}/tokens).
		if !authenticated {
			if bearer := extractBearer(ctx); bearer != "" {
				if boundName, err := g.C.st.ConsumeEdgeToken(ctx, store.HashToken(bearer)); err == nil {
					if name != "" && name != boundName {
						return nil, status.Errorf(codes.PermissionDenied, "join token is bound to edge %q, not %q", boundName, name)
					}
					name = boundName
					e, eerr := g.C.st.GetEdge(ctx, name)
					if eerr != nil {
						return nil, status.Errorf(codes.NotFound, "bound edge %q not found", name)
					}
					edgeRec = e
					boundMode = true
					authenticated = true
				}
			}
		}

		// 3. Reconnect with already-bound ML-DSA-65 public key (e.g. pod restart
		//    or horizontal sibling replicas sharing the site's persistent edge.key Secret).
		if !authenticated {
			if e, err := g.C.st.GetEdgeByKey(ctx, req.DataPublicKey); err == nil {
				if name == "" || e.Name == name {
					name = e.Name
					edgeRec = e
					boundMode = true
					authenticated = true
				}
			}
		}

		// 4. Legacy shared bootstrap token (bundled single-cluster deployments / tests).
		if !authenticated && g.checkEdgeBootstrapToken(extractBearer(ctx)) {
			authenticated = true
		}

		if !authenticated {
			return nil, status.Error(codes.Unauthenticated, "valid bound edge join token, bootstrap token, or existing ML-DSA-65 workload credential required")
		}
		if !identity.ValidLabel(name) {
			return nil, status.Errorf(codes.InvalidArgument, "invalid component name %q", name)
		}

		if boundMode {
			bound, err := g.C.st.BindEdgeKey(ctx, name, req.DataPublicKey, internalURL)
			if err != nil {
				return nil, status.Errorf(codes.AlreadyExists, "bind edge key: %v", err)
			}
			edgeRec = bound
			_ = g.C.st.TouchEdge(ctx, name)
		} else {
			if err := g.C.st.UpsertEdge(ctx, store.Edge{Name: name, PublicKey: req.DataPublicKey, InternalURL: internalURL}); err != nil {
				return nil, status.Errorf(codes.Internal, "register edge: %v", err)
			}
			if e, err := g.C.st.GetEdge(ctx, name); err == nil {
				edgeRec = e
			} else {
				edgeRec = store.Edge{Name: name, PublicKey: req.DataPublicKey, InternalURL: internalURL}
			}
		}
		_ = g.C.st.RenewComponentLease(ctx, "edge", name, defaultLeaseTTL, true)
		g.C.log.Info("edge enrolled", "edge", name, "internal_url", edgeRec.InternalURL)
	}

	// Sign ML-DSA-65 CSR and optionally issue short-lived bearer token.
	resp := &pb.EnrollResponse{
		SpiffeId:  pqc.SPIFFEID(g.CA.Domain, kindStr, name),
		CaCertPem: g.CA.CertPEM,
	}
	if kindStr == "relay" {
		resp.RelayName = relayRec.Name
		resp.RelayDomain = relayRec.Domain
		if resp.RelayDomain == "" {
			resp.RelayDomain = RelayHost(relayRec.URL)
		}
		resp.RelayUrl = relayRec.URL
	} else if kindStr == "edge" {
		resp.EdgeName = edgeRec.Name
		resp.EdgeInternalUrl = edgeRec.InternalURL
	}
	if len(req.CsrDer) > 0 {
		certPEM, spiffe, exp, err := g.CA.SignWorkloadCSR(req.CsrDer, kindStr, name, g.CertTTL)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "sign ML-DSA-65 CSR: %v", err)
		}
		resp.SpiffeId = spiffe
		resp.CertPem = certPEM
		resp.CertExpiresAt = uint64(exp.Unix())
	}
	if req.IssueBearer || len(req.CsrDer) == 0 {
		tok, exp, err := g.CA.IssueBearerToken(kindStr, name, g.BearerTTL)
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
	return g.C.Lookup(ctx, p.Kind, p.Name, req), nil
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
	ready := req.Ready
	if p.Kind == "edge" {
		ready = true
	}
	prevReady := false
	if p.Kind == "edge" {
		if req.FullSync || len(req.ConnectedPeers) > 0 || len(req.FailedPeers) > 0 || len(req.PeerRttMs) > 0 {
			g.C.RecordEdgePeerState(ctx, p.Name, req.ConnectedPeers, req.FailedPeers, req.PeerRttMs)
		}
	}
	if p.Kind == "relay" {
		prevReady = g.C.RelayReady(p.Name)
	}
	if err := g.C.st.RenewComponentLease(ctx, p.Kind, p.Name, ttl, ready); err != nil {
		return nil, status.Errorf(codes.Internal, "renew lease: %v", err)
	}
	if p.Kind == "edge" {
		if req.FullSync || len(req.ConnectedPeers) > 0 || len(req.FailedPeers) > 0 || len(req.PeerRttMs) > 0 {
			g.C.RecordEdgePeerState(ctx, p.Name, req.ConnectedPeers, req.FailedPeers, req.PeerRttMs)
		}
	}
	if p.Kind == "relay" {
		_ = g.C.st.TouchRelay(ctx, p.Name)
		_ = g.C.st.SetRelayReady(ctx, p.Name, ready)
		g.C.ApplyRelayLease(ctx, p.Name, ttl, req.FullSync, req.OnlineNodes, req.NewlyOnline, req.NewlyOffline)
		if req.FullSync || len(req.ConnectedPeers) > 0 || len(req.FailedPeers) > 0 || len(req.PeerRttMs) > 0 {
			g.C.RecordRelayPeerState(ctx, p.Name, req.ConnectedPeers, req.FailedPeers, req.PeerRttMs)
		}
		if prevReady != ready {
			go g.C.BroadcastRoster(context.Background())
			if ready {
				go g.C.NotifyAllWorkspacesChanged(context.Background())
			}
		}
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
	case *pb.WatchEvent_Deliver, *pb.WatchEvent_RelayCert, *pb.WatchEvent_RelayTlsCert, *pb.WatchEvent_PeerDial:
		// Only system:relays receive node Deliver, RelayCert, single-domain relay TLS cert, and peer reverse-dial commands.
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
