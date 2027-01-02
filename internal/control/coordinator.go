package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"agentd/internal/identity"
	"agentd/internal/routes"
	"agentd/internal/store"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// Answer TTLs (protocol 5.8).
const (
	ttlOK    = 60
	ttlError = 30
)

// Options configure a Coordinator.
type Options struct {
	Store     *store.Store
	ServerKey identity.PrivateKey
	Certs     *CertManager
	Logger    *slog.Logger
	// RelayBootstrapToken lets relays and edges self-enroll with a shared
	// bootstrap secret; empty disables shared bootstrap enrollment.
	RelayBootstrapToken string
	// PushDelay debounces workspace-wide pushes.
	PushDelay time.Duration
	// RelayCertTTL is the relay certificate lifetime (default 30 days).
	RelayCertTTL time.Duration
}

// Coordinator holds stateless agentserver coordination logic on top of
// PostgreSQL (leases, control_events + LISTEN/NOTIFY, entities).
type Coordinator struct {
	st        *store.Store
	key       identity.PrivateKey
	certs     *CertManager
	log       *slog.Logger
	bootstrap string
	pushDelay time.Duration
	relayTTL  time.Duration
	started   time.Time

	mu             sync.Mutex
	timers         map[string]*time.Timer
	issued         map[string]time.Time // node key -> when its membership certs were last issued
	relayIssued    map[string]time.Time // relay name -> when its workspace relay certs were last pushed
	peerReverseAt  map[string]time.Time // "dialer->target" -> last PeerDialCommand dispatch time
	peerLastWinner map[string]string    // "a|b" -> last dialer that succeeded or was instructed
	localWake      func()
}

// New creates a Coordinator.
func New(o Options) *Coordinator {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.PushDelay == 0 {
		o.PushDelay = 100 * time.Millisecond
	}
	if o.RelayCertTTL == 0 {
		o.RelayCertTTL = wire.RelayCertTTL
	}
	c := &Coordinator{
		st:             o.Store,
		key:            o.ServerKey,
		certs:          o.Certs,
		log:            o.Logger,
		bootstrap:      o.RelayBootstrapToken,
		pushDelay:      o.PushDelay,
		relayTTL:       o.RelayCertTTL,
		started:        time.Now(),
		timers:         map[string]*time.Timer{},
		issued:         map[string]time.Time{},
		relayIssued:    map[string]time.Time{},
		peerReverseAt:  map[string]time.Time{},
		peerLastWinner: map[string]string{},
	}
	if c.certs != nil {
		c.certs.onReady = c.pushCertsForWorkspace
		c.certs.onRelayReady = c.pushRelayTLSCert
	}
	return c
}

func (c *Coordinator) setLocalWakeup(fn func()) {
	c.mu.Lock()
	c.localWake = fn
	c.mu.Unlock()
}

func (c *Coordinator) emitEvent(ctx context.Context, targetKind, targetName, workspace string, ev *pb.WatchEvent) {
	if c.st == nil || ev == nil {
		return
	}
	if _, err := c.st.AppendControlEvent(ctx, targetKind, targetName, workspace, ev); err != nil {
		c.log.Error("append control event", "target_kind", targetKind, "target_name", targetName, "err", err)
		return
	}
	c.mu.Lock()
	wake := c.localWake
	c.mu.Unlock()
	if wake != nil {
		wake()
	}
}

// Store exposes the store (admin API, tests).
func (c *Coordinator) Store() *store.Store { return c.st }

// PublicKey is agentserver's own ML-DSA-65 public key.
func (c *Coordinator) PublicKey() []byte { return identity.Public(c.key) }

// ---------------------------------------------------------------- roles

var roleByName = map[string]pb.Role{
	"ingress":   pb.Role_ROLE_INGRESS,
	"egress":    pb.Role_ROLE_EGRESS,
	"service":   pb.Role_ROLE_SERVICE,
	"submitter": pb.Role_ROLE_SUBMITTER,
	"executor":  pb.Role_ROLE_EXECUTOR,
}

// AllRoles lists role names in display order.
var AllRoles = []string{"ingress", "submitter", "egress", "service", "executor"}

func pbRoles(names []string) []pb.Role {
	if len(names) == 0 {
		names = AllRoles
	}
	out := make([]pb.Role, 0, len(names))
	for _, n := range names {
		if r, ok := roleByName[n]; ok {
			out = append(out, r)
		}
	}
	return out
}

func hasProviderRole(n store.Node) bool {
	return n.HasRole("egress") || n.HasRole("service") || n.HasRole("executor")
}

// ---------------------------------------------------------------- online state (PostgreSQL Lease backed)

func (c *Coordinator) isOnline(key []byte) bool {
	ok, _ := c.NodeOnline(key)
	return ok
}

func (c *Coordinator) onlineIn(ws string) [][]byte {
	leases, err := c.st.ListActiveNodeLeases(context.Background(), ws)
	if err != nil {
		return nil
	}
	out := make([][]byte, 0, len(leases))
	for _, l := range leases {
		out = append(out, l.NodeKey)
	}
	return out
}

// ---------------------------------------------------------------- delivery & broadcast

// deliver signs msg with the workspace key and emits a Deliver WatchEvent to
// the relay currently holding the node's lease.
func (c *Coordinator) deliver(ws store.Workspace, node []byte, msg *pb.ControlMessage) {
	ctx := context.Background()
	lease, err := c.st.GetNodeLease(ctx, node)
	if err != nil {
		return
	}
	s, err := wire.SignControl(ws.PrivateKey, node, msg, time.Now())
	if err != nil {
		c.log.Error("sign control message", "err", err)
		return
	}
	c.emitEvent(ctx, "relay", lease.RelayName, ws.BaseDomain, &pb.WatchEvent{
		Event: &pb.WatchEvent_Deliver{Deliver: &pb.Deliver{Identity: node, Signed: s}},
	})
}

// invalidate tells every relay and edge to drop cached answers for ws (and
// kicks any removed nodes from their relays).
func (c *Coordinator) invalidate(ws store.Workspace, removed ...[]byte) {
	c.emitEvent(context.Background(), "all", "", ws.BaseDomain, &pb.WatchEvent{
		Event: &pb.WatchEvent_Invalidate{Invalidate: &pb.RelayInvalidate{Workspace: ws.BaseDomain, Removed: removed}},
	})
}

// Changed records that something in a workspace changed: all relays and edges
// drop cached answers, relays get fresh RelayCerts, and online members receive
// a fresh signed Welcome (debounced).
func (c *Coordinator) Changed(ctx context.Context, wsName string) {
	ws, err := c.st.GetWorkspace(ctx, wsName)
	if err != nil {
		return
	}
	c.invalidate(ws)
	// Ensure all registered relays have a RelayCert for newly created/updated workspaces.
	if relays, err := c.st.ListRelays(ctx); err == nil {
		for _, r := range relays {
			if cert, err := c.relayCert(ws, r); err == nil {
				c.emitEvent(ctx, "relay", r.Name, ws.BaseDomain, &pb.WatchEvent{
					Event: &pb.WatchEvent_RelayCert{RelayCert: cert},
				})
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.timers[wsName]; t != nil {
		t.Stop()
	}
	c.timers[wsName] = time.AfterFunc(c.pushDelay, func() { c.pushWelcomes(context.Background(), wsName) })
}

// NotifyAllWorkspacesChanged refreshes Welcome messages across every workspace
// (e.g., when an independent Edge enrolls or leaves so service nodes update
// their trusted edge key set).
func (c *Coordinator) NotifyAllWorkspacesChanged(ctx context.Context) {
	wss, err := c.st.ListWorkspaces(ctx)
	if err != nil {
		return
	}
	for _, ws := range wss {
		c.Changed(ctx, ws.Name)
	}
}

func (c *Coordinator) pushWelcomes(ctx context.Context, wsName string) {
	ws, err := c.st.GetWorkspace(ctx, wsName)
	if err != nil {
		return
	}
	for _, key := range c.onlineIn(wsName) {
		n, _, err := c.st.GetNodeByKey(ctx, key)
		if err != nil {
			continue
		}
		w, err := c.buildWelcome(ctx, ws, n)
		if err != nil {
			c.log.Error("build welcome", "node", n.Name, "err", err)
			continue
		}
		c.deliver(ws, key, &pb.ControlMessage{Msg: &pb.ControlMessage_Welcome{Welcome: w}})
	}
}

// presence broadcasts a node's online state to the other online members.
func (c *Coordinator) presence(ctx context.Context, wsName string, key []byte, online bool) {
	ws, err := c.st.GetWorkspace(ctx, wsName)
	if err != nil {
		return
	}
	for _, other := range c.onlineIn(wsName) {
		if bytes.Equal(other, key) {
			continue
		}
		c.deliver(ws, other, &pb.ControlMessage{Msg: &pb.ControlMessage_Update{Update: &pb.Update{Presence: []*pb.Presence{{Identity: key, Online: online}}}}})
	}
}

// notify sends a Notice to one node.
func (c *Coordinator) notify(ws store.Workspace, key []byte, n *pb.Notice) {
	c.deliver(ws, key, &pb.ControlMessage{Msg: &pb.ControlMessage_Notice{Notice: n}})
}

// BuildRoster returns all registered relays and edges annotated with their live
// PostgreSQL lease status.
func (c *Coordinator) BuildRoster(ctx context.Context) (*pb.RosterUpdate, error) {
	relays, err := c.st.ListRelays(ctx)
	if err != nil {
		return nil, err
	}
	relayLeases, _ := c.st.ActiveComponentLeases(ctx, "relay")
	edges, err := c.st.ListEdges(ctx)
	if err != nil {
		return nil, err
	}
	edgeLeases, _ := c.st.ActiveComponentLeases(ctx, "edge")

	out := &pb.RosterUpdate{}
	for _, r := range relays {
		if len(r.PublicKey) == 0 {
			continue
		}
		lease, online := relayLeases[r.Name]
		out.Relays = append(out.Relays, &pb.RelayPeerInfo{
			Name:       r.Name,
			PublicKey:  r.PublicKey,
			Url:        r.URL,
			Transports: r.Transports,
			Stun:       r.STUN,
			Online:     online,
			Ready:      online && lease.Ready,
		})
	}
	for _, e := range edges {
		if len(e.PublicKey) == 0 {
			continue
		}
		_, online := edgeLeases[e.Name]
		out.Edges = append(out.Edges, &pb.EdgePeerInfo{
			Name:        e.Name,
			PublicKey:   e.PublicKey,
			InternalUrl: e.InternalURL,
			Online:      online,
		})
	}
	return out, nil
}

// BroadcastRoster pushes the latest relay & edge roster to every watching component.
func (c *Coordinator) BroadcastRoster(ctx context.Context) {
	roster, err := c.BuildRoster(ctx)
	if err != nil {
		return
	}
	c.emitEvent(ctx, "all", "", "", &pb.WatchEvent{
		Event: &pb.WatchEvent_Roster{Roster: roster},
	})
}

// ApplyRelayLease reconciles a relay's reported online nodes into PostgreSQL,
// notifies other workspace members of presence changes, and kicks stale
// sessions when a node migrates between relays.
func (c *Coordinator) ApplyRelayLease(ctx context.Context, relayName string, ttl time.Duration, fullSync bool, allKeys, newlyOnline, newlyOffline [][]byte) {
	becameOn, becameOff, movedFrom, err := c.st.SyncRelayNodeLeases(ctx, relayName, ttl, fullSync, allKeys, newlyOnline, newlyOffline)
	if err != nil {
		c.log.Error("sync relay node leases", "relay", relayName, "err", err)
		return
	}
	for _, k := range becameOn {
		n, ws, err := c.st.GetNodeByKey(ctx, k)
		if err != nil {
			continue
		}
		_ = c.st.TouchNode(ctx, k)
		c.log.Info("node online", "workspace", ws.Name, "node", n.Name, "relay", relayName)
		c.presence(ctx, ws.Name, k, true)
		c.invalidate(ws)
	}
	for _, k := range becameOff {
		_, ws, err := c.st.GetNodeByKey(ctx, k)
		if err != nil {
			continue
		}
		_ = c.st.TouchNode(ctx, k)
		c.presence(ctx, ws.Name, k, false)
		c.invalidate(ws)
	}
	// When a node migrated from oldRelay to relayName, tell oldRelay to drop
	// the stale session and broadcast cache invalidation so Edge/Relays learn
	// the new target_relay immediately.
	for oldRelay, keys := range movedFrom {
		byWS := map[string][][]byte{}
		for _, k := range keys {
			if _, ws, err := c.st.GetNodeByKey(ctx, k); err == nil {
				byWS[ws.BaseDomain] = append(byWS[ws.BaseDomain], k)
			}
		}
		for wsDomain, wsKeys := range byWS {
			c.emitEvent(ctx, "relay", oldRelay, wsDomain, &pb.WatchEvent{
				Event: &pb.WatchEvent_Invalidate{Invalidate: &pb.RelayInvalidate{Workspace: wsDomain, Removed: wsKeys}},
			})
			c.emitEvent(ctx, "all", "", wsDomain, &pb.WatchEvent{
				Event: &pb.WatchEvent_Invalidate{Invalidate: &pb.RelayInvalidate{Workspace: wsDomain}},
			})
		}
	}
}

// ---------------------------------------------------------------- welcome

func (c *Coordinator) fqdn(ws store.Workspace, name string) string { return name + "." + ws.BaseDomain }

func (c *Coordinator) certReady(ctx context.Context, ws store.Workspace) bool {
	cert, err := c.st.GetCert(ctx, ws.Name)
	return err == nil && cert.State != "pending" && len(cert.ChainPEM) > 0
}

func (c *Coordinator) pbService(ctx context.Context, ws store.Workspace, sv store.Service, nodeKey []byte, certReady bool) *pb.Service {
	out := &pb.Service{Name: sv.Name, Fqdn: c.fqdn(ws, sv.Name), NodeIdentity: nodeKey, State: pb.ServiceState_STATE_READY}
	if sv.Proto == "ssh" {
		out.Proto, out.Port = pb.Proto_PROTO_SSH, 22
	} else {
		out.Proto, out.Port = pb.Proto_PROTO_HTTP, 443
		if !certReady {
			out.State = pb.ServiceState_STATE_CERT_PENDING
		}
	}
	return out
}

// renderInput gathers what Render needs for a workspace.
func (c *Coordinator) renderInput(ctx context.Context, ws store.Workspace) (RenderInput, []Statement, error) {
	in := RenderInput{WorkspaceKey: ws.PublicKey, Nodes: map[string][]byte{}, Groups: map[string][]byte{}, Services: map[string]string{}}
	nodes, err := c.st.ListNodes(ctx, ws.Name)
	if err != nil {
		return in, nil, err
	}
	for _, n := range nodes {
		in.Nodes[n.Name] = n.PublicKey
	}
	groups, err := c.st.ListGroups(ctx, ws.Name)
	if err != nil {
		return in, nil, err
	}
	for _, g := range groups {
		in.Groups[g.Name] = g.PublicKey
	}
	svcs, err := c.st.ListServices(ctx, ws.Name)
	if err != nil {
		return in, nil, err
	}
	for _, s := range svcs {
		in.Services[s.Name] = s.Node
	}
	recs, err := c.st.ListPolicies(ctx, ws.Name)
	if err != nil {
		return in, nil, err
	}
	stmts := make([]Statement, 0, len(recs))
	for _, r := range recs {
		var s Statement
		if json.Unmarshal(r.Statement, &s) == nil {
			stmts = append(stmts, s)
		}
	}
	return in, stmts, nil
}

// renderedPolicy returns the server-rendered policy of one node.
func (c *Coordinator) renderedPolicy(ctx context.Context, ws store.Workspace, node string) (*pb.Policy, error) {
	in, stmts, err := c.renderInput(ctx, ws)
	if err != nil {
		return nil, err
	}
	p := Render(stmts, in)[node]
	if p == nil {
		p = &pb.Policy{}
	}
	return p, nil
}

// effectivePolicy is the policy the control plane prechecks a role against:
// the rendered one for server-managed roles, the advertised one otherwise.
func (c *Coordinator) effectivePolicy(ctx context.Context, ws store.Workspace, n store.Node, role string) (*pb.Policy, error) {
	if n.PolicySources[role] == "server" {
		return c.renderedPolicy(ctx, ws, n.Name)
	}
	if n.AdvertisedPolicy == nil {
		return &pb.Policy{}, nil
	}
	return n.AdvertisedPolicy, nil
}

// policyUpdate renders a node's policy, bumping its version when it changed.
func (c *Coordinator) policyUpdate(ctx context.Context, ws store.Workspace, n store.Node) (*pb.PolicyUpdate, error) {
	p, err := c.renderedPolicy(ctx, ws, n.Name)
	if err != nil {
		return nil, err
	}
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	sum := sha256.Sum256(b)
	version := n.PolicyVersion
	if version == 0 || !bytes.Equal(sum[:], n.PolicyHash) {
		version++
		if err := c.st.SetPolicyVersion(ctx, ws.Name, n.Name, version, sum[:]); err != nil {
			return nil, err
		}
	}
	return &pb.PolicyUpdate{Version: version, Policy: p}, nil
}

// memberships issues fresh workspace and group certificates for a node.
func (c *Coordinator) memberships(ctx context.Context, ws store.Workspace, n store.Node, groups []store.Group) []*pb.MembershipCert {
	now := time.Now()
	var out []*pb.MembershipCert
	if cert, err := wire.IssueMembership(ws.PrivateKey, n.PublicKey, ws.BaseDomain, "", now, wire.MembershipTTL); err == nil {
		out = append(out, cert)
	}
	for _, g := range groups {
		for _, m := range g.Members {
			if m == n.Name {
				if cert, err := wire.IssueMembership(g.PrivateKey, n.PublicKey, ws.BaseDomain, g.Name, now, wire.MembershipTTL); err == nil {
					out = append(out, cert)
				}
			}
		}
	}
	c.mu.Lock()
	c.issued[string(n.PublicKey)] = now
	c.mu.Unlock()
	return out
}

// relayCert issues the workspace's certificate for a relay.
func (c *Coordinator) relayCert(ws store.Workspace, r store.Relay) (*pb.RelayCert, error) {
	if len(r.PublicKey) == 0 {
		return nil, errors.New("relay has not bound a public key yet")
	}
	now := time.Now()
	urls := map[string]string{}
	base := strings.TrimSuffix(r.URL, "/")
	tr := r.Transports
	if len(tr) == 0 {
		tr = map[string]string{"ws": "/ws", "httpupgrade": "/up", "xhttp": "/x"}
	}
	for k, p := range tr {
		urls[k] = base + p
	}
	return wire.IssueRelayCert(ws.PrivateKey, &pb.RelayCertBody{
		Identity:  r.PublicKey,
		Name:      r.Name,
		Urls:      urls,
		Stun:      r.STUN,
		IssuedAt:  uint64(now.Unix()),
		ExpiresAt: uint64(now.Add(c.relayTTL).Unix()),
		Workspace: ws.BaseDomain,
	})
}

func groupsOf(groups []store.Group, node string) []string {
	var out []string
	for _, g := range groups {
		for _, m := range g.Members {
			if m == node {
				out = append(out, g.Name)
			}
		}
	}
	return out
}

// buildWelcome assembles the full state for one node (protocol 5.2).
// Trusted independent Edge public keys are placed in Welcome.Edges and NEVER
// mixed into Welcome.Relays.
func (c *Coordinator) buildWelcome(ctx context.Context, ws store.Workspace, n store.Node) (*pb.Welcome, error) {
	nodes, err := c.st.ListNodes(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	groups, err := c.st.ListGroups(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	svcs, err := c.st.ListServices(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	keyOf := map[string][]byte{}
	dir := &pb.Directory{Version: ws.DirectoryVersion, WorkspaceIdentity: ws.PublicKey}
	for _, m := range nodes {
		keyOf[m.Name] = m.PublicKey
		dir.Members = append(dir.Members, &pb.Member{
			Identity: m.PublicKey,
			Name:     m.Name,
			RoleCaps: pbRoles(m.RoleCaps),
			Online:   c.isOnline(m.PublicKey),
			JoinedAt: uint64(m.JoinedAt.Unix()),
		})
	}
	for _, g := range groups {
		pg := &pb.Group{Identity: g.PublicKey, Name: g.Name}
		for _, m := range g.Members {
			pg.Members = append(pg.Members, keyOf[m])
		}
		dir.Groups = append(dir.Groups, pg)
	}
	w := &pb.Welcome{
		Directory: dir,
		Self:      &pb.Self{Identity: n.PublicKey, Name: n.Name, Workspace: ws.BaseDomain, RoleCaps: pbRoles(n.RoleCaps)},
	}
	ready := c.certReady(ctx, ws)
	for _, sv := range svcs {
		w.Services = append(w.Services, c.pbService(ctx, ws, sv, keyOf[sv.Node], ready))
	}
	if n.HasRole("ingress") {
		table, err := c.st.GetRouteTable(ctx, ws.Name)
		if err != nil {
			return nil, err
		}
		w.Routes = table.RenderIngress(routes.Requester{Name: n.Name, Groups: groupsOf(groups, n.Name), Key: n.PublicKey})
	}
	if n.HasRole("submitter") {
		for _, m := range nodes {
			if m.Executor != nil && m.HasRole("executor") {
				w.Executors = append(w.Executors, &pb.ExecutorInfo{
					Identity:    m.PublicKey,
					Description: m.Executor.Description,
					Tools:       m.Executor.Tools,
					Online:      c.isOnline(m.PublicKey),
				})
			}
		}
	}
	if hasProviderRole(n) {
		if w.Policy, err = c.policyUpdate(ctx, ws, n); err != nil {
			return nil, err
		}
	}
	w.Memberships = c.memberships(ctx, ws, n, groups)
	if relays, err := c.st.ListRelays(ctx); err == nil {
		relayLeases, _ := c.st.ActiveComponentLeases(ctx, "relay")
		for _, relay := range relays {
			if len(relay.PublicKey) == 0 {
				continue
			}
			lease, online := relayLeases[relay.Name]
			if !online || !lease.Ready {
				continue
			}
			if rc, err := c.relayCert(ws, relay); err == nil {
				w.Relays = append(w.Relays, rc)
			}
		}
	}
	if edges, err := c.st.ListEdges(ctx); err == nil {
		for _, e := range edges {
			if len(e.PublicKey) == 0 {
				continue
			}
			w.Edges = append(w.Edges, e.PublicKey)
		}
	}
	return w, nil
}

// signedWelcome builds and signs a Welcome for a node.
func (c *Coordinator) signedWelcome(ctx context.Context, ws store.Workspace, n store.Node) (*pb.Signed, error) {
	w, err := c.buildWelcome(ctx, ws, n)
	if err != nil {
		return nil, err
	}
	return wire.SignControl(ws.PrivateKey, n.PublicKey, &pb.ControlMessage{Msg: &pb.ControlMessage_Welcome{Welcome: w}}, time.Now())
}

// ---------------------------------------------------------------- certificates push (strict group isolation)

// errNoRelay means no relay is registered yet.
var errNoRelay = errors.New("no relay is registered; start an agentrelay and let it register first")

func (c *Coordinator) relayTLSCertEvent(ctx context.Context, r store.Relay) *pb.RelayTLSCertEvent {
	if c.certs == nil {
		return nil
	}
	host := RelayHost(r.URL)
	if host == "" {
		return nil
	}
	cert, err := c.certs.GetRelayTLSCert(ctx, host)
	if err != nil || len(cert.ChainPEM) == 0 || len(cert.KeyPEM) == 0 {
		return nil
	}
	var exp uint64
	if cert.NotAfter != nil {
		exp = uint64(cert.NotAfter.Unix())
	}
	return &pb.RelayTLSCertEvent{Host: host, CertChainPem: cert.ChainPEM, KeyPem: cert.KeyPEM, ExpiresAt: exp}
}

// pushRelayTLSCert emits a RelayTLSCertEvent targeted ONLY to relayName.
func (c *Coordinator) pushRelayTLSCert(ctx context.Context, relayName, host string, cert *RelayTLSCert) {
	if cert == nil || len(cert.ChainPEM) == 0 || len(cert.KeyPEM) == 0 {
		return
	}
	var exp uint64
	if cert.NotAfter != nil {
		exp = uint64(cert.NotAfter.Unix())
	}
	c.emitEvent(ctx, "relay", relayName, "", &pb.WatchEvent{
		Event: &pb.WatchEvent_RelayTlsCert{RelayTlsCert: &pb.RelayTLSCertEvent{
			Host: host, CertChainPem: cert.ChainPEM, KeyPem: cert.KeyPEM, ExpiresAt: exp,
		}},
	})
}

func (c *Coordinator) workspaceCert(ctx context.Context, ws store.Workspace) *pb.WorkspaceCert {
	cert, err := c.st.GetCert(ctx, ws.Name)
	if err != nil || len(cert.ChainPEM) == 0 || len(cert.KeyPEM) == 0 {
		return nil
	}
	var exp uint64
	if cert.NotAfter != nil {
		exp = uint64(cert.NotAfter.Unix())
	}
	return &pb.WorkspaceCert{Workspace: ws.BaseDomain, CertChainPem: cert.ChainPEM, KeyPem: cert.KeyPEM, ExpiresAt: exp}
}

// pushCertsForWorkspace emits WorkspaceCerts ONLY to system:edges — NEVER to
// system:relays.
func (c *Coordinator) pushCertsForWorkspace(ctx context.Context, wsName string) {
	ws, err := c.st.GetWorkspace(ctx, wsName)
	if err != nil {
		return
	}
	if wc := c.workspaceCert(ctx, ws); wc != nil {
		c.emitEvent(ctx, "edge", "", ws.BaseDomain, &pb.WatchEvent{
			Event: &pb.WatchEvent_WorkspaceCerts{WorkspaceCerts: &pb.WorkspaceCerts{Certs: []*pb.WorkspaceCert{wc}}},
		})
	}
	c.Changed(ctx, wsName) // services may turn ready
}

// RenewLoop re-issues membership certificates and relay identity certificates
// before they expire, and prunes expired control_events.
func (c *Coordinator) RenewLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		leases, err := c.st.ListActiveNodeLeases(ctx, "")
		if err == nil {
			c.mu.Lock()
			var due [][]byte
			for _, l := range leases {
				if time.Since(c.issued[string(l.NodeKey)]) > wire.MembershipTTL-wire.MembershipRenew {
					due = append(due, l.NodeKey)
				}
			}
			c.mu.Unlock()
			for _, k := range due {
				n, ws, err := c.st.GetNodeByKey(ctx, k)
				if err != nil {
					continue
				}
				groups, _ := c.st.ListGroups(ctx, ws.Name)
				certs := c.memberships(ctx, ws, n, groups)
				c.deliver(ws, k, &pb.ControlMessage{Msg: &pb.ControlMessage_Update{Update: &pb.Update{Memberships: certs}}})
			}
		}
		relayRenewAfter := c.relayTTL / 2
		if relayRenewAfter <= 0 {
			relayRenewAfter = 12 * time.Hour
		}
		if relayLeases, err := c.st.ActiveComponentLeases(ctx, "relay"); err == nil {
			wss, _ := c.st.ListWorkspaces(ctx)
			for name := range relayLeases {
				c.mu.Lock()
				due := time.Since(c.relayIssued[name]) >= relayRenewAfter
				c.mu.Unlock()
				if !due {
					continue
				}
				r, err := c.st.GetRelay(ctx, name)
				if err != nil {
					continue
				}
				for _, ws := range wss {
					if cert, err := c.relayCert(ws, r); err == nil {
						c.emitEvent(ctx, "relay", name, ws.BaseDomain, &pb.WatchEvent{
							Event: &pb.WatchEvent_RelayCert{RelayCert: cert},
						})
					}
				}
				c.mu.Lock()
				c.relayIssued[name] = time.Now()
				c.mu.Unlock()
			}
		}
		_ = c.st.PruneControlEvents(ctx, 15*time.Minute)
	}
}

// Stats summarises runtime state from PostgreSQL leases for the admin API.
func (c *Coordinator) Stats() (relays int, online int, uptime time.Duration) {
	ctx := context.Background()
	if rl, err := c.st.ActiveComponentLeases(ctx, "relay"); err == nil {
		relays = len(rl)
	}
	if nl, err := c.st.ListActiveNodeLeases(ctx, ""); err == nil {
		online = len(nl)
	}
	return relays, online, time.Since(c.started)
}

// RelayConnected reports whether a relay has an active lease in PostgreSQL.
func (c *Coordinator) RelayConnected(name string) (bool, time.Time) {
	rl, err := c.st.ActiveComponentLeases(context.Background(), "relay")
	if err != nil {
		return false, time.Time{}
	}
	l, ok := rl[name]
	if !ok {
		return false, time.Time{}
	}
	return true, l.UpdatedAt
}

// RelayReady reports whether a relay holds an active lease AND has self-checked
// ready (holding a valid public TLS certificate for its bound domain).
func (c *Coordinator) RelayReady(name string) bool {
	rl, err := c.st.ActiveComponentLeases(context.Background(), "relay")
	if err != nil {
		return false
	}
	l, ok := rl[name]
	return ok && l.Ready
}

// EdgeConnected reports whether an edge has an active lease in PostgreSQL.
func (c *Coordinator) EdgeConnected(name string) (bool, time.Time) {
	el, err := c.st.ActiveComponentLeases(context.Background(), "edge")
	if err != nil {
		return false, time.Time{}
	}
	l, ok := el[name]
	if !ok {
		return false, time.Time{}
	}
	return true, l.UpdatedAt
}

// NodeOnline reports whether a node holds an active lease and via which relay.
func (c *Coordinator) NodeOnline(key []byte) (bool, string) {
	l, err := c.st.GetNodeLease(context.Background(), key)
	if err != nil {
		return false, ""
	}
	return true, l.RelayName
}

// OnlineCount counts online nodes of a workspace.
func (c *Coordinator) OnlineCount(ws string) int { return len(c.onlineIn(ws)) }

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var errNotFound = errors.New("not found")

// broadcastRevocations pushes the workspace's unexpired revocations to every online member.
func (c *Coordinator) broadcastRevocations(ctx context.Context, ws store.Workspace) {
	revs, err := c.st.Revocations(ctx, ws.Name)
	if err != nil || len(revs) == 0 {
		return
	}
	for _, k := range c.onlineIn(ws.Name) {
		c.deliver(ws, k, &pb.ControlMessage{Msg: &pb.ControlMessage_Update{Update: &pb.Update{RevokedMemberships: revs}}})
	}
}
