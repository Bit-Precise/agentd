package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"agentd/internal/identity"
	"agentd/internal/session"
	"agentd/internal/stream"
	"agentd/internal/transport"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// ControlOpenTimeout bounds the time from handshake to the control stream.
const ControlOpenTimeout = 10 * time.Second

// Hub is the pure-hub core of agentrelay:
//   - terminates agentd node sessions (SESSION_NODE) + Stream 1 control streams
//   - terminates unidirectional SESSION_EDGE sessions from trusted agentedge
//   - maintains bidirectional 1-hop SESSION_RELAY_PEER sessions with peer relays
//   - tunnels member HTTP service connections to a trusted agentedge
type Hub struct {
	name     string
	key      identity.PrivateKey
	pub      []byte
	backend  *Backend
	dialOpts transport.Options
	log      *slog.Logger
	nonces   *wire.NonceCache

	mu       sync.Mutex
	sessions map[string]*nodeSession
	stamps   map[string][]byte

	rmu            sync.RWMutex
	peerRelays     map[string]*pb.RelayPeerInfo // relay name -> info
	peerRelayKeys  map[string]*pb.RelayPeerInfo // raw pubkey -> info
	edges          map[string]*pb.EdgePeerInfo  // raw pubkey -> info
	edgeList       []*pb.EdgePeerInfo
	edgeHealth     map[string]edgeProbeState // edge name -> measured reachability & RTT (ms)
	edgeProbing    map[string]bool           // edge name -> probe currently in flight
	peerSessions   map[string]*session.Mux   // relay name -> active SESSION_RELAY_PEER mux
	peerEntries    map[string]peerSessionEntry
	peerSessionURL map[string]string
	peerRTTMs      map[string]uint32
	peerDialing    map[string]chan struct{}
	peerFailures   map[string]peerFailure
	meshWake       chan struct{}
	meshCtx        context.Context
}

type peerSessionEntry struct {
	mux     *session.Mux
	inbound bool
}

type nodeSession struct {
	id      []byte
	ws      string
	name    string
	mux     *session.Mux
	since   time.Time
	welcome *pb.Signed

	cmu     sync.Mutex
	ctrl    *session.Stream
	queue   []*pb.ControlMessage
	closing bool
}

// NewHub creates a pure-hub Hub.
func NewHub(name string, key identity.PrivateKey, backend *Backend, dialOpts transport.Options, log *slog.Logger) *Hub {
	if log == nil {
		log = slog.Default()
	}
	h := &Hub{
		name:           name,
		key:            key,
		pub:            identity.Public(key),
		backend:        backend,
		dialOpts:       dialOpts,
		log:            log,
		nonces:         wire.NewNonceCache(wire.NonceCacheTTL, 200000),
		sessions:       map[string]*nodeSession{},
		stamps:         map[string][]byte{},
		peerRelays:     map[string]*pb.RelayPeerInfo{},
		peerRelayKeys:  map[string]*pb.RelayPeerInfo{},
		edges:          map[string]*pb.EdgePeerInfo{},
		edgeHealth:     map[string]edgeProbeState{},
		edgeProbing:    map[string]bool{},
		peerSessions:   map[string]*session.Mux{},
		peerEntries:    map[string]peerSessionEntry{},
		peerSessionURL: map[string]string{},
		peerRTTMs:      map[string]uint32{},
		peerDialing:    map[string]chan struct{}{},
		peerFailures:   map[string]peerFailure{},
		meshWake:       make(chan struct{}, 1),
	}
	backend.OnDeliver = h.deliver
	backend.OnInvalidate = h.invalidate
	backend.OnRoster = h.applyRoster
	backend.OnPeerDial = h.handlePeerDialCommand
	backend.Online = h.online
	backend.PeerStatus = h.PeerStatus
	return h
}

func (h *Hub) SetName(name string) {
	if name == "" {
		return
	}
	h.rmu.Lock()
	h.name = name
	delete(h.peerRelays, name)
	for k, rp := range h.peerRelayKeys {
		if rp.Name == name {
			delete(h.peerRelayKeys, k)
		}
	}
	h.rmu.Unlock()
	h.triggerMeshScan()
}

func (h *Hub) applyRoster(r *pb.RosterUpdate) {
	if r == nil {
		return
	}
	var toClose []*session.Mux
	h.rmu.Lock()
	h.peerRelays = map[string]*pb.RelayPeerInfo{}
	h.peerRelayKeys = map[string]*pb.RelayPeerInfo{}
	active := make(map[string]*pb.RelayPeerInfo, len(r.Relays))
	for _, rp := range r.Relays {
		if rp.Name == h.name {
			continue
		}
		h.peerRelays[rp.Name] = rp
		h.peerRelayKeys[string(rp.PublicKey)] = rp
		active[rp.Name] = rp
	}
	// Reset failure backoff if a peer's URL changed (e.g. port updated via UpdateRelay),
	// and close sessions for peers that were removed from the roster.
	for name, m := range h.peerSessions {
		rp, exists := active[name]
		if !exists {
			toClose = append(toClose, m)
			delete(h.peerSessions, name)
			delete(h.peerEntries, name)
			delete(h.peerSessionURL, name)
			delete(h.peerRTTMs, name)
			delete(h.peerFailures, name)
			continue
		}
		if prevURL := h.peerSessionURL[name]; prevURL != "" && rp.Url != "" && prevURL != rp.Url {
			delete(h.peerFailures, name)
		}
	}
	for name, pf := range h.peerFailures {
		rp, exists := active[name]
		if !exists || !rp.Online || !rp.Ready {
			delete(h.peerFailures, name)
			continue
		}
		if pf.url != "" && rp.Url != "" && pf.url != rp.Url {
			delete(h.peerFailures, name)
		}
	}
	h.edges = map[string]*pb.EdgePeerInfo{}
	h.edgeList = nil
	activeEdges := make(map[string]*pb.EdgePeerInfo, len(r.Edges))
	for _, ep := range r.Edges {
		h.edges[string(ep.PublicKey)] = ep
		h.edgeList = append(h.edgeList, ep)
		activeEdges[ep.Name] = ep
	}
	for name, st := range h.edgeHealth {
		ep, exists := activeEdges[name]
		if !exists || ep.InternalUrl == "" || (st.url != "" && st.url != ep.InternalUrl) {
			delete(h.edgeHealth, name)
		}
	}
	h.rmu.Unlock()

	for _, m := range toClose {
		_ = m.Close()
	}
	h.triggerMeshScan()
}

func (h *Hub) isTrustedEdge(pub []byte) (*pb.EdgePeerInfo, bool) {
	h.rmu.RLock()
	defer h.rmu.RUnlock()
	ep, ok := h.edges[string(pub)]
	return ep, ok
}

func (h *Hub) isTrustedPeerRelay(pub []byte) (*pb.RelayPeerInfo, bool) {
	h.rmu.RLock()
	defer h.rmu.RUnlock()
	rp, ok := h.peerRelayKeys[string(pub)]
	return rp, ok
}

func (h *Hub) pickEdge() *pb.EdgePeerInfo {
	cands := h.orderedEdges()
	if len(cands) == 0 {
		return nil
	}
	return cands[0]
}

func (h *Hub) session(id []byte) *nodeSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[string(id)]
}

func (h *Hub) online() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([][]byte, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s.id)
	}
	return out
}

// Count is the number of active local node sessions.
func (h *Hub) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sessions)
}

func (h *Hub) stampOK(id, ts []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	last := h.stamps[string(id)]
	return last == nil || bytes.Compare(ts, last) > 0
}

func (h *Hub) commitStamp(id, ts []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stamps[string(id)] = append([]byte(nil), ts...)
}

// ServeConn dispatches an accepted Noise_IK transport connection by SessionKind:
// SESSION_NODE (agentd), SESSION_EDGE (agentedge), or SESSION_RELAY_PEER (peer relay).
func (h *Hub) ServeConn(raw net.Conn) {
	var (
		kind     pb.SessionKind
		nodeInfo *pb.NodeInfo
		edgeInfo *pb.EdgePeerInfo
		peerInfo *pb.RelayPeerInfo
	)
	conn, hello, err := session.Server(raw, session.ResponderConfig{
		Local: h.key,
		Decide: func(ch *pb.ClientHello, id identity.PublicKey) *pb.ServerHello {
			kind = ch.SessionKind
			switch ch.SessionKind {
			case pb.SessionKind_SESSION_NODE:
				return h.decideNode(ch, id, &nodeInfo)
			case pb.SessionKind_SESSION_EDGE:
				ep, ok := h.isTrustedEdge(id)
				if !ok {
					return &pb.ServerHello{Status: pb.Status_NOT_A_MEMBER, Message: "edge key not in trusted roster"}
				}
				edgeInfo = ep
				return &pb.ServerHello{Status: pb.Status_OK, Name: ep.Name}
			case pb.SessionKind_SESSION_RELAY_PEER:
				rp, ok := h.isTrustedPeerRelay(id)
				if !ok {
					return &pb.ServerHello{Status: pb.Status_NOT_A_MEMBER, Message: "relay peer key not in trusted roster"}
				}
				peerInfo = rp
				return &pb.ServerHello{Status: pb.Status_OK, Name: rp.Name}
			default:
				return &pb.ServerHello{Status: pb.Status_BAD_REQUEST, Message: "unsupported session kind"}
			}
		},
	})
	if err != nil {
		if hello != nil {
			h.log.Info("session rejected", "kind", hello.SessionKind, "peer", identity.EncodeKey(hello.Identity), "err", err)
		}
		return
	}
	mux, err := session.NewMux(conn, false)
	if err != nil {
		conn.Close()
		return
	}
	switch kind {
	case pb.SessionKind_SESSION_NODE:
		h.serveNodeMux(raw, conn, mux, nodeInfo)
	case pb.SessionKind_SESSION_EDGE:
		h.serveEdgeMux(conn, mux, edgeInfo)
	case pb.SessionKind_SESSION_RELAY_PEER:
		h.servePeerMux(conn, mux, peerInfo, true)
	default:
		mux.Close()
	}
}

func (h *Hub) decideNode(ch *pb.ClientHello, id identity.PublicKey, info **pb.NodeInfo) *pb.ServerHello {
	if !h.stampOK(id, ch.Timestamp) {
		return &pb.ServerHello{Status: pb.Status_TIMESTAMP_OLD, Message: "handshake timestamp is not newer than the last one; check the clock"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), session.HandshakeTimeout-time.Second)
	defer cancel()
	var a *pb.RelayAnswer
	var err error
	if ch.JoinToken != "" {
		a, err = h.backend.Lookup(ctx, &pb.RelayLookup{Query: &pb.RelayLookup_Join{Join: &pb.JoinLookup{
			Identity: id, Token: ch.JoinToken, ProposedName: ch.ProposedName, Workspace: ch.Workspace, Timestamp: ch.Timestamp}}}, direct)
		if err == nil && a.Status == pb.Status_OK {
			h.backend.Forget(id)
		}
	} else {
		a, err = h.backend.Lookup(ctx, &pb.RelayLookup{Query: &pb.RelayLookup_Node{Node: &pb.NodeLookup{Identity: id}}}, fresh)
	}
	if err != nil {
		return &pb.ServerHello{Status: pb.Status_CONTROL_NOT_READY, Message: "control plane unreachable", RetryAfterSeconds: 5}
	}
	if a.Status != pb.Status_OK {
		return &pb.ServerHello{Status: a.Status, Message: a.Message, AssignedRelay: a.GetAssignedRelay()}
	}
	n := a.GetNode()
	if n == nil {
		return &pb.ServerHello{Status: pb.Status_SERVER_BUSY, Message: "incomplete answer"}
	}
	*info = n
	h.commitStamp(id, ch.Timestamp)
	return &pb.ServerHello{Status: pb.Status_OK, Workspace: n.Workspace, Name: n.Name, RoleCaps: n.RoleCaps}
}

func (h *Hub) serveNodeMux(raw net.Conn, conn *session.Conn, mux *session.Mux, info *pb.NodeInfo) {
	ns := &nodeSession{id: info.Identity, ws: info.Workspace, name: info.Name, mux: mux, since: time.Now(), welcome: info.Welcome}
	h.register(ns)
	defer h.unregister(ns)
	curve := ""
	if conn != nil && conn.ChannelBound() {
		curve = conn.OuterCurveID().String()
	}
	h.log.Info("node connected", "workspace", ns.ws, "node", ns.name, "addr", raw.RemoteAddr(),
		"channel_bound", conn != nil && conn.ChannelBound(), "curve", curve)

	timer := time.AfterFunc(ControlOpenTimeout, func() {
		ns.cmu.Lock()
		missing := ns.ctrl == nil
		ns.cmu.Unlock()
		if missing {
			h.log.Info("node did not open its control stream", "node", ns.name)
			mux.Close()
		}
	})
	defer timer.Stop()
	for {
		st, err := mux.AcceptStream()
		if err != nil {
			return
		}
		if st.StreamID() == 1 {
			go h.serveControl(ns, st)
		} else {
			go h.forward(ns, st)
		}
	}
}

// serveEdgeMux accepts unidirectional SESSION_EDGE streams from a trusted
// agentedge replica and delivers them directly to the local target service node
// (no second policy lookup, no second hop).
func (h *Hub) serveEdgeMux(conn *session.Conn, mux *session.Mux, ep *pb.EdgePeerInfo) {
	defer mux.Close()
	curve := ""
	if conn != nil && conn.ChannelBound() {
		curve = conn.OuterCurveID().String()
	}
	h.log.Info("edge session connected", "edge", ep.Name, "channel_bound", conn != nil && conn.ChannelBound(), "curve", curve)
	for {
		st, err := mux.AcceptStream()
		if err != nil {
			return
		}
		go h.deliverFromEdge(st, ep)
	}
}

func (h *Hub) deliverFromEdge(st *session.Stream, ep *pb.EdgePeerInfo) {
	trace := randomBytes(16)
	st.SetReadDeadline(time.Now().Add(AckTimeout))
	var so pb.StreamOpen
	if err := wire.ReadMsg(st, &so, wire.OpenMax); err != nil {
		stream.Fail(st, pb.Status_BAD_REQUEST, "unreadable StreamOpen from edge", trace)
		return
	}
	st.SetReadDeadline(time.Time{})
	if so.Relay != nil && len(so.Relay.TraceId) > 0 {
		trace = so.Relay.TraceId
	}
	var body pb.OpenBody
	if so.Open == nil || proto.Unmarshal(so.Open.Body, &body) != nil || body.Kind != pb.Kind_KIND_TCP || body.Tcp == nil || body.Tcp.Proto != pb.Proto_PROTO_HTTP {
		stream.Fail(st, pb.Status_BAD_REQUEST, "edge may only open HTTP service streams", trace)
		return
	}
	if !bytes.Equal(body.From, ep.PublicKey) {
		stream.Fail(st, pb.Status_FROM_MISMATCH, "edge open.from does not match session identity", trace)
		return
	}
	if !wire.Verify(body.From, wire.CtxOpen, so.Open.Body, so.Open.Sig) {
		stream.Fail(st, pb.Status_BAD_SIGNATURE, "edge open signature invalid", trace)
		return
	}
	if !wire.WithinWindow(body.IssuedAt, time.Now()) {
		stream.Fail(st, pb.Status_TIMESTAMP_OUT_OF_WINDOW, "edge open timestamp out of window", trace)
		return
	}
	if !h.nonces.Check(body.From, body.Nonce, time.Now()) {
		stream.Fail(st, pb.Status_REPLAY, "edge open replay", trace)
		return
	}
	// If agentedge attached a bounded multi-hop relay_path (e.g. edge ->
	// public transit relay -> private NAT relay -> service node), forward
	// statelessly to the next peer hop.
	nextHop, transit, ok := h.validateTransitHop(so.GetRelay(), "", st, trace)
	if !ok {
		return
	}
	if transit {
		so.Relay.HopIndex++
		h.forwardTransitHop(st, nextHop, &so, trace)
		return
	}

	target := h.session(body.To)
	if target == nil {
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: "service node not connected to this relay", TraceId: trace})
		return
	}
	h.spliceToLocal(st, target, &so, trace, target.name)
}

// validateTransitHop validates a source-routed RelayInfo.RelayPath if present.
// Returns (nextHop, transit, ok):
//   - ok == false: validation failed (a Fail frame has been sent on st).
//   - ok == true, transit == true: this relay is an intermediate hop; forward to nextHop.
//   - ok == true, transit == false: this relay is the final hop (or no relay_path set).
func (h *Hub) validateTransitHop(ri *pb.RelayInfo, prevRelay string, st *session.Stream, trace []byte) (nextHop string, transit bool, ok bool) {
	relayPath := ri.GetRelayPath()
	if len(relayPath) == 0 {
		return "", false, true
	}
	maxHops := MaxRelayHops
	if maxHops <= 0 {
		maxHops = 3
	}
	if len(relayPath) > maxHops {
		stream.Fail(st, pb.Status_BAD_REQUEST, "relay_path exceeds max_hops", trace)
		return "", false, false
	}
	hopIdx := int(ri.GetHopIndex())
	if hopIdx < 0 || hopIdx >= len(relayPath) || relayPath[hopIdx] != h.name {
		stream.Fail(st, pb.Status_BAD_REQUEST, "relay_path hop mismatch at "+h.name, trace)
		return "", false, false
	}
	seen := make(map[string]bool, len(relayPath))
	for _, hop := range relayPath {
		if hop == "" || seen[hop] {
			stream.Fail(st, pb.Status_BAD_REQUEST, "loop detected in relay_path", trace)
			return "", false, false
		}
		seen[hop] = true
	}
	if hopIdx+1 < len(relayPath) {
		next := relayPath[hopIdx+1]
		if prevRelay != "" && next == prevRelay {
			stream.Fail(st, pb.Status_BAD_REQUEST, "hairpin loop back to previous relay", trace)
			return "", false, false
		}
		return next, true, true
	}
	return "", false, true
}

// servePeerMux registers an accepted or dialed SESSION_RELAY_PEER session so
// both sides can open 1-hop cross-relay streams on it, resolves simultaneous
// dial races deterministically, and serves incoming streams until close.
func (h *Hub) servePeerMux(conn *session.Conn, mux *session.Mux, rp *pb.RelayPeerInfo, inbound bool) {
	entry := peerSessionEntry{mux: mux, inbound: inbound}
	h.rmu.Lock()
	existing := h.peerEntries[rp.Name]
	alreadyRegistered := existing.mux == mux
	if !alreadyRegistered && !h.shouldReplacePeerSession(existing, entry, rp.Name, rp.PublicKey) {
		h.rmu.Unlock()
		h.log.Debug("closing redundant peer session after glare tie-break",
			"peer_relay", rp.Name, "inbound", inbound)
		_ = mux.Close()
		return
	}
	old := existing.mux
	h.peerSessions[rp.Name] = mux
	h.peerEntries[rp.Name] = entry
	if rp.Url != "" {
		h.peerSessionURL[rp.Name] = rp.Url
	}
	delete(h.peerFailures, rp.Name)
	h.rmu.Unlock()
	if old != nil && old != mux {
		_ = old.Close()
	}
	// Measure initial link RTT asynchronously so Dijkstra sees fresh latency quickly.
	go func(peerName string, m *session.Mux) {
		if d, err := m.Ping(); err == nil {
			ms := uint32(d.Milliseconds())
			if ms == 0 {
				ms = 1
			}
			h.rmu.Lock()
			if h.peerSessions[peerName] == m {
				h.peerRTTMs[peerName] = ms
			}
			h.rmu.Unlock()
			h.backend.TriggerLease()
		}
	}(rp.Name, mux)
	h.backend.TriggerLease()

	defer func() {
		dropped := false
		h.rmu.Lock()
		if h.peerSessions[rp.Name] == mux {
			delete(h.peerSessions, rp.Name)
			delete(h.peerEntries, rp.Name)
			delete(h.peerRTTMs, rp.Name)
			dropped = true
		}
		h.rmu.Unlock()
		_ = mux.Close()
		if dropped {
			h.log.Info("relay peer session closed", "peer_relay", rp.Name, "inbound", inbound)
			h.backend.TriggerLease()
			h.triggerMeshScan()
		}
	}()
	curve := ""
	if conn != nil && conn.ChannelBound() {
		curve = conn.OuterCurveID().String()
	}
	h.log.Info("relay peer session ready", "peer_relay", rp.Name, "inbound", inbound,
		"channel_bound", conn != nil && conn.ChannelBound(), "curve", curve)
	for {
		st, err := mux.AcceptStream()
		if err != nil {
			return
		}
		go h.deliverFromPeer(st, rp)
	}
}

// deliverFromPeer receives a source-routed stream from a trusted peer relay
// (1-hop direct or bounded multi-hop transit). If this relay is the final hop,
// it delivers directly to the local target node; otherwise it validates the
// bounded loop-free relay_path and splices statelessly to the next peer hop.
func (h *Hub) deliverFromPeer(st *session.Stream, rp *pb.RelayPeerInfo) {
	trace := randomBytes(16)
	st.SetReadDeadline(time.Now().Add(AckTimeout))
	var so pb.StreamOpen
	if err := wire.ReadMsg(st, &so, wire.OpenMax); err != nil {
		stream.Fail(st, pb.Status_BAD_REQUEST, "unreadable peer StreamOpen", trace)
		return
	}
	st.SetReadDeadline(time.Time{})
	if so.Relay != nil && len(so.Relay.TraceId) > 0 {
		trace = so.Relay.TraceId
	}
	var body pb.OpenBody
	if so.Open == nil || proto.Unmarshal(so.Open.Body, &body) != nil || (body.Kind != pb.Kind_KIND_TCP && body.Kind != pb.Kind_KIND_TASK) {
		stream.Fail(st, pb.Status_BAD_REQUEST, "invalid peer StreamOpen", trace)
		return
	}
	// Verify stream origin & next-hop trust:
	//   - Node stream (1-hop or multi-hop): body.To is rp.PublicKey or another trusted relay key.
	//   - Edge-originated HTTP service stream transiting via relay_path:
	//     body.From is a trusted agentedge key, kind is TCP/HTTP, and body.To == targetKey.
	targetKey := so.GetRelay().GetTarget()
	if len(targetKey) == 0 {
		stream.Fail(st, pb.Status_BAD_REQUEST, "peer stream missing target key", trace)
		return
	}
	_, fromTrustedEdge := h.isTrustedEdge(body.From)
	edgeTransit := fromTrustedEdge && body.Kind == pb.Kind_KIND_TCP && body.Tcp != nil && body.Tcp.Proto == pb.Proto_PROTO_HTTP && bytes.Equal(body.To, targetKey)
	originTrusted := edgeTransit || bytes.Equal(body.To, rp.PublicKey)
	if !originTrusted {
		_, originTrusted = h.isTrustedPeerRelay(body.To)
	}
	if !originTrusted {
		stream.Fail(st, pb.Status_BAD_REQUEST, "peer stream body.to is not a trusted relay", trace)
		return
	}
	if !wire.Verify(body.From, wire.CtxOpen, so.Open.Body, so.Open.Sig) {
		stream.Fail(st, pb.Status_BAD_SIGNATURE, "peer stream signature invalid", trace)
		return
	}
	if !wire.WithinWindow(body.IssuedAt, time.Now()) {
		stream.Fail(st, pb.Status_TIMESTAMP_OUT_OF_WINDOW, "peer stream timestamp out of window", trace)
		return
	}
	if !h.nonces.Check(body.From, body.Nonce, time.Now()) {
		stream.Fail(st, pb.Status_REPLAY, "peer stream replay", trace)
		return
	}

	// Check explicit source-routed multi-hop path if present.
	nextHop, transit, ok := h.validateTransitHop(so.GetRelay(), rp.Name, st, trace)
	if !ok {
		return
	}
	if transit {
		so.Relay.HopIndex++
		h.forwardTransitHop(st, nextHop, &so, trace)
		return
	}

	// Final hop: deliver to local target node.
	target := h.session(targetKey)
	if target == nil {
		stream.Reject(st, &pb.Ack{Status: pb.Status_TARGET_OFFLINE, Message: "target node not connected to " + h.name, TraceId: trace})
		return
	}
	h.spliceToLocal(st, target, &so, trace, target.name)
}

// getPeerMux returns an existing SESSION_RELAY_PEER mux to targetRelay or dials
// one on demand using the roster metadata (with single-flight deduplication).
func (h *Hub) getPeerMux(ctx context.Context, targetRelay, fallbackURL string, fallbackKey []byte) (*session.Mux, error) {
	h.rmu.Lock()
	if m := h.peerSessions[targetRelay]; m != nil && !m.IsClosed() {
		h.rmu.Unlock()
		return m, nil
	}
	if wait, ok := h.peerDialing[targetRelay]; ok {
		h.rmu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		h.rmu.Lock()
		m := h.peerSessions[targetRelay]
		h.rmu.Unlock()
		if m == nil || m.IsClosed() {
			return nil, fmt.Errorf("peer relay %s unavailable", targetRelay)
		}
		return m, nil
	}
	wait := make(chan struct{})
	h.peerDialing[targetRelay] = wait
	rp := h.peerRelays[targetRelay]
	h.rmu.Unlock()

	defer func() {
		h.rmu.Lock()
		delete(h.peerDialing, targetRelay)
		h.rmu.Unlock()
		close(wait)
	}()

	peerURL := fallbackURL
	peerKey := fallbackKey
	wsPath := "/ws"
	if rp != nil {
		if rp.Url != "" {
			peerURL = rp.Url
		}
		if len(rp.PublicKey) > 0 {
			peerKey = rp.PublicKey
		}
		if p := rp.Transports["ws"]; p != "" {
			wsPath = p
		}
	}
	if peerURL == "" || len(peerKey) == 0 {
		return nil, fmt.Errorf("peer relay %s not in roster", targetRelay)
	}
	dialURL := strings.TrimSuffix(peerURL, "/") + wsPath
	raw, err := transport.Dial(ctx, transport.WebSocket, dialURL, h.dialOpts)
	if err != nil {
		return nil, err
	}
	conn, _, err := session.Client(raw, session.InitiatorConfig{
		Local:  h.key,
		Remote: peerKey,
		Hello:  &pb.ClientHello{SessionKind: pb.SessionKind_SESSION_RELAY_PEER, ClientVersion: "agentrelay " + Version},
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
	info := rp
	if info == nil {
		info = &pb.RelayPeerInfo{Name: targetRelay, PublicKey: peerKey, Url: peerURL}
	}
	entry := peerSessionEntry{mux: mux, inbound: false}
	h.rmu.Lock()
	existing := h.peerEntries[targetRelay]
	if !h.shouldReplacePeerSession(existing, entry, targetRelay, peerKey) {
		winner := existing.mux
		h.rmu.Unlock()
		_ = mux.Close()
		return winner, nil
	}
	old := existing.mux
	h.peerSessions[targetRelay] = mux
	h.peerEntries[targetRelay] = entry
	h.peerSessionURL[targetRelay] = peerURL
	delete(h.peerFailures, targetRelay)
	h.rmu.Unlock()
	if old != nil && old != mux {
		_ = old.Close()
	}
	go h.servePeerMux(conn, mux, info, false)
	return mux, nil
}

// tunnelMemberHTTP connects a member's HTTP-service TLS stream directly to a
// trusted agentedge's internal member endpoint over post-quantum TLS 1.3
// (X25519MLKEM768) + ML-DSA-65 SPIFFE mTLS, prepending a verified HttpPeer
// header. Candidate edges are ranked dynamically by online status, reachability,
// and measured RTT (no colocation assumptions), failing over automatically when
// dialing a candidate fails before any payload bytes are written.
func (h *Hub) tunnelMemberHTTP(st *session.Stream, ns *nodeSession, fqdn string) error {
	cands := h.orderedEdges()
	if len(cands) == 0 {
		return fmt.Errorf("no online agentedge available")
	}
	caPEM, clientCert, ok := h.backend.Client.WorkloadTLS()
	if !ok {
		return fmt.Errorf("relay has no enrolled ML-DSA-65 workload certificate for member edge tunnel")
	}

	var conn *tls.Conn
	var lastErr error
	for _, ep := range cands {
		c, rttMs, err := h.dialEdgeInternal(ep, caPEM, clientCert, 8*time.Second)
		if err != nil {
			h.recordEdgeDialFailure(ep.Name, ep.InternalUrl, err)
			lastErr = fmt.Errorf("edge %s (%s): %w", ep.Name, ep.InternalUrl, err)
			h.log.Warn("member http edge dial failed, trying next candidate",
				"edge", ep.Name, "internal_url", ep.InternalUrl, "err", err)
			continue
		}
		h.recordEdgeDialSuccess(ep.Name, ep.InternalUrl, rttMs)
		conn = c
		break
	}
	if conn == nil {
		return lastErr
	}
	defer conn.Close()

	// Send the verified member peer header (length-prefixed protobuf HttpPeer).
	if err := wire.WriteMsg(conn, &pb.HttpPeer{Identity: ns.id, Name: ns.name, User: ns.ws}); err != nil {
		return err
	}
	// Bidirectional splice: member's end-to-end TLS handshake for fqdn runs
	// directly against agentedge's wildcard TLS listener.
	errc := make(chan error, 1)
	go func() {
		_, e := io.Copy(conn, st)
		errc <- e
	}()
	_, err2 := io.Copy(st, conn)
	<-errc
	_ = fqdn
	return err2
}

func (h *Hub) register(ns *nodeSession) {
	h.mu.Lock()
	old := h.sessions[string(ns.id)]
	h.sessions[string(ns.id)] = ns
	h.mu.Unlock()
	if old != nil {
		h.log.Info("node session replaced", "node", ns.name)
		old.close()
	}
	h.backend.Presence([][]byte{ns.id}, nil)
}

func (h *Hub) unregister(ns *nodeSession) {
	ns.close()
	h.mu.Lock()
	cur := h.sessions[string(ns.id)] == ns
	if cur {
		delete(h.sessions, string(ns.id))
	}
	h.mu.Unlock()
	if cur {
		h.backend.Presence(nil, [][]byte{ns.id})
		h.log.Info("node disconnected", "workspace", ns.ws, "node", ns.name)
	}
}

func (ns *nodeSession) close() {
	ns.cmu.Lock()
	ns.closing = true
	ns.cmu.Unlock()
	ns.mux.Close()
}

func (ns *nodeSession) send(m *pb.ControlMessage) error {
	ns.cmu.Lock()
	defer ns.cmu.Unlock()
	if ns.closing {
		return net.ErrClosed
	}
	if ns.ctrl == nil {
		if len(ns.queue) < 64 {
			ns.queue = append(ns.queue, m)
		}
		return nil
	}
	ns.ctrl.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return wire.WriteMsg(ns.ctrl, m)
}

func (h *Hub) serveControl(ns *nodeSession, st *session.Stream) {
	defer ns.close()
	st.SetReadDeadline(time.Now().Add(ControlOpenTimeout))
	var so pb.StreamOpen
	if err := wire.ReadMsg(st, &so, wire.OpenMax); err != nil {
		stream.Fail(st, pb.Status_BAD_REQUEST, err.Error(), nil)
		return
	}
	st.SetReadDeadline(time.Time{})
	body, err := wire.DecodeOpen(so.Open)
	if err != nil {
		stream.Fail(st, wire.StatusOf(err), err.Error(), nil)
		return
	}
	if status, msg := h.checkOpen(ns, body, true); status != pb.Status_OK {
		stream.Fail(st, status, msg, nil)
		return
	}
	if err := wire.WriteMsg(st, &pb.Ack{Status: pb.Status_OK}); err != nil {
		return
	}
	ns.cmu.Lock()
	ns.ctrl = st
	queue := ns.queue
	ns.queue = nil
	welcome := ns.welcome
	ns.welcome = nil
	ns.cmu.Unlock()
	if welcome != nil {
		_ = ns.send(&pb.ControlMessage{Msg: &pb.ControlMessage_Signed{Signed: welcome}})
	}
	for _, m := range queue {
		_ = ns.send(m)
	}
	for {
		var m pb.ControlMessage
		if err := wire.ReadMsg(st, &m, wire.ControlMsgMax); err != nil {
			return
		}
		switch m.Msg.(type) {
		case *pb.ControlMessage_Advertise, *pb.ControlMessage_PolicyApplied, *pb.ControlMessage_Pull, *pb.ControlMessage_RelayReport:
			ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout+time.Second)
			if err := h.backend.ReportNodeMessage(ctx, &pb.NodeMessage{Identity: ns.id, Msg: &m}); err != nil {
				h.log.Warn("dropped node message", "node", ns.name, "err", err)
			}
			cancel()
		default:
			h.log.Debug("ignored control message from node", "node", ns.name)
		}
	}
}

func (h *Hub) checkOpen(ns *nodeSession, body *pb.OpenBody, control bool) (pb.Status, string) {
	switch {
	case control && body.Kind != pb.Kind_KIND_CONTROL:
		return pb.Status_BAD_REQUEST, "stream 1 must be the control stream"
	case !control && body.Kind == pb.Kind_KIND_CONTROL:
		return pb.Status_BAD_REQUEST, "only stream 1 may be a control stream"
	case body.Kind != pb.Kind_KIND_CONTROL && body.Kind != pb.Kind_KIND_TCP && body.Kind != pb.Kind_KIND_TASK:
		return pb.Status_BAD_REQUEST, "unknown stream kind"
	case body.Workspace != ns.ws:
		return pb.Status_WORKSPACE_MISMATCH, "workspace does not match the session"
	case !bytes.Equal(body.From, ns.id):
		return pb.Status_FROM_MISMATCH, "from does not match the session identity"
	case !bytes.Equal(body.To, h.pub):
		return pb.Status_BAD_REQUEST, "to is not this relay"
	case !wire.WithinWindow(body.IssuedAt, time.Now()):
		return pb.Status_TIMESTAMP_OUT_OF_WINDOW, "issued_at outside the time window"
	case !h.nonces.Check(body.From, body.Nonce, time.Now()):
		return pb.Status_REPLAY, "nonce already seen"
	}
	return pb.Status_OK, ""
}

func (h *Hub) deliver(node []byte, s *pb.Signed) {
	if ns := h.session(node); ns != nil {
		_ = ns.send(&pb.ControlMessage{Msg: &pb.ControlMessage_Signed{Signed: s}})
	}
}

func (h *Hub) invalidate(ws string, removed [][]byte) {
	for _, id := range removed {
		if ns := h.session(id); ns != nil {
			h.log.Info("closing session of removed/migrated node", "node", ns.name)
			ns.close()
		}
	}
}

// Shutdown notifies connected nodes and closes all sessions.
func (h *Hub) Shutdown() {
	h.mu.Lock()
	all := make([]*nodeSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		all = append(all, s)
	}
	h.mu.Unlock()
	for _, s := range all {
		_ = s.send(&pb.ControlMessage{Msg: &pb.ControlMessage_Notice{Notice: &pb.Notice{Kind: pb.Notice_SHUTDOWN, Message: "relay shutting down", RetryAfterSeconds: 1}}})
	}
	time.Sleep(200 * time.Millisecond)
	for _, s := range all {
		s.close()
	}
	h.rmu.Lock()
	for _, m := range h.peerSessions {
		m.Close()
	}
	h.peerSessions = map[string]*session.Mux{}
	h.rmu.Unlock()
}

// Keep unused tls import avoided.
var _ = tls.VersionTLS13
