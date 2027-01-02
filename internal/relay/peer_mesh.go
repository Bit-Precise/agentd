package relay

import (
	"bytes"
	"context"
	"sort"
	"time"

	"agentd/internal/session"
	"agentd/internal/wire/pb"
)

// Peer mesh timers & bounded multi-hop limits (variables so tests can shorten them).
var (
	PeerDialTimeout     = 8 * time.Second
	PeerCheckInterval   = 30 * time.Second
	PeerFailCooldown    = 30 * time.Second
	PeerFailMaxCooldown = 2 * time.Minute
	MaxRelayHops        = 3
)

type peerFailure struct {
	url      string
	err      string
	failedAt time.Time
	attempts int
	nextTry  time.Time
}

// StartPeerMesh runs the periodic forward-connectivity check, peer yamux RTT
// probing, and handles roster-driven initial dials plus control-plane reverse
// PeerDialCommands until ctx ends.
func (h *Hub) StartPeerMesh(ctx context.Context) {
	if ctx == nil {
		return
	}
	h.rmu.Lock()
	h.meshCtx = ctx
	h.rmu.Unlock()

	// Trigger an initial reconciliation pass in case Roster arrived before StartPeerMesh.
	h.triggerMeshScan()

	interval := PeerCheckInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.meshWake:
			h.reconcilePeers(ctx, false)
			h.probeEdges(ctx, false)
		case <-t.C:
			h.measurePeerRTTs()
			h.reconcilePeers(ctx, true)
			h.probeEdges(ctx, true)
		}
	}
}

// measurePeerRTTs pings every active SESSION_RELAY_PEER yamux session to
// refresh measured link RTTs for control-plane Dijkstra multi-hop routing.
func (h *Hub) measurePeerRTTs() {
	h.rmu.RLock()
	active := make(map[string]*session.Mux, len(h.peerSessions))
	for name, m := range h.peerSessions {
		if m != nil && !m.IsClosed() {
			active[name] = m
		}
	}
	h.rmu.RUnlock()

	for name, mux := range active {
		peerName, m := name, mux
		go func() {
			d, err := m.Ping()
			if err != nil {
				return
			}
			ms := uint32(d.Milliseconds())
			if ms == 0 {
				ms = 1
			}
			h.rmu.Lock()
			if h.peerSessions[peerName] == m {
				h.peerRTTMs[peerName] = ms
			}
			h.rmu.Unlock()
		}()
	}
}

func (h *Hub) triggerMeshScan() {
	select {
	case h.meshWake <- struct{}{}:
	default:
	}
}

// PeerStatus returns the relay's current active peer names, recent failed
// dial attempts, and measured peer tunnel RTTs (ms) for RenewLease reporting
// to agentserver.
func (h *Hub) PeerStatus() (connected []string, failed []*pb.PeerDialFailure, rttMs map[string]uint32) {
	h.rmu.RLock()
	defer h.rmu.RUnlock()

	connSet := make(map[string]bool, len(h.peerSessions))
	for name, m := range h.peerSessions {
		if m != nil && !m.IsClosed() {
			connected = append(connected, name)
			connSet[name] = true
			if ms := h.peerRTTMs[name]; ms > 0 {
				if rttMs == nil {
					rttMs = make(map[string]uint32, len(h.peerSessions))
				}
				rttMs[name] = ms
			}
		}
	}
	sort.Strings(connected)

	for name, pf := range h.peerFailures {
		if connSet[name] {
			continue
		}
		// Only report failures for peers still present and ready in the roster.
		rp, ok := h.peerRelays[name]
		if !ok || !rp.Online || !rp.Ready {
			continue
		}
		failed = append(failed, &pb.PeerDialFailure{
			Peer:     name,
			Error:    pf.err,
			FailedAt: uint64(pf.failedAt.Unix()),
		})
	}
	sort.Slice(failed, func(i, j int) bool { return failed[i].Peer < failed[j].Peer })
	return connected, failed, rttMs
}

// ConnectedPeers returns the sorted list of peer relay names that currently
// have an active bidirectional SESSION_RELAY_PEER session on this Hub.
func (h *Hub) ConnectedPeers() []string {
	connected, _, _ := h.PeerStatus()
	return connected
}

// DropPeerSession closes the active SESSION_RELAY_PEER mux for peerName if one
// exists (used in tests and administrative recovery).
func (h *Hub) DropPeerSession(peerName string) {
	h.rmu.Lock()
	m := h.peerSessions[peerName]
	delete(h.peerSessions, peerName)
	delete(h.peerEntries, peerName)
	h.rmu.Unlock()
	if m != nil {
		_ = m.Close()
		h.backend.TriggerLease()
		h.triggerMeshScan()
	}
}

// handlePeerDialCommand executes an agentserver-instructed reverse dial to
// cmd.TargetRelay (triggered when the target relay reported a forward dial
// failure toward us, or during periodic control-plane reconciliation).
func (h *Hub) handlePeerDialCommand(cmd *pb.PeerDialCommand) {
	if cmd == nil || cmd.TargetRelay == "" {
		return
	}
	h.rmu.RLock()
	selfName := h.name
	ctx := h.meshCtx
	existing := h.peerSessions[cmd.TargetRelay]
	h.rmu.RUnlock()

	if cmd.TargetRelay == selfName {
		return
	}
	if existing != nil && !existing.IsClosed() {
		// Already connected; report state immediately so control plane converges.
		h.backend.TriggerLease()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}

	go func() {
		h.log.Info("executing control-plane peer reverse dial",
			"target_relay", cmd.TargetRelay, "url", cmd.TargetUrl, "reason", cmd.Reason)
		h.dialPeerAndReport(ctx, &pb.RelayPeerInfo{
			Name:       cmd.TargetRelay,
			Url:        cmd.TargetUrl,
			PublicKey:  cmd.TargetKey,
			Transports: cmd.Transports,
			Online:     true,
			Ready:      true,
		}, true)
	}()
}

// reconcilePeers ensures every online+ready peer in the roster has an active
// SESSION_RELAY_PEER session, attempting forward dials when needed and
// reporting failures to agentserver so it can coordinate reverse dials.
func (h *Hub) reconcilePeers(ctx context.Context, periodic bool) {
	now := time.Now()
	var toDial []*pb.RelayPeerInfo

	h.rmu.Lock()
	if h.name == "" {
		h.rmu.Unlock()
		return
	}
	for name, rp := range h.peerRelays {
		if name == "" || name == h.name || !rp.Online || !rp.Ready || rp.Url == "" || len(rp.PublicKey) == 0 {
			continue
		}
		if m := h.peerSessions[name]; m != nil && !m.IsClosed() {
			// If the peer's URL or key changed (e.g. port updated via UpdateRelay),
			// keep the live session unless key changed.
			if prevURL, ok := h.peerSessionURL[name]; ok && prevURL != "" && prevURL != rp.Url {
				// URL updated on control plane; only drop if the peer key changed.
				_ = prevURL
			}
			continue
		}
		if _, dialing := h.peerDialing[name]; dialing {
			continue
		}
		if pf, failed := h.peerFailures[name]; failed {
			if !periodic || now.Before(pf.nextTry) {
				continue
			}
		}
		// Copy RelayPeerInfo to dial outside lock.
		cp := &pb.RelayPeerInfo{
			Name:       rp.Name,
			PublicKey:  append([]byte(nil), rp.PublicKey...),
			Url:        rp.Url,
			Transports: rp.Transports,
			Online:     rp.Online,
			Ready:      rp.Ready,
		}
		toDial = append(toDial, cp)
	}
	h.rmu.Unlock()

	for _, rp := range toDial {
		peer := rp
		go h.dialPeerAndReport(ctx, peer, false)
	}
}

func (h *Hub) dialPeerAndReport(ctx context.Context, rp *pb.RelayPeerInfo, isReverse bool) {
	if rp == nil || rp.Name == "" || ctx.Err() != nil {
		return
	}
	timeout := PeerDialTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	_, err := h.getPeerMux(dctx, rp.Name, rp.Url, rp.PublicKey)
	if err == nil {
		h.rmu.Lock()
		delete(h.peerFailures, rp.Name)
		h.rmu.Unlock()
		h.backend.TriggerLease()
		return
	}

	now := time.Now()
	h.rmu.Lock()
	// Another inbound connection may have succeeded concurrently while we dialed.
	if m := h.peerSessions[rp.Name]; m != nil && !m.IsClosed() {
		delete(h.peerFailures, rp.Name)
		h.rmu.Unlock()
		h.backend.TriggerLease()
		return
	}
	pf := h.peerFailures[rp.Name]
	pf.url = rp.Url
	pf.attempts++
	pf.err = err.Error()
	pf.failedAt = now
	backoff := PeerFailCooldown
	if backoff <= 0 {
		backoff = 30 * time.Second
	}
	for k := 1; k < pf.attempts && backoff < PeerFailMaxCooldown; k++ {
		backoff *= 2
	}
	if PeerFailMaxCooldown > 0 && backoff > PeerFailMaxCooldown {
		backoff = PeerFailMaxCooldown
	}
	pf.nextTry = now.Add(backoff)
	h.peerFailures[rp.Name] = pf
	h.rmu.Unlock()

	if pf.attempts == 1 || isReverse {
		h.log.Info("peer relay dial failed; reporting to control plane",
			"peer_relay", rp.Name, "url", rp.Url, "reverse", isReverse, "err", err)
	} else {
		h.log.Debug("peer relay dial retry failed",
			"peer_relay", rp.Name, "url", rp.Url, "attempts", pf.attempts, "err", err)
	}
	h.backend.TriggerLease()
}

// shouldReplacePeerSession resolves simultaneous bidirectional dial races
// (glare) deterministically so both relays converge onto the same single yamux
// session instead of closing each other's connection in a loop.
//
// Each session carries who initiated it (`inbound`: true if accepted from peer,
// false if dialed locally). When an active session already exists, the session
// initiated by the lexicographically smaller relay name (or smaller public key
// on tie) wins; if both sides have the same initiator direction (e.g. peer
// reconnected after silent drop), the newer session replaces the older one.
func (h *Hub) shouldReplacePeerSession(existing peerSessionEntry, incoming peerSessionEntry, peerName string, peerKey []byte) bool {
	if existing.mux == nil || existing.mux.IsClosed() {
		return true
	}
	if existing.mux == incoming.mux {
		return false
	}
	// Same direction means the initiator reconnected (e.g. pod restart / network flap):
	// always accept the fresh connection.
	if existing.inbound == incoming.inbound {
		return true
	}
	// Opposite directions = simultaneous glare! Pick the connection initiated by
	// the lexicographically smaller relay name (deterministic on both peers).
	selfSmaller := h.name < peerName
	if h.name == peerName {
		selfSmaller = bytes.Compare(h.pub, peerKey) < 0
	}
	// If self is smaller, our outbound (inbound==false) wins; otherwise peer's outbound (inbound==true) wins.
	incomingWins := (selfSmaller && !incoming.inbound) || (!selfSmaller && incoming.inbound)
	return incomingWins
}
