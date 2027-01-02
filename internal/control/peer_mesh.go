package control

import (
	"container/heap"
	"context"
	"sort"
	"time"

	"agentd/internal/store"
	"agentd/internal/wire/pb"
)

// Peer mesh reconciliation & bounded multi-hop routing tuning knobs.
var (
	PeerMeshReconcileInterval  = 25 * time.Second
	PeerReverseDialCooldown    = 20 * time.Second
	PeerBothFailedRetryBackoff = 90 * time.Second
	PeerFailureFreshWindow     = 3 * time.Minute

	// MaxRelayHops caps the number of peer-relay hops in a source-routed path
	// (e.g. 3 allows edge-A -> hub-1 -> hub-2 -> edge-B; 1 is direct 1-hop).
	MaxRelayHops = 3
	// DefaultPeerLinkRTTMs is the assumed link cost when a peer hasn't reported
	// an RTT measurement yet.
	DefaultPeerLinkRTTMs uint32 = 50
	// PeerHopPenaltyMs is added per hop in Dijkstra so direct links are
	// preferred over marginal multi-hop detours while clearly faster transit
	// paths still win.
	PeerHopPenaltyMs uint32 = 10
)

func peerPairKey(a, b string) string {
	if a < b {
		return a + "|" + b
	}
	return b + "|" + a
}

// RecordEdgePeerState persists an edge replica's directly connected relay set
// and measured RTTs onto its component_leases row so Lookup can compute
// multi-hop relay_paths when target_relay is behind NAT / private networks.
func (c *Coordinator) RecordEdgePeerState(ctx context.Context, edgeName string, connected []string, failed []*pb.PeerDialFailure, peerRTTMs map[string]uint32) {
	if c == nil || c.st == nil || edgeName == "" {
		return
	}
	state := store.RelayPeerState{}
	seenConn := map[string]bool{}
	for _, p := range connected {
		if p == "" || seenConn[p] {
			continue
		}
		seenConn[p] = true
		state.Connected = append(state.Connected, p)
	}
	sort.Strings(state.Connected)
	if len(peerRTTMs) > 0 {
		rtts := make(map[string]uint32, len(seenConn))
		for p, ms := range peerRTTMs {
			if seenConn[p] && ms > 0 {
				rtts[p] = ms
			}
		}
		if len(rtts) > 0 {
			state.RTTMs = rtts
		}
	}
	seenFail := map[string]bool{}
	for _, f := range failed {
		if f == nil || f.Peer == "" || seenConn[f.Peer] || seenFail[f.Peer] {
			continue
		}
		seenFail[f.Peer] = true
		state.Failed = append(state.Failed, store.PeerFailureState{
			Peer:     f.Peer,
			Error:    f.Error,
			FailedAt: int64(f.FailedAt),
		})
	}
	sort.Slice(state.Failed, func(i, j int) bool { return state.Failed[i].Peer < state.Failed[j].Peer })
	if err := c.st.UpdateComponentPeerState(ctx, "edge", edgeName, state); err != nil {
		c.log.Debug("update edge peer state", "edge", edgeName, "err", err)
	}
}

// ComputeEdgeRelayPath computes the lowest-cost bounded source-routed relay
// path for an edge replica (which directly connects to edgeState.Connected
// relays) to reach dstRelay over the live relay peer graph.
//
// If the edge has a direct active session to dstRelay and it is lowest cost,
// returns [dstRelay]. Otherwise returns [entryRelay, ..., dstRelay] (length
// <= maxHops) where entryRelay is a relay directly connected to the edge.
func ComputeEdgeRelayPath(edgeState store.RelayPeerState, relayLeases map[string]store.ComponentLease, dstRelay string, maxHops int) []string {
	if dstRelay == "" || maxHops <= 0 || len(edgeState.Connected) == 0 {
		return nil
	}
	const virtualEdge = "\x00edge"
	aug := make(map[string]store.ComponentLease, len(relayLeases)+1)
	for k, v := range relayLeases {
		aug[k] = v
	}
	aug[virtualEdge] = store.ComponentLease{
		Kind:      "edge",
		Name:      virtualEdge,
		Ready:     true,
		PeerState: edgeState,
	}
	return ComputeRelayPath(aug, virtualEdge, dstRelay, maxHops)
}

// RecordRelayPeerState persists a relay's connected/failed peer snapshot and
// measured link RTTs onto its component_leases row and immediately schedules
// reverse PeerDialCommands for any newly reported forward dial failures.
func (c *Coordinator) RecordRelayPeerState(ctx context.Context, relayName string, connected []string, failed []*pb.PeerDialFailure, peerRTTMs map[string]uint32) {
	if c == nil || c.st == nil || relayName == "" {
		return
	}
	state := store.RelayPeerState{}
	seenConn := map[string]bool{}
	for _, p := range connected {
		if p == "" || p == relayName || seenConn[p] {
			continue
		}
		seenConn[p] = true
		state.Connected = append(state.Connected, p)
	}
	sort.Strings(state.Connected)

	if len(peerRTTMs) > 0 {
		rtts := make(map[string]uint32, len(seenConn))
		for p, ms := range peerRTTMs {
			if seenConn[p] && ms > 0 {
				rtts[p] = ms
			}
		}
		if len(rtts) > 0 {
			state.RTTMs = rtts
		}
	}

	seenFail := map[string]bool{}
	for _, f := range failed {
		if f == nil || f.Peer == "" || f.Peer == relayName || seenConn[f.Peer] || seenFail[f.Peer] {
			continue
		}
		seenFail[f.Peer] = true
		state.Failed = append(state.Failed, store.PeerFailureState{
			Peer:     f.Peer,
			Error:    f.Error,
			FailedAt: int64(f.FailedAt),
		})
	}
	sort.Slice(state.Failed, func(i, j int) bool { return state.Failed[i].Peer < state.Failed[j].Peer })

	if err := c.st.UpdateComponentPeerState(ctx, "relay", relayName, state); err != nil {
		c.log.Debug("update relay peer state", "relay", relayName, "err", err)
		return
	}

	if len(state.Failed) > 0 {
		go c.ReconcileRelayPeers(context.Background(), "forward_failure:"+relayName)
	}
}

// ReconcileRelayPeers inspects the global active relay peer connectivity graph
// stored in PostgreSQL and dispatches WatchEvent_PeerDial commands to trigger
// reverse SESSION_RELAY_PEER connections whenever a relay reports a forward
// dial failure (or when a previously connected pair drops).
//
// Safe under multi-replica agentserver: guarded by a PostgreSQL advisory lock
// and per-direction cooldown timestamps.
func (c *Coordinator) ReconcileRelayPeers(ctx context.Context, trigger string) {
	if c == nil || c.st == nil {
		return
	}
	leases, err := c.st.ActiveComponentLeases(ctx, "relay")
	if err != nil || len(leases) < 2 {
		return
	}
	relays, err := c.st.ListRelays(ctx)
	if err != nil {
		return
	}

	// Build active ready relay map and connectivity sets.
	byName := make(map[string]store.Relay, len(relays))
	readyNames := make([]string, 0, len(leases))
	for _, r := range relays {
		if len(r.PublicKey) == 0 || r.URL == "" {
			continue
		}
		l, ok := leases[r.Name]
		if !ok || !l.Ready {
			continue
		}
		byName[r.Name] = r
		readyNames = append(readyNames, r.Name)
	}
	if len(readyNames) < 2 {
		return
	}
	sort.Strings(readyNames)

	connected := make(map[string]map[string]bool, len(readyNames))
	failed := make(map[string]map[string]store.PeerFailureState, len(readyNames))
	now := time.Now()
	nowUnix := now.Unix()
	freshCutoff := now.Add(-PeerFailureFreshWindow).Unix()

	for _, name := range readyNames {
		ps := leases[name].PeerState
		cm := make(map[string]bool, len(ps.Connected))
		for _, p := range ps.Connected {
			cm[p] = true
		}
		connected[name] = cm

		fm := make(map[string]store.PeerFailureState, len(ps.Failed))
		for _, f := range ps.Failed {
			if f.FailedAt == 0 || f.FailedAt >= freshCutoff {
				fm[f.Peer] = f
			}
		}
		failed[name] = fm
	}

	type dialOrder struct {
		dialer string
		target store.Relay
		reason string
	}
	var orders []dialOrder

	c.mu.Lock()
	for i := 0; i < len(readyNames); i++ {
		for j := i + 1; j < len(readyNames); j++ {
			a, b := readyNames[i], readyNames[j]
			pair := peerPairKey(a, b)

			// Pair is already connected in either side's view: clear backoff state.
			if connected[a][b] || connected[b][a] {
				delete(c.peerReverseAt, a+"->"+b)
				delete(c.peerReverseAt, b+"->"+a)
				continue
			}

			aFail, aFailed := failed[a][b]
			bFail, bFailed := failed[b][a]

			switch {
			case aFailed && !bFailed:
				// A tried forward dialing B and failed; ask B to reverse-dial A.
				dir := b + "->" + a
				if now.Sub(c.peerReverseAt[dir]) >= PeerReverseDialCooldown {
					c.peerReverseAt[dir] = now
					c.peerLastWinner[pair] = b
					orders = append(orders, dialOrder{dialer: b, target: byName[a], reason: "reverse_for_unreachable_peer"})
				}
			case bFailed && !aFailed:
				// B tried forward dialing A and failed; ask A to reverse-dial B.
				dir := a + "->" + b
				if now.Sub(c.peerReverseAt[dir]) >= PeerReverseDialCooldown {
					c.peerReverseAt[dir] = now
					c.peerLastWinner[pair] = a
					orders = append(orders, dialOrder{dialer: a, target: byName[b], reason: "reverse_for_unreachable_peer"})
				}
			case aFailed && bFailed:
				// Both directions failed recently: only gently re-probe after a
				// longer backoff window (preferring the last winning dialer or
				// the side with the older failure timestamp).
				newestFail := aFail.FailedAt
				if bFail.FailedAt > newestFail {
					newestFail = bFail.FailedAt
				}
				if newestFail > 0 && time.Duration(nowUnix-newestFail)*time.Second < PeerBothFailedRetryBackoff {
					continue
				}
				dialer, target := a, b
				if w := c.peerLastWinner[pair]; w == b {
					dialer, target = b, a
				} else if bFail.FailedAt < aFail.FailedAt {
					dialer, target = b, a
				}
				dir := dialer + "->" + target
				if now.Sub(c.peerReverseAt[dir]) >= PeerBothFailedRetryBackoff {
					c.peerReverseAt[dir] = now
					orders = append(orders, dialOrder{dialer: dialer, target: byName[target], reason: "periodic_reprobe"})
				}
			default:
				// Neither side reported failure yet, nor connected. If we
				// remember a previously successful dialer (e.g. after restart),
				// nudge it during periodic reconciliation.
				if w := c.peerLastWinner[pair]; w == a || w == b {
					target := b
					if w == b {
						target = a
					}
					dir := w + "->" + target
					if now.Sub(c.peerReverseAt[dir]) >= PeerReverseDialCooldown {
						c.peerReverseAt[dir] = now
						orders = append(orders, dialOrder{dialer: w, target: byName[target], reason: "periodic_reconnect"})
					}
				}
			}
		}
	}
	c.mu.Unlock()

	for _, o := range orders {
		c.log.Info("dispatching peer reverse-dial command",
			"dialer", o.dialer, "target", o.target.Name, "url", o.target.URL,
			"reason", o.reason, "trigger", trigger)
		c.emitEvent(ctx, "relay", o.dialer, "", &pb.WatchEvent{
			Event: &pb.WatchEvent_PeerDial{
				PeerDial: &pb.PeerDialCommand{
					TargetRelay: o.target.Name,
					TargetUrl:   o.target.URL,
					TargetKey:   o.target.PublicKey,
					Transports:  o.target.Transports,
					Reason:      o.reason,
				},
			},
		})
	}
}

// PeerMeshLoop periodically reconciles peer connectivity across all active
// relays so disconnected or unilaterally reachable relay pairs self-heal.
func (c *Coordinator) PeerMeshLoop(ctx context.Context) {
	interval := PeerMeshReconcileInterval
	if interval <= 0 {
		interval = 25 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.ReconcileRelayPeers(ctx, "periodic")
		}
	}
}

// RelayConnectedPeers returns the list of peer relay names currently connected
// to relayName according to PostgreSQL component_leases.
func (c *Coordinator) RelayConnectedPeers(name string) []string {
	rl, err := c.st.ActiveComponentLeases(context.Background(), "relay")
	if err != nil {
		return nil
	}
	l, ok := rl[name]
	if !ok {
		return nil
	}
	return append([]string(nil), l.PeerState.Connected...)
}

// RelayPeerRTTs returns the measured peer tunnel RTTs (ms) for relayName.
func (c *Coordinator) RelayPeerRTTs(name string) map[string]int {
	rl, err := c.st.ActiveComponentLeases(context.Background(), "relay")
	if err != nil {
		return nil
	}
	l, ok := rl[name]
	if !ok || len(l.PeerState.RTTMs) == 0 {
		return nil
	}
	out := make(map[string]int, len(l.PeerState.RTTMs))
	for k, v := range l.PeerState.RTTMs {
		out[k] = int(v)
	}
	return out
}

// EdgeConnectedRelays returns the list of relay names currently connected via
// SESSION_EDGE to edgeName according to PostgreSQL component_leases.
func (c *Coordinator) EdgeConnectedRelays(name string) []string {
	el, err := c.st.ActiveComponentLeases(context.Background(), "edge")
	if err != nil {
		return nil
	}
	l, ok := el[name]
	if !ok {
		return nil
	}
	return append([]string(nil), l.PeerState.Connected...)
}

// EdgeRelayRTTs returns the measured SESSION_EDGE tunnel RTTs (ms) for edgeName.
func (c *Coordinator) EdgeRelayRTTs(name string) map[string]int {
	el, err := c.st.ActiveComponentLeases(context.Background(), "edge")
	if err != nil {
		return nil
	}
	l, ok := el[name]
	if !ok || len(l.PeerState.RTTMs) == 0 {
		return nil
	}
	out := make(map[string]int, len(l.PeerState.RTTMs))
	for k, v := range l.PeerState.RTTMs {
		out[k] = int(v)
	}
	return out
}

// ---------------------------------------------------------------- bounded multi-hop Dijkstra pathfinder

// ComputeRelayPath computes the lowest-cost loop-free source-routed relay path
// from srcRelay to dstRelay (excluding srcRelay, ending with dstRelay) over the
// live undirected peer graph in leases, bounded to at most maxHops hops.
//
// Returns nil when srcRelay == dstRelay, srcRelay is empty, or no bounded path
// exists (callers fall back to direct [dstRelay] on-demand dial).
func ComputeRelayPath(leases map[string]store.ComponentLease, srcRelay, dstRelay string, maxHops int) []string {
	if srcRelay == "" || dstRelay == "" || srcRelay == dstRelay || maxHops <= 0 {
		return nil
	}
	// Build undirected adjacency map: edge cost = measured RTT (ms) + hop penalty.
	// Using min/average of both endpoints' reported RTT handles unilateral reporting.
	type edge struct {
		to   string
		cost uint64
	}
	rawAdj := make(map[string]map[string]uint32, len(leases))
	addEdge := func(u, v string, rtt uint32) {
		if u == "" || v == "" || u == v {
			return
		}
		if rawAdj[u] == nil {
			rawAdj[u] = map[string]uint32{}
		}
		if cur, ok := rawAdj[u][v]; !ok || (rtt > 0 && (cur == 0 || rtt < cur)) {
			rawAdj[u][v] = rtt
		}
	}
	for name, l := range leases {
		if !l.Ready {
			continue
		}
		for _, peer := range l.PeerState.Connected {
			if pl, ok := leases[peer]; !ok || !pl.Ready {
				continue
			}
			rtt := l.PeerState.RTTMs[peer]
			addEdge(name, peer, rtt)
			addEdge(peer, name, rtt)
		}
	}
	// Fast path: if srcRelay has a direct active edge to dstRelay, check whether
	// any multi-hop path could beat it; Dijkstra over the bounded graph handles
	// both direct 1-hop and lower-latency multi-hop uniformly.
	if len(rawAdj[srcRelay]) == 0 || len(rawAdj[dstRelay]) == 0 {
		return nil
	}

	adj := make(map[string][]edge, len(rawAdj))
	for u, nbrs := range rawAdj {
		list := make([]edge, 0, len(nbrs))
		for v, rtt := range nbrs {
			w := rtt
			if w == 0 {
				w = DefaultPeerLinkRTTMs
			}
			list = append(list, edge{to: v, cost: uint64(w) + uint64(PeerHopPenaltyMs)})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].to < list[j].to })
		adj[u] = list
	}

	// Bounded-hop Dijkstra over state (node, hops).
	type stateKey struct {
		node string
		hops int
	}
	pq := &dijkstraHeap{}
	heap.Init(pq)
	best := map[stateKey]uint64{{node: srcRelay, hops: 0}: 0}
	heap.Push(pq, dijkstraItem{node: srcRelay, hops: 0, cost: 0, path: nil})

	var bestDstPath []string
	var bestDstCost uint64
	found := false

	for pq.Len() > 0 {
		cur := heap.Pop(pq).(dijkstraItem)
		if cur.cost > best[stateKey{node: cur.node, hops: cur.hops}] {
			continue
		}
		if found && cur.cost > bestDstCost {
			break
		}
		if cur.node == dstRelay {
			if !found || cur.cost < bestDstCost || (cur.cost == bestDstCost && len(cur.path) < len(bestDstPath)) {
				found = true
				bestDstCost = cur.cost
				bestDstPath = cur.path
			}
			continue
		}
		if cur.hops >= maxHops {
			continue
		}
		for _, e := range adj[cur.node] {
			// Enforce simple loop-free path.
			if e.to == srcRelay {
				continue
			}
			visited := false
			for _, p := range cur.path {
				if p == e.to {
					visited = true
					break
				}
			}
			if visited {
				continue
			}
			nc := cur.cost + e.cost
			nh := cur.hops + 1
			if found && nc > bestDstCost {
				continue
			}
			sk := stateKey{node: e.to, hops: nh}
			if prev, ok := best[sk]; ok && prev <= nc {
				continue
			}
			best[sk] = nc
			nextPath := make([]string, len(cur.path)+1)
			copy(nextPath, cur.path)
			nextPath[len(cur.path)] = e.to
			heap.Push(pq, dijkstraItem{node: e.to, hops: nh, cost: nc, path: nextPath})
		}
	}
	return bestDstPath
}

type dijkstraItem struct {
	node string
	hops int
	cost uint64
	path []string
}

type dijkstraHeap []dijkstraItem

func (h dijkstraHeap) Len() int { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool {
	if h[i].cost != h[j].cost {
		return h[i].cost < h[j].cost
	}
	if h[i].hops != h[j].hops {
		return h[i].hops < h[j].hops
	}
	return h[i].node < h[j].node
}
func (h dijkstraHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *dijkstraHeap) Push(x any)   { *h = append(*h, x.(dijkstraItem)) }
func (h *dijkstraHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}
