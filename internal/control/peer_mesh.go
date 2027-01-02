package control

import (
	"context"
	"sort"
	"time"

	"agentd/internal/store"
	"agentd/internal/wire/pb"
)

// Peer mesh reconciliation tuning knobs (variables so tests can shorten them).
var (
	PeerMeshReconcileInterval  = 25 * time.Second
	PeerReverseDialCooldown    = 20 * time.Second
	PeerBothFailedRetryBackoff = 90 * time.Second
	PeerFailureFreshWindow     = 3 * time.Minute
)

func peerPairKey(a, b string) string {
	if a < b {
		return a + "|" + b
	}
	return b + "|" + a
}

// RecordRelayPeerState persists a relay's connected/failed peer snapshot onto
// its component_leases row and immediately schedules reverse PeerDialCommands
// for any newly reported forward dial failures.
func (c *Coordinator) RecordRelayPeerState(ctx context.Context, relayName string, connected []string, failed []*pb.PeerDialFailure) {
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
