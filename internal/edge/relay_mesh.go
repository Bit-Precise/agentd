package edge

import (
	"context"
	"sort"
	"time"

	"agentd/internal/session"
	"agentd/internal/wire/pb"
)

// Edge relay-mesh timers (variables so tests can shorten them).
var (
	RelayDialTimeout     = 6 * time.Second
	RelayCheckInterval   = 30 * time.Second
	RelayFailCooldown    = 30 * time.Second
	RelayFailMaxCooldown = 2 * time.Minute
)

type relayFailure struct {
	url      string
	err      string
	failedAt time.Time
	attempts int
	nextTry  time.Time
}

// runRelayMesh proactively connects to reachable relays from the roster,
// measures their yamux Ping RTTs, and reports connected_peers + peer_rtt_ms
// to agentserver via RenewLease so Lookup can compute bounded multi-hop
// relay_paths for private/NAT-isolated target relays.
func (s *Server) runRelayMesh(ctx context.Context) {
	s.triggerRelayScan()

	interval := RelayCheckInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.meshWake:
			s.reconcileRelays(ctx, false)
		case <-t.C:
			s.measureRelayRTTs()
			s.reconcileRelays(ctx, true)
		}
	}
}

func (s *Server) triggerRelayScan() {
	select {
	case s.meshWake <- struct{}{}:
	default:
	}
}

// PeerStatus returns the edge's currently connected relays, recent failed dial
// attempts, and measured yamux RTTs (ms) for RenewLease reporting.
func (s *Server) PeerStatus() (connected []string, failed []*pb.PeerDialFailure, rttMs map[string]uint32) {
	s.rmu.RLock()
	defer s.rmu.RUnlock()

	connSet := make(map[string]bool, len(s.relayMuxes))
	for name, m := range s.relayMuxes {
		if m != nil && !m.IsClosed() {
			connected = append(connected, name)
			connSet[name] = true
			if ms := s.relayRTTMs[name]; ms > 0 {
				if rttMs == nil {
					rttMs = make(map[string]uint32, len(s.relayMuxes))
				}
				rttMs[name] = ms
			}
		}
	}
	sort.Strings(connected)

	for name, rf := range s.relayFailures {
		if connSet[name] {
			continue
		}
		rp, ok := s.relays[name]
		if !ok || !rp.Online || !rp.Ready {
			continue
		}
		failed = append(failed, &pb.PeerDialFailure{
			Peer:     name,
			Error:    rf.err,
			FailedAt: uint64(rf.failedAt.Unix()),
		})
	}
	sort.Slice(failed, func(i, j int) bool { return failed[i].Peer < failed[j].Peer })
	return connected, failed, rttMs
}

// ConnectedRelays returns the sorted list of relays this edge currently has
// active SESSION_EDGE tunnels to.
func (s *Server) ConnectedRelays() []string {
	c, _, _ := s.PeerStatus()
	return c
}

func (s *Server) reconcileRelays(ctx context.Context, periodic bool) {
	now := time.Now()
	var toDial []*pb.RelayPeerInfo

	s.rmu.Lock()
	for name, rp := range s.relays {
		if name == "" || !rp.Online || !rp.Ready || rp.Url == "" || len(rp.PublicKey) == 0 {
			continue
		}
		if m := s.relayMuxes[name]; m != nil && !m.IsClosed() {
			continue
		}
		if _, dialing := s.relayDial[name]; dialing {
			continue
		}
		if rf, failed := s.relayFailures[name]; failed {
			if !periodic || now.Before(rf.nextTry) {
				continue
			}
		}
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
	s.rmu.Unlock()

	for _, rp := range toDial {
		peer := rp
		go s.dialRelayAndRecord(ctx, peer)
	}
}

func (s *Server) dialRelayAndRecord(ctx context.Context, rp *pb.RelayPeerInfo) {
	if rp == nil || rp.Name == "" || ctx.Err() != nil {
		return
	}
	timeout := RelayDialTimeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	mux, err := s.getRelayMux(dctx, rp.Name, rp.Url, rp.PublicKey)
	if err == nil {
		s.rmu.Lock()
		delete(s.relayFailures, rp.Name)
		s.rmu.Unlock()
		if d, perr := mux.Ping(); perr == nil {
			ms := uint32(d.Milliseconds())
			if ms == 0 {
				ms = 1
			}
			s.rmu.Lock()
			if s.relayMuxes[rp.Name] == mux {
				s.relayRTTMs[rp.Name] = ms
			}
			s.rmu.Unlock()
		}
		s.log.Info("edge relay session ready", "relay", rp.Name, "url", rp.Url)
		s.Client.TriggerLease()
		return
	}

	now := time.Now()
	s.rmu.Lock()
	rf := s.relayFailures[rp.Name]
	rf.url = rp.Url
	rf.attempts++
	rf.err = err.Error()
	rf.failedAt = now
	backoff := RelayFailCooldown
	if backoff <= 0 {
		backoff = 30 * time.Second
	}
	for k := 1; k < rf.attempts && backoff < RelayFailMaxCooldown; k++ {
		backoff *= 2
	}
	if RelayFailMaxCooldown > 0 && backoff > RelayFailMaxCooldown {
		backoff = RelayFailMaxCooldown
	}
	rf.nextTry = now.Add(backoff)
	s.relayFailures[rp.Name] = rf
	s.rmu.Unlock()

	if rf.attempts == 1 {
		s.log.Info("edge direct relay dial failed; will rely on multi-hop transit when reachable",
			"relay", rp.Name, "url", rp.Url, "err", err)
	} else {
		s.log.Debug("edge direct relay dial retry failed", "relay", rp.Name, "attempts", rf.attempts, "err", err)
	}
	s.Client.TriggerLease()
}

func (s *Server) measureRelayRTTs() {
	s.rmu.RLock()
	active := make(map[string]*session.Mux, len(s.relayMuxes))
	for name, m := range s.relayMuxes {
		if m != nil && !m.IsClosed() {
			active[name] = m
		}
	}
	s.rmu.RUnlock()

	for name, mux := range active {
		rName, m := name, mux
		go func() {
			d, err := m.Ping()
			if err != nil {
				return
			}
			ms := uint32(d.Milliseconds())
			if ms == 0 {
				ms = 1
			}
			s.rmu.Lock()
			if s.relayMuxes[rName] == m {
				s.relayRTTMs[rName] = ms
			}
			s.rmu.Unlock()
		}()
	}
}
