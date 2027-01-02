package relay

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"agentd/internal/pqc"
	"agentd/internal/wire/pb"
)

// Edge probing & dynamic RTT selection timers (variables so tests can shorten them).
var (
	EdgeProbeTimeout      = 4 * time.Second
	EdgeFailCooldown      = 30 * time.Second
	EdgeFailMaxCooldown   = 2 * time.Minute
	EdgeProbeStaleWindow  = 45 * time.Second
	EdgeDefaultUnknownRTT = uint32(1000)
)

type edgeProbeState struct {
	url       string
	reachable bool
	rttMs     uint32
	probedAt  time.Time
	attempts  int
	nextTry   time.Time
	lastErr   string
}

// cleanEdgeAddr strips optional URL scheme prefixes from an edge internal_url.
func cleanEdgeAddr(raw string) string {
	addr := strings.TrimSpace(raw)
	addr = strings.TrimPrefix(addr, "tls://")
	addr = strings.TrimPrefix(addr, "https://")
	addr = strings.TrimPrefix(addr, "tcp://")
	return strings.TrimSuffix(addr, "/")
}

// dialEdgeInternal dials an edge's internal member endpoint with PQ TLS 1.3 +
// ML-DSA-65 SPIFFE mTLS and returns the handshaked connection plus the measured
// handshake RTT in milliseconds.
func (h *Hub) dialEdgeInternal(ep *pb.EdgePeerInfo, caPEM []byte, clientCert tls.Certificate, timeout time.Duration) (*tls.Conn, uint32, error) {
	if ep == nil || ep.InternalUrl == "" {
		return nil, 0, fmt.Errorf("edge has empty internal_url")
	}
	tlsCfg, err := pqc.InternalMTLSClientConfig(caPEM, clientCert, "edge")
	if err != nil {
		return nil, 0, err
	}
	addr := cleanEdgeAddr(ep.InternalUrl)
	if host, _, serr := net.SplitHostPort(addr); serr == nil && host != "" && net.ParseIP(host) == nil {
		tlsCfg.ServerName = host
	}
	if timeout <= 0 {
		timeout = EdgeProbeTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	var raw net.Conn
	if h.dialOpts.NetDial != nil {
		raw, err = h.dialOpts.NetDial(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		raw, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, 0, err
	}
	conn := tls.Client(raw, tlsCfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, 0, fmt.Errorf("edge internal PQ mTLS handshake: %w", err)
	}
	ms := uint32(time.Since(start).Milliseconds())
	if ms == 0 {
		ms = 1
	}
	return conn, ms, nil
}

func (h *Hub) recordEdgeDialSuccess(name, rawURL string, rttMs uint32) {
	if rttMs == 0 {
		rttMs = 1
	}
	h.rmu.Lock()
	h.edgeHealth[name] = edgeProbeState{
		url:       rawURL,
		reachable: true,
		rttMs:     rttMs,
		probedAt:  time.Now(),
	}
	h.rmu.Unlock()
}

func (h *Hub) recordEdgeDialFailure(name, rawURL string, err error) {
	now := time.Now()
	h.rmu.Lock()
	prev := h.edgeHealth[name]
	attempts := prev.attempts + 1
	backoff := EdgeFailCooldown
	if backoff <= 0 {
		backoff = 30 * time.Second
	}
	for i := 1; i < attempts && backoff < EdgeFailMaxCooldown; i++ {
		backoff *= 2
	}
	if EdgeFailMaxCooldown > 0 && backoff > EdgeFailMaxCooldown {
		backoff = EdgeFailMaxCooldown
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	h.edgeHealth[name] = edgeProbeState{
		url:       rawURL,
		reachable: false,
		rttMs:     prev.rttMs,
		probedAt:  now,
		attempts:  attempts,
		nextTry:   now.Add(backoff),
		lastErr:   msg,
	}
	h.rmu.Unlock()
}

// orderedEdges returns all candidate edges with a non-empty internal_url ranked
// without any colocation assumptions:
//  1. Online + recently reachable, sorted by lowest measured RTT (ms)
//  2. Online + not yet probed (gives newly enrolled edges a chance)
//  3. Online + failed probe (still retained as failover if everything else fails)
//  4. Offline fallback (last resort)
func (h *Hub) orderedEdges() []*pb.EdgePeerInfo {
	h.rmu.RLock()
	defer h.rmu.RUnlock()

	type ranked struct {
		ep   *pb.EdgePeerInfo
		tier int
		rtt  uint32
	}
	cands := make([]ranked, 0, len(h.edgeList))
	for _, ep := range h.edgeList {
		if ep == nil || strings.TrimSpace(ep.InternalUrl) == "" {
			continue
		}
		st, hasProbe := h.edgeHealth[ep.Name]
		var tier int
		rtt := EdgeDefaultUnknownRTT
		switch {
		case !ep.Online:
			tier = 3
		case hasProbe && st.reachable:
			tier = 0
			if st.rttMs > 0 {
				rtt = st.rttMs
			}
		case !hasProbe:
			tier = 1
		default:
			tier = 2
		}
		cands = append(cands, ranked{ep: ep, tier: tier, rtt: rtt})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].tier != cands[j].tier {
			return cands[i].tier < cands[j].tier
		}
		if cands[i].rtt != cands[j].rtt {
			return cands[i].rtt < cands[j].rtt
		}
		return cands[i].ep.Name < cands[j].ep.Name
	})
	out := make([]*pb.EdgePeerInfo, len(cands))
	for i, c := range cands {
		out[i] = c.ep
	}
	return out
}

// probeEdges performs lightweight PQ TCP+mTLS handshake RTT probes against
// online edges in the roster so pickEdge() converges on the lowest-latency
// reachable edge regardless of cluster topology.
func (h *Hub) probeEdges(ctx context.Context, force bool) {
	if ctx.Err() != nil || h.backend == nil || h.backend.Client == nil {
		return
	}
	caPEM, clientCert, ok := h.backend.Client.WorkloadTLS()
	if !ok {
		return
	}
	now := time.Now()
	var toProbe []*pb.EdgePeerInfo

	h.rmu.Lock()
	for _, ep := range h.edgeList {
		if ep == nil || !ep.Online || strings.TrimSpace(ep.InternalUrl) == "" {
			continue
		}
		if h.edgeProbing[ep.Name] {
			continue
		}
		st, has := h.edgeHealth[ep.Name]
		if has {
			if !st.reachable && now.Before(st.nextTry) {
				continue
			}
			if st.reachable && !force && now.Sub(st.probedAt) < EdgeProbeStaleWindow {
				continue
			}
		}
		h.edgeProbing[ep.Name] = true
		toProbe = append(toProbe, &pb.EdgePeerInfo{
			Name:        ep.Name,
			PublicKey:   append([]byte(nil), ep.PublicKey...),
			InternalUrl: ep.InternalUrl,
			Online:      ep.Online,
		})
	}
	h.rmu.Unlock()

	for _, ep := range toProbe {
		target := ep
		go func() {
			defer func() {
				h.rmu.Lock()
				delete(h.edgeProbing, target.Name)
				h.rmu.Unlock()
			}()
			if ctx.Err() != nil {
				return
			}
			conn, rttMs, err := h.dialEdgeInternal(target, caPEM, clientCert, EdgeProbeTimeout)
			if err != nil {
				h.recordEdgeDialFailure(target.Name, target.InternalUrl, err)
				return
			}
			_ = conn.Close()
			h.recordEdgeDialSuccess(target.Name, target.InternalUrl, rttMs)
		}()
	}
}

// EdgeRTTs returns a snapshot of measured RTT (ms) to currently reachable edges.
func (h *Hub) EdgeRTTs() map[string]uint32 {
	h.rmu.RLock()
	defer h.rmu.RUnlock()
	out := make(map[string]uint32, len(h.edgeHealth))
	for name, st := range h.edgeHealth {
		if st.reachable && st.rttMs > 0 {
			out[name] = st.rttMs
		}
	}
	return out
}
