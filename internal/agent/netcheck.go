package agent

import (
	"bytes"
	"context"
	"net/url"
	"slices"
	"sync"
	"time"

	"agentd/internal/health"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// RelayProbeResult records the latest reachability & RTT measurement of one
// candidate relay (inspired by tailscale/net/netcheck DERP latency reports).
type RelayProbeResult struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	RTTMs     float64   `json:"rtt_ms,omitempty"`
	Reachable bool      `json:"reachable"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Preferred bool      `json:"preferred,omitempty"`
}

// RelayNetcheckReport is exposed via LocalAPI /v1/status and /v1/watch.
type RelayNetcheckReport struct {
	UpdatedAt     time.Time          `json:"updated_at"`
	PreferredName string             `json:"preferred_relay,omitempty"`
	Relays        []RelayProbeResult `json:"relays,omitempty"`
}

const (
	// netcheckHysteresisRatio requires a candidate relay to be at least 20%
	// faster (and at least netcheckMinImprovementMS better) before proactively
	// switching away from the current healthy relay, preventing ping-ponging.
	netcheckHysteresisRatio  = 0.80
	netcheckMinImprovementMS = 15.0
	netcheckProbeTimeout     = 4 * time.Second
)

// probeAllRelays concurrently probes every cached verified relay via
// /.well-known/agentd, measures RTT, refreshes RelayCerts, updates health, and
// chooses a preferred relay with hysteresis.
func (a *Agent) probeAllRelays(ctx context.Context, currentRelay []byte) (bestKey []byte, report RelayNetcheckReport) {
	cfg := a.config()
	certs := a.state.relayChoice()
	report.UpdatedAt = time.Now().UTC()
	if len(certs) == 0 {
		return nil, report
	}

	type item struct {
		cert *pb.RelayCert
		body *pb.RelayCertBody
		base string
		res  RelayProbeResult
		rtt  time.Duration
	}
	items := make([]item, 0, len(certs))
	for _, c := range certs {
		b, err := wire.DecodeRelayCert(c)
		if err != nil {
			continue
		}
		base := relayBaseURL(b)
		if base == "" {
			continue
		}
		items = append(items, item{cert: c, body: b, base: base})
	}
	if len(items) == 0 {
		return nil, report
	}

	var wg sync.WaitGroup
	for i := range items {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, netcheckProbeTimeout)
			defer cancel()
			start := time.Now()
			freshCert, freshBody, err := FetchRelayCert(pctx, items[idx].base, cfg.Workspace.Domain, a.wsKey, a.dialOpts())
			rtt := time.Since(start)
			checked := time.Now().UTC()
			if err != nil {
				items[idx].res = RelayProbeResult{
					Name:      items[idx].body.Name,
					URL:       items[idx].base,
					Reachable: false,
					Error:     err.Error(),
					CheckedAt: checked,
				}
				return
			}
			items[idx].cert = freshCert
			items[idx].body = freshBody
			items[idx].rtt = rtt
			items[idx].res = RelayProbeResult{
				Name:      freshBody.Name,
				URL:       items[idx].base,
				RTTMs:     float64(rtt.Microseconds()) / 1000.0,
				Reachable: true,
				CheckedAt: checked,
			}
		}(i)
	}
	wg.Wait()

	var fastest *item
	var current *item
	reachableCount := 0
	for i := range items {
		it := &items[i]
		if it.res.Reachable {
			reachableCount++
			a.state.upsertRelay(it.cert, a.wsKey, cfg.Workspace.Domain)
			if fastest == nil || it.rtt < fastest.rtt {
				fastest = it
			}
			if len(currentRelay) > 0 && bytes.Equal(it.body.Identity, currentRelay) {
				current = it
			}
		}
	}

	if reachableCount == 0 {
		a.health.SetUnhealthy(health.WarnNoRelayReachable, "all candidate relays failed probe")
	} else {
		a.health.SetHealthy(health.WarnNoRelayReachable)
	}

	// Hysteresis decision: keep current relay if reachable unless the fastest
	// relay is significantly faster (>20% and >15ms).
	chosen := fastest
	if current != nil && fastest != nil && !bytes.Equal(current.body.Identity, fastest.body.Identity) {
		curMs := current.res.RTTMs
		fastMs := fastest.res.RTTMs
		if !(fastMs < curMs*netcheckHysteresisRatio && (curMs-fastMs) >= netcheckMinImprovementMS) {
			chosen = current
		}
	}

	results := make([]RelayProbeResult, 0, len(items))
	for i := range items {
		r := items[i].res
		if chosen != nil && bytes.Equal(items[i].body.Identity, chosen.body.Identity) {
			r.Preferred = true
			report.PreferredName = r.Name
			bestKey = items[i].body.Identity
		}
		results = append(results, r)
	}
	slices.SortFunc(results, func(x, y RelayProbeResult) int {
		if x.Reachable != y.Reachable {
			if x.Reachable {
				return -1
			}
			return 1
		}
		if x.RTTMs < y.RTTMs {
			return -1
		}
		if x.RTTMs > y.RTTMs {
			return 1
		}
		if x.Name < y.Name {
			return -1
		}
		if x.Name > y.Name {
			return 1
		}
		return 0
	})
	report.Relays = results

	a.smu.Lock()
	a.netcheck = &report
	a.smu.Unlock()
	if len(bestKey) > 0 {
		a.state.setPreferredRelay(bestKey)
	}
	a.emitWatch("netcheck")
	return bestKey, report
}

// probeForReconnect runs a concurrent netcheck across all candidate relays
// (ignoring hysteresis since the session is currently disconnected) and returns
// the fastest reachable relay cert + body directly. This prevents a disconnected
// node from getting stuck retrying unreachable candidates one by one with
// exponential backoff.
func (a *Agent) probeForReconnect(ctx context.Context) (*pb.RelayCert, *pb.RelayCertBody) {
	bestKey, _ := a.probeAllRelays(ctx, nil)
	if len(bestKey) == 0 {
		return nil, nil
	}
	for _, c := range a.state.relayChoice() {
		b, err := wire.DecodeRelayCert(c)
		if err == nil && bytes.Equal(b.Identity, bestKey) {
			return c, b
		}
	}
	return nil, nil
}

func relayBaseURL(b *pb.RelayCertBody) string {
	for _, raw := range b.Urls {
		u, err := url.Parse(raw)
		if err == nil && u.Scheme == "https" && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	return ""
}
