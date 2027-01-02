package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"

	"agentd/internal/ctrlclient"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// LookupTimeout bounds control-plane RPC calls.
const LookupTimeout = 5 * time.Second

// errNotReady means agentserver is unreachable and nothing is cached.
var errNotReady = wire.Errorf(pb.Status_CONTROL_NOT_READY, "control plane unreachable")

type lookupMode int

const (
	cached lookupMode = iota // fresh cache entries answer; misses call gRPC Lookup
	fresh                    // always call gRPC when connected; fall back to cache when offline
	direct                   // never cached (join)
)

// Backend wraps ctrlclient.Client (PQ gRPC ControlService) with answer caching
// and WatchEvent dispatch for agentrelay.
type Backend struct {
	Client   *ctrlclient.Client
	CacheTTL time.Duration
	Log      *slog.Logger

	OnDeliver    func(node []byte, s *pb.Signed)
	OnInvalidate func(ws string, removed [][]byte)
	OnRelayCert  func(*pb.RelayCert)
	OnRelayTLS   func(*pb.RelayTLSCertEvent)
	OnRoster     func(*pb.RosterUpdate)
	OnPeerDial   func(*pb.PeerDialCommand)
	OnEnrolled   func(*pb.EnrollResponse)
	Online       func() [][]byte
	IsReady      func() bool
	PeerStatus   func() (connected []string, failed []*pb.PeerDialFailure, rttMs map[string]uint32)

	cache   *answerCache
	mu      sync.Mutex
	flights map[string]*flight
}

type flight struct {
	done chan struct{}
	a    *pb.RelayAnswer
	err  error
}

func (b *Backend) init() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.flights == nil {
		b.flights = map[string]*flight{}
		if b.cache == nil {
			b.cache = newAnswerCache(100000)
		}
		if b.CacheTTL == 0 {
			b.CacheTTL = 60 * time.Second
		}
		if b.Log == nil {
			b.Log = slog.Default()
		}
	}
}

// Connected reports whether the ControlService gRPC client is enrolled.
func (b *Backend) Connected() bool {
	return b.Client != nil && b.Client.Connected()
}

// Run starts the ControlService enrollment, lease, and Watch loops.
func (b *Backend) Run(ctx context.Context) {
	b.init()
	b.Client.OnWatchEvent = b.handleWatchEvent
	b.Client.OnEnrolled = b.OnEnrolled
	b.Client.OnlineNodes = b.Online
	b.Client.IsReady = b.IsReady
	b.Client.PeerStatus = b.PeerStatus
	b.Client.Run(ctx)
}

// TriggerLease requests an immediate RenewLease heartbeat (e.g. after TLS cert arrival).
func (b *Backend) TriggerLease() {
	if b.Client != nil {
		b.Client.TriggerLease()
	}
}

func (b *Backend) handleWatchEvent(ev *pb.WatchEvent) {
	if ev == nil {
		return
	}
	switch x := ev.Event.(type) {
	case *pb.WatchEvent_Deliver:
		if b.OnDeliver != nil {
			b.OnDeliver(x.Deliver.Identity, x.Deliver.Signed)
		}
	case *pb.WatchEvent_Invalidate:
		b.cache.invalidate(x.Invalidate.Workspace)
		if b.OnInvalidate != nil {
			b.OnInvalidate(x.Invalidate.Workspace, x.Invalidate.Removed)
		}
	case *pb.WatchEvent_RelayCert:
		if b.OnRelayCert != nil {
			b.OnRelayCert(x.RelayCert)
		}
	case *pb.WatchEvent_RelayTlsCert:
		if b.OnRelayTLS != nil {
			b.OnRelayTLS(x.RelayTlsCert)
		}
	case *pb.WatchEvent_Roster:
		if b.OnRoster != nil {
			b.OnRoster(x.Roster)
		}
	case *pb.WatchEvent_PeerDial:
		if b.OnPeerDial != nil {
			b.OnPeerDial(x.PeerDial)
		}
	}
}

// ReportNodeMessage forwards a node's Stream 1 control message via gRPC.
func (b *Backend) ReportNodeMessage(ctx context.Context, nm *pb.NodeMessage) error {
	b.init()
	if !b.Connected() {
		return errNotReady
	}
	rctx, cancel := context.WithTimeout(ctx, LookupTimeout)
	defer cancel()
	_, err := b.Client.ReportNodeMessage(rctx, nm)
	return err
}

// Presence reports incremental node online/offline transitions via RenewLease.
func (b *Backend) Presence(online, offline [][]byte) {
	if !b.Connected() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		_ = b.Client.RenewLease(ctx, false, nil, online, offline)
	}()
}

// Lookup answers a query from the LRU cache or via gRPC ControlService.Lookup.
func (b *Backend) Lookup(ctx context.Context, q *pb.RelayLookup, mode lookupMode) (*pb.RelayAnswer, error) {
	b.init()
	key, ws := cacheKey(q)
	if mode == direct {
		key = ""
	}
	now := time.Now()
	if key != "" && mode == cached {
		if a, ok := b.cache.get(key, now, true); ok {
			return a, nil
		}
	}
	if !b.Connected() {
		if key != "" {
			if a, ok := b.cache.get(key, now, false); ok {
				return a, nil
			}
		}
		return nil, errNotReady
	}
	if key == "" || mode == fresh {
		return b.ask(ctx, q, key, ws)
	}
	b.mu.Lock()
	if f, ok := b.flights[key]; ok {
		b.mu.Unlock()
		select {
		case <-f.done:
			return f.a, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	b.flights[key] = f
	b.mu.Unlock()
	f.a, f.err = b.ask(ctx, q, key, ws)
	b.mu.Lock()
	delete(b.flights, key)
	b.mu.Unlock()
	close(f.done)
	return f.a, f.err
}

func (b *Backend) ask(ctx context.Context, q *pb.RelayLookup, key, ws string) (*pb.RelayAnswer, error) {
	q.RequestId = randomBytes(16)
	lctx, cancel := context.WithTimeout(ctx, LookupTimeout)
	defer cancel()
	a, err := b.Client.Lookup(lctx, q)
	if err != nil {
		if key != "" {
			if stale, ok := b.cache.get(key, time.Now(), false); ok {
				return stale, nil
			}
		}
		return nil, errNotReady
	}
	if key != "" && a.TtlSeconds > 0 {
		if n := a.GetNode(); n != nil && ws == "" {
			ws = n.Workspace
		}
		b.cache.put(key, ws, cacheable(a), time.Duration(a.TtlSeconds)*time.Second, time.Now())
	}
	return a, nil
}

// Forget drops a cached node entry (after join) or invalidates a stream route
// (after TARGET_OFFLINE during node migration).
func (b *Backend) Forget(node []byte) {
	b.init()
	b.cache.delete("node|" + hex.EncodeToString(node))
}

// ForgetWorkspace drops all cached entries for a workspace.
func (b *Backend) ForgetWorkspace(ws string) {
	b.init()
	b.cache.invalidate(ws)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Version is the agentrelay build version (set with -ldflags).
var Version = "dev"
