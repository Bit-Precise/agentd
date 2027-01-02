// Package health provides a structured per-subsystem health and warning
// registry for agentd (session, relay, tun, dns, clock, policy, executor).
//
// Design inspired by tailscale.com/health: each Warnable has a stable Code,
// Severity, and optional TimeToVisible grace window to avoid surfacing brief
// reconnect blips while still aggregating concurrent subsystem problems cleanly.
package health

import (
	"slices"
	"sync"
	"time"
)

// Severity classifies a health warning.
type Severity string

const (
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Warnable defines a well-known condition that a subsystem may report or clear.
type Warnable struct {
	Code          string
	Subsystem     string
	Severity      Severity
	Title         string
	TimeToVisible time.Duration
}

// State is the serialized snapshot of one active (visible) health issue.
type State struct {
	Code      string    `json:"code"`
	Subsystem string    `json:"subsystem"`
	Severity  Severity  `json:"severity"`
	Title     string    `json:"title"`
	Text      string    `json:"text"`
	Since     time.Time `json:"since"`
}

// Snapshot is the aggregated health view returned by LocalAPI /v1/status and /v1/watch.
type Snapshot struct {
	Healthy  bool    `json:"healthy"`
	Warnings []State `json:"warnings,omitempty"`
}

type entry struct {
	w         *Warnable
	text      string
	since     time.Time
	visibleAt time.Time
}

// Tracker records active subsystem health warnings and emits change callbacks.
type Tracker struct {
	now func() time.Time

	mu      sync.Mutex
	active  map[string]*entry
	timers  map[string]*time.Timer
	onHooks map[uint64]func(Snapshot)
	nextID  uint64
}

// NewTracker constructs a health Tracker.
func NewTracker() *Tracker {
	return &Tracker{
		now:     time.Now,
		active:  map[string]*entry{},
		timers:  map[string]*time.Timer{},
		onHooks: map[uint64]func(Snapshot){},
	}
}

// Subscribe registers fn to be invoked whenever the visible health snapshot
// changes. Call the returned function to unsubscribe.
func (t *Tracker) Subscribe(fn func(Snapshot)) func() {
	t.mu.Lock()
	t.nextID++
	id := t.nextID
	t.onHooks[id] = fn
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		delete(t.onHooks, id)
		t.mu.Unlock()
	}
}

// SetUnhealthy marks w as unhealthy with human-readable detail text.
func (t *Tracker) SetUnhealthy(w *Warnable, text string) {
	if t == nil || w == nil {
		return
	}
	t.mu.Lock()
	now := t.now()
	prev, exists := t.active[w.Code]
	if exists && prev.text == text {
		t.mu.Unlock()
		return
	}
	since := now
	visibleAt := now.Add(w.TimeToVisible)
	if exists {
		since = prev.since
		visibleAt = prev.visibleAt
	}
	t.active[w.Code] = &entry{w: w, text: text, since: since, visibleAt: visibleAt}
	if oldTimer := t.timers[w.Code]; oldTimer != nil {
		oldTimer.Stop()
		delete(t.timers, w.Code)
	}
	visibleNow := !now.Before(visibleAt)
	if !visibleNow {
		delay := visibleAt.Sub(now)
		code := w.Code
		t.timers[code] = time.AfterFunc(delay, func() {
			t.mu.Lock()
			delete(t.timers, code)
			snap, hooks := t.snapshotLocked(), t.copyHooksLocked()
			t.mu.Unlock()
			notifyHooks(hooks, snap)
		})
		t.mu.Unlock()
		return
	}
	snap, hooks := t.snapshotLocked(), t.copyHooksLocked()
	t.mu.Unlock()
	notifyHooks(hooks, snap)
}

// SetHealthy clears any active warning for w.
func (t *Tracker) SetHealthy(w *Warnable) {
	if t == nil || w == nil {
		return
	}
	t.mu.Lock()
	prev, exists := t.active[w.Code]
	if !exists {
		t.mu.Unlock()
		return
	}
	wasVisible := !t.now().Before(prev.visibleAt)
	delete(t.active, w.Code)
	if oldTimer := t.timers[w.Code]; oldTimer != nil {
		oldTimer.Stop()
		delete(t.timers, w.Code)
	}
	if !wasVisible {
		t.mu.Unlock()
		return
	}
	snap, hooks := t.snapshotLocked(), t.copyHooksLocked()
	t.mu.Unlock()
	notifyHooks(hooks, snap)
}

// Snapshot returns all currently visible warnings, sorted deterministically by
// severity (high -> medium -> low) then code.
func (t *Tracker) Snapshot() Snapshot {
	if t == nil {
		return Snapshot{Healthy: true}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked()
}

// Close stops any pending TimeToVisible timers.
func (t *Tracker) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	for k, tm := range t.timers {
		tm.Stop()
		delete(t.timers, k)
	}
	t.mu.Unlock()
}

func (t *Tracker) snapshotLocked() Snapshot {
	now := t.now()
	var out []State
	for _, e := range t.active {
		if now.Before(e.visibleAt) {
			continue
		}
		out = append(out, State{
			Code:      e.w.Code,
			Subsystem: e.w.Subsystem,
			Severity:  e.w.Severity,
			Title:     e.w.Title,
			Text:      e.text,
			Since:     e.since,
		})
	}
	slices.SortFunc(out, func(a, b State) int {
		if ra, rb := sevRank(a.Severity), sevRank(b.Severity); ra != rb {
			if ra > rb {
				return -1
			}
			return 1
		}
		if a.Code < b.Code {
			return -1
		}
		if a.Code > b.Code {
			return 1
		}
		return 0
	})
	return Snapshot{Healthy: len(out) == 0, Warnings: out}
}

func sevRank(s Severity) int {
	switch s {
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	default:
		return 1
	}
}

func (t *Tracker) copyHooksLocked() []func(Snapshot) {
	if len(t.onHooks) == 0 {
		return nil
	}
	out := make([]func(Snapshot), 0, len(t.onHooks))
	for _, fn := range t.onHooks {
		out = append(out, fn)
	}
	return out
}

func notifyHooks(hooks []func(Snapshot), snap Snapshot) {
	for _, fn := range hooks {
		fn(snap)
	}
}

// Built-in agentd daemon Warnables.
var (
	WarnSessionDisconnected = &Warnable{
		Code:          "session-disconnected",
		Subsystem:     "session",
		Severity:      SeverityHigh,
		Title:         "Relay session disconnected",
		TimeToVisible: 5 * time.Second,
	}
	WarnNoRelayReachable = &Warnable{
		Code:      "no-relay-reachable",
		Subsystem: "relay",
		Severity:  SeverityHigh,
		Title:     "No relay candidates reachable",
	}
	WarnClockSkew = &Warnable{
		Code:      "clock-skew",
		Subsystem: "clock",
		Severity:  SeverityMedium,
		Title:     "Local clock differs from relay",
	}
	WarnNodeRemoved = &Warnable{
		Code:      "node-removed",
		Subsystem: "session",
		Severity:  SeverityHigh,
		Title:     "Node removed from workspace",
	}
	WarnTUNLost = &Warnable{
		Code:      "tun-elevator-lost",
		Subsystem: "tun",
		Severity:  SeverityHigh,
		Title:     "TUN elevator disconnected",
	}
	WarnDNSUpstreamFailing = &Warnable{
		Code:          "dns-upstream-failing",
		Subsystem:     "dns",
		Severity:      SeverityMedium,
		Title:         "Upstream DNS queries failing",
		TimeToVisible: 3 * time.Second,
	}
	WarnAdvertiseRejected = &Warnable{
		Code:      "advertise-rejected",
		Subsystem: "policy",
		Severity:  SeverityMedium,
		Title:     "Service or role advertisement partially rejected",
	}
)
