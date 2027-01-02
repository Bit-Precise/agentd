// Package netmon monitors network interface/address changes and host
// sleep/wake wall-clock jumps so agentd can immediately drop dead relay
// connections, re-probe relays, and reconnect without waiting for backoff.
//
// Design inspired by tailscale.com/net/netmon: OS-native route/netlink event
// sockets (macOS AF_ROUTE, Linux AF_NETLINK) combined with a 15-second
// wall-clock jump detector (catching laptop lid-close / sleep-wake cycles).
package netmon

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// pollWallTimeInterval is how often wall-clock vs monotonic time is checked
	// to detect sleep/wake events (and serves as fallback polling on platforms
	// without an OS route socket).
	pollWallTimeInterval = 15 * time.Second

	// wakeJumpThreshold is the minimum wall-clock jump (beyond monotonic elapsed
	// time) treated as a host wake from sleep.
	wakeJumpThreshold = 30 * time.Second

	// debounceWindow collapses bursts of OS link/route messages during Wi-Fi
	// roaming into a single ChangeDelta.
	debounceWindow = 250 * time.Millisecond
)

// Snapshot captures the host's non-loopback, non-TUN active interface addresses.
type Snapshot struct {
	Addrs map[string][]netip.Addr // interface name -> sorted global/private unicast IPs
}

// Equal reports whether s and other have identical interface addresses.
func (s Snapshot) Equal(other Snapshot) bool {
	if len(s.Addrs) != len(other.Addrs) {
		return false
	}
	for k, a := range s.Addrs {
		b, ok := other.Addrs[k]
		if !ok || !slices.Equal(a, b) {
			return false
		}
	}
	return true
}

// ChangeDelta describes a detected network transition or sleep/wake jump.
type ChangeDelta struct {
	Reason       string        `json:"reason"` // "interface_change" | "wake" | "os_route"
	JumpDuration time.Duration `json:"jump_duration,omitempty"`
	Old          Snapshot      `json:"-"`
	New          Snapshot      `json:"-"`
}

// TimeJumped reports whether the change was triggered by a wall-clock jump
// (host waking from sleep).
func (d ChangeDelta) TimeJumped() bool { return d.JumpDuration > 0 }

// osWatcher blocks waiting for OS-level link/route change notifications.
type osWatcher interface {
	Wait() error
	Close() error
}

// Monitor watches for OS network changes and sleep/wake wall-clock jumps.
type Monitor struct {
	log        *slog.Logger
	pollPeriod time.Duration
	snapshotFn func() Snapshot
	nowWall    func() time.Time
	nowMono    func() time.Time

	mu       sync.Mutex
	last     Snapshot
	lastWall time.Time
	lastMono time.Time
	cbs      map[uint64]func(ChangeDelta)
	nextID   uint64
}

// New creates a network monitor.
func New(log *slog.Logger) *Monitor {
	if log == nil {
		log = slog.Default()
	}
	return &Monitor{
		log:        log,
		pollPeriod: pollWallTimeInterval,
		snapshotFn: CaptureSnapshot,
		nowWall:    func() time.Time { return time.Now().Round(0) }, // strip monotonic reading
		nowMono:    time.Now,
		cbs:        map[uint64]func(ChangeDelta){},
	}
}

// Subscribe registers fn to receive ChangeDelta notifications.
func (m *Monitor) Subscribe(fn func(ChangeDelta)) func() {
	m.mu.Lock()
	m.nextID++
	id := m.nextID
	m.cbs[id] = fn
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		delete(m.cbs, id)
		m.mu.Unlock()
	}
}

// Run monitors network interfaces and wall-clock jumps until ctx is cancelled.
func (m *Monitor) Run(ctx context.Context) {
	m.mu.Lock()
	m.last = m.snapshotFn()
	m.lastWall = m.nowWall()
	m.lastMono = m.nowMono()
	m.mu.Unlock()

	osEv := make(chan struct{}, 1)
	if w, err := newOSWatcher(); err == nil && w != nil {
		go func() {
			<-ctx.Done()
			_ = w.Close()
		}()
		go func() {
			for {
				if err := w.Wait(); err != nil {
					if ctx.Err() != nil {
						return
					}
					time.Sleep(time.Second)
					continue
				}
				select {
				case osEv <- struct{}{}:
				default:
				}
			}
		}()
	}

	ticker := time.NewTicker(m.pollPeriod)
	defer ticker.Stop()

	var debounce *time.Timer
	var debounceC <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			if debounce != nil {
				debounce.Stop()
			}
			return
		case <-osEv:
			if debounce == nil {
				debounce = time.NewTimer(debounceWindow)
				debounceC = debounce.C
			} else {
				debounce.Reset(debounceWindow)
			}
		case <-debounceC:
			debounce = nil
			debounceC = nil
			m.check("os_route")
		case <-ticker.C:
			m.check("poll")
		}
	}
}

// check evaluates wall-clock jumps and interface address changes.
func (m *Monitor) check(source string) {
	curWall := m.nowWall()
	curMono := m.nowMono()
	curSnap := m.snapshotFn()

	m.mu.Lock()
	monoElapsed := curMono.Sub(m.lastMono)
	wallElapsed := curWall.Sub(m.lastWall)
	jump := wallElapsed - monoElapsed
	m.lastWall = curWall
	m.lastMono = curMono

	oldSnap := m.last
	snapChanged := !oldSnap.Equal(curSnap)
	if snapChanged {
		m.last = curSnap
	}

	var delta *ChangeDelta
	switch {
	case jump >= wakeJumpThreshold:
		delta = &ChangeDelta{Reason: "wake", JumpDuration: jump, Old: oldSnap, New: curSnap}
	case snapChanged:
		reason := "interface_change"
		if source == "os_route" {
			reason = "os_route"
		}
		delta = &ChangeDelta{Reason: reason, Old: oldSnap, New: curSnap}
	}
	var cbs []func(ChangeDelta)
	if delta != nil {
		for _, fn := range m.cbs {
			cbs = append(cbs, fn)
		}
	}
	m.mu.Unlock()

	if delta != nil {
		m.log.Info("network change detected", "reason", delta.Reason, "jump", delta.JumpDuration.Round(time.Second))
		for _, fn := range cbs {
			fn(*delta)
		}
	}
}

// CaptureSnapshot inspects active, non-loopback, non-virtual TUN interfaces.
func CaptureSnapshot() Snapshot {
	snap := Snapshot{Addrs: map[string][]netip.Addr{}}
	ifaces, err := net.Interfaces()
	if err != nil {
		return snap
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if ignoreInterface(ifi.Name) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		var ips []netip.Addr
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
				continue
			}
			ips = append(ips, addr)
		}
		if len(ips) > 0 {
			slices.SortFunc(ips, netip.Addr.Compare)
			snap.Addrs[ifi.Name] = ips
		}
	}
	return snap
}

func ignoreInterface(name string) bool {
	low := strings.ToLower(name)
	for _, prefix := range []string{"utun", "agentd", "lo", "docker", "veth", "br-", "awdl", "llw", "anpi", "bridge"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}
