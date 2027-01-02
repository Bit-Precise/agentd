package netmon

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestMonitorDetectsInterfaceChangeAndSleepWake(t *testing.T) {
	m := New(nil)

	snap1 := Snapshot{Addrs: map[string][]netip.Addr{"en0": {netip.MustParseAddr("192.168.1.10")}}}
	snap2 := Snapshot{Addrs: map[string][]netip.Addr{"en0": {netip.MustParseAddr("10.0.0.25")}}}

	curSnap := snap1
	baseWall := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	baseMono := baseWall

	m.snapshotFn = func() Snapshot { return curSnap }
	m.nowWall = func() time.Time { return baseWall }
	m.nowMono = func() time.Time { return baseMono }

	m.last = snap1
	m.lastWall = baseWall
	m.lastMono = baseMono

	var got []ChangeDelta
	var count atomic.Int32
	unsub := m.Subscribe(func(d ChangeDelta) {
		got = append(got, d)
		count.Add(1)
	})
	defer unsub()

	// Normal tick with no change produces nothing.
	baseWall = baseWall.Add(15 * time.Second)
	baseMono = baseMono.Add(15 * time.Second)
	m.check("poll")
	if count.Load() != 0 {
		t.Fatalf("unexpected delta on steady state: %+v", got)
	}

	// Interface IP changes -> interface_change delta.
	curSnap = snap2
	baseWall = baseWall.Add(15 * time.Second)
	baseMono = baseMono.Add(15 * time.Second)
	m.check("poll")
	if count.Load() != 1 || got[0].Reason != "interface_change" || got[0].TimeJumped() {
		t.Fatalf("expected interface_change delta, got %+v", got)
	}

	// Laptop sleeps for 12 minutes (wall jumps +12m, monotonic advances +15s).
	baseWall = baseWall.Add(12 * time.Minute)
	baseMono = baseMono.Add(15 * time.Second)
	m.check("poll")
	if count.Load() != 2 || got[1].Reason != "wake" || !got[1].TimeJumped() || got[1].JumpDuration < 11*time.Minute {
		t.Fatalf("expected wake delta, got %+v", got)
	}
}
