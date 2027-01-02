package health

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestTrackerVisibilityAndOrdering(t *testing.T) {
	tr := NewTracker()
	defer tr.Close()

	var notified atomic.Int32
	unsub := tr.Subscribe(func(Snapshot) { notified.Add(1) })
	defer unsub()

	if snap := tr.Snapshot(); !snap.Healthy || len(snap.Warnings) != 0 {
		t.Fatalf("initial snapshot should be healthy: %+v", snap)
	}

	// Immediate warnables appear right away and sort High before Medium.
	tr.SetUnhealthy(WarnClockSkew, "skew 2m")
	tr.SetUnhealthy(WarnTUNLost, "elevator gone")
	snap := tr.Snapshot()
	if snap.Healthy || len(snap.Warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %+v", snap)
	}
	if snap.Warnings[0].Code != WarnTUNLost.Code || snap.Warnings[1].Code != WarnClockSkew.Code {
		t.Fatalf("unexpected severity ordering: %+v", snap.Warnings)
	}

	// Delayed warnable stays hidden if cleared before TimeToVisible.
	delayed := &Warnable{Code: "brief-blip", Subsystem: "session", Severity: SeverityHigh, Title: "Blip", TimeToVisible: 80 * time.Millisecond}
	tr.SetUnhealthy(delayed, "reconnecting")
	if got := len(tr.Snapshot().Warnings); got != 2 {
		t.Fatalf("delayed warning surfaced too early: %d", got)
	}
	tr.SetHealthy(delayed)
	time.Sleep(110 * time.Millisecond)
	if got := len(tr.Snapshot().Warnings); got != 2 {
		t.Fatalf("cleared delayed warning should stay hidden: %d", got)
	}

	// Delayed warnable becomes visible once TimeToVisible elapses.
	tr.SetUnhealthy(delayed, "still down")
	time.Sleep(120 * time.Millisecond)
	if got := len(tr.Snapshot().Warnings); got != 3 {
		t.Fatalf("delayed warning did not become visible: %+v", tr.Snapshot())
	}

	tr.SetHealthy(delayed)
	tr.SetHealthy(WarnTUNLost)
	tr.SetHealthy(WarnClockSkew)
	if snap := tr.Snapshot(); !snap.Healthy || len(snap.Warnings) != 0 {
		t.Fatalf("expected healthy after clearing all warnings: %+v", snap)
	}
	if notified.Load() < 4 {
		t.Fatalf("expected subscriber notifications, got %d", notified.Load())
	}
}
