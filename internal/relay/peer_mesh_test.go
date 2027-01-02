package relay

import (
	"errors"
	"testing"

	"agentd/internal/session"
	"agentd/internal/wire/pb"
)

func TestOrderedEdgesDynamicRTTAndFailover(t *testing.T) {
	h := &Hub{
		edgeList: []*pb.EdgePeerInfo{
			{Name: "edge-offline", InternalUrl: "edge-off.test:443", Online: false},
			{Name: "edge-slow", InternalUrl: "edge-slow.test:443", Online: true},
			{Name: "edge-unprobed", InternalUrl: "edge-new.test:443", Online: true},
			{Name: "edge-fast", InternalUrl: "edge-fast.test:443", Online: true},
			{Name: "edge-dead", InternalUrl: "edge-dead.test:443", Online: true},
			{Name: "edge-nourl", InternalUrl: "", Online: true},
		},
		edgeHealth: map[string]edgeProbeState{},
	}

	h.recordEdgeDialSuccess("edge-slow", "edge-slow.test:443", 85)
	h.recordEdgeDialSuccess("edge-fast", "edge-fast.test:443", 12)
	h.recordEdgeDialFailure("edge-dead", "edge-dead.test:443", errors.New("connection refused"))

	ordered := h.orderedEdges()
	want := []string{"edge-fast", "edge-slow", "edge-unprobed", "edge-dead", "edge-offline"}
	if len(ordered) != len(want) {
		t.Fatalf("got %d edges, want %d", len(ordered), len(want))
	}
	for i, w := range want {
		if ordered[i].Name != w {
			t.Fatalf("ordered[%d] = %q, want %q", i, ordered[i].Name, w)
		}
	}
	if got := h.pickEdge(); got == nil || got.Name != "edge-fast" {
		t.Fatalf("pickEdge() = %v, want edge-fast", got)
	}

	// If edge-fast fails on dial, edge-slow becomes the top candidate automatically.
	h.recordEdgeDialFailure("edge-fast", "edge-fast.test:443", errors.New("timeout"))
	if got := h.pickEdge(); got == nil || got.Name != "edge-slow" {
		t.Fatalf("after failover pickEdge() = %v, want edge-slow", got)
	}
}

func TestShouldReplacePeerSessionGlareTieBreaker(t *testing.T) {
	muxA := &session.Mux{}
	muxB := &session.Mux{}

	hubA := &Hub{name: "relay-bj", pub: []byte{1}}
	hubB := &Hub{name: "relay-cn", pub: []byte{2}}

	// Same direction (reconnection by initiator) always replaces.
	if !hubA.shouldReplacePeerSession(peerSessionEntry{mux: muxA, inbound: true}, peerSessionEntry{mux: muxB, inbound: true}, "relay-cn", hubB.pub) {
		t.Fatal("same-direction reconnect (inbound->inbound) must replace")
	}
	if !hubB.shouldReplacePeerSession(peerSessionEntry{mux: muxA, inbound: false}, peerSessionEntry{mux: muxB, inbound: false}, "relay-bj", hubA.pub) {
		t.Fatal("same-direction reconnect (outbound->outbound) must replace")
	}

	// Simultaneous glare: relay-bj < relay-cn, so relay-bj's outbound (relay-cn's inbound) wins on BOTH sides.
	// On hubA (relay-bj): existing outbound vs incoming inbound -> incoming loses (false).
	if hubA.shouldReplacePeerSession(peerSessionEntry{mux: muxA, inbound: false}, peerSessionEntry{mux: muxB, inbound: true}, "relay-cn", hubB.pub) {
		t.Fatal("on smaller relay, existing outbound must beat incoming inbound")
	}
	// On hubA (relay-bj): existing inbound vs incoming outbound -> incoming wins (true).
	if !hubA.shouldReplacePeerSession(peerSessionEntry{mux: muxA, inbound: true}, peerSessionEntry{mux: muxB, inbound: false}, "relay-cn", hubB.pub) {
		t.Fatal("on smaller relay, incoming outbound must replace existing inbound")
	}
	// On hubB (relay-cn): existing outbound vs incoming inbound -> incoming wins (true).
	if !hubB.shouldReplacePeerSession(peerSessionEntry{mux: muxA, inbound: false}, peerSessionEntry{mux: muxB, inbound: true}, "relay-bj", hubA.pub) {
		t.Fatal("on larger relay, incoming inbound (from smaller relay) must replace existing outbound")
	}
	// On hubB (relay-cn): existing inbound vs incoming outbound -> incoming loses (false).
	if hubB.shouldReplacePeerSession(peerSessionEntry{mux: muxA, inbound: true}, peerSessionEntry{mux: muxB, inbound: false}, "relay-bj", hubA.pub) {
		t.Fatal("on larger relay, existing inbound (from smaller relay) must beat incoming outbound")
	}
}
