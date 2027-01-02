package relay

import (
	"testing"

	"agentd/internal/session"
)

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
