package control

import (
	"slices"
	"testing"

	"agentd/internal/store"
)

func TestComputeRelayPathBoundedDijkstra(t *testing.T) {
	lease := func(name string, peers []string, rtts map[string]uint32) store.ComponentLease {
		return store.ComponentLease{
			Kind:  "relay",
			Name:  name,
			Ready: true,
			PeerState: store.RelayPeerState{
				Connected: peers,
				RTTMs:     rtts,
			},
		}
	}

	// Topology mimicking our 6-cluster reality:
	//   nj <-> cn (15ms), cn <-> bj (10ms)
	//   nj <-> sg (180ms), sg <-> bj (170ms)
	//   nj <-> online (25ms), online <-> bj (20ms)
	//   isolated has no edges.
	leases := map[string]store.ComponentLease{
		"relay-nj":     lease("relay-nj", []string{"relay-cn", "relay-online", "relay-sg"}, map[string]uint32{"relay-cn": 15, "relay-online": 25, "relay-sg": 180}),
		"relay-cn":     lease("relay-cn", []string{"relay-nj", "relay-bj"}, map[string]uint32{"relay-nj": 15, "relay-bj": 10}),
		"relay-online": lease("relay-online", []string{"relay-nj", "relay-bj"}, map[string]uint32{"relay-nj": 25, "relay-bj": 20}),
		"relay-sg":     lease("relay-sg", []string{"relay-nj", "relay-bj"}, map[string]uint32{"relay-nj": 180, "relay-bj": 170}),
		"relay-bj":     lease("relay-bj", []string{"relay-cn", "relay-online", "relay-sg"}, map[string]uint32{"relay-cn": 10, "relay-online": 20, "relay-sg": 170}),
		"relay-iso":    lease("relay-iso", nil, nil),
	}

	// 1. Direct 1-hop wins when direct RTT is best.
	got := ComputeRelayPath(leases, "relay-nj", "relay-cn", 3)
	if !slices.Equal(got, []string{"relay-cn"}) {
		t.Fatalf("nj -> cn: got %v, want [relay-cn]", got)
	}

	// 2. 2-hop selects lowest-RTT transit (cn: 15+10+20=45 vs online: 25+20+20=65 vs sg: 180+170+20=370).
	got = ComputeRelayPath(leases, "relay-nj", "relay-bj", 3)
	if !slices.Equal(got, []string{"relay-cn", "relay-bj"}) {
		t.Fatalf("nj -> bj: got %v, want [relay-cn relay-bj]", got)
	}

	// 3. maxHops=1 forbids 2-hop transit and returns nil.
	if got := ComputeRelayPath(leases, "relay-nj", "relay-bj", 1); got != nil {
		t.Fatalf("nj -> bj with maxHops=1: got %v, want nil", got)
	}

	// 4. Unreachable relay returns nil.
	if got := ComputeRelayPath(leases, "relay-nj", "relay-iso", 3); got != nil {
		t.Fatalf("nj -> iso: got %v, want nil", got)
	}

	// 5. 3-hop chain: A - B - C - D.
	chain := map[string]store.ComponentLease{
		"a": lease("a", []string{"b"}, map[string]uint32{"b": 5}),
		"b": lease("b", []string{"a", "c"}, map[string]uint32{"a": 5, "c": 5}),
		"c": lease("c", []string{"b", "d"}, map[string]uint32{"b": 5, "d": 5}),
		"d": lease("d", []string{"c"}, map[string]uint32{"c": 5}),
	}
	if got := ComputeRelayPath(chain, "a", "d", 2); got != nil {
		t.Fatalf("3-hop chain with maxHops=2: got %v, want nil", got)
	}
	if got := ComputeRelayPath(chain, "a", "d", 3); !slices.Equal(got, []string{"b", "c", "d"}) {
		t.Fatalf("3-hop chain with maxHops=3: got %v, want [b c d]", got)
	}

	// 6. Direct slow link (400ms) is bypassed in favor of much faster 2-hop (10ms+10ms+2*10ms=40ms).
	detour := map[string]store.ComponentLease{
		"sg":  lease("sg", []string{"nj", "hub"}, map[string]uint32{"nj": 400, "hub": 10}),
		"hub": lease("hub", []string{"sg", "nj"}, map[string]uint32{"sg": 10, "nj": 10}),
		"nj":  lease("nj", []string{"sg", "hub"}, map[string]uint32{"sg": 400, "hub": 10}),
	}
	if got := ComputeRelayPath(detour, "sg", "nj", 3); !slices.Equal(got, []string{"hub", "nj"}) {
		t.Fatalf("faster 2-hop detour: got %v, want [hub nj]", got)
	}

	// 7. Edge multi-hop routing: edge can only reach public relay-nj/relay-bj,
	//    while service node is on private relay-cn (connected to relay-nj & relay-bj).
	edgeState := store.RelayPeerState{
		Connected: []string{"relay-nj", "relay-bj"},
		RTTMs:     map[string]uint32{"relay-nj": 10, "relay-bj": 30},
	}
	if got := ComputeEdgeRelayPath(edgeState, leases, "relay-cn", 3); !slices.Equal(got, []string{"relay-nj", "relay-cn"}) {
		t.Fatalf("edge -> private relay-cn: got %v, want [relay-nj relay-cn]", got)
	}
	// Edge direct to relay-nj stays 1-hop.
	if got := ComputeEdgeRelayPath(edgeState, leases, "relay-nj", 3); !slices.Equal(got, []string{"relay-nj"}) {
		t.Fatalf("edge -> direct relay-nj: got %v, want [relay-nj]", got)
	}
}
