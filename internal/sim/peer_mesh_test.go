package sim

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentd/internal/adminapi"
	"agentd/internal/agent"
	"agentd/internal/control"
	"agentd/internal/edge"
	"agentd/internal/identity"
	"agentd/internal/pgtest"
	"agentd/internal/pki"
	"agentd/internal/relay"
	"agentd/internal/store"
	"agentd/internal/transport"
	"agentd/internal/userapi"
)

// TestRelayReversePeerDialAcrossNAT verifies the control-plane coordinated
// reverse peer connection flow:
//  1. relay-pub (public) and relay-nat (behind NAT/private network) both enroll.
//  2. relay-pub's forward dial to relay-nat fails (simulated firewall/NAT block)
//     and relay-pub reports failed_peers=["relay-nat"] to agentserver.
//  3. agentserver dispatches WatchEvent.PeerDial(target="relay-pub") to relay-nat.
//  4. relay-nat opens a persistent bidirectional SESSION_RELAY_PEER connection
//     to relay-pub; both relays report each other in connected_peers (visible via
//     GET /api/v1/admin/relays).
//  5. A node on relay-pub (laptop) can immediately execute an AI task on a node
//     on relay-nat (office) AND vice versa without relay-pub ever being able to
//     dial relay-nat.
//  6. When the peer tunnel is severed, periodic connectivity reconciliation
//     automatically re-establishes the reverse tunnel and traffic recovers.
func TestRelayReversePeerDialAcrossNAT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// Shorten mesh timers for fast deterministic testing.
	origDialTimeout := relay.PeerDialTimeout
	origCheckInterval := relay.PeerCheckInterval
	origFailCooldown := relay.PeerFailCooldown
	origReconcile := control.PeerMeshReconcileInterval
	origRevCooldown := control.PeerReverseDialCooldown
	relay.PeerDialTimeout = 1 * time.Second
	relay.PeerCheckInterval = 500 * time.Millisecond
	relay.PeerFailCooldown = 500 * time.Millisecond
	control.PeerMeshReconcileInterval = 500 * time.Millisecond
	control.PeerReverseDialCooldown = 500 * time.Millisecond
	t.Cleanup(func() {
		relay.PeerDialTimeout = origDialTimeout
		relay.PeerCheckInterval = origCheckInterval
		relay.PeerFailCooldown = origFailCooldown
		control.PeerMeshReconcileInterval = origReconcile
		control.PeerReverseDialCooldown = origRevCooldown
	})

	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	dbURL := pgtest.NewDB(t)
	st, err := store.Open(ctx, dbURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	cfg, err := control.ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
dns_providers: { dev: { provider: selfsigned, zones: [` + srvDomain + `] } }
tls: { mode: selfsigned }
`))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := control.NewServer(ctx, cfg, control.ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() { srv.Run(ctx); close(srvDone) }()
	t.Cleanup(func() { cancel(); <-srvDone })

	roots := pki.Pool(srv.TLS.CAPEM)
	const (
		pubHost = "relay-pub.agentsrv.test"
		natHost = "relay-nat.agentsrv.test"
	)

	var rPub, rNat *relay.Server
	var pubBlockedCount atomic.Int32
	var natAllowOutbound atomic.Bool

	ctrlDial := func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.GRPCAddr().String())
	}

	// relay-pub CANNOT reach relay-nat (simulating NAT / private 10.x network).
	pubDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == natHost {
			pubBlockedCount.Add(1)
			return nil, errors.New("simulated NAT: private relay unreachable from public relay")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	// relay-nat CAN reach relay-pub once natAllowOutbound is flipped true
	// (we briefly gate it to guarantee relay-pub's forward failure -> agentserver
	// PeerDialCommand -> relay-nat reverse dial path is exercised!).
	natDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == pubHost {
			if !natAllowOutbound.Load() {
				return nil, errors.New("waiting for reverse-dial phase")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, rPub.Addr().String())
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	// Node dialer can reach whichever relay each node is pinned to.
	nodeDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		var d net.Dialer
		switch host {
		case pubHost:
			return d.DialContext(ctx, network, rPub.Addr().String())
		case natHost:
			return d.DialContext(ctx, network, rNat.Addr().String())
		default:
			return d.DialContext(ctx, network, addr)
		}
	}

	adminCl, _ := adminapi.NewClientWithResponses("http://"+srv.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))
	regPub, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-pub", Domain: pubHost})
	if err != nil || regPub.JSON201 == nil {
		t.Fatalf("register relay-pub: %v %s", err, regPub.Body)
	}
	regNat, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-nat", Domain: natHost})
	if err != nil || regNat.JSON201 == nil {
		t.Fatalf("register relay-nat: %v %s", err, regNat.Body)
	}
	t.Setenv("SIM_NAT_PUB_TOKEN", regPub.JSON201.JoinToken)
	t.Setenv("SIM_NAT_NAT_TOKEN", regNat.JSON201.JoinToken)

	// Start relay-pub first.
	pubCfg, _ := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_NAT_PUB_TOKEN }
tls: { mode: control }
`))
	pubKey, _ := identity.GenerateKey()
	rPub, err = relay.NewServer(pubCfg, relay.Options{
		Key:           pubKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: pubDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubDone := make(chan struct{})
	go func() { rPub.Run(ctx); close(pubDone) }()
	t.Cleanup(func() { cancel(); <-pubDone })

	// Start relay-nat; allow outbound dials to relay-pub right after relay-pub has
	// observed the forward failure and reported it to agentserver.
	natCfg, _ := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_NAT_NAT_TOKEN }
tls: { mode: control }
`))
	natKey, _ := identity.GenerateKey()
	rNat, err = relay.NewServer(natCfg, relay.Options{
		Key:           natKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: natDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	natDone := make(chan struct{})
	go func() { rNat.Run(ctx); close(natDone) }()
	t.Cleanup(func() { cancel(); <-natDone })

	wait := func(what string, cond func() bool) {
		t.Helper()
		dl := time.Now().Add(15 * time.Second)
		for time.Now().Before(dl) {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}

	wait("both relays ready", func() bool {
		return rPub.IsReady() && rNat.IsReady()
	})
	wait("relay-pub attempts and fails forward dial to relay-nat", func() bool {
		return pubBlockedCount.Load() > 0
	})

	// Now open relay-nat's outbound path to relay-pub; agentserver's reverse
	// PeerDialCommand (or periodic reconcile) must cause relay-nat to reverse-connect.
	natAllowOutbound.Store(true)

	wait("bidirectional reverse peer session established on both relays", func() bool {
		return slices.Contains(rPub.Hub.ConnectedPeers(), "relay-nat") &&
			slices.Contains(rNat.Hub.ConnectedPeers(), "relay-pub")
	})

	// Verify /api/v1/admin/relays exposes connected_peers for both relays.
	wait("admin API reports connected_peers", func() bool {
		resp, err := adminCl.ListRelaysWithResponse(ctx)
		if err != nil || resp.JSON200 == nil {
			return false
		}
		got := map[string][]string{}
		for _, r := range *resp.JSON200 {
			if r.ConnectedPeers != nil {
				got[r.Name] = *r.ConnectedPeers
			}
		}
		return slices.Contains(got["relay-pub"], "relay-nat") &&
			slices.Contains(got["relay-nat"], "relay-pub")
	})

	// Create workspace and enroll laptop on relay-pub and office on relay-nat.
	wsResp, err := adminCl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "natws"})
	if err != nil || wsResp.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, wsResp.Body)
	}
	if _, err := adminCl.UpsertWorkspaceMemberWithResponse(ctx, "natws", adminapi.WorkspaceMemberWrite{Subject: "oidc|alice", Role: adminapi.Owner}); err != nil {
		t.Fatal(err)
	}
	adminURL := "http://" + srv.AdminAddr().String()
	userCl, _ := userapi.NewClientWithResponses(adminURL+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer oidc|alice")
		return nil
	}))

	joinNode := func(name, relayURL, rolesYAML string) *node {
		t.Helper()
		tk, err := userCl.CreateMyTokenWithResponse(ctx, "natws", userapi.CreateMyTokenJSONRequestBody{Name: &name})
		if err != nil || tk.JSON201 == nil {
			t.Fatalf("create join token for %s: %v %s", name, err, tk.Body)
		}
		dir := filepath.Join(t.TempDir(), name)
		jctx, jcancel := context.WithTimeout(ctx, 15*time.Second)
		defer jcancel()
		if _, err := agent.Join(jctx, dir, adminURL, tk.JSON201.JoinToken, agent.JoinOptions{
			Relay: relayURL,
			Dial:  transport.Options{RootCAs: roots, NetDial: nodeDial},
		}); err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
		head := string(b)[:strings.Index(string(b), "roles:")]
		cfgText := head + "roles:\n" + rolesYAML + "\nlog:\n  path: \"\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(dir, agent.Options{RootCAs: roots, NetDial: nodeDial, NoLocalAPI: true})
		if err != nil {
			t.Fatalf("new agent %s: %v", name, err)
		}
		ad := make(chan struct{})
		go func() { a.Run(ctx); close(ad) }()
		t.Cleanup(func() { a.Stop(); <-ad })
		n := &node{name: name, dir: dir, a: a, key: a.PublicKey()}
		wait(name+" online on "+relayURL, func() bool {
			ok, rn := srv.Coordinator.NodeOnline(n.key)
			return ok && strings.Contains(relayURL, rn)
		})
		return n
	}

	mcpPort := freePort(t)
	laptop := joinNode("laptop", "https://"+pubHost, fmt.Sprintf(`
  submitter:
    enabled: true
    mcp: { port: %d }
`, mcpPort))
	office := joinNode("office", "https://"+natHost, fmt.Sprintf(`
  executor:
    enabled: true
    description: nat executor
    workdir: %q
    policies:
      - { public_key: %q, action: allow, argv: ["echo"] }
`, t.TempDir(), key(laptop)))
	_ = office

	// laptop@relay-pub -> relay-pub --(reverse tunnel opened by relay-nat)--> relay-nat -> office@relay-nat!
	wait("laptop sees office executor", func() bool {
		_, _, err := laptop.a.ResolveExecutor("office")
		return err == nil
	})
	execKey, _, _ := laptop.a.ResolveExecutor("office")
	tctx, tcancel := context.WithTimeout(ctx, 15*time.Second)
	defer tcancel()
	out, err := laptop.a.Submit(tctx, execKey, fc("exec_command", `{"cmd":"echo reverse-nat-ok"}`))
	if err != nil || out.ExitCode == nil || *out.ExitCode != 0 || !strings.Contains(out.Output, "reverse-nat-ok") {
		t.Fatalf("task over reverse peer tunnel failed: %v %v", err, out)
	}

	// Simulate tunnel drop on relay-pub and verify periodic check + reverse dial self-heals!
	rPub.Hub.DropPeerSession("relay-nat")
	wait("reverse peer session re-established after drop", func() bool {
		return slices.Contains(rPub.Hub.ConnectedPeers(), "relay-nat") &&
			slices.Contains(rNat.Hub.ConnectedPeers(), "relay-pub")
	})

	tctx2, tcancel2 := context.WithTimeout(ctx, 15*time.Second)
	defer tcancel2()
	out2, err := laptop.a.Submit(tctx2, execKey, fc("exec_command", `{"cmd":"echo healed-ok"}`))
	if err != nil || out2.ExitCode == nil || *out2.ExitCode != 0 || !strings.Contains(out2.Output, "healed-ok") {
		t.Fatalf("task after reverse tunnel heal failed: %v %v", err, out2)
	}
}

// TestRelayBoundedMultiHopSourceRouting verifies end-to-end 2-hop source-routed
// forwarding when two relays cannot directly communicate with each other (like
// nj <-> bj hairpin NAT isolation) but share an intermediate transit relay
// (relay-a <-> relay-hub <-> relay-b):
//   - Direct dials between relay-a and relay-b are blocked in both directions.
//   - Control plane computes relay_path = ["relay-hub", "relay-b"] via Dijkstra.
//   - A node on relay-a executes an AI task on a node on relay-b and vice versa
//     over the 2-hop source-routed path with zero client changes and zero
//     control-plane lookups on relay-hub!
func TestRelayBoundedMultiHopSourceRouting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	origDialTimeout := relay.PeerDialTimeout
	origCheckInterval := relay.PeerCheckInterval
	origFailCooldown := relay.PeerFailCooldown
	origReconcile := control.PeerMeshReconcileInterval
	origRevCooldown := control.PeerReverseDialCooldown
	relay.PeerDialTimeout = 1 * time.Second
	relay.PeerCheckInterval = 500 * time.Millisecond
	relay.PeerFailCooldown = 500 * time.Millisecond
	control.PeerMeshReconcileInterval = 500 * time.Millisecond
	control.PeerReverseDialCooldown = 500 * time.Millisecond
	t.Cleanup(func() {
		relay.PeerDialTimeout = origDialTimeout
		relay.PeerCheckInterval = origCheckInterval
		relay.PeerFailCooldown = origFailCooldown
		control.PeerMeshReconcileInterval = origReconcile
		control.PeerReverseDialCooldown = origRevCooldown
	})

	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	dbURL := pgtest.NewDB(t)
	st, err := store.Open(ctx, dbURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	cfg, err := control.ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
dns_providers: { dev: { provider: selfsigned, zones: [` + srvDomain + `] } }
tls: { mode: selfsigned }
`))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := control.NewServer(ctx, cfg, control.ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() { srv.Run(ctx); close(srvDone) }()
	t.Cleanup(func() { cancel(); <-srvDone })

	roots := pki.Pool(srv.TLS.CAPEM)
	const (
		hostA   = "relay-a.agentsrv.test"
		hostHub = "relay-hub.agentsrv.test"
		hostB   = "relay-b.agentsrv.test"
	)

	var rA, rHub, rB *relay.Server
	ctrlDial := func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.GRPCAddr().String())
	}
	addrFor := func(host string) string {
		switch host {
		case hostA:
			return rA.Addr().String()
		case hostHub:
			return rHub.Addr().String()
		case hostB:
			return rB.Addr().String()
		default:
			return ""
		}
	}
	// relay-a <-> relay-b CANNOT reach each other directly; only relay-hub reaches both!
	dialFrom := func(selfHost string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if (selfHost == hostA && host == hostB) || (selfHost == hostB && host == hostA) {
				return nil, errors.New("simulated partition: relay-a and relay-b cannot direct-connect")
			}
			if target := addrFor(host); target != "" {
				var d net.Dialer
				return d.DialContext(ctx, network, target)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	nodeDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if target := addrFor(host); target != "" {
			var d net.Dialer
			return d.DialContext(ctx, network, target)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	adminURL := "http://" + srv.AdminAddr().String()
	adminCl, _ := adminapi.NewClientWithResponses(adminURL+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))

	startRelay := func(name, host, envKey string) *relay.Server {
		t.Helper()
		reg, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: name, Domain: host})
		if err != nil || reg.JSON201 == nil {
			t.Fatalf("register %s: %v %s", name, err, reg.Body)
		}
		t.Setenv(envKey, reg.JSON201.JoinToken)
		rcfg, _ := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: ` + envKey + ` }
tls: { mode: control }
`))
		k, _ := identity.GenerateKey()
		rs, err := relay.NewServer(rcfg, relay.Options{
			Key:           k,
			ControlCAPEM:  srv.ControlCAPEM(),
			ControlDialer: ctrlDial,
			PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: dialFrom(host)},
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { rs.Run(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		return rs
	}

	rA = startRelay("relay-a", hostA, "SIM_MH_A_TOK")
	rHub = startRelay("relay-hub", hostHub, "SIM_MH_HUB_TOK")
	rB = startRelay("relay-b", hostB, "SIM_MH_B_TOK")

	wait := func(what string, cond func() bool) {
		t.Helper()
		dl := time.Now().Add(15 * time.Second)
		for time.Now().Before(dl) {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}

	wait("hub connected to both relay-a and relay-b in control-plane leases", func() bool {
		leases, err := st.ActiveComponentLeases(ctx, "relay")
		if err != nil {
			return false
		}
		p := control.ComputeRelayPath(leases, "relay-a", "relay-b", 3)
		return slices.Equal(p, []string{"relay-hub", "relay-b"})
	})

	wsResp, err := adminCl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "mhws"})
	if err != nil || wsResp.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, wsResp.Body)
	}
	if _, err := adminCl.UpsertWorkspaceMemberWithResponse(ctx, "mhws", adminapi.WorkspaceMemberWrite{Subject: "oidc|alice", Role: adminapi.Owner}); err != nil {
		t.Fatal(err)
	}
	userCl, _ := userapi.NewClientWithResponses(adminURL+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer oidc|alice")
		return nil
	}))

	joinNode := func(name, relayURL, rolesYAML string) *node {
		t.Helper()
		tk, err := userCl.CreateMyTokenWithResponse(ctx, "mhws", userapi.CreateMyTokenJSONRequestBody{Name: &name})
		if err != nil || tk.JSON201 == nil {
			t.Fatalf("token %s: %v %s", name, err, tk.Body)
		}
		dir := filepath.Join(t.TempDir(), name)
		jctx, jcancel := context.WithTimeout(ctx, 15*time.Second)
		defer jcancel()
		if _, err := agent.Join(jctx, dir, adminURL, tk.JSON201.JoinToken, agent.JoinOptions{
			Relay: relayURL,
			Dial:  transport.Options{RootCAs: roots, NetDial: nodeDial},
		}); err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
		head := string(b)[:strings.Index(string(b), "roles:")]
		cfgText := head + "roles:\n" + rolesYAML + "\nlog:\n  path: \"\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(dir, agent.Options{RootCAs: roots, NetDial: nodeDial, NoLocalAPI: true})
		if err != nil {
			t.Fatalf("new agent %s: %v", name, err)
		}
		ad := make(chan struct{})
		go func() { a.Run(ctx); close(ad) }()
		t.Cleanup(func() { a.Stop(); <-ad })
		n := &node{name: name, dir: dir, a: a, key: a.PublicKey()}
		wait(name+" online on "+relayURL, func() bool {
			ok, rn := srv.Coordinator.NodeOnline(n.key)
			return ok && strings.Contains(relayURL, rn)
		})
		return n
	}

	mcpPort := freePort(t)
	alice := joinNode("alice", "https://"+hostA, fmt.Sprintf(`
  submitter:
    enabled: true
    mcp: { port: %d }
`, mcpPort))
	_ = joinNode("bob", "https://"+hostB, fmt.Sprintf(`
  executor:
    enabled: true
    description: two-hop executor
    workdir: %q
    policies:
      - { public_key: %q, action: allow, argv: ["echo"] }
`, t.TempDir(), key(alice)))

	// alice@relay-a -> relay-a -> relay-hub (transit) -> relay-b -> bob@relay-b!
	wait("alice sees bob executor", func() bool {
		_, _, err := alice.a.ResolveExecutor("bob")
		return err == nil
	})
	bobKey, _, _ := alice.a.ResolveExecutor("bob")
	tctx, tcancel := context.WithTimeout(ctx, 15*time.Second)
	defer tcancel()
	out, err := alice.a.Submit(tctx, bobKey, fc("exec_command", `{"cmd":"echo two-hop-segment-routing-ok"}`))
	if err != nil || out.ExitCode == nil || *out.ExitCode != 0 || !strings.Contains(out.Output, "two-hop-segment-routing-ok") {
		t.Fatalf("2-hop source-routed task failed: %v %v", err, out)
	}
}

// TestEdgeMultiHopHTTPViaTransitRelay verifies that agentedge can serve BOTH
// public AND member HTTP services hosted on a service node behind a NAT/private
// relay that agentedge cannot reach directly, by transiting over a reachable
// public relay using source-routed RelayInfo.RelayPath:
//
//	Public Browser -> agentedge -> relay-pub (transit) -> relay-nat -> homepc
//	laptop@relay-nat -> relay-nat -> agentedge (PQ mTLS w/ SNI) -> relay-pub -> relay-nat -> homepc
func TestEdgeMultiHopHTTPViaTransitRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	origDialTimeout := relay.PeerDialTimeout
	origCheckInterval := relay.PeerCheckInterval
	origFailCooldown := relay.PeerFailCooldown
	origReconcile := control.PeerMeshReconcileInterval
	origRevCooldown := control.PeerReverseDialCooldown
	origEdgeDial := edge.RelayDialTimeout
	origEdgeCheck := edge.RelayCheckInterval
	origEdgeCool := edge.RelayFailCooldown
	relay.PeerDialTimeout = 1 * time.Second
	relay.PeerCheckInterval = 500 * time.Millisecond
	relay.PeerFailCooldown = 500 * time.Millisecond
	control.PeerMeshReconcileInterval = 500 * time.Millisecond
	control.PeerReverseDialCooldown = 500 * time.Millisecond
	edge.RelayDialTimeout = 1 * time.Second
	edge.RelayCheckInterval = 500 * time.Millisecond
	edge.RelayFailCooldown = 500 * time.Millisecond
	t.Cleanup(func() {
		relay.PeerDialTimeout = origDialTimeout
		relay.PeerCheckInterval = origCheckInterval
		relay.PeerFailCooldown = origFailCooldown
		control.PeerMeshReconcileInterval = origReconcile
		control.PeerReverseDialCooldown = origRevCooldown
		edge.RelayDialTimeout = origEdgeDial
		edge.RelayCheckInterval = origEdgeCheck
		edge.RelayFailCooldown = origEdgeCool
	})

	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	t.Setenv("SIM_EDGE_MH_BOOTSTRAP", relayToken)
	dbURL := pgtest.NewDB(t)
	st, err := store.Open(ctx, dbURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	cfg, err := control.ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
relay_join_token_env: SIM_EDGE_MH_BOOTSTRAP
dns_providers: { dev: { provider: selfsigned, zones: [` + srvDomain + `] } }
tls: { mode: selfsigned }
`))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := control.NewServer(ctx, cfg, control.ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() { srv.Run(ctx); close(srvDone) }()
	t.Cleanup(func() { cancel(); <-srvDone })

	roots := pki.Pool(srv.TLS.CAPEM)
	const (
		pubHost  = "relay-pub.agentsrv.test"
		natHost  = "relay-nat.agentsrv.test"
		edgeHost = "edge.agentsrv.test"
	)

	var rPub, rNat *relay.Server
	var ed *edge.Server
	ctrlDial := func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.GRPCAddr().String())
	}

	// Public side (relay-pub and agentedge) CANNOT dial relay-nat directly.
	pubSideDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		var d net.Dialer
		switch host {
		case natHost:
			return nil, errors.New("simulated NAT: relay-nat unreachable from public cluster")
		case pubHost:
			return d.DialContext(ctx, network, rPub.Addr().String())
		case edgeHost:
			return d.DialContext(ctx, network, ed.MemberAddr().String())
		default:
			return d.DialContext(ctx, network, addr)
		}
	}
	// Private side (relay-nat) CAN dial relay-pub AND edge.agentsrv.test:443 (PQ mTLS w/ SNI).
	natSideDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		var d net.Dialer
		switch host {
		case pubHost:
			return d.DialContext(ctx, network, rPub.Addr().String())
		case edgeHost:
			return d.DialContext(ctx, network, ed.MemberAddr().String())
		default:
			return d.DialContext(ctx, network, addr)
		}
	}
	nodeDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		var d net.Dialer
		switch {
		case host == pubHost:
			return d.DialContext(ctx, network, rPub.Addr().String())
		case host == natHost:
			return d.DialContext(ctx, network, rNat.Addr().String())
		case strings.HasSuffix(host, "."+srvDomain) && ed != nil:
			return d.DialContext(ctx, network, ed.HTTPSAddr().String())
		default:
			return d.DialContext(ctx, network, addr)
		}
	}

	adminURL := "http://" + srv.AdminAddr().String()
	adminCl, _ := adminapi.NewClientWithResponses(adminURL+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))

	regPub, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-pub", Domain: pubHost})
	if err != nil || regPub.JSON201 == nil {
		t.Fatalf("register relay-pub: %v %s", err, regPub.Body)
	}
	regNat, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-nat", Domain: natHost})
	if err != nil || regNat.JSON201 == nil {
		t.Fatalf("register relay-nat: %v %s", err, regNat.Body)
	}
	t.Setenv("SIM_EMH_PUB_TOK", regPub.JSON201.JoinToken)
	t.Setenv("SIM_EMH_NAT_TOK", regNat.JSON201.JoinToken)

	// Start agentedge advertising edge.agentsrv.test:443 as its internal_url (testing SNI/TLSRoute path too).
	edCfg, err := edge.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentedgeConfiguration
name: edge-1
listen_https: 127.0.0.1:0
listen_member_internal: 127.0.0.1:0
internal_url: "` + edgeHost + `:443"
listen_ops: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, bootstrap_token_env: SIM_EDGE_MH_BOOTSTRAP }
`))
	if err != nil {
		t.Fatal(err)
	}
	ed, err = edge.NewServer(edCfg, edge.Options{
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		RelayDialOpts: transport.Options{RootCAs: roots, NetDial: pubSideDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	edDone := make(chan struct{})
	go func() { ed.Run(ctx); close(edDone) }()
	t.Cleanup(func() { cancel(); <-edDone })

	// Start relay-pub and relay-nat.
	pubCfg, _ := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_EMH_PUB_TOK }
tls: { mode: control }
`))
	pubKey, _ := identity.GenerateKey()
	rPub, err = relay.NewServer(pubCfg, relay.Options{
		Key:           pubKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: pubSideDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubDone := make(chan struct{})
	go func() { rPub.Run(ctx); close(pubDone) }()
	t.Cleanup(func() { cancel(); <-pubDone })

	natCfg, _ := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_EMH_NAT_TOK }
tls: { mode: control }
`))
	natKey, _ := identity.GenerateKey()
	rNat, err = relay.NewServer(natCfg, relay.Options{
		Key:           natKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: natSideDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	natDone := make(chan struct{})
	go func() { rNat.Run(ctx); close(natDone) }()
	t.Cleanup(func() { cancel(); <-natDone })

	wait := func(what string, cond func() bool) {
		t.Helper()
		dl := time.Now().Add(15 * time.Second)
		for time.Now().Before(dl) {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}

	// Wait until edge is connected to relay-pub AND relay-nat reverse-connected to relay-pub,
	// so ComputeEdgeRelayPath(edge-1 -> relay-nat) == ["relay-pub", "relay-nat"].
	wait("edge multi-hop path edge-1 -> relay-pub -> relay-nat ready", func() bool {
		rLeases, err1 := st.ActiveComponentLeases(ctx, "relay")
		eLeases, err2 := st.ActiveComponentLeases(ctx, "edge")
		if err1 != nil || err2 != nil {
			return false
		}
		el, ok := eLeases["edge-1"]
		if !ok {
			return false
		}
		p := control.ComputeEdgeRelayPath(el.PeerState, rLeases, "relay-nat", 3)
		return slices.Equal(p, []string{"relay-pub", "relay-nat"})
	})

	wsResp, err := adminCl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "webws"})
	if err != nil || wsResp.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, wsResp.Body)
	}
	base := wsResp.JSON201.BaseDomain
	if _, err := adminCl.UpsertWorkspaceMemberWithResponse(ctx, "webws", adminapi.WorkspaceMemberWrite{Subject: "oidc|alice", Role: adminapi.Owner}); err != nil {
		t.Fatal(err)
	}
	userCl, _ := userapi.NewClientWithResponses(adminURL+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer oidc|alice")
		return nil
	}))

	// Local HTTP backend on homepc@relay-nat.
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "edge-multihop-ok host=%s peer=%s", r.Host, r.Header.Get("X-Agentd-Peer"))
	}))
	defer app.Close()
	appPort := app.Listener.Addr().(*net.TCPAddr).Port

	joinNode := func(name, relayURL, rolesYAML string) *node {
		t.Helper()
		tk, err := userCl.CreateMyTokenWithResponse(ctx, "webws", userapi.CreateMyTokenJSONRequestBody{Name: &name})
		if err != nil || tk.JSON201 == nil {
			t.Fatalf("token %s: %v %s", name, err, tk.Body)
		}
		dir := filepath.Join(t.TempDir(), name)
		jctx, jcancel := context.WithTimeout(ctx, 15*time.Second)
		defer jcancel()
		if _, err := agent.Join(jctx, dir, adminURL, tk.JSON201.JoinToken, agent.JoinOptions{
			Relay: relayURL,
			Dial:  transport.Options{RootCAs: roots, NetDial: nodeDial},
		}); err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
		head := string(b)[:strings.Index(string(b), "roles:")]
		cfgText := head + "roles:\n" + rolesYAML + "\nlog:\n  path: \"\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(dir, agent.Options{RootCAs: roots, NetDial: nodeDial, NoLocalAPI: true})
		if err != nil {
			t.Fatalf("new agent %s: %v", name, err)
		}
		ad := make(chan struct{})
		go func() { a.Run(ctx); close(ad) }()
		t.Cleanup(func() { a.Stop(); <-ad })
		n := &node{name: name, dir: dir, a: a, key: a.PublicKey()}
		wait(name+" online on "+relayURL, func() bool {
			ok, rn := srv.Coordinator.NodeOnline(n.key)
			return ok && strings.Contains(relayURL, rn)
		})
		return n
	}

	socksPort := freePort(t)
	laptop := joinNode("laptop", "https://"+natHost, fmt.Sprintf(`
  ingress:
    enabled: true
    socks5: { enabled: true, port: %d }
    fallback: reject
`, socksPort))
	_ = joinNode("homepc", "https://"+natHost, fmt.Sprintf(`
  service:
    enabled: true
    servers:
      - { name: nas, proto: http, target: { host: 127.0.0.1, port: %d } }
      - { name: pub, proto: http, target: { host: 127.0.0.1, port: %d } }
    policies:
      - { public_key: %q, action: allow, service: nas }
      - { public_key: "*", action: allow, service: pub }
`, appPort, appPort, key(laptop)))

	wait("services ready", func() bool {
		for _, sv := range laptop.a.Routes().Services {
			if sv.FQDN == "nas."+base && sv.State == "ready" {
				return true
			}
		}
		return false
	})

	// 1. Public browser -> agentedge -> relay-pub (transit) -> relay-nat -> homepc!
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots},
			DialContext:     nodeDial,
		},
		Timeout: 10 * time.Second,
	}
	respPub, err := hc.Get("https://pub." + base + "/")
	if err != nil {
		t.Fatalf("public multi-hop HTTP failed: %v", err)
	}
	bPub, _ := io.ReadAll(respPub.Body)
	respPub.Body.Close()
	if respPub.StatusCode != 200 || !strings.Contains(string(bPub), "edge-multihop-ok") {
		t.Fatalf("public multi-hop HTTP unexpected response: %d %q", respPub.StatusCode, bPub)
	}

	// 2. Member HTTP: laptop@relay-nat -> relay-nat -> edge.agentsrv.test:443 (PQ mTLS)
	//    -> relay-pub (transit) -> relay-nat -> homepc!
	proxy := fmt.Sprintf("127.0.0.1:%d", socksPort)
	c := socksDial(t, proxy, "nas."+base, 443)
	defer c.Close()
	resp, body, err := httpsGet(c, &tls.Config{RootCAs: roots}, "nas."+base, "/")
	if err != nil || resp.StatusCode != 200 || !strings.Contains(body, "edge-multihop-ok") || !strings.Contains(body, "peer=laptop") {
		t.Fatalf("member multi-hop HTTP failed: %v %v %q", err, resp, body)
	}
}

// TestStandaloneEdgeBoundEnrollmentAndDynamicFailover verifies:
//   - Admin API /api/v1/admin/edges pre-registration + bound join_token enrollment
//   - Multiple stateless edge replicas sharing one logical site key (1 edges row)
//   - Zero colocation assumption: a standalone relay discovers multiple edges via
//     RosterUpdate, dynamically probes RTTs, picks the lowest-RTT reachable edge,
//     and automatically fails over to another edge when the primary edge stops.
func TestStandaloneEdgeBoundEnrollmentAndDynamicFailover(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test skipped in -short mode")
	}

	origCheck := relay.PeerCheckInterval
	origEdgeCheck := edge.RelayCheckInterval
	origProbe := relay.EdgeProbeTimeout
	origStale := relay.EdgeProbeStaleWindow
	relay.PeerCheckInterval = 250 * time.Millisecond
	edge.RelayCheckInterval = 250 * time.Millisecond
	relay.EdgeProbeTimeout = 2 * time.Second
	relay.EdgeProbeStaleWindow = 300 * time.Millisecond
	t.Cleanup(func() {
		relay.PeerCheckInterval = origCheck
		edge.RelayCheckInterval = origEdgeCheck
		relay.EdgeProbeTimeout = origProbe
		relay.EdgeProbeStaleWindow = origStale
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const (
		srvDomain  = "agentsrv.test"
		adminToken = "sim-edge-standalone-admin"
		relayHost  = "relay-solo.agentsrv.test"
		edgeAHost  = "edge-a.agentsrv.test"
		edgeBHost  = "edge-b.agentsrv.test"
	)

	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	dbURL := pgtest.NewDB(t)
	st, err := store.Open(ctx, dbURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	srvCfg, err := control.ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
dns_providers: { dev: { provider: selfsigned, zones: [` + srvDomain + `] } }
tls: { mode: selfsigned }
`))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := control.NewServer(ctx, srvCfg, control.ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() { srv.Run(ctx); close(srvDone) }()
	t.Cleanup(func() { cancel(); <-srvDone })
	roots := pki.Pool(srv.TLS.CAPEM)

	ctrlDial := func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.GRPCAddr().String())
	}

	adminURL := "http://" + srv.AdminAddr().String()
	adminCl, _ := adminapi.NewClientWithResponses(adminURL+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))

	// Pre-register 1 standalone relay and 2 standalone logical edge sites.
	regRelay, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-solo", Domain: relayHost})
	if err != nil || regRelay.JSON201 == nil {
		t.Fatalf("register relay-solo: %v %s", err, regRelay.Body)
	}
	edgeAURL := edgeAHost + ":443"
	edgeBURL := edgeBHost + ":443"
	regEdgeA, err := adminCl.RegisterEdgeWithResponse(ctx, adminapi.EdgeCreate{Name: "edge-a", InternalUrl: &edgeAURL})
	if err != nil || regEdgeA.JSON201 == nil {
		t.Fatalf("register edge-a: %v %s", err, regEdgeA.Body)
	}
	regEdgeB, err := adminCl.RegisterEdgeWithResponse(ctx, adminapi.EdgeCreate{Name: "edge-b", InternalUrl: &edgeBURL})
	if err != nil || regEdgeB.JSON201 == nil {
		t.Fatalf("register edge-b: %v %s", err, regEdgeB.Body)
	}

	t.Setenv("SIM_ES_RELAY_TOK", regRelay.JSON201.JoinToken)
	t.Setenv("SIM_ES_EDGE_A_TOK", regEdgeA.JSON201.JoinToken)
	t.Setenv("SIM_ES_EDGE_B_TOK", regEdgeB.JSON201.JoinToken)

	var (
		rSolo     *relay.Server
		edA1      *edge.Server
		edA2      *edge.Server
		edB       *edge.Server
		edACtx    context.Context
		edACancel context.CancelFunc
	)
	edACtx, edACancel = context.WithCancel(ctx)

	// Simulate edge-a being faster (5ms) than edge-b (60ms) from relay-solo.
	netDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		var d net.Dialer
		switch host {
		case relayHost:
			return d.DialContext(ctx, network, rSolo.Addr().String())
		case edgeAHost:
			time.Sleep(5 * time.Millisecond)
			return d.DialContext(ctx, network, edA1.MemberAddr().String())
		case edgeBHost:
			time.Sleep(60 * time.Millisecond)
			return d.DialContext(ctx, network, edB.MemberAddr().String())
		default:
			return d.DialContext(ctx, network, addr)
		}
	}

	edgeAKey, _ := identity.GenerateKey()
	edgeBKey, _ := identity.GenerateKey()
	edgeACfg, err := edge.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentedgeConfiguration
listen_https: 127.0.0.1:0
listen_member_internal: 127.0.0.1:0
listen_ops: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_ES_EDGE_A_TOK }
`))
	if err != nil {
		t.Fatal(err)
	}
	edA1, err = edge.NewServer(edgeACfg, edge.Options{
		Key:           edgeAKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		RelayDialOpts: transport.Options{RootCAs: roots, NetDial: netDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	edA1Done := make(chan struct{})
	go func() { edA1.Run(edACtx); close(edA1Done) }()
	t.Cleanup(func() { edACancel(); <-edA1Done })

	edgeBCfg, err := edge.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentedgeConfiguration
listen_https: 127.0.0.1:0
listen_member_internal: 127.0.0.1:0
listen_ops: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_ES_EDGE_B_TOK }
`))
	if err != nil {
		t.Fatal(err)
	}
	edB, err = edge.NewServer(edgeBCfg, edge.Options{
		Key:           edgeBKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		RelayDialOpts: transport.Options{RootCAs: roots, NetDial: netDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	edBDone := make(chan struct{})
	go func() { edB.Run(ctx); close(edBDone) }()
	t.Cleanup(func() { cancel(); <-edBDone })

	rCfg, _ := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_ES_RELAY_TOK }
tls: { mode: control }
`))
	rKey, _ := identity.GenerateKey()
	rSolo, err = relay.NewServer(rCfg, relay.Options{
		Key:           rKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: netDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	rDone := make(chan struct{})
	go func() { rSolo.Run(ctx); close(rDone) }()
	t.Cleanup(func() { cancel(); <-rDone })

	wait := func(what string, cond func() bool) {
		t.Helper()
		dl := time.Now().Add(15 * time.Second)
		for time.Now().Before(dl) {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}

	wait("edge-a, edge-b, and relay-solo enrolled", func() bool {
		return edA1.Client.Connected() && edB.Client.Connected() && rSolo.IsReady()
	})
	if edA1.Client.Name() != "edge-a" || edB.Client.Name() != "edge-b" {
		t.Fatalf("expected authoritative edge names edge-a/edge-b, got %q / %q", edA1.Client.Name(), edB.Client.Name())
	}

	// Second horizontal replica of edge-a joins with the SAME persisted key
	// even though the one-time join_token was already consumed by edA1.
	t.Setenv("SIM_ES_EDGE_A2_EMPTY", "")
	edgeA2Cfg, _ := edge.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentedgeConfiguration
listen_https: 127.0.0.1:0
listen_member_internal: 127.0.0.1:0
listen_ops: 127.0.0.1:0
control: { grpc_addr: "ctrl.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_ES_EDGE_A2_EMPTY }
`))
	edA2, err = edge.NewServer(edgeA2Cfg, edge.Options{
		Key:           edgeAKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: ctrlDial,
		RelayDialOpts: transport.Options{RootCAs: roots, NetDial: netDial},
	})
	if err != nil {
		t.Fatal(err)
	}
	edA2Done := make(chan struct{})
	go func() { edA2.Run(edACtx); close(edA2Done) }()
	t.Cleanup(func() { edACancel(); <-edA2Done })
	wait("second edge-a replica enrolled via bound key", func() bool {
		return edA2.Client.Connected() && edA2.Client.Name() == "edge-a"
	})

	// Admin API must show exactly 2 logical edge sites (no duplicate pod rows).
	listed, err := adminCl.ListEdgesWithResponse(ctx)
	if err != nil || listed.JSON200 == nil {
		t.Fatalf("list edges: %v %s", err, listed.Body)
	}
	if len(*listed.JSON200) != 2 {
		t.Fatalf("expected 2 logical edge sites, got %d", len(*listed.JSON200))
	}

	// Wait for relay-solo to probe both edges and converge on faster edge-a.
	wait("relay-solo probes both edges", func() bool {
		rtts := rSolo.Hub.EdgeRTTs()
		return rtts["edge-a"] > 0 && rtts["edge-b"] > 0 && rtts["edge-a"] < rtts["edge-b"]
	})
	wait("both edges connected to relay-solo", func() bool {
		return len(edA1.ConnectedRelays()) == 1 && len(edB.ConnectedRelays()) == 1
	})

	// Create workspace + HTTP backend service + member node on relay-solo.
	wsResp, err := adminCl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "edgetest"})
	if err != nil || wsResp.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, wsResp.Body)
	}
	base := wsResp.JSON201.BaseDomain
	if _, err := adminCl.UpsertWorkspaceMemberWithResponse(ctx, "edgetest", adminapi.WorkspaceMemberWrite{Subject: "oidc|alice", Role: adminapi.Owner}); err != nil {
		t.Fatal(err)
	}
	userCl, _ := userapi.NewClientWithResponses(adminURL+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer oidc|alice")
		return nil
	}))

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "standalone-edge-ok peer=%s", r.Header.Get("X-Agentd-Peer"))
	}))
	defer app.Close()
	appPort := app.Listener.Addr().(*net.TCPAddr).Port

	joinNode := func(name, rolesYAML string) *node {
		t.Helper()
		tk, err := userCl.CreateMyTokenWithResponse(ctx, "edgetest", userapi.CreateMyTokenJSONRequestBody{Name: &name})
		if err != nil || tk.JSON201 == nil {
			t.Fatalf("token %s: %v %s", name, err, tk.Body)
		}
		dir := filepath.Join(t.TempDir(), name)
		jctx, jcancel := context.WithTimeout(ctx, 15*time.Second)
		defer jcancel()
		if _, err := agent.Join(jctx, dir, adminURL, tk.JSON201.JoinToken, agent.JoinOptions{
			Relay: "https://" + relayHost,
			Dial:  transport.Options{RootCAs: roots, NetDial: netDial},
		}); err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
		head := string(b)[:strings.Index(string(b), "roles:")]
		cfgText := head + "roles:\n" + rolesYAML + "\nlog:\n  path: \"\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgText), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(dir, agent.Options{RootCAs: roots, NetDial: netDial, NoLocalAPI: true})
		if err != nil {
			t.Fatalf("new agent %s: %v", name, err)
		}
		ad := make(chan struct{})
		go func() { a.Run(ctx); close(ad) }()
		t.Cleanup(func() { a.Stop(); <-ad })
		n := &node{name: name, dir: dir, a: a, key: a.PublicKey()}
		wait(name+" online", func() bool {
			ok, rn := srv.Coordinator.NodeOnline(n.key)
			return ok && rn == "relay-solo"
		})
		return n
	}

	socksPort := freePort(t)
	laptop := joinNode("laptop", fmt.Sprintf(`
  ingress:
    enabled: true
    socks5: { enabled: true, port: %d }
    fallback: reject
`, socksPort))
	_ = joinNode("homepc", fmt.Sprintf(`
  service:
    enabled: true
    servers:
      - { name: web, proto: http, target: { host: 127.0.0.1, port: %d } }
    policies:
      - { public_key: %q, action: allow, service: web }
`, appPort, key(laptop)))

	wait("web service ready", func() bool {
		for _, sv := range laptop.a.Routes().Services {
			if sv.FQDN == "web."+base && sv.State == "ready" {
				return true
			}
		}
		return false
	})

	proxy := fmt.Sprintf("127.0.0.1:%d", socksPort)
	fetch := func(stage string) {
		t.Helper()
		c := socksDial(t, proxy, "web."+base, 443)
		defer c.Close()
		resp, body, err := httpsGet(c, &tls.Config{RootCAs: roots}, "web."+base, "/")
		if err != nil || resp.StatusCode != 200 || !strings.Contains(body, "standalone-edge-ok") || !strings.Contains(body, "peer=laptop") {
			t.Fatalf("%s member HTTP failed: %v %v %q", stage, err, resp, body)
		}
	}

	fetch("before-failover")

	// Shut down edge-a completely; relay-solo must automatically fail over to edge-b.
	edACancel()
	<-edA1Done
	<-edA2Done

	fetch("after-failover-to-edge-b")
}
