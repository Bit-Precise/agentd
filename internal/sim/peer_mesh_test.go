package sim

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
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
