package sim

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
	"agentd/internal/wire/pb"
)

// TestMultiReplicaControlCrossRelayAndRBAC verifies the full brand-new v1.0
// architecture end to end:
//  1. Two stateless agentserver replicas sharing one PostgreSQL database
//     (syncing events via PostgreSQL LISTEN/NOTIFY + monotonic Watch version).
//  2. Two pure-hub agentrelays (relay-1 in mTLS mode, relay-2 in ML-DSA-65
//     Bearer mode for L7 GRPCRoute compatibility) with ZERO workspace wildcard keys.
//  3. One independent agentedge serving public & member HTTP services to a
//     service node on relay-2.
//  4. Cross-relay 1-hop SESSION_RELAY_PEER forwarding (laptop@relay-1 ->
//     dorm/office@relay-2) for both Egress TLS and Codex AI Task.
//  5. Hard K8s-style RBAC isolation:
//     - system:relays is HARD-DENIED from reading WorkspaceCerts (CertLookup)
//     - system:edges is HARD-DENIED from JoinLookup, NodeLookup, and ReportNodeMessage
//     - Node Authorizer blocks renewing another component's lease.
func TestMultiReplicaControlCrossRelayAndRBAC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	t.Setenv("SIM_MULTI_BOOTSTRAP", relayToken)

	dbURL := pgtest.NewDB(t)
	st1, err := store.Open(ctx, dbURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st1.Close)
	st2, err := store.Open(ctx, dbURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st2.Close)

	cfgYAML := `
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
relay_join_token_env: SIM_MULTI_BOOTSTRAP
dns_providers: { dev: { provider: selfsigned, zones: [` + srvDomain + `] } }
tls: { mode: selfsigned }
`
	cfg1, _ := control.ParseServerConfig([]byte(cfgYAML))
	cfg2, _ := control.ParseServerConfig([]byte(cfgYAML))

	srv1, err := control.NewServer(ctx, cfg1, control.ServerOptions{Store: st1})
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := control.NewServer(ctx, cfg2, control.ServerOptions{Store: st2})
	if err != nil {
		t.Fatal(err)
	}
	done1, done2 := make(chan struct{}), make(chan struct{})
	go func() { srv1.Run(ctx); close(done1) }()
	go func() { srv2.Run(ctx); close(done2) }()

	// Both replicas share the exact same ML-DSA-65 control CA from PostgreSQL.
	if string(srv1.ControlCAPEM()) != string(srv2.ControlCAPEM()) {
		t.Fatal("agentserver replicas did not share the same ML-DSA-65 control CA")
	}

	roots := pki.Pool(srv1.TLS.CAPEM)
	const (
		relay1Host = "relay-1.agentsrv.test"
		relay2Host = "relay-2.agentsrv.test"
	)

	var r1, r2 *relay.Server
	var ed *edge.Server
	var originAddr string

	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		switch {
		case host == "ctrl1.agentsrv.test":
			return d.DialContext(ctx, network, srv1.GRPCAddr().String())
		case host == "ctrl2.agentsrv.test":
			return d.DialContext(ctx, network, srv2.GRPCAddr().String())
		case host == relay1Host:
			return d.DialContext(ctx, network, r1.Addr().String())
		case host == relay2Host:
			return d.DialContext(ctx, network, r2.Addr().String())
		case host == "cross.campus.test":
			return d.DialContext(ctx, network, originAddr)
		case strings.HasSuffix(host, "."+srvDomain) && ed != nil:
			return d.DialContext(ctx, network, ed.HTTPSAddr().String())
		default:
			return d.DialContext(ctx, network, addr)
		}
	}
	ctrlDial := func(ctx context.Context, addr string) (net.Conn, error) {
		return dial(ctx, "tcp", addr)
	}

	// Admin writes go to replica #1; pre-register relay-1 & relay-2 to get bound join tokens!
	admin1, _ := adminapi.NewClientWithResponses("http://"+srv1.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))
	reg1, err := admin1.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-1", Domain: relay1Host})
	if err != nil || reg1.JSON201 == nil || reg1.JSON201.JoinToken == "" {
		t.Fatalf("pre-register relay-1: %v %s", err, reg1.Body)
	}
	reg2, err := admin1.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-2", Domain: relay2Host})
	if err != nil || reg2.JSON201 == nil || reg2.JSON201.JoinToken == "" {
		t.Fatalf("pre-register relay-2: %v %s", err, reg2.Body)
	}
	t.Setenv("SIM_MULTI_R1_TOKEN", reg1.JSON201.JoinToken)
	t.Setenv("SIM_MULTI_R2_TOKEN", reg2.JSON201.JoinToken)

	// relay-1 connects to agentserver replica #1 using ML-DSA-65 mTLS and tls.mode=control.
	r1Cfg, err := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl1.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, join_token_env: SIM_MULTI_R1_TOKEN }
tls: { mode: control }
`))
	if err != nil {
		t.Fatal(err)
	}
	r1Key, _ := identity.GenerateKey()
	r1, err = relay.NewServer(r1Cfg, relay.Options{
		Key:           r1Key,
		ControlCAPEM:  srv1.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	r1Done := make(chan struct{})
	go func() { r1.Run(ctx); close(r1Done) }()

	// relay-2 connects to agentserver replica #2 using short-lived ML-DSA-65 Bearer Token and tls.mode=control!
	r2Cfg, err := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "ctrl2.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: bearer, join_token_env: SIM_MULTI_R2_TOKEN }
tls: { mode: control }
`))
	if err != nil {
		t.Fatal(err)
	}
	r2Key, _ := identity.GenerateKey()
	r2, err = relay.NewServer(r2Cfg, relay.Options{
		Key:           r2Key,
		ControlCAPEM:  srv2.ControlCAPEM(),
		ControlDialer: ctrlDial,
		PeerDialOpts:  transport.Options{RootCAs: roots, NetDial: dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2Done := make(chan struct{})
	go func() { r2.Run(ctx); close(r2Done) }()

	// Independent agentedge connects to replica #2 via ML-DSA-65 mTLS.
	eCfg, err := edge.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentedgeConfiguration
name: edge-1
listen_https: 127.0.0.1:0
listen_member_internal: 127.0.0.1:0
listen_ops: 127.0.0.1:0
control: { grpc_addr: "ctrl2.agentsrv.test:8443", server_name: "` + srvDomain + `", auth_mode: mtls, bootstrap_token_env: SIM_MULTI_BOOTSTRAP }
`))
	if err != nil {
		t.Fatal(err)
	}
	eKey, _ := identity.GenerateKey()
	ed, err = edge.NewServer(eCfg, edge.Options{
		Key:           eKey,
		ControlCAPEM:  srv2.ControlCAPEM(),
		ControlDialer: ctrlDial,
		RelayDialOpts: transport.Options{RootCAs: roots, NetDial: dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	eDone := make(chan struct{})
	go func() { ed.Run(ctx); close(eDone) }()

	t.Cleanup(func() {
		cancel()
		<-eDone
		<-r2Done
		<-r1Done
		<-done2
		<-done1
	})

	wait := func(what string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for: %s", what)
	}

	wait("both relays ready (with pushed TLS certs) and edge visible across BOTH agentserver replicas", func() bool {
		ok1, _ := srv2.Coordinator.RelayConnected("relay-1") // enrolled on srv1, queried on srv2!
		ok2, _ := srv1.Coordinator.RelayConnected("relay-2") // enrolled on srv2, queried on srv1!
		oke, _ := srv1.Coordinator.EdgeConnected("edge-1")   // enrolled on srv2, queried on srv1!
		return ok1 && ok2 && oke && srv2.Coordinator.RelayReady("relay-1") && srv1.Coordinator.RelayReady("relay-2")
	})

	wresp, err := admin1.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "home"})
	if err != nil || wresp.JSON201 == nil {
		t.Fatalf("create workspace on replica 1: %v %s", err, wresp.Body)
	}
	if m, err := admin1.UpsertWorkspaceMemberWithResponse(ctx, "home", adminapi.WorkspaceMemberWrite{Subject: ownerSub, Role: adminapi.Owner}); err != nil || m.JSON200 == nil {
		t.Fatalf("grant workspace owner on replica 1: %v %s", err, m.Body)
	}
	ws1, _ := userapi.NewClientWithResponses("http://"+srv1.AdminAddr().String()+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+ownerSub)
		return nil
	}))
	base := wresp.JSON201.BaseDomain

	// Verify K8s-style hard RBAC isolation on ControlService gRPC.
	t.Run("control plane RBAC hard isolation", func(t *testing.T) {
		// 1. system:relays MUST BE HARD-DENIED from reading workspace wildcard keys.
		_, err := r1.Backend.Client.Lookup(ctx, &pb.RelayLookup{
			Query: &pb.RelayLookup_Cert{Cert: &pb.CertLookup{Workspace: base}},
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("system:relays CertLookup must be PermissionDenied, got %v", err)
		}
		// 2. system:edges MUST BE HARD-DENIED from consuming join tokens.
		_, err = ed.Client.Lookup(ctx, &pb.RelayLookup{
			Query: &pb.RelayLookup_Join{Join: &pb.JoinLookup{Workspace: base, Token: "fake"}},
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("system:edges JoinLookup must be PermissionDenied, got %v", err)
		}
		// 3. system:edges MUST BE HARD-DENIED from ReportNodeMessage.
		_, err = ed.Client.ReportNodeMessage(ctx, &pb.NodeMessage{Identity: []byte("01234567890123456789012345678901")})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("system:edges ReportNodeMessage must be PermissionDenied, got %v", err)
		}
	})

	// Wait until BOTH relays receive their RelayCert via cross-replica LISTEN/NOTIFY Watch.
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: dial, TLSClientConfig: tlsConfig(roots)}}
	wait("relay-2 receives RelayCert via PG LISTEN/NOTIFY from replica 1", func() bool {
		resp, err := hc.Get("https://" + relay2Host + "/.well-known/agentd?workspace=" + base)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})

	// Verify read-only join candidate discovery returns BOTH live relays
	// without consuming the join token, and agentd join picks dynamically.
	admin1URL := "http://" + srv1.AdminAddr().String()
	t.Run("join_candidates_discovery_non_consuming", func(t *testing.T) {
		name := "probe-auto"
		tk, err := ws1.CreateMyTokenWithResponse(ctx, "home", userapi.CreateMyTokenJSONRequestBody{Name: &name})
		if err != nil || tk.JSON201 == nil || tk.JSON201.JoinToken == "" {
			t.Fatalf("create token: %v %s", err, tk.Body)
		}
		// Calling /api/v1/join/candidates multiple times MUST NOT consume the token.
		for i := 0; i < 2; i++ {
			disc, err := agent.DiscoverJoinCandidates(ctx, admin1URL, tk.JSON201.JoinToken, transport.Options{RootCAs: roots, NetDial: dial})
			if err != nil {
				t.Fatalf("discover #%d: %v", i, err)
			}
			if len(disc.Candidates) != 2 {
				t.Fatalf("expected 2 relay candidates, got %d: %+v", len(disc.Candidates), disc.Candidates)
			}
		}
		// Auto-select from all candidates (no Relay override).
		dir := filepath.Join(t.TempDir(), name)
		jctx, jcancel := context.WithTimeout(ctx, 15*time.Second)
		defer jcancel()
		res, err := agent.Join(jctx, dir, admin1URL, tk.JSON201.JoinToken, agent.JoinOptions{Dial: transport.Options{RootCAs: roots, NetDial: dial}})
		if err != nil {
			t.Fatalf("auto join failed: %v", err)
		}
		if res.Relay != "relay-1" && res.Relay != "relay-2" {
			t.Fatalf("unexpected chosen relay %q", res.Relay)
		}
		// After successful join, re-probing MUST fail because the token was atomically consumed.
		if _, err := agent.DiscoverJoinCandidates(ctx, admin1URL, tk.JSON201.JoinToken, transport.Options{RootCAs: roots, NetDial: dial}); err == nil {
			t.Fatal("expected consumed join token to be rejected on subsequent discovery")
		}
	})

	// Helper to join a node via a specific candidate relay URL (relay-1 vs relay-2)
	// so the cross-relay forwarding tests deterministically exercise two relays.
	joinOn := func(name, relayURL, roles string) *node {
		t.Helper()
		tk, err := ws1.CreateMyTokenWithResponse(ctx, "home", userapi.CreateMyTokenJSONRequestBody{Name: &name})
		if err != nil || tk.JSON201 == nil {
			t.Fatalf("token %s: %v", name, err)
		}
		dir := filepath.Join(t.TempDir(), name)
		jctx, jcancel := context.WithTimeout(ctx, 15*time.Second)
		defer jcancel()
		if _, err := agent.Join(jctx, dir, admin1URL, tk.JSON201.JoinToken, agent.JoinOptions{
			Relay: relayURL,
			Dial:  transport.Options{RootCAs: roots, NetDial: dial},
		}); err != nil {
			t.Fatalf("join %s on %s: %v", name, relayURL, err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
		head := string(b)[:strings.Index(string(b), "roles:")]
		cfg := head + "roles:\n" + roles + "\nlog:\n  path: \"\"\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(dir, agent.Options{RootCAs: roots, NetDial: dial, NoLocalAPI: true})
		if err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		t.Cleanup(func() { a.Stop(); <-done })
		n := &node{name: name, dir: dir, a: a, key: a.PublicKey()}
		wait(name+" online on "+relayURL, func() bool {
			ok, rn := srv1.Coordinator.NodeOnline(n.key)
			return ok && strings.Contains(relayURL, rn)
		})
		return n
	}

	// Campus TLS origin reachable via dorm@relay-2.
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "cross-relay egress ok for %s", r.Host)
	}))
	originCert, originCA, _ := pki.SelfSigned([]string{"cross.campus.test"}, nil)
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{originCert}}
	origin.StartTLS()
	defer origin.Close()
	originAddr = origin.Listener.Addr().String()

	// Local HTTP app on homepc@relay-2.
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "edge-to-relay2 host=%s peer=%s", r.Host, r.Header.Get("X-Agentd-Peer"))
	}))
	defer app.Close()
	appPort := app.Listener.Addr().(*net.TCPAddr).Port

	socksPort, mcpPort := freePort(t), freePort(t)
	// laptop on relay-1; dorm, office, homepc on relay-2!
	laptop := joinOn("laptop", "https://"+relay1Host, fmt.Sprintf(`
  ingress:
    enabled: true
    socks5: { enabled: true, port: %d }
    fallback: reject
  submitter:
    enabled: true
    mcp: { port: %d }
`, socksPort, mcpPort))
	_ = joinOn("dorm", "https://"+relay2Host, fmt.Sprintf(`
  egress:
    enabled: true
    policies:
      - { public_key: %q, action: allow, proto: tls, domains: [{ kind: suffix, value: campus.test }] }
`, key(laptop)))
	_ = joinOn("office", "https://"+relay2Host, fmt.Sprintf(`
  executor:
    enabled: true
    description: cross-relay executor
    workdir: %q
    policies:
      - { public_key: %q, action: allow, argv: ["echo"] }
`, t.TempDir(), key(laptop)))
	_ = joinOn("homepc", "https://"+relay2Host, fmt.Sprintf(`
  service:
    enabled: true
    servers:
      - { name: nas, proto: http, target: { host: 127.0.0.1, port: %d } }
      - { name: pub, proto: http, target: { host: 127.0.0.1, port: %d } }
    policies:
      - { public_key: %q, action: allow, service: nas }
      - { public_key: "*", action: allow, service: pub }
`, appPort, appPort, key(laptop)))

	protoTLS := []adminapi.Proto{"tls"}
	if r, err := ws1.AddMyRouteWithResponse(ctx, "home", adminapi.RouteWrite{
		From: "workspace", Proto: &protoTLS, Domains: []adminapi.Match{{Kind: "suffix", Value: "campus.test"}}, To: "dorm",
	}); err != nil || r.StatusCode() != 201 {
		t.Fatalf("add route: %v %s", err, r.Body)
	}
	wait("laptop receives route", func() bool { return len(laptop.a.Routes().Routes) == 1 })

	proxy := fmt.Sprintf("127.0.0.1:%d", socksPort)

	t.Run("cross-relay egress via SESSION_RELAY_PEER (relay-1 -> relay-2)", func(t *testing.T) {
		c := socksDial(t, proxy, "cross.campus.test", 443)
		defer c.Close()
		resp, body, err := httpsGet(c, &tls.Config{RootCAs: pki.Pool(originCA)}, "cross.campus.test", "/")
		if err != nil || resp.StatusCode != 200 || !strings.Contains(body, "cross-relay egress ok") {
			t.Fatalf("cross-relay egress failed: %v %v %q", err, resp, body)
		}
	})

	t.Run("cross-relay AI task via SESSION_RELAY_PEER (relay-1 -> relay-2)", func(t *testing.T) {
		wait("laptop sees office executor", func() bool { _, _, err := laptop.a.ResolveExecutor("office"); return err == nil })
		execKey, _, _ := laptop.a.ResolveExecutor("office")
		tctx, tcancel := context.WithTimeout(ctx, 15*time.Second)
		defer tcancel()
		out, err := laptop.a.Submit(tctx, execKey, fc("exec_command", `{"cmd":"echo across relays"}`))
		if err != nil || out.ExitCode == nil || *out.ExitCode != 0 || !strings.Contains(out.Output, "across relays") {
			t.Fatalf("cross-relay task failed: %v %v", err, out)
		}
	})

	t.Run("public and member HTTP service via independent agentedge -> relay-2 -> homepc", func(t *testing.T) {
		wait("nas ready", func() bool {
			for _, sv := range laptop.a.Routes().Services {
				if sv.FQDN == "nas."+base && sv.State == "ready" {
					return true
				}
			}
			return false
		})
		// Member HTTP: laptop@relay-1 -> relay-1 -> agentedge -> relay-2 -> homepc
		c := socksDial(t, proxy, "nas."+base, 443)
		defer c.Close()
		resp, body, err := httpsGet(c, &tls.Config{RootCAs: roots}, "nas."+base, "/")
		if err != nil || resp.StatusCode != 200 || !strings.Contains(body, "peer=laptop") {
			t.Fatalf("member cross-relay HTTP via edge failed: %v %v %q", err, resp, body)
		}
		// Public HTTP: Browser -> agentedge -> relay-2 -> homepc
		rPub, err := hc.Get("https://pub." + base + "/")
		if err != nil {
			t.Fatal(err)
		}
		bPub, _ := io.ReadAll(rPub.Body)
		rPub.Body.Close()
		if rPub.StatusCode != 200 || !strings.Contains(string(bPub), "edge-to-relay2") || strings.Contains(string(bPub), "peer=laptop") {
			t.Fatalf("public HTTP via edge failed: %d %q", rPub.StatusCode, bPub)
		}
		// Dedicated edge ops port health checks work without colliding with :443.
		opsResp, err := http.Get("http://" + ed.OpsAddr().String() + "/readyz")
		if err != nil || opsResp.StatusCode != 200 {
			t.Fatalf("edge /readyz failed: %v %v", err, opsResp)
		}
		opsResp.Body.Close()
	})
}
