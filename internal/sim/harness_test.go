package sim

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"agentd/internal/adminapi"
	"agentd/internal/control"
	"agentd/internal/edge"
	"agentd/internal/identity"
	"agentd/internal/pgtest"
	"agentd/internal/pki"
	"agentd/internal/relay"
	"agentd/internal/store"
	"agentd/internal/transport"
	"agentd/internal/userapi"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

const (
	adminToken = "sim-admin-token-0123456789"
	ownerSub   = "oidc|sim-owner"
	relayToken = "sim-relay-token-0123456789"
	srvDomain  = "agentsrv.test"
	relayName  = "relay-1"
	relayHost  = "relay-1.agentsrv.test"
	edgeName   = "edge-1"
)

// stack is agentserver + independent agentedge + pure-hub agentrelay on
// loopback, wired via PQ gRPC ControlService (TLS 1.3 X25519MLKEM768 + ML-DSA-65).
type stack struct {
	t      *testing.T
	ctx    context.Context
	srv    *control.Server
	admin  *adminapi.ClientWithResponses
	ws     *userapi.ClientWithResponses
	relay  *relay.Server
	edge   *edge.Server
	roots  *x509.CertPool
	logger *slog.Logger
	extra  sync.Map // host -> address for origin servers / extra relays
}

func (s *stack) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if v, ok := s.extra.Load(host); ok {
		var d net.Dialer
		return d.DialContext(ctx, network, v.(string))
	}
	var target string
	switch {
	case host == srvDomain:
		target = s.srv.GRPCAddr().String()
	case host == relayHost:
		target = s.relay.Addr().String()
	case strings.HasSuffix(host, "."+srvDomain) && s.edge != nil:
		// Public/member *.<ws>.<srvDomain> HTTP service traffic routes to agentedge!
		target = s.edge.HTTPSAddr().String()
	default:
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func (s *stack) controlDial(ctx context.Context, addr string) (net.Conn, error) {
	return s.dial(ctx, "tcp", addr)
}

func newStack(t *testing.T) *stack {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	lvl := slog.LevelWarn
	if os.Getenv("SIM_DEBUG") != "" {
		lvl = slog.LevelDebug
	}
	s := &stack{t: t, ctx: ctx, logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))}
	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	t.Setenv("SIM_BOOTSTRAP_TOKEN", relayToken)
	cfg, err := control.ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
relay_join_token_env: SIM_BOOTSTRAP_TOKEN
dns_providers: { dev: { provider: selfsigned, zones: [` + srvDomain + `] } }
tls: { mode: selfsigned }
`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, pgtest.NewDB(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if s.srv, err = control.NewServer(ctx, cfg, control.ServerOptions{Store: st, Logger: s.logger.With("c", "agentserver")}); err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() { s.srv.Run(ctx); close(srvDone) }()

	s.admin, _ = adminapi.NewClientWithResponses("http://"+s.srv.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))
	s.ws, _ = userapi.NewClientWithResponses("http://"+s.srv.AdminAddr().String()+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+ownerSub)
		return nil
	}))

	// Trust agentserver's dev self-signed CA (used for both workspace wildcard certs and control-pushed relay TLS certs).
	s.roots = pki.Pool(s.srv.TLS.CAPEM)

	// Step 1-3: Pre-register relay-1 in agentserver -> verifies domain readiness -> issues bound join_token & enqueues cert.issue.relay.
	regResp, err := s.admin.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: relayName, Domain: relayHost})
	if err != nil || regResp.JSON201 == nil || regResp.JSON201.JoinToken == "" {
		t.Fatalf("pre-register relay: %v %s", err, regResp.Body)
	}
	t.Setenv("SIM_RELAY_JOIN_TOKEN", regResp.JSON201.JoinToken)

	// Step 4-7: Start standalone pure-hub agentrelay with ONLY control.grpc_addr + bound join_token + tls.mode=control
	// (no static name/domain/url or static TLS cert — everything comes from agentserver!).
	rcfg, err := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "` + srvDomain + `:8443", auth_mode: mtls, join_token_env: SIM_RELAY_JOIN_TOKEN }
tls: { mode: control }
`))
	if err != nil {
		t.Fatal(err)
	}
	relayKey, _ := identity.GenerateKey()
	if s.relay, err = relay.NewServer(rcfg, relay.Options{
		Logger:        s.logger.With("c", "agentrelay"),
		Key:           relayKey,
		ControlCAPEM:  s.srv.ControlCAPEM(),
		ControlDialer: s.controlDial,
		PeerDialOpts:  transport.Options{RootCAs: s.roots, NetDial: s.dial},
	}); err != nil {
		t.Fatal(err)
	}
	relayDone := make(chan struct{})
	go func() { s.relay.Run(ctx); close(relayDone) }()

	// Start independent stateless agentedge (enrolls via ML-DSA-65 mTLS).
	ecfg, err := edge.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentedgeConfiguration
name: ` + edgeName + `
listen_https: 127.0.0.1:0
listen_member_internal: 127.0.0.1:0
listen_ops: 127.0.0.1:0
control: { grpc_addr: "` + srvDomain + `:8443", auth_mode: mtls, bootstrap_token_env: SIM_BOOTSTRAP_TOKEN }
`))
	if err != nil {
		t.Fatal(err)
	}
	edgeKey, _ := identity.GenerateKey()
	if s.edge, err = edge.NewServer(ecfg, edge.Options{
		Logger:        s.logger.With("c", "agentedge"),
		Key:           edgeKey,
		ControlCAPEM:  s.srv.ControlCAPEM(),
		ControlDialer: s.controlDial,
		RelayDialOpts: transport.Options{RootCAs: s.roots, NetDial: s.dial},
	}); err != nil {
		t.Fatal(err)
	}
	edgeDone := make(chan struct{})
	go func() { s.edge.Run(ctx); close(edgeDone) }()

	t.Cleanup(func() { cancel(); <-edgeDone; <-relayDone; <-srvDone })

	s.eventually("relay enrolls, receives pushed TLS cert, passes /readyz and reports ready=true", func() bool {
		ok, _ := s.srv.Coordinator.RelayConnected(relayName)
		return ok && s.srv.Coordinator.RelayReady(relayName)
	})
	s.eventually("edge enrolls and renews lease", func() bool {
		ok, _ := s.srv.Coordinator.EdgeConnected(edgeName)
		return ok
	})
	return s
}

func (s *stack) eventually(what string, f func() bool) {
	s.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.t.Fatalf("timed out waiting: %s", what)
}

func (s *stack) workspace(name string) adminapi.Workspace {
	s.t.Helper()
	r, err := s.admin.CreateWorkspaceWithResponse(s.ctx, adminapi.WorkspaceCreate{Name: name})
	if err != nil || r.JSON201 == nil {
		s.t.Fatalf("create workspace: %v %s", err, r.Body)
	}
	if m, err := s.admin.UpsertWorkspaceMemberWithResponse(s.ctx, name, adminapi.WorkspaceMemberWrite{Subject: ownerSub, Role: adminapi.Owner}); err != nil || m.JSON200 == nil {
		s.t.Fatalf("grant workspace owner: %v %s", err, m.Body)
	}
	s.eventually("relay certificate for "+name, func() bool { _, err := s.relayCert(r.JSON201.BaseDomain); return err == nil })
	return *r.JSON201
}

func (s *stack) httpClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: s.dial, TLSClientConfig: tlsConfig(s.roots)}}
}

func (s *stack) relayCert(base string) (*pb.RelayCert, error) {
	resp, err := s.httpClient().Get("https://" + relayHost + "/.well-known/agentd?workspace=" + base)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, b)
	}
	var v struct {
		RelayCert string `json:"relay_cert"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, err
	}
	b, err := base64.RawURLEncoding.DecodeString(v.RelayCert)
	if err != nil {
		return nil, err
	}
	var c pb.RelayCert
	return &c, proto.Unmarshal(b, &c)
}

func (s *stack) adminURL() string {
	return "http://" + s.srv.AdminAddr().String()
}

func (s *stack) token(ws, name string, roles ...adminapi.Role) string {
	s.t.Helper()
	tc := userapi.CreateMyTokenJSONRequestBody{Name: &name}
	if len(roles) > 0 {
		tc.Roles = &roles
	}
	r, err := s.ws.CreateMyTokenWithResponse(s.ctx, ws, tc)
	if err != nil || r.JSON201 == nil {
		s.t.Fatalf("create token: %v %s", err, r.Body)
	}
	if r.JSON201.JoinToken == "" {
		s.t.Fatalf("create token returned empty join_token: %s", r.Body)
	}
	return r.JSON201.JoinToken
}

var _ = wire.MinorVersion
