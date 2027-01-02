package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"agentd/internal/adminapi"
	"agentd/internal/pgtest"
	"agentd/internal/store"
	"agentd/internal/userapi"
)

const testAdminToken = "test-admin-token-0123456789"

// startServer runs a full agentserver on loopback with a self-signed chain;
// extra is appended to its configuration.
func startServer(t *testing.T, extra ...string) (*Server, *adminapi.ClientWithResponses) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Setenv("AGENTSERVER_ADMIN_TOKEN", testAdminToken)
	cfg, err := ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: agentsrv.test
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
tls: { mode: selfsigned, names: ["127.0.0.1"] }
` + strings.Join(extra, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, pgtest.NewDB(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	srv, err := NewServer(ctx, cfg, ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	cl, err := adminapi.NewClientWithResponses("http://"+srv.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+testAdminToken)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return srv, cl
}

func TestServerAdminAndWellKnown(t *testing.T) {
	srv, cl := startServer(t, "dns_providers: {dev: {provider: selfsigned, zones: [agentsrv.test]}}")
	ctx := context.Background()

	// Without the token the API refuses.
	resp, err := http.Get("http://" + srv.AdminAddr().String() + "/api/v1/admin/workspaces")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}

	// Registering a relay on an unconfigured domain is rejected with 409 DOMAIN_NOT_READY.
	if badR, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-bad", Domain: "relay-bad.unknown.test"}); err != nil || badR.StatusCode() != http.StatusConflict || badR.JSON409 == nil || badR.JSON409.Error.Code != "DOMAIN_NOT_READY" {
		t.Fatalf("relay on unready domain should return 409 DOMAIN_NOT_READY, got: %v %d %s", err, badR.StatusCode(), badR.Body)
	}

	r, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-hk", Domain: "relay-hk.agentsrv.test"})
	if err != nil || r.JSON201 == nil || r.JSON201.JoinToken == "" {
		t.Fatalf("register relay: %v %s", err, r.Body)
	}
	if r.JSON201.Status != adminapi.RelayStatusRegistering || r.JSON201.Ready {
		t.Fatalf("newly pre-registered relay should be registering & not ready, got %+v", r.JSON201)
	}
	// Re-issuing a bound join token for that relay works via POST /relays/{relayId}/tokens.
	rt, err := cl.CreateRelayTokenWithResponse(ctx, r.JSON201.Id, adminapi.RelayTokenCreate{})
	if err != nil || rt.JSON201 == nil || rt.JSON201.Token == "" || rt.JSON201.RelayName != "relay-hk" {
		t.Fatalf("create relay token: %v %s", err, rt.Body)
	}
	w, err := cl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "home"})
	if err != nil || w.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, w.Body)
	}
	if w.JSON201.BaseDomain != "home.agentsrv.test" {
		t.Fatalf("base domain: %s", w.JSON201.BaseDomain)
	}
	if m, err := cl.UpsertWorkspaceMemberWithResponse(ctx, "home", adminapi.WorkspaceMemberWrite{Subject: "oidc|owner", Role: adminapi.Owner}); err != nil || m.JSON200 == nil {
		t.Fatalf("add workspace owner: %v %s", err, m.Body)
	}
	wsCl, err := userapi.NewClientWithResponses("http://"+srv.AdminAddr().String()+"/api/v1", userapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer oidc|owner")
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	name := "laptop"
	tk, err := wsCl.CreateMyTokenWithResponse(ctx, "home", userapi.CreateMyTokenJSONRequestBody{Name: &name})
	if err != nil || tk.JSON201 == nil {
		t.Fatalf("create token: %v %s", err, tk.Body)
	}
	if tk.JSON201.JoinToken == "" {
		t.Fatalf("join token response has no join_token: %s", tk.Body)
	}
	if strings.Contains(string(tk.Body), "join_link") {
		t.Fatalf("join token response must not contain deprecated join_link: %s", tk.Body)
	}
	// Verify admin API and workspace API routes are strictly separated.
	adminSubReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+srv.AdminAddr().String()+"/api/v1/admin/workspaces/home/tokens", nil)
	adminSubReq.Header.Set("Authorization", "Bearer "+testAdminToken)
	adminSubResp, err := http.DefaultClient.Do(adminSubReq)
	if err != nil {
		t.Fatal(err)
	}
	adminSubResp.Body.Close()
	if adminSubResp.StatusCode != http.StatusNotFound {
		t.Fatalf("admin workspace subroute should be 404, got %d", adminSubResp.StatusCode)
	}
	if bad, _ := cl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "Bad_Name"}); bad.StatusCode() != http.StatusBadRequest {
		t.Fatalf("bad workspace name: %d %s", bad.StatusCode(), bad.Body)
	}

	// The admin listener exposes the ML-DSA-65 control CA certificate over HTTP.
	resp, err = http.Get("http://" + srv.AdminAddr().String() + "/.well-known/control-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("control-ca.pem: HTTP %d", resp.StatusCode)
	}
}

func TestInstanceAndWorkspaceRBACResources(t *testing.T) {
	_, cl := startServer(t, "dns_providers: {dev: {provider: selfsigned, zones: [agentsrv.test, control.test]}}")
	ctx := context.Background()

	inst, err := cl.GetInstanceWithResponse(ctx)
	if err != nil || inst.JSON200 == nil || len(inst.JSON200.Domains) != 1 || inst.JSON200.Domains[0].Name != "agentsrv.test" {
		t.Fatalf("get instance: %v %s", err, inst.Body)
	}
	if inst.JSON200.Rbac == nil || len(inst.JSON200.Rbac.WorkspaceRoles) != 3 {
		t.Fatalf("rbac vocabulary missing: %+v", inst.JSON200.Rbac)
	}
	if r, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay", Domain: "relay.control.test"}); err != nil || r.JSON201 == nil || r.JSON201.JoinToken == "" {
		t.Fatalf("register relay: %v %s", err, r.Body)
	}
	if r, err := cl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "home"}); err != nil || r.JSON201 == nil || r.JSON201.BaseDomain != "home.agentsrv.test" {
		t.Fatalf("create workspace: %v %s", err, r.Body)
	}

	add := func(subject string, role adminapi.WorkspaceRole) *adminapi.UpsertWorkspaceMemberResponse {
		t.Helper()
		r, err := cl.UpsertWorkspaceMemberWithResponse(ctx, "home", adminapi.WorkspaceMemberWrite{Subject: subject, Role: role})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := add("oidc|alice", adminapi.Owner); r.JSON200 == nil || r.JSON200.Role != adminapi.Owner {
		t.Fatalf("add owner: %s", r.Body)
	}
	if r := add("oidc|bob", adminapi.Maintainer); r.JSON200 == nil || r.JSON200.Role != adminapi.Maintainer {
		t.Fatalf("add maintainer: %s", r.Body)
	}
	if r := add("oidc|alice", adminapi.Member); r.StatusCode() != http.StatusConflict || r.JSON409 == nil {
		t.Fatalf("demote last owner: %d %s", r.StatusCode(), r.Body)
	}
	list, err := cl.ListWorkspaceMembersWithResponse(ctx, "home")
	if err != nil || list.JSON200 == nil || len(*list.JSON200) != 2 {
		t.Fatalf("list members: %v %s", err, list.Body)
	}
	if r, err := cl.RemoveWorkspaceMemberWithResponse(ctx, "home", "oidc|alice"); err != nil || r.StatusCode() != http.StatusConflict {
		t.Fatalf("remove last owner: %v %s", err, r.Body)
	}
}

func TestServerConfigValidation(t *testing.T) {
	bad := []string{
		"apiVersion: agentd/v1\nkind: Wrong\ndomain: a.test\ntls: {mode: selfsigned}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\nunknown: 1\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: file}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndefault_dns_provider: nope\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {dp: {provider: dnspod}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {dp: {provider: dnspod, secret_id_env: DP_ID}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {r53: {provider: route53}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {dp: {provider: dnspod, secret_id_env: A, secret_key_env: B}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T, zones: [cs.ac.cn]}, dp: {provider: dnspod, secret_id_env: A, secret_key_env: B, zones: [CS.ac.cn]}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T, zones: [\"bad_zone!\"]}}\n",
		// half an external account binding
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T, zones: [a.test], eab_key_id_env: K}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T, zones: [a.test], eab_hmac_key_env: H}}\n",
		// every transport is TLS, the ACME directory included
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T, zones: [a.test], acme_directory: \"http://acme.test/directory\"}}\n",
		"apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\ndns_providers: {cf: {provider: cloudflare, token_env: T, zones: [a.test], acme_directory: \"dv.acme-v02.api.pki.goog/directory\"}}\n",
	}
	for i, b := range bad {
		if _, err := ParseServerConfig([]byte(b)); err == nil {
			t.Errorf("config %d should be rejected", i)
		}
	}
	c, err := ParseServerConfig([]byte("apiVersion: agentd/v1\nkind: AgentserverConfiguration\ndomain: a.test\ntls: {mode: selfsigned}\nrelay_cert_ttl: 48h\n"))
	if err != nil || c.RelayCertTTL != 48*time.Hour || c.AdminListen != "127.0.0.1:7800" {
		t.Fatalf("defaults: %v %+v", err, c)
	}
	c, err = ParseServerConfig([]byte(`apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: a.test
tls: {mode: selfsigned}
dns_providers:
  dnspod: {provider: dnspod, secret_id_env: A, secret_key_env: B, zones: [cs.ac.cn]}
  cf: {provider: cloudflare, token_env: T, zones: [MRYAO.org., example.org]}
  lab: {provider: selfsigned, zones: [lab.agent.ucas.cs.ac.cn]}
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"cs.ac.cn": "dnspod", "mryao.org": "cf", "example.org": "cf", "lab.agent.ucas.cs.ac.cn": "lab"}
	if got := c.DNSZones(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("zones %v, want %v", got, want)
	}
}

// Workspace creation does not pin a relay; agentd selects from the relay pool during join.
func TestCreateWorkspaceDoesNotPinRelay(t *testing.T) {
	_, cl := startServer(t)
	ctx := context.Background()
	r, err := cl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "home"})
	if err != nil || r.JSON201 == nil {
		t.Fatalf("create workspace without relays: %v %s", err, r.Body)
	}
	if r.JSON201.Relay != "" {
		t.Fatalf("workspace unexpectedly pinned relay %q", r.JSON201.Relay)
	}
}

// A workspace's certificate comes from the provider whose zone holds its base
// domain (instance configuration, not a workspace setting); the certificate
// names it.
func TestWorkspaceCertificateIssuerFollowsTheDomain(t *testing.T) {
	_, cl := startServer(t, "dns_providers: {lab: {provider: selfsigned, zones: [lab.test]}}")
	ctx := context.Background()
	if r, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-1", Domain: "relay-1.lab.test"}); err != nil || r.JSON201 == nil {
		t.Fatalf("register relay: %v %s", err, r.Body)
	}
	for _, tc := range []struct{ name, base, want string }{
		{"home", "", "selfsigned"},
		{"lab", "lab.lab.test", "lab"},
	} {
		body := adminapi.WorkspaceCreate{Name: tc.name}
		if tc.base != "" {
			body.BaseDomain = &tc.base
		}
		if w, err := cl.CreateWorkspaceWithResponse(ctx, body); err != nil || w.JSON201 == nil {
			t.Fatalf("create %s: %v %s", tc.name, err, w.Body)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			g, err := cl.GetWorkspaceWithResponse(ctx, tc.name)
			if err != nil || g.JSON200 == nil {
				t.Fatalf("get %s: %v", tc.name, err)
			}
			if c := g.JSON200.Cert; c != nil && c.State == adminapi.CertStateReady {
				if c.Issuer == nil || *c.Issuer != tc.want {
					t.Fatalf("%s: certificate issuer %v, want %s", tc.name, c.Issuer, tc.want)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: certificate not issued: %+v", tc.name, g.JSON200.Cert)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// PATCH /workspaces/{ws} only reassigns the relay; a body without a change
// leaves the workspace alone.
func TestDNSProviderIssuers(t *testing.T) {
	cfg, err := ParseServerConfig([]byte(`apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: a.test
tls: {mode: selfsigned}
default_dns_provider: dp
dns_providers:
  dp: {provider: dnspod, secret_id_env: TEST_DP_ID, secret_key_env: TEST_DP_KEY, email: ops@a.test, propagation_wait: 5s, zones: [cs.ac.cn],
       acme_directory: "https://dv.acme-v02.api.pki.goog/directory?chain_attributes=ecc", eab_key_id_env: TEST_EAB_KID, eab_hmac_key_env: TEST_EAB_HMAC}
  cf: {provider: cloudflare, token_env: TEST_CF_TOKEN, zones: [mryao.org], account_key_env: TEST_ACCOUNT_KEY}
  dev: {provider: selfsigned}
`))
	if err != nil {
		t.Fatal(err)
	}
	self := &SelfSignedIssuer{}
	t.Setenv("TEST_DP_ID", "AKIDtest")
	t.Setenv("TEST_DP_KEY", "dp-secret")
	t.Setenv("TEST_CF_TOKEN", "cf-token")
	t.Setenv("TEST_EAB_KID", "kid-1")
	hmacKey := []byte("an HMAC key handed out by the CA, 64 bytes or so, ending in ~~~")
	t.Setenv("TEST_EAB_HMAC", base64.RawURLEncoding.EncodeToString(hmacKey))
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(accountKey)
	t.Setenv("TEST_ACCOUNT_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	issuers, err := dnsIssuers(cfg, nil, self)
	if err != nil {
		t.Fatal(err)
	}
	dp, ok := issuers["dp"].(*ACMEIssuer)
	if !ok {
		t.Fatalf("dp issuer is %T", issuers["dp"])
	}
	if c, ok := dp.DNS.(*DNSPodClient); !ok || c.SecretID != "AKIDtest" || c.SecretKey != "dp-secret" || dp.Email != "ops@a.test" || dp.PropagationWait != 5*time.Second {
		t.Fatalf("dp issuer %+v with %#v", dp, dp.DNS)
	}
	if dp.Directory != GoogleTrustServices || dp.EAB == nil || dp.EAB.KID != "kid-1" || string(dp.EAB.Key) != string(hmacKey) || dp.AccountKey != nil {
		t.Fatalf("dp issuer: directory %q, EAB %v, account key %v", dp.Directory, dp.EAB, dp.AccountKey)
	}
	if cf, ok := issuers["cf"].(*ACMEIssuer); !ok {
		t.Fatalf("cf issuer is %T", issuers["cf"])
	} else if c, ok := cf.DNS.(*CloudflareClient); !ok || c.Token != "cf-token" {
		t.Fatalf("cf dns client %#v", cf.DNS)
	} else if k, ok := cf.AccountKey.(*ecdsa.PrivateKey); !ok || !k.Equal(accountKey) || cf.EAB != nil {
		t.Fatalf("cf account key %T, EAB %v", cf.AccountKey, cf.EAB)
	}
	if issuers["dev"] != Issuer(self) || issuers["selfsigned"] != Issuer(self) {
		t.Fatalf("selfsigned issuers: %v %v", issuers["dev"], issuers["selfsigned"])
	}
	// Bad credentials are named by their variable, never shown.
	for env, val := range map[string]string{"TEST_EAB_HMAC": "not base64url!", "TEST_ACCOUNT_KEY": "-----BEGIN NOTHING-----", "TEST_EAB_KID": ""} {
		old := os.Getenv(env)
		t.Setenv(env, val)
		_, err := dnsIssuers(cfg, nil, self)
		if err == nil || !strings.Contains(err.Error(), env) || (val != "" && strings.Contains(err.Error(), val)) {
			t.Fatalf("%s=%q: %v", env, val, err)
		}
		t.Setenv(env, old)
	}
	t.Setenv("TEST_DP_KEY", "")
	if _, err := dnsIssuers(cfg, nil, self); err == nil || !strings.Contains(err.Error(), "TEST_DP_KEY") {
		t.Fatalf("an empty secret key must name its variable: %v", err)
	}
}
