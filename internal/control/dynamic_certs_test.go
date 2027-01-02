package control

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"agentd/internal/adminapi"
	"agentd/internal/pgtest"
	"agentd/internal/store"
)

func TestDynamicDNSProviderAndCertificateIssuer(t *testing.T) {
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
`))
	if err != nil {
		t.Fatal(err)
	}
	stateKey := []byte("0123456789abcdef0123456789abcdef")
	st, err := store.Open(ctx, pgtest.NewDB(t), stateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	srv, err := NewServer(ctx, cfg, ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}

	// Hook fake ACME + in-memory DNS into the dynamic resolver so we verify the
	// entire Admin API -> sealed PostgreSQL -> CertManager -> ACME DNS-01 chain.
	csDNS := &memDNS{zone: "cs.ac.cn"}
	eabKey := []byte("an HMAC key from GTS for dynamic issuer")
	ca := newFakeACME(t, map[string][]byte{"gts-kid-1": eabKey}, csDNS)
	var seenCreds map[string]string
	var seenKind adminapi.DNSProviderKind
	srv.Certs.dynamic.httpClient = ca.srv.Client()
	srv.Certs.dynamic.propagation = time.Millisecond
	srv.Certs.dynamic.dnsFactory = func(kind adminapi.DNSProviderKind, creds map[string]string) (DNSClient, error) {
		seenKind = kind
		seenCreds = creds
		if kind != adminapi.DNSProviderKindDnspod || creds["secret_id"] != "AKID-secret" || creds["secret_key"] != "KEY-secret" {
			return nil, fmt.Errorf("unexpected credentials: kind=%s creds=%v", kind, creds)
		}
		return csDNS, nil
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

	// Clean bootstrap must NOT fabricate a fake active domain.
	initDoms, err := cl.ListInstanceDomainsWithResponse(ctx)
	if err != nil || initDoms.JSON200 == nil || len(*initDoms.JSON200) != 0 {
		t.Fatalf("expected 0 preset domains on clean bootstrap, got %v %s", err, initDoms.Body)
	}
	// Pre-registering a relay before any ready domain exists must fail with 409 DOMAIN_NOT_READY.
	if preR, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "relay-1", Domain: "relay-1.agent.ucas.cs.ac.cn"}); err != nil || preR.StatusCode() != http.StatusConflict || preR.JSON409 == nil || preR.JSON409.Error.Code != "DOMAIN_NOT_READY" {
		t.Fatalf("register relay before domain ready: %v %d %s", err, preR.StatusCode(), preR.Body)
	}

	// 1. Create DNS provider through the admin API (starts pending, verified async by provider.verify.dns).
	dpResp, err := cl.CreateDNSProviderWithResponse(ctx, adminapi.DNSProviderWrite{
		Name:  "dnspod-cs",
		Kind:  adminapi.DNSProviderWriteKindDnspod,
		Zones: []string{"CS.AC.CN."},
		Credentials: &map[string]string{
			"secret_id":  "AKID-secret",
			"secret_key": "KEY-secret",
		},
	})
	if err != nil || dpResp.JSON200 == nil || dpResp.JSON200.Id == nil {
		t.Fatalf("create dns provider: %v %s", err, dpResp.Body)
	}
	if dpResp.JSON200.Credentials != nil {
		t.Fatalf("credentials leaked in response: %+v", dpResp.JSON200.Credentials)
	}
	dpID := *dpResp.JSON200.Id

	// 2. Create Certificate Issuer (GTS with EAB) through the admin API (verified async by provider.verify.issuer).
	kid := "gts-kid-1"
	hmacStr := base64.RawURLEncoding.EncodeToString(eabKey)
	email := openapi_types.Email("ops@cs.ac.cn")
	ciResp, err := cl.CreateCertificateIssuerWithResponse(ctx, adminapi.CertificateIssuerWrite{
		Name:       "gts-prod",
		Kind:       adminapi.CertificateIssuerWriteKindGoogleTrustServices,
		Directory:  ca.srv.URL + "/directory",
		Email:      &email,
		EabKeyId:   &kid,
		EabHmacKey: &hmacStr,
	})
	if err != nil || ciResp.JSON200 == nil || ciResp.JSON200.Id == nil {
		t.Fatalf("create certificate issuer: %v %s", err, ciResp.Body)
	}
	if ciResp.JSON200.EabKeyId != nil || ciResp.JSON200.EabHmacKey != nil {
		t.Fatalf("EAB secrets leaked in response: %+v", ciResp.JSON200)
	}
	ciID := *ciResp.JSON200.Id

	// 3. Reject subdomain registration directly under InstanceDomain (must be eTLD+1 root domain).
	if badDom, err := cl.CreateInstanceDomainWithResponse(ctx, adminapi.CreateInstanceDomainJSONRequestBody{
		Domain:              "nj.cs.ac.cn",
		Default:             false,
		DnsProviderId:       &dpID,
		CertificateIssuerId: &ciID,
	}); err != nil || badDom.StatusCode() != http.StatusBadRequest {
		t.Fatalf("expected 400 for subdomain InstanceDomain nj.cs.ac.cn, got %v %d %s", err, badDom.StatusCode(), badDom.Body)
	}
	if badTLD, err := cl.CreateInstanceDomainWithResponse(ctx, adminapi.CreateInstanceDomainJSONRequestBody{
		Domain:  "ac.cn",
		Default: false,
	}); err != nil || badTLD.StatusCode() != http.StatusBadRequest {
		t.Fatalf("expected 400 for bare public suffix ac.cn, got %v %d %s", err, badTLD.StatusCode(), badTLD.Body)
	}

	// Create the canonical eTLD+1 root InstanceDomain ("cs.ac.cn") with
	// workspace_domain "agent.ucas.cs.ac.cn", bound to both DNS provider and issuer.
	// Doing this AFTER creating the provider/issuer also verifies that saving
	// the domain does NOT wipe the encrypted credentials from instance_settings.
	wsSuffix := "agent.ucas.cs.ac.cn"
	domResp, err := cl.CreateInstanceDomainWithResponse(ctx, adminapi.CreateInstanceDomainJSONRequestBody{
		Domain:              "cs.ac.cn",
		WorkspaceDomain:     &wsSuffix,
		Default:             true,
		DnsProviderId:       &dpID,
		CertificateIssuerId: &ciID,
	})
	if err != nil || domResp.JSON201 == nil || domResp.JSON201.Id == nil {
		t.Fatalf("create instance domain: %v %s", err, domResp.Body)
	}
	domID := *domResp.JSON201.Id

	// Wait for the 3-tier Domain readiness FSM: DNSProvider -> ready, CertificateIssuer -> ready, InstanceDomain -> ready.
	waitDomainReady := func() {
		t.Helper()
		dl := time.Now().Add(10 * time.Second)
		for time.Now().Before(dl) {
			d, derr := cl.GetInstanceDomainWithResponse(ctx, domID)
			if derr == nil && d.JSON200 != nil && d.JSON200.Status != nil && *d.JSON200.Status == adminapi.DomainStatusReady {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		d, _ := cl.GetInstanceDomainWithResponse(ctx, domID)
		p, _ := cl.GetDNSProviderWithResponse(ctx, dpID)
		c, _ := cl.GetCertificateIssuerWithResponse(ctx, ciID)
		t.Fatalf("timed out waiting for domain ready: dom=%s dp=%s ci=%s", d.Body, p.Body, c.Body)
	}
	waitDomainReady()

	// Verify secrets are sealed at rest in PostgreSQL (no plaintext secret values).
	rawSettings, err := st.GetInstanceSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawSettings.DNSProvidersJSON), "KEY-secret") || strings.Contains(string(rawSettings.DNSProvidersJSON), "AKID-secret") {
		t.Fatalf("DNS provider credentials stored in plaintext: %s", rawSettings.DNSProvidersJSON)
	}
	if strings.Contains(string(rawSettings.CertificateIssuersJSON), hmacStr) || strings.Contains(string(rawSettings.CertificateIssuersJSON), kid) {
		t.Fatalf("EAB secrets stored in plaintext: %s", rawSettings.CertificateIssuersJSON)
	}

	// Updating the DNS provider without resending credentials must preserve them and re-verify to ready.
	updResp, err := cl.UpdateDNSProviderWithResponse(ctx, dpID, adminapi.DNSProviderWrite{
		Name:  "dnspod-cs",
		Kind:  adminapi.DNSProviderWriteKindDnspod,
		Zones: []string{"cs.ac.cn"},
	})
	if err != nil || updResp.JSON200 == nil {
		t.Fatalf("update dns provider without creds: %v %s", err, updResp.Body)
	}
	waitDomainReady()

	// Deleting a provider or issuer referenced by a domain must fail with 409.
	if delDP, err := cl.DeleteDNSProviderWithResponse(ctx, dpID); err != nil || delDP.StatusCode() != http.StatusConflict {
		t.Fatalf("delete referenced dns provider: %v %d %s", err, delDP.StatusCode(), delDP.Body)
	}
	if delCI, err := cl.DeleteCertificateIssuerWithResponse(ctx, ciID); err != nil || delCI.StatusCode() != http.StatusConflict {
		t.Fatalf("delete referenced issuer: %v %d %s", err, delCI.StatusCode(), delCI.Body)
	}

	// 4. Create a workspace under the new default domain; CertManager should
	//    automatically use the dynamic DNSProvider + CertificateIssuer to issue
	//    an ACME certificate from fakeACME.
	wsResp, err := cl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "demo"})
	if err != nil || wsResp.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, wsResp.Body)
	}
	if wsResp.JSON201.BaseDomain != "demo.agent.ucas.cs.ac.cn" {
		t.Fatalf("workspace base domain = %q, want demo.agent.ucas.cs.ac.cn", wsResp.JSON201.BaseDomain)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		certRec, err := st.GetCert(ctx, "demo")
		if err == nil && certRec.State == "ready" && certRec.Issuer == "gts-prod" {
			checkChain(t, ca, certRec.ChainPEM, "demo.agent.ucas.cs.ac.cn")
			break
		}
		if err == nil && certRec.State == "failed" {
			t.Fatalf("certificate issuance failed: %s", certRec.LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for dynamic ACME cert: %+v (%v)", certRec, err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if seenKind != adminapi.DNSProviderKindDnspod || seenCreds["secret_id"] != "AKID-secret" || seenCreds["secret_key"] != "KEY-secret" {
		t.Fatalf("dns factory saw kind=%s creds=%v", seenKind, seenCreds)
	}
	if ca.regs() != 1 {
		t.Fatalf("expected 1 ACME account registration, got %d", ca.regs())
	}

	// 5. Verify CertificateIssuer reports account_status=ready and Certificate
	//    references the dynamic issuer UUID.
	gotCI, err := cl.GetCertificateIssuerWithResponse(ctx, ciID)
	if err != nil || gotCI.JSON200 == nil {
		t.Fatalf("get issuer: %v %s", err, gotCI.Body)
	}
	if gotCI.JSON200.AccountStatus == nil || *gotCI.JSON200.AccountStatus != adminapi.IssuerAccountStatusReady {
		t.Fatalf("issuer account_status = %v, want ready", gotCI.JSON200.AccountStatus)
	}
	gotCert, err := cl.GetCertificateWithResponse(ctx, "workspace:demo")
	if err != nil || gotCert.JSON200 == nil {
		t.Fatalf("get certificate: %v %s", err, gotCert.Body)
	}
	if gotCert.JSON200.Issuer != ciID {
		t.Fatalf("certificate issuer id = %q, want %q", gotCert.JSON200.Issuer, ciID)
	}

	// 6. Verify zone-matching fallback (without explicit domain binding) also
	//    uses the dynamic DNSProvider + CertificateIssuer.
	customBase := "lab.cs.ac.cn"
	if w2, err := cl.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "lab", BaseDomain: &customBase}); err != nil || w2.JSON201 == nil {
		t.Fatalf("create lab workspace: %v %s", err, w2.Body)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		certRec, err := st.GetCert(ctx, "lab")
		if err == nil && certRec.State == "ready" && certRec.Issuer == "gts-prod" {
			checkChain(t, ca, certRec.ChainPEM, "lab.cs.ac.cn")
			break
		}
		if err == nil && certRec.State == "failed" {
			t.Fatalf("lab cert failed: %s", certRec.LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for lab cert: %+v (%v)", certRec, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// ACME account must still be reused (no second registration with spent EAB).
	if ca.regs() != 1 {
		t.Fatalf("expected ACME account reuse (1 reg), got %d", ca.regs())
	}

	// Sanity check raw JSON doesn't contain unmasked fields when fetched via list API.
	listDP, err := cl.ListDNSProvidersWithResponse(ctx)
	if err != nil || listDP.JSON200 == nil || len(*listDP.JSON200) != 1 {
		t.Fatalf("list dns providers: %v %s", err, listDP.Body)
	}
	b, _ := json.Marshal(listDP.JSON200)
	if strings.Contains(string(b), "AKID-secret") || strings.Contains(string(b), "enc:v1:") {
		t.Fatalf("list dns providers leaked secret: %s", b)
	}

	// 7. Pre-registering relays on any subdomain under cs.ac.cn (e.g.
	//    relay-1.agent.ucas.cs.ac.cn and relay.nj.cs.ac.cn) resolves to the
	//    single ready root domain cs.ac.cn, returns a bound join_token, and
	//    immediately enqueues public TLS certificate issuance through GTS EAB.
	if r, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{
		Name:   "relay-1",
		Domain: "relay-1.agent.ucas.cs.ac.cn",
	}); err != nil || r.JSON201 == nil || r.JSON201.JoinToken == "" {
		t.Fatalf("register relay: %v %s", err, r.Body)
	}
	if rNJ, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{
		Name:   "relay-nj",
		Domain: "relay.nj.cs.ac.cn:10062",
	}); err != nil || rNJ.JSON201 == nil || rNJ.JSON201.JoinToken == "" {
		t.Fatalf("register relay under nj.cs.ac.cn: %v %s", err, rNJ.Body)
	} else if rNJ.JSON201.Domain != "relay.nj.cs.ac.cn" || rNJ.JSON201.Url != "https://relay.nj.cs.ac.cn:10062" {
		t.Fatalf("relay-nj expected domain=relay.nj.cs.ac.cn url=https://relay.nj.cs.ac.cn:10062, got domain=%q url=%q", rNJ.JSON201.Domain, rNJ.JSON201.Url)
	}

	// Update relay-nj port via PUT /relays/{relayId} (e.g. switch to :7443, then back to 443).
	bjPort := 7443
	if upd, err := cl.UpdateRelayWithResponse(ctx, "relay-nj", adminapi.RelayUpdate{Port: &bjPort}); err != nil || upd.JSON200 == nil {
		t.Fatalf("update relay-nj port: %v %s", err, upd.Body)
	} else if upd.JSON200.Domain != "relay.nj.cs.ac.cn" || upd.JSON200.Url != "https://relay.nj.cs.ac.cn:7443" {
		t.Fatalf("updated relay-nj expected url=https://relay.nj.cs.ac.cn:7443, got domain=%q url=%q", upd.JSON200.Domain, upd.JSON200.Url)
	}
	// Updating unrelated field (stun) must preserve the custom port.
	stunVal := "relay.nj.cs.ac.cn:3478"
	if upd, err := cl.UpdateRelayWithResponse(ctx, "relay-nj", adminapi.RelayUpdate{Stun: &stunVal}); err != nil || upd.JSON200 == nil {
		t.Fatalf("update relay-nj stun: %v %s", err, upd.Body)
	} else if upd.JSON200.Url != "https://relay.nj.cs.ac.cn:7443" {
		t.Fatalf("updating stun lost custom port: got url=%q", upd.JSON200.Url)
	}
	// Port 443 normalizes URL back to omitting default port.
	defaultPort := 443
	if upd, err := cl.UpdateRelayWithResponse(ctx, "relay-nj", adminapi.RelayUpdate{Port: &defaultPort}); err != nil || upd.JSON200 == nil {
		t.Fatalf("update relay-nj default port: %v %s", err, upd.Body)
	} else if upd.JSON200.Url != "https://relay.nj.cs.ac.cn" {
		t.Fatalf("port 443 should omit default port, got url=%q", upd.JSON200.Url)
	}
	// Explicit URL with mismatched host must be rejected with 400.
	badURL := "https://other.cs.ac.cn:10062"
	if bad, err := cl.UpdateRelayWithResponse(ctx, "relay-nj", adminapi.RelayUpdate{Url: &badURL}); err != nil || bad.StatusCode() != http.StatusBadRequest {
		t.Fatalf("mismatched relay url host should fail 400: %v %d %s", err, bad.StatusCode(), bad.Body)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		rc, err := srv.Certs.GetRelayTLSCert(ctx, "relay-1.agent.ucas.cs.ac.cn")
		if err == nil && len(rc.ChainPEM) > 0 && rc.Issuer == "gts-prod" {
			// Verify the leaf cert is issued by fakeACME for relay-1.agent.ucas.cs.ac.cn.
			blk, _ := pem.Decode(rc.ChainPEM)
			if blk == nil {
				t.Fatalf("invalid relay cert PEM")
			}
			leaf, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(ca.caCert)
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "relay-1.agent.ucas.cs.ac.cn", Roots: roots}); err != nil {
				t.Fatalf("relay TLS cert does not verify: %v", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for relay TLS cert: %+v (%v)", rc, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	gotRelayCert, err := cl.GetCertificateWithResponse(ctx, "relay-tls:relay-1")
	if err != nil || gotRelayCert.JSON200 == nil || gotRelayCert.JSON200.State != adminapi.CertificateStateReady {
		t.Fatalf("get relay TLS cert via API: %v %s", err, gotRelayCert.Body)
	}
	if gotRelayCert.JSON200.Subject == nil || *gotRelayCert.JSON200.Subject != "relay-1.agent.ucas.cs.ac.cn" || gotRelayCert.JSON200.Issuer != ciID {
		t.Fatalf("unexpected relay TLS cert view: %+v", gotRelayCert.JSON200)
	}
	if ca.regs() != 1 {
		t.Fatalf("relay cert should reuse ACME account (1 reg), got %d", ca.regs())
	}
}

func TestDynamicDNSProviderValidation(t *testing.T) {
	_, cl := startServer(t)
	ctx := context.Background()

	// Missing credentials rejected.
	if r, err := cl.CreateDNSProviderWithResponse(ctx, adminapi.DNSProviderWrite{
		Name:  "dp-empty",
		Kind:  adminapi.DNSProviderWriteKindDnspod,
		Zones: []string{"cs.ac.cn"},
	}); err != nil || r.StatusCode() != http.StatusBadRequest {
		t.Fatalf("missing creds: %v %d %s", err, r.StatusCode(), r.Body)
	}

	// Missing secret_key for DNSPod rejected.
	if r, err := cl.CreateDNSProviderWithResponse(ctx, adminapi.DNSProviderWrite{
		Name:        "dp-half",
		Kind:        adminapi.DNSProviderWriteKindDnspod,
		Zones:       []string{"cs.ac.cn"},
		Credentials: &map[string]string{"secret_id": "only-id"},
	}); err != nil || r.StatusCode() != http.StatusBadRequest {
		t.Fatalf("half dnspod creds: %v %d %s", err, r.StatusCode(), r.Body)
	}

	// Half EAB rejected.
	kid := "kid-only"
	if r, err := cl.CreateCertificateIssuerWithResponse(ctx, adminapi.CertificateIssuerWrite{
		Name:      "gts-half",
		Kind:      adminapi.CertificateIssuerWriteKindGoogleTrustServices,
		Directory: GoogleTrustServices,
		EabKeyId:  &kid,
	}); err != nil || r.StatusCode() != http.StatusBadRequest {
		t.Fatalf("half EAB: %v %d %s", err, r.StatusCode(), r.Body)
	}

	// Non-HTTPS directory rejected.
	if r, err := cl.CreateCertificateIssuerWithResponse(ctx, adminapi.CertificateIssuerWrite{
		Name:      "bad-dir",
		Kind:      adminapi.CertificateIssuerWriteKindLetsEncrypt,
		Directory: "http://acme.test/directory",
	}); err != nil || r.StatusCode() != http.StatusBadRequest {
		t.Fatalf("http directory: %v %d %s", err, r.StatusCode(), r.Body)
	}
}

func TestDomainReadinessFSMRejectsUnreadyRelay(t *testing.T) {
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
`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, pgtest.NewDB(t), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	srv, err := NewServer(ctx, cfg, ServerOptions{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	// Inject a failing DNS provider (zone lookup error) to verify failed propagation.
	srv.Certs.dynamic.dnsFactory = func(kind adminapi.DNSProviderKind, creds map[string]string) (DNSClient, error) {
		return &memDNS{zone: "other-zone.test"}, nil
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

	// 1. Domain with neither provider nor issuer stays pending and rejects relay creation.
	domUnbound, err := cl.CreateInstanceDomainWithResponse(ctx, adminapi.InstanceDomainWrite{
		Domain:  "unbound.test",
		Default: false,
	})
	if err != nil || domUnbound.JSON201 == nil || domUnbound.JSON201.Status == nil || *domUnbound.JSON201.Status != adminapi.DomainStatusPending {
		t.Fatalf("unbound domain should be pending, got: %v %s", err, domUnbound.Body)
	}
	if r, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "r-unbound", Domain: "r-unbound.unbound.test"}); err != nil || r.StatusCode() != http.StatusConflict || r.JSON409 == nil || r.JSON409.Error.Code != "DOMAIN_NOT_READY" {
		t.Fatalf("relay on pending domain should fail with 409 DOMAIN_NOT_READY: %v %d %s", err, r.StatusCode(), r.Body)
	}

	// 2. DNS provider whose zone fails verification marks provider=failed and bound domain=failed.
	dpResp, err := cl.CreateDNSProviderWithResponse(ctx, adminapi.DNSProviderWrite{
		Name:        "bad-dns",
		Kind:        adminapi.DNSProviderWriteKindCloudflare,
		Zones:       []string{"fail.test"},
		Credentials: &map[string]string{"api_token": "tok"},
	})
	if err != nil || dpResp.JSON200 == nil || dpResp.JSON200.Id == nil {
		t.Fatalf("create bad dns provider: %v %s", err, dpResp.Body)
	}
	dpID := *dpResp.JSON200.Id
	domFail, err := cl.CreateInstanceDomainWithResponse(ctx, adminapi.InstanceDomainWrite{
		Domain:        "fail.test",
		Default:       false,
		DnsProviderId: &dpID,
	})
	if err != nil || domFail.JSON201 == nil || domFail.JSON201.Id == nil {
		t.Fatalf("create fail domain: %v %s", err, domFail.Body)
	}
	domFailID := *domFail.JSON201.Id

	deadline := time.Now().Add(10 * time.Second)
	for {
		got, err := cl.GetInstanceDomainWithResponse(ctx, domFailID)
		if err == nil && got.JSON200 != nil && got.JSON200.Status != nil && *got.JSON200.Status == adminapi.DomainStatusFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for domain status=failed: %s", got.Body)
		}
		time.Sleep(40 * time.Millisecond)
	}
	if r, err := cl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: "r-fail", Domain: "r-fail.fail.test"}); err != nil || r.StatusCode() != http.StatusConflict || r.JSON409 == nil || r.JSON409.Error.Code != "DOMAIN_NOT_READY" {
		t.Fatalf("relay on failed domain should fail with 409 DOMAIN_NOT_READY: %v %d %s", err, r.StatusCode(), r.Body)
	}
}

func TestRegistrableRootDomainAndCanonicalization(t *testing.T) {
	good := map[string]string{
		"cs.ac.cn":                "cs.ac.cn",
		"nj.cs.ac.cn":             "cs.ac.cn",
		"relay.nj.cs.ac.cn":       "cs.ac.cn",
		"relay-cn.byted.cs.ac.cn": "cs.ac.cn",
		"agent.ucas.cs.ac.cn":     "cs.ac.cn",
		"example.com":             "example.com",
		"sub.example.com":         "example.com",
		"agentsrv.test":           "agentsrv.test",
	}
	for in, want := range good {
		got, err := RegistrableDomain(in)
		if err != nil || got != want {
			t.Errorf("RegistrableDomain(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}
	for _, root := range []string{"cs.ac.cn", "example.com", "agentsrv.test"} {
		if got, err := ValidateRootDomain(root); err != nil || got != root {
			t.Errorf("ValidateRootDomain(%q) = (%q, %v), want (%q, nil)", root, got, err, root)
		}
	}
	for _, nonRoot := range []string{"nj.cs.ac.cn", "bj.cs.ac.cn", "agent.ucas.cs.ac.cn", "ac.cn", "com", "bad_domain"} {
		if got, err := ValidateRootDomain(nonRoot); err == nil {
			t.Errorf("ValidateRootDomain(%q) = %q, want error", nonRoot, got)
		}
	}

	// Legacy persisted subdomain rows collapse into a single canonical eTLD+1 row
	// while keeping the default workspace_domain suffix.
	stReady := adminapi.DomainStatusReady
	dpID := "11111111-1111-4111-8111-111111111111"
	ciID := "22222222-2222-4222-8222-222222222222"
	legacy := []adminapi.InstanceDomain{
		{Id: ptr("a"), Domain: "agent.ucas.cs.ac.cn", Name: "agent.ucas.cs.ac.cn", Default: true, Status: &stReady, DnsProviderId: &dpID, CertificateIssuerId: &ciID},
		{Id: ptr("b"), Domain: "nj.cs.ac.cn", Name: "nj.cs.ac.cn", Default: false, Status: &stReady, DnsProviderId: &dpID, CertificateIssuerId: &ciID},
		{Id: ptr("c"), Domain: "bj.cs.ac.cn", Name: "bj.cs.ac.cn", Default: false, Status: &stReady, DnsProviderId: &dpID, CertificateIssuerId: &ciID},
	}
	got := canonicalizeInstanceDomains(legacy)
	if len(got) != 1 {
		t.Fatalf("expected 1 canonical domain, got %d: %+v", len(got), got)
	}
	if got[0].Domain != "cs.ac.cn" || !got[0].Default {
		t.Fatalf("unexpected canonical domain: %+v", got[0])
	}
	if got[0].WorkspaceDomain == nil || *got[0].WorkspaceDomain != "agent.ucas.cs.ac.cn" {
		t.Fatalf("expected workspace_domain=agent.ucas.cs.ac.cn, got %+v", got[0].WorkspaceDomain)
	}
}
