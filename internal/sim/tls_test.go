package sim

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"agentd/internal/adminapi"
	"agentd/internal/control"
	"agentd/internal/identity"
	"agentd/internal/pgtest"
	"agentd/internal/pki"
	"agentd/internal/relay"
	"agentd/internal/store"
	"agentd/internal/transport"
)

// TestRelayServesAgentserverIssuedTLSCert verifies that when agentserver has a
// non-selfsigned issuer covering the relay's hostname, it issues and pushes a
// TLS certificate to agentrelay, and agentrelay serves that certificate on its
// own SNI instead of falling back to its local self-signed certificate.
func TestRelayServesAgentserverIssuedTLSCert(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// Build an independent CA to simulate a public ACME CA (like GTS/LE) that
	// neither agentserver's nor agentrelay's local self-signed CA knows about.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Public Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	publicIssuer := &funcIssuer{fn: func(_ context.Context, names []string) ([]byte, []byte, time.Time, time.Time, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, time.Time{}, time.Time{}, err
		}
		nb, na := time.Now().Add(-time.Minute), time.Now().Add(90*24*time.Hour)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: names[0]},
			DNSNames:     names,
			NotBefore:    nb,
			NotAfter:     na,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			return nil, nil, nb, na, err
		}
		kb, _ := x509.MarshalECPrivateKey(k)
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...)
		return chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nb, na, nil
	}}

	t.Setenv("AGENTSERVER_ADMIN_TOKEN", adminToken)
	t.Setenv("SIM_RELAY_TOKEN", relayToken)
	cfg, err := control.ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: ` + srvDomain + `
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
relay_join_token_env: SIM_RELAY_TOKEN
tls: { mode: selfsigned }
dns_providers: { public-ca: { provider: selfsigned, zones: [` + srvDomain + `] } }
`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, pgtest.NewDB(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	srv, err := control.NewServer(ctx, cfg, control.ServerOptions{
		Store:   st,
		Issuers: map[string]control.Issuer{"public-ca": publicIssuer},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan struct{})
	go func() { srv.Run(ctx); close(srvDone) }()

	s := &stack{t: t, ctx: ctx, srv: srv, roots: pki.Pool(srv.TLS.CAPEM)}
	adminCl, err := adminapi.NewClientWithResponses("http://"+srv.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := adminCl.RegisterRelayWithResponse(ctx, adminapi.RelayCreate{Name: relayName, Domain: relayHost})
	if err != nil || regResp.JSON201 == nil || regResp.JSON201.JoinToken == "" {
		t.Fatalf("pre-register relay: %v %s", err, regResp.Body)
	}
	t.Setenv("SIM_TLS_RELAY_TOKEN", regResp.JSON201.JoinToken)

	rcfg, err := relay.ParseConfig([]byte(`
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: 127.0.0.1:0
control: { grpc_addr: "` + srvDomain + `:8443", auth_mode: mtls, join_token_env: SIM_TLS_RELAY_TOKEN }
tls: { mode: control }
`))
	if err != nil {
		t.Fatal(err)
	}
	relayKey, _ := identity.GenerateKey()
	if s.relay, err = relay.NewServer(rcfg, relay.Options{
		Key:           relayKey,
		ControlCAPEM:  srv.ControlCAPEM(),
		ControlDialer: s.controlDial,
		PeerDialOpts:  transport.Options{RootCAs: s.roots, NetDial: s.dial},
	}); err != nil {
		t.Fatal(err)
	}
	relayDone := make(chan struct{})
	go func() { s.relay.Run(ctx); close(relayDone) }()
	t.Cleanup(func() { cancel(); <-relayDone; <-srvDone })

	// Client trusts ONLY the simulated public ACME CA — NOT any local self-signed CA.
	pubRoots := x509.NewCertPool()
	pubRoots.AddCert(caCert)
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext:     s.dial,
			TLSClientConfig: &tls.Config{RootCAs: pubRoots, MinVersion: tls.VersionTLS12},
		},
	}

	s.eventually("relay serves agentserver-issued public TLS certificate and passes /readyz", func() bool {
		resp, err := hc.Get("https://" + relayHost + "/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK && srv.Coordinator.RelayReady(relayName)
	})
}

type funcIssuer struct {
	fn func(ctx context.Context, names []string) ([]byte, []byte, time.Time, time.Time, error)
}

func (f *funcIssuer) Issue(ctx context.Context, names []string) ([]byte, []byte, time.Time, time.Time, error) {
	return f.fn(ctx, names)
}

func tlsConfig(roots *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func contains(b []byte, sub string) bool { return strings.Contains(string(b), sub) }
