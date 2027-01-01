package pqc

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"testing"
	"time"
)

func TestMLDSA65CAWorkloadCertAndBearer(t *testing.T) {
	ca, seed, err := GenerateCA("agentsrv.test")
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if len(seed) != 32 {
		t.Fatalf("expected 32-byte ML-DSA-65 seed, got %d", len(seed))
	}
	reloaded, err := LoadCA("agentsrv.test", ca.CertPEM, seed)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}

	_, keyPEM, csrDER, err := CreateWorkloadCSR("relay", "relay-1")
	if err != nil {
		t.Fatalf("CreateWorkloadCSR: %v", err)
	}
	certPEM, spiffe, exp, err := reloaded.SignWorkloadCSR(csrDER, "relay", "relay-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("SignWorkloadCSR: %v", err)
	}
	if spiffe != "spiffe://agentsrv.test/relay/relay-1" {
		t.Fatalf("unexpected spiffe id: %s", spiffe)
	}
	if time.Until(exp) < 23*time.Hour {
		t.Fatalf("unexpected expiry: %v", exp)
	}
	block, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	p, err := reloaded.VerifyClientCert(leaf, nil)
	if err != nil {
		t.Fatalf("VerifyClientCert: %v", err)
	}
	if p.Group != GroupRelays || p.Kind != "relay" || p.Name != "relay-1" || p.AuthMode != "mtls" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	// Verify real TLS 1.3 X25519MLKEM768 + ML-DSA-65 mTLS handshake over net.Pipe.
	srvCert, _, _, err := reloaded.SignServerCert([]string{"agentsrv.test", "127.0.0.1"}, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignServerCert: %v", err)
	}
	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	srvTLS := reloaded.ServerTLSConfig(srvCert)
	cliTLS, err := ClientTLSConfig(reloaded.CertPEM, "agentsrv.test", &clientCert)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	errc := make(chan error, 1)
	go func() {
		sc := tls.Server(c1, srvTLS)
		if err := sc.Handshake(); err != nil {
			errc <- err
			return
		}
		st := sc.ConnectionState()
		if st.CurveID != tls.X25519MLKEM768 {
			errc <- errCurveMismatch{st.CurveID}
			return
		}
		if len(st.PeerCertificates) == 0 {
			errc <- errNoPeerCert{}
			return
		}
		_, err := reloaded.VerifyClientCert(st.PeerCertificates[0], nil)
		errc <- err
	}()
	cc := tls.Client(c2, cliTLS)
	if err := cc.Handshake(); err != nil {
		t.Fatalf("client PQ mTLS handshake: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server PQ mTLS handshake: %v", err)
	}

	// Verify ML-DSA-65 bearer token.
	tok, _, err := reloaded.IssueBearerToken("edge", "edge-1", time.Hour)
	if err != nil {
		t.Fatalf("IssueBearerToken: %v", err)
	}
	bp, err := reloaded.VerifyBearerToken(tok)
	if err != nil {
		t.Fatalf("VerifyBearerToken: %v", err)
	}
	if bp.Group != GroupEdges || bp.Kind != "edge" || bp.Name != "edge-1" || bp.AuthMode != "bearer" {
		t.Fatalf("unexpected bearer principal: %+v", bp)
	}
	if _, err := reloaded.VerifyBearerToken(tok + "tampered"); err == nil {
		t.Fatal("expected tampered bearer token to fail")
	}
}

type errCurveMismatch struct{ got tls.CurveID }

func (e errCurveMismatch) Error() string { return "unexpected curve " + e.got.String() }

type errNoPeerCert struct{}

func (errNoPeerCert) Error() string { return "missing peer certificate" }
