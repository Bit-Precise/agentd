// Package pqc implements the post-quantum Kubernetes-style control-plane PKI,
// SPIFFE workload identities, mTLS configurations, and ML-DSA-65 signed bearer
// tokens using Go 1.27 standard library primitives (crypto/mldsa, crypto/x509,
// crypto/tls with X25519MLKEM768).
package pqc

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

// System groups mirroring Kubernetes RBAC + Node Authorizer boundaries.
const (
	GroupRelays        = "system:relays"
	GroupEdges         = "system:edges"
	GroupBootstrappers = "system:bootstrappers"

	DefaultCertTTL   = 7 * 24 * time.Hour
	DefaultBearerTTL = time.Hour
	DefaultCATTL     = 10 * 365 * 24 * time.Hour
	DefaultServerTTL = 365 * 24 * time.Hour

	bearerContext = "agentd/control-bearer/v1"
)

// Principal is the authenticated internal control-plane caller extracted from
// either an ML-DSA-65 mTLS client certificate (SPIFFE URI SAN) or a short-lived
// ML-DSA-65 signed bearer token.
type Principal struct {
	SPIFFEID string
	Group    string // system:relays | system:edges
	Kind     string // "relay" | "edge"
	Name     string
	AuthMode string // "mtls" | "bearer"
}

// SPIFFEID formats a component workload identity.
func SPIFFEID(domain, kind, name string) string {
	return fmt.Sprintf("spiffe://%s/%s/%s", strings.ToLower(strings.TrimSuffix(domain, ".")), kind, name)
}

// ParseSPIFFEID parses spiffe://<domain>/(relay|edge)/<name> into a Principal.
func ParseSPIFFEID(uri string) (Principal, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return Principal{}, fmt.Errorf("invalid spiffe id: %w", err)
	}
	if u.Scheme != "spiffe" || u.Host == "" {
		return Principal{}, fmt.Errorf("invalid spiffe uri %q", uri)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || parts[1] == "" {
		return Principal{}, fmt.Errorf("invalid spiffe workload path %q", u.Path)
	}
	var group string
	switch parts[0] {
	case "relay":
		group = GroupRelays
	case "edge":
		group = GroupEdges
	default:
		return Principal{}, fmt.Errorf("unknown spiffe workload kind %q", parts[0])
	}
	return Principal{SPIFFEID: uri, Group: group, Kind: parts[0], Name: parts[1]}, nil
}

// CA is agentserver's internal ML-DSA-65 control-plane certificate authority.
type CA struct {
	Domain  string
	Cert    *x509.Certificate
	CertPEM []byte
	Key     *mldsa.PrivateKey
	Pool    *x509.CertPool
}

// GenerateCA creates a brand-new ML-DSA-65 self-signed root CA.
func GenerateCA(domain string) (*CA, []byte, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "agentd control-plane ML-DSA-65 CA", Organization: []string{domain}},
		NotBefore:             now,
		NotAfter:              now.Add(DefaultCATTL),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ca, err := LoadCA(domain, certPEM, priv.Bytes())
	return ca, priv.Bytes(), err
}

// LoadCA reconstructs a CA from its PEM certificate and 32-byte ML-DSA-65 seed.
func LoadCA(domain string, certPEM, seed []byte) (*CA, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("invalid control CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{Domain: domain, Cert: cert, CertPEM: certPEM, Key: priv, Pool: pool}, nil
}

// SignServerCert mints an ML-DSA-65 TLS server certificate for agentserver's
// gRPC ControlService listener.
func (ca *CA) SignServerCert(hosts []string, ttl time.Duration) (tls.Certificate, []byte, []byte, error) {
	if ttl <= 0 {
		ttl = DefaultServerTTL
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	var dnsNames []string
	var ips []net.IP
	seen := map[string]bool{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		dnsNames = []string{ca.Domain, "localhost"}
		ips = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: ca.Domain, Organization: []string{"system:control-plane"}},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    now,
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, priv.PublicKey(), ca.Key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.CertPEM...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	return pair, certPEM, keyPEM, err
}

// CreateWorkloadCSR generates a fresh ML-DSA-65 private key and PKCS#10 CSR for
// a relay or edge workload to submit to ControlService.Enroll.
func CreateWorkloadCSR(kind, name string) (*mldsa.PrivateKey, []byte, []byte, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, nil, err
	}
	var group string
	switch kind {
	case "relay":
		group = GroupRelays
	case "edge":
		group = GroupEdges
	default:
		return nil, nil, nil, fmt.Errorf("unknown workload kind %q", kind)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: fmt.Sprintf("system:%s:%s", kind, name), Organization: []string{group}},
	}, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return priv, keyPEM, csrDER, nil
}

// SignWorkloadCSR validates an ML-DSA-65 CSR and issues a short-lived client
// certificate carrying the authoritative SPIFFE URI SAN.
func (ca *CA) SignWorkloadCSR(csrDER []byte, kind, name string, ttl time.Duration) (certPEM []byte, spiffeID string, expiresAt time.Time, err error) {
	if ttl <= 0 {
		ttl = DefaultCertTTL
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("parse csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", time.Time{}, fmt.Errorf("csr signature invalid: %w", err)
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, "", time.Time{}, errors.New("csr public key must be ML-DSA-65")
	}
	var group string
	switch kind {
	case "relay":
		group = GroupRelays
	case "edge":
		group = GroupEdges
	default:
		return nil, "", time.Time{}, fmt.Errorf("unsupported workload kind %q", kind)
	}
	spiffeID = SPIFFEID(ca.Domain, kind, name)
	spiffeURI, err := url.Parse(spiffeID)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, "", time.Time{}, err
	}
	now := time.Now().Add(-2 * time.Minute)
	expiresAt = now.Add(ttl)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: fmt.Sprintf("system:%s:%s", kind, name), Organization: []string{group}},
		URIs:         []*url.URL{spiffeURI},
		NotBefore:    now,
		NotAfter:     expiresAt,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.CertPEM...)
	return certPEM, spiffeID, expiresAt, nil
}

// VerifyClientCert verifies a peer certificate against the control CA and
// extracts its SPIFFE Principal.
func (ca *CA) VerifyClientCert(cert *x509.Certificate, intermediates *x509.CertPool) (Principal, error) {
	if cert == nil {
		return Principal{}, errors.New("missing client certificate")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:         ca.Pool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return Principal{}, fmt.Errorf("client cert verify: %w", err)
	}
	if len(cert.URIs) != 1 {
		return Principal{}, errors.New("client cert must contain exactly one SPIFFE URI SAN")
	}
	p, err := ParseSPIFFEID(cert.URIs[0].String())
	if err != nil {
		return Principal{}, err
	}
	p.AuthMode = "mtls"
	return p, nil
}

type bearerClaims struct {
	Sub    string   `json:"sub"`
	Groups []string `json:"groups"`
	IAT    int64    `json:"iat"`
	EXP    int64    `json:"exp"`
	JTI    string   `json:"jti"`
}

// IssueBearerToken mints a short-lived ML-DSA-65 signed token for L7
// GRPCRoute/CDN deployments where client certificates cannot pass through.
func (ca *CA) IssueBearerToken(kind, name string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultBearerTTL
	}
	var group string
	switch kind {
	case "relay":
		group = GroupRelays
	case "edge":
		group = GroupEdges
	default:
		return "", time.Time{}, fmt.Errorf("unsupported workload kind %q", kind)
	}
	var jtiBytes [12]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	exp := now.Add(ttl)
	claims := bearerClaims{
		Sub:    SPIFFEID(ca.Domain, kind, name),
		Groups: []string{group},
		IAT:    now.Unix(),
		EXP:    exp.Unix(),
		JTI:    base64.RawURLEncoding.EncodeToString(jtiBytes[:]),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	sig, err := ca.Key.Sign(nil, payload, &mldsa.Options{Context: bearerContext})
	if err != nil {
		return "", time.Time{}, err
	}
	tok := "mldsa65." + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
	return tok, exp, nil
}

// VerifyBearerToken verifies an ML-DSA-65 signed bearer token and extracts its
// Principal.
func (ca *CA) VerifyBearerToken(tok string) (Principal, error) {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 || parts[0] != "mldsa65" {
		return Principal{}, errors.New("malformed mldsa65 bearer token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, errors.New("invalid bearer payload encoding")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, errors.New("invalid bearer signature encoding")
	}
	if err := mldsa.Verify(ca.Key.PublicKey(), payload, sig, &mldsa.Options{Context: bearerContext}); err != nil {
		return Principal{}, errors.New("invalid bearer signature")
	}
	var claims bearerClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Principal{}, errors.New("invalid bearer claims")
	}
	now := time.Now().Unix()
	if claims.EXP <= now {
		return Principal{}, errors.New("bearer token expired")
	}
	if claims.IAT > now+300 {
		return Principal{}, errors.New("bearer token issued in the future")
	}
	p, err := ParseSPIFFEID(claims.Sub)
	if err != nil {
		return Principal{}, err
	}
	p.AuthMode = "bearer"
	return p, nil
}

// ServerTLSConfig returns a TLS 1.3 post-quantum (X25519MLKEM768) server TLS
// configuration for gRPC ControlService. ClientAuth is VerifyClientCertIfGiven
// so Enroll can authenticate via Bootstrap Token before holding a workload cert
// and bearer-mode clients can operate behind L7 GRPCRoute proxies.
func (ca *CA) ServerTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{serverCert},
		ClientCAs:        ca.Pool,
		ClientAuth:       tls.VerifyClientCertIfGiven,
		NextProtos:       []string{"h2"},
	}
}

// ClientTLSConfig returns a TLS 1.3 post-quantum (X25519MLKEM768) client TLS
// configuration verifying against the control-plane CA (and optionally
// presenting a workload ML-DSA-65 mTLS certificate).
func ClientTLSConfig(caPEM []byte, serverName string, clientCert *tls.Certificate) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if len(caPEM) > 0 {
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid control CA PEM")
		}
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		RootCAs:          pool,
		ServerName:       serverName,
		NextProtos:       []string{"h2"},
	}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	return cfg, nil
}

// InternalMTLSServerConfig returns a TLS 1.3 post-quantum (X25519MLKEM768)
// server TLS config that authenticates connecting peers by the control CA and
// requires their SPIFFE URI SAN to match expectedKind ("relay" or "edge").
func InternalMTLSServerConfig(caPEM []byte, serverCert tls.Certificate, expectedKind string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid control CA PEM")
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{serverCert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("missing verified peer certificate")
			}
			leaf := verifiedChains[0][0]
			if len(leaf.URIs) != 1 {
				return errors.New("peer certificate must have exactly one SPIFFE URI SAN")
			}
			p, err := ParseSPIFFEID(leaf.URIs[0].String())
			if err != nil {
				return err
			}
			if expectedKind != "" && p.Kind != expectedKind {
				return fmt.Errorf("unexpected peer workload kind %q (want %q)", p.Kind, expectedKind)
			}
			return nil
		},
	}, nil
}

// InternalMTLSClientConfig returns a TLS 1.3 post-quantum (X25519MLKEM768)
// client TLS config that verifies the peer against the control CA and requires
// its SPIFFE URI SAN to match expectedKind ("edge" or "relay"), enabling
// stateless ClusterIP load-balancing across replicas without hostname/key pinning.
func InternalMTLSClientConfig(caPEM []byte, clientCert tls.Certificate, expectedKind string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid control CA PEM")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		Certificates:       []tls.Certificate{clientCert},
		InsecureSkipVerify: true, // verified explicitly via control CA + SPIFFE URI SAN below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("missing peer certificate")
			}
			certs := make([]*x509.Certificate, len(rawCerts))
			for i, raw := range rawCerts {
				c, err := x509.ParseCertificate(raw)
				if err != nil {
					return err
				}
				certs[i] = c
			}
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			if _, err := certs[0].Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				return fmt.Errorf("peer cert verify: %w", err)
			}
			if len(certs[0].URIs) != 1 {
				return errors.New("peer cert must contain exactly one SPIFFE URI SAN")
			}
			p, err := ParseSPIFFEID(certs[0].URIs[0].String())
			if err != nil {
				return err
			}
			if expectedKind != "" && p.Kind != expectedKind {
				return fmt.Errorf("unexpected peer workload kind %q (want %q)", p.Kind, expectedKind)
			}
			return nil
		},
	}, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
