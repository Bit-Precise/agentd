package relay

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"sync"
	"time"

	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// certStore holds ONLY this relay's own single-domain TLS certificate (pushed
// by agentserver) and per-workspace RelayCerts (for /.well-known/agentd).
// Pure-hub agentrelay NEVER holds any workspace wildcard TLS private keys.
type certStore struct {
	mu    sync.RWMutex
	own   map[string]*tls.Certificate // exact relay hostname -> TLS cert
	relay map[string]*pb.RelayCert    // workspace base domain -> RelayCert
}

func newCertStore() *certStore {
	return &certStore{own: map[string]*tls.Certificate{}, relay: map[string]*pb.RelayCert{}}
}

func (s *certStore) putOwnTLSCert(ev *pb.RelayTLSCertEvent) bool {
	if ev == nil || ev.Host == "" || len(ev.CertChainPem) == 0 || len(ev.KeyPem) == 0 {
		return false
	}
	cert, err := tls.X509KeyPair(ev.CertChainPem, ev.KeyPem)
	if err != nil {
		return false
	}
	if len(cert.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			cert.Leaf = leaf
		}
	}
	host := strings.ToLower(strings.TrimSuffix(ev.Host, "."))
	s.mu.Lock()
	s.own[host] = &cert
	s.mu.Unlock()
	return true
}

func (s *certStore) hasValidCert(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	s.mu.RLock()
	cert := s.own[host]
	s.mu.RUnlock()
	if cert == nil {
		return false
	}
	if cert.Leaf != nil {
		now := time.Now()
		if now.Before(cert.Leaf.NotBefore.Add(-5*time.Minute)) || !now.Before(cert.Leaf.NotAfter) {
			return false
		}
		if err := cert.Leaf.VerifyHostname(host); err != nil {
			return false
		}
	}
	return true
}

func (s *certStore) exactCert(host string) *tls.Certificate {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.own[host]
}

func (s *certStore) putRelayCert(c *pb.RelayCert) {
	body, err := wire.DecodeRelayCert(c)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.relay[strings.ToLower(body.Workspace)] = c
	s.mu.Unlock()
}

func (s *certStore) relayCert(base string) *pb.RelayCert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.relay[strings.ToLower(base)]
	if c == nil {
		return nil
	}
	if b, err := wire.DecodeRelayCert(c); err != nil || time.Unix(int64(b.ExpiresAt), 0).Before(time.Now()) {
		return nil
	}
	return c
}
