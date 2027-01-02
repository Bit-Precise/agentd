package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"agentd/internal/adminapi"
	"agentd/internal/jobs"
	"agentd/internal/pki"
	"agentd/internal/store"
)

// Issuer obtains a certificate for a set of names.
type Issuer interface {
	Issue(ctx context.Context, names []string) (chainPEM, keyPEM []byte, notBefore, notAfter time.Time, err error)
}

// RenewBefore is how long before expiry a certificate is renewed.
const RenewBefore = 30 * 24 * time.Hour

// CertManager keeps a wildcard certificate for every workspace (design 6.2)
// and manages TLS certificates for registered relay domains when a non-selfsigned
// ACME issuer is configured.
type CertManager struct {
	st           *store.Store
	issuers      map[string]Issuer
	zones        map[string]string // zone -> dns provider name
	def          string
	log          *slog.Logger
	onReady      func(ctx context.Context, ws string)
	onRelayReady func(ctx context.Context, relayName, host string, cert *RelayTLSCert)
	dynamic      *dynamicIssuerResolver
	runner       *jobs.Runner
}

// RelayTLSCert is a TLS leaf certificate for a relay's own public hostname,
// stored encrypted in autocert_cache under "relay-tls:<host>".
type RelayTLSCert struct {
	Host      string     `json:"host"`
	Issuer    string     `json:"issuer"`
	ChainPEM  []byte     `json:"chain_pem"`
	KeyPEM    []byte     `json:"key_pem"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}

func relayTLSCacheKey(host string) string {
	return "relay-tls:" + strings.ToLower(strings.TrimSuffix(host, "."))
}

// RelayHost extracts the lowercase hostname from a relay URL.
func RelayHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// NewCertManager creates a manager. issuers maps dns provider names to
// issuers and zones maps each zone to the provider whose account hosts it: a
// workspace's base domain selects the provider of the longest zone holding
// it, or def when no zone does.
func NewCertManager(st *store.Store, issuers map[string]Issuer, zones map[string]string, def string, log *slog.Logger) *CertManager {
	if issuers == nil {
		issuers = map[string]Issuer{}
	}
	if _, ok := issuers["selfsigned"]; !ok {
		issuers["selfsigned"] = &SelfSignedIssuer{Store: st}
	}
	if def == "" {
		def = "selfsigned"
	}
	if log == nil {
		log = slog.Default()
	}
	z := map[string]string{}
	for zone, p := range zones {
		z[strings.ToLower(strings.TrimSuffix(zone, "."))] = p
	}
	var dyn *dynamicIssuerResolver
	if st != nil {
		dyn = &dynamicIssuerResolver{st: st}
	}
	return &CertManager{st: st, issuers: issuers, zones: z, def: def, log: log, dynamic: dyn}
}

// SetJobRunner binds the PostgreSQL-backed durable async job runner so all
// certificate issuance, renewal, and DNS record operations are persisted and
// globally deduplicated across agentserver replicas.
func (m *CertManager) SetJobRunner(r *jobs.Runner) { m.runner = r }

// dnsClientForDomain resolves the DNSClient responsible for domain (checking
// dynamic instance_settings DNS providers first, then static config issuers).
func (m *CertManager) dnsClientForDomain(ctx context.Context, domain string) (DNSClient, string, error) {
	is, name, err := m.issuerForDomain(ctx, domain)
	if err != nil {
		return nil, name, err
	}
	if ai, ok := is.(*ACMEIssuer); ok && ai.DNS != nil {
		return ai.DNS, name, nil
	}
	return nil, name, fmt.Errorf("unknown dns provider for domain %s (resolved issuer %q has no DNS client)", domain, name)
}

// EnqueueDNSUpsert schedules an idempotent, durable DNS record upsert job.
func (m *CertManager) EnqueueDNSUpsert(ctx context.Context, p DNSRecordJobPayload) (store.AsyncJob, bool, error) {
	if m == nil || m.runner == nil {
		return store.AsyncJob{}, false, errors.New("async job runner is not initialized")
	}
	rt := strings.ToUpper(strings.TrimSpace(p.RecordType))
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Name), "."))
	p.RecordType, p.Name = rt, name
	return m.runner.Enqueue(ctx, store.EnqueueJobRequest{
		Kind:      JobKindDNSUpsert,
		DedupeKey: fmt.Sprintf("dns:%s:%s", rt, name),
		Payload:   p,
	})
}

// EnqueueDNSDelete schedules an idempotent, durable DNS record deletion job.
func (m *CertManager) EnqueueDNSDelete(ctx context.Context, recordType, name string) (store.AsyncJob, bool, error) {
	if m == nil || m.runner == nil {
		return store.AsyncJob{}, false, errors.New("async job runner is not initialized")
	}
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	return m.runner.Enqueue(ctx, store.EnqueueJobRequest{
		Kind:      JobKindDNSDelete,
		DedupeKey: fmt.Sprintf("dns:%s:%s", rt, n),
		Payload:   DNSRecordJobPayload{RecordType: rt, Name: n},
	})
}

// ProviderFor names the dns provider that issues certificates under domain:
// the provider of the longest zone holding it, else the default.
func (m *CertManager) ProviderFor(domain string) string {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for {
		if p, ok := m.zones[d]; ok {
			return p
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return m.def
		}
		d = d[i+1:]
	}
}

func (m *CertManager) issuerForDomain(ctx context.Context, domain string) (Issuer, string, error) {
	if m.dynamic != nil {
		if is, name, matched, err := m.dynamic.resolve(ctx, domain); matched {
			return is, name, err
		}
	}
	name := m.ProviderFor(domain)
	is, ok := m.issuers[name]
	if !ok {
		return nil, name, fmt.Errorf("unknown dns provider %q", name)
	}
	return is, name, nil
}

func (m *CertManager) issuerFor(ctx context.Context, ws store.Workspace) (Issuer, string, error) {
	return m.issuerForDomain(ctx, ws.BaseDomain)
}

func isSelfSignedIssuer(is Issuer) bool {
	_, ok := is.(*SelfSignedIssuer)
	return ok
}

func (m *CertManager) needsRenewal(ctx context.Context, ws store.Workspace) bool {
	c, err := m.st.GetCert(ctx, ws.Name)
	if err != nil || c.State != "ready" || c.NotAfter == nil {
		if err == nil && c.State == "revoked" {
			return false
		}
		return true
	}
	if time.Until(*c.NotAfter) < RenewBefore {
		return true
	}
	// If the workspace currently holds a self-signed certificate and a real
	// (non-selfsigned) issuer is now configured for its domain, upgrade it.
	if c.Issuer == "selfsigned" || c.Issuer == "" {
		if is, _, err := m.issuerFor(ctx, ws); err == nil && !isSelfSignedIssuer(is) {
			return true
		}
	}
	return false
}

// GetRelayTLSCert loads the stored TLS certificate for a relay hostname.
func (m *CertManager) GetRelayTLSCert(ctx context.Context, host string) (*RelayTLSCert, error) {
	if m == nil || m.st == nil || host == "" {
		return nil, store.ErrNotFound
	}
	b, err := m.st.CacheGet(ctx, relayTLSCacheKey(host))
	if err != nil {
		return nil, err
	}
	var c RelayTLSCert
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (m *CertManager) putRelayTLSCert(ctx context.Context, c RelayTLSCert) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return m.st.CachePut(ctx, relayTLSCacheKey(c.Host), b)
}

func (m *CertManager) relayNeedsRenewal(ctx context.Context, host string) bool {
	if host == "" {
		return false
	}
	if _, _, err := m.issuerForDomain(ctx, host); err != nil {
		return false
	}
	c, err := m.GetRelayTLSCert(ctx, host)
	if err != nil || len(c.ChainPEM) == 0 || len(c.KeyPEM) == 0 || c.NotAfter == nil {
		return true
	}
	if time.Until(*c.NotAfter) < RenewBefore {
		return true
	}
	// Upgrade self-signed relay cert once a real ACME issuer becomes ready.
	if c.Issuer == "selfsigned" || c.Issuer == "" {
		if is, _, err := m.issuerForDomain(ctx, host); err == nil && !isSelfSignedIssuer(is) {
			return true
		}
	}
	return false
}

// ValidateDomainReady checks that host is covered by a ready InstanceDomain
// (both bound DNSProvider and CertificateIssuer verified ready), or by a
// static DNSProvider zone configured in AgentserverConfiguration.
func (m *CertManager) ValidateDomainReady(ctx context.Context, host string) error {
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if target == "" {
		return errors.New("domain is required")
	}
	if m != nil && m.dynamic != nil {
		matched, _, err := m.dynamic.hasReadyDomain(ctx, target)
		if err != nil {
			return err
		}
		if matched != nil {
			if matched.Status != nil && *matched.Status == adminapi.DomainStatusReady {
				return nil
			}
			st := "pending"
			if matched.Status != nil {
				st = string(*matched.Status)
			}
			if matched.LastError != nil && *matched.LastError != "" {
				return fmt.Errorf("domain %q is not ready (status=%s): %s", matched.Domain, st, *matched.LastError)
			}
			return fmt.Errorf("domain %q is not ready (status=%s); bind ready DNS provider and certificate issuer first", matched.Domain, st)
		}
	}
	// Allow static config.yaml DNS zones (e.g. explicitly configured static providers or dev selfsigned zone).
	if m != nil {
		d := target
		for {
			if _, ok := m.zones[d]; ok {
				return nil
			}
			i := strings.IndexByte(d, '.')
			if i < 0 {
				break
			}
			d = d[i+1:]
		}
	}
	return fmt.Errorf("domain %q does not match any ready InstanceDomain; configure a DNS provider, certificate issuer, and domain first", target)
}

// EnsureRelay enqueues a durable PostgreSQL async job to issue or renew a
// relay's public TLS certificate when a non-selfsigned issuer covers it.
func (m *CertManager) EnsureRelay(ctx context.Context, relay store.Relay, force bool) {
	if m == nil || m.st == nil {
		return
	}
	host := RelayHost(relay.URL)
	if host == "" {
		return
	}
	if !force && !m.relayNeedsRenewal(ctx, host) {
		return
	}
	if m.runner != nil {
		if _, _, err := m.runner.Enqueue(ctx, store.EnqueueJobRequest{
			Kind:      JobKindCertRelay,
			DedupeKey: "relay:" + host,
			Payload:   relayCertJobPayload{RelayName: relay.Name, Host: host, Force: force},
		}); err != nil {
			m.log.Error("enqueue relay TLS cert job failed", "relay", relay.Name, "host", host, "err", err)
		}
		return
	}
	// Unit tests that construct CertManager without a Server/Runner run inline.
	if err := m.IssueRelayNow(ctx, relay); err != nil {
		m.log.Error("relay TLS certificate issuance failed", "relay", relay.Name, "host", host, "err", err)
	}
}

// IssueRelayNow synchronously issues a public TLS certificate for a relay's
// hostname (via the resolved ACME issuer or SelfSignedIssuer in dev/test).
func (m *CertManager) IssueRelayNow(ctx context.Context, relay store.Relay) error {
	host := RelayHost(relay.URL)
	if host == "" {
		return fmt.Errorf("relay %s has no hostname in url %q", relay.Name, relay.URL)
	}
	is, name, err := m.issuerForDomain(ctx, host)
	if err != nil {
		return err
	}
	chain, key, nb, na, err := is.Issue(ctx, []string{host})
	if err != nil {
		if prev, perr := m.GetRelayTLSCert(ctx, host); perr == nil {
			prev.LastError = err.Error()
			_ = m.putRelayTLSCert(ctx, *prev)
		} else {
			_ = m.putRelayTLSCert(ctx, RelayTLSCert{Host: host, Issuer: name, LastError: err.Error()})
		}
		return err
	}
	rec := RelayTLSCert{Host: host, Issuer: name, ChainPEM: chain, KeyPEM: key, NotBefore: &nb, NotAfter: &na}
	if err := m.putRelayTLSCert(ctx, rec); err != nil {
		return err
	}
	m.log.Info("relay TLS certificate issued", "relay", relay.Name, "host", host, "issuer", name, "not_after", na)
	if m.onRelayReady != nil {
		m.onRelayReady(ctx, relay.Name, host, &rec)
	}
	return nil
}

// Reconcile triggers background certificate checks for every workspace and
// registered relay (e.g. after DNS provider or certificate issuer updates).
func (m *CertManager) Reconcile(ctx context.Context) {
	if m == nil || m.st == nil {
		return
	}
	if wss, err := m.st.ListWorkspaces(ctx); err == nil {
		for _, ws := range wss {
			m.Ensure(ctx, ws, false)
		}
	}
	if relays, err := m.st.ListRelays(ctx); err == nil {
		for _, r := range relays {
			m.EnsureRelay(ctx, r, false)
		}
	}
}

// Ensure enqueues a durable PostgreSQL async job to issue or renew a
// workspace's wildcard certificate when needed (or always with force).
func (m *CertManager) Ensure(ctx context.Context, ws store.Workspace, force bool) {
	if !force && !m.needsRenewal(ctx, ws) {
		return
	}
	if m.runner != nil {
		if _, _, err := m.runner.Enqueue(ctx, store.EnqueueJobRequest{
			Kind:      JobKindCertWorkspace,
			DedupeKey: "workspace:" + ws.Name,
			Payload:   workspaceCertJobPayload{Workspace: ws.Name, Force: force},
		}); err != nil {
			m.log.Error("enqueue workspace cert job failed", "workspace", ws.Name, "err", err)
		}
		return
	}
	// Unit tests that construct CertManager without a Server/Runner run inline.
	if err := m.IssueNow(ctx, ws); err != nil {
		m.log.Error("certificate issuance failed", "workspace", ws.Name, "err", err)
	}
}

// IssueNow issues synchronously and records the result.
func (m *CertManager) IssueNow(ctx context.Context, ws store.Workspace) error {
	is, name, err := m.issuerFor(ctx, ws)
	if err != nil {
		_ = m.st.PutCert(ctx, store.Cert{Workspace: ws.Name, State: "failed", Issuer: name, LastError: err.Error()})
		return err
	}
	prev, _ := m.st.GetCert(ctx, ws.Name)
	state := "pending"
	if prev.State == "ready" {
		state = "renewing"
	}
	_ = m.st.PutCert(ctx, store.Cert{Workspace: ws.Name, State: state, Issuer: name})
	chain, key, nb, na, err := is.Issue(ctx, []string{"*." + ws.BaseDomain, ws.BaseDomain})
	if err != nil {
		st := "failed"
		if prev.State == "ready" {
			st = "ready" // keep serving the previous certificate
		}
		_ = m.st.PutCert(ctx, store.Cert{Workspace: ws.Name, State: st, Issuer: name, LastError: err.Error()})
		return err
	}
	if err := m.st.PutCert(ctx, store.Cert{Workspace: ws.Name, State: "ready", ChainPEM: chain, KeyPEM: key, NotBefore: &nb, NotAfter: &na, Issuer: name}); err != nil {
		return err
	}
	m.log.Info("certificate issued", "workspace", ws.Name, "issuer", name, "not_after", na)
	if m.onReady != nil {
		m.onReady(ctx, ws.Name)
	}
	return nil
}

// Loop checks every workspace and relay hourly.
func (m *CertManager) Loop(ctx context.Context) {
	m.Reconcile(ctx)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Reconcile(ctx)
		}
	}
}

// SelfSignedIssuer signs certificates with a local CA kept in the store. It is
// meant for development and tests: clients must trust the CA (CAPEM).
type SelfSignedIssuer struct {
	Store *store.Store
	mu    sync.Mutex
}

// CAPEM returns the CA certificate and key, creating them on first use.
func (s *SelfSignedIssuer) CAPEM(ctx context.Context) (certPEM, keyPEM []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	certPEM, keyPEM, err = s.Store.CA(ctx)
	if errors.Is(err, store.ErrNotFound) {
		certPEM, keyPEM, err = pki.NewCA("agentd local CA")
		if err != nil {
			return nil, nil, err
		}
		if err := s.Store.SetCA(ctx, certPEM, keyPEM); err != nil {
			return nil, nil, err
		}
		return s.Store.CA(ctx)
	}
	return certPEM, keyPEM, err
}

// Issue signs a 90-day certificate for names; the chain includes the CA.
func (s *SelfSignedIssuer) Issue(ctx context.Context, names []string) ([]byte, []byte, time.Time, time.Time, error) {
	caPEM, caKey, err := s.CAPEM(ctx)
	if err != nil {
		return nil, nil, time.Time{}, time.Time{}, err
	}
	certPEM, keyPEM, nb, na, err := pki.SignLeaf(caPEM, caKey, names, nil, 90*24*time.Hour)
	if err != nil {
		return nil, nil, nb, na, err
	}
	return append(certPEM, caPEM...), keyPEM, nb, na, nil
}
