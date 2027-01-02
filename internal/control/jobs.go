package control

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"agentd/internal/adminapi"
	"agentd/internal/jobs"
	"agentd/internal/store"
)

// Async job kinds handled by agentserver's durable PostgreSQL job queue.
const (
	JobKindVerifyDNSProvider = "provider.verify.dns"
	JobKindVerifyCertIssuer  = "provider.verify.issuer"
	JobKindCertWorkspace     = "cert.issue.workspace"
	JobKindCertRelay         = "cert.issue.relay"
	JobKindDNSUpsert         = "dns.upsert"
	JobKindDNSDelete         = "dns.delete"
	JobKindMaintenanceGC     = "maintenance.gc"
)

type verifyDNSProviderJobPayload struct {
	ProviderID string `json:"provider_id"`
}

type verifyCertIssuerJobPayload struct {
	IssuerID string `json:"issuer_id"`
}

type workspaceCertJobPayload struct {
	Workspace string `json:"workspace"`
	Force     bool   `json:"force,omitempty"`
}

type relayCertJobPayload struct {
	RelayName string `json:"relay_name"`
	Host      string `json:"host"`
	Force     bool   `json:"force,omitempty"`
}

// DNSRecordJobPayload describes a durable async DNS upsert or delete job.
type DNSRecordJobPayload struct {
	RecordType string `json:"record_type"`
	Name       string `json:"name"`
	Content    string `json:"content,omitempty"`
	TTL        int    `json:"ttl,omitempty"`
	Proxied    *bool  `json:"proxied,omitempty"`
}

type trackedDNSRecord struct {
	Zone     string `json:"zone"`
	RecordID string `json:"record_id"`
	Name     string `json:"name,omitempty"`
}

type acmeJobCheckpoint struct {
	PendingTXTs []trackedDNSRecord `json:"pending_txts,omitempty"`
}

// RegisterAsyncJobs attaches all built-in control-plane job handlers to r.
func RegisterAsyncJobs(r *jobs.Runner, st *store.Store, certs *CertManager) {
	if r == nil {
		return
	}
	if certs != nil {
		certs.SetJobRunner(r)
		r.Register(JobKindVerifyDNSProvider, &verifyDNSProviderJobHandler{st: st, certs: certs})
		r.Register(JobKindVerifyCertIssuer, &verifyCertIssuerJobHandler{st: st, certs: certs})
		r.Register(JobKindCertWorkspace, &workspaceCertJobHandler{st: st, certs: certs})
		r.Register(JobKindCertRelay, &relayCertJobHandler{st: st, certs: certs})
		r.Register(JobKindDNSUpsert, &dnsUpsertJobHandler{certs: certs})
		r.Register(JobKindDNSDelete, &dnsDeleteJobHandler{certs: certs})
	}
	if st != nil {
		r.Register(JobKindMaintenanceGC, &maintenanceGCJobHandler{st: st})
	}
}

func isPermanentCertError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "unknown dns provider") ||
		strings.Contains(msg, "missing cloudflare credentials") ||
		strings.Contains(msg, "missing dnspod credentials") ||
		strings.Contains(msg, "requires an external account binding") ||
		strings.Contains(msg, "references unavailable") ||
		strings.Contains(msg, "no DNSPod zone") ||
		strings.Contains(msg, "no cloudflare zone") ||
		strings.Contains(msg, "multiple certificate issuers exist")
}

// cleanupCheckpointTXTs removes any _acme-challenge TXT records left behind by
// a previously crashed worker attempt.
func cleanupCheckpointTXTs(ctx context.Context, h *jobs.Handle, dns DNSClient) {
	if dns == nil {
		return
	}
	var cp acmeJobCheckpoint
	if err := h.LoadCheckpoint(&cp); err != nil || len(cp.PendingTXTs) == 0 {
		return
	}
	var remaining []trackedDNSRecord
	for _, rec := range cp.PendingTXTs {
		if rec.RecordID == "" || rec.Zone == "" {
			continue
		}
		if err := dns.DeleteRecord(ctx, rec.Zone, rec.RecordID); err != nil {
			// Treat already-deleted records as cleaned; keep only if we're unsure.
			low := strings.ToLower(err.Error())
			if !strings.Contains(low, "not found") && !strings.Contains(low, "invalid") && !strings.Contains(low, "no record") {
				remaining = append(remaining, rec)
			}
		}
	}
	cp.PendingTXTs = remaining
	_ = h.SaveCheckpoint(ctx, cp)
}

// withCheckpointHook binds a DNSRecordHook onto ctx that durably records every
// created ACME DNS-01 TXT record ID in the job's checkpoint JSONB and removes
// it once deleted.
func withCheckpointHook(ctx context.Context, h *jobs.Handle) context.Context {
	var mu sync.Mutex
	return WithDNSRecordHook(ctx, DNSRecordHook{
		OnCreated: func(cctx context.Context, zone, recordID, name string) error {
			mu.Lock()
			defer mu.Unlock()
			var cp acmeJobCheckpoint
			_ = h.LoadCheckpoint(&cp)
			cp.PendingTXTs = append(cp.PendingTXTs, trackedDNSRecord{Zone: zone, RecordID: recordID, Name: name})
			return h.SaveCheckpoint(cctx, cp)
		},
		OnDeleted: func(cctx context.Context, zone, recordID string) error {
			mu.Lock()
			defer mu.Unlock()
			var cp acmeJobCheckpoint
			_ = h.LoadCheckpoint(&cp)
			filtered := cp.PendingTXTs[:0]
			for _, rec := range cp.PendingTXTs {
				if rec.Zone == zone && rec.RecordID == recordID {
					continue
				}
				filtered = append(filtered, rec)
			}
			cp.PendingTXTs = filtered
			return h.SaveCheckpoint(cctx, cp)
		},
	})
}

func dnsClientForIssuer(is Issuer) DNSClient {
	if ai, ok := is.(*ACMEIssuer); ok {
		return ai.DNS
	}
	return nil
}

// ---------------------------------------------------------------- cert.issue.workspace

type workspaceCertJobHandler struct {
	st    *store.Store
	certs *CertManager
}

func (w *workspaceCertJobHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	var p workspaceCertJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return false, nil, jobs.Permanent(err)
	}
	if p.Workspace == "" {
		return false, nil, jobs.Permanent(errors.New("workspace is required"))
	}
	ws, err := w.st.GetWorkspace(ctx, p.Workspace)
	if errors.Is(err, store.ErrNotFound) {
		return true, map[string]any{"skipped": "workspace_deleted", "workspace": p.Workspace}, nil
	}
	if err != nil {
		return false, nil, err
	}
	is, _, ierr := w.certs.issuerFor(ctx, ws)
	if ierr == nil {
		cleanupCheckpointTXTs(ctx, h, dnsClientForIssuer(is))
	}
	if !p.Force && !w.certs.needsRenewal(ctx, ws) {
		return true, map[string]any{"skipped": "up_to_date", "workspace": ws.Name}, nil
	}
	if ierr != nil && isPermanentCertError(ierr) {
		_ = w.st.PutCert(ctx, store.Cert{Workspace: ws.Name, State: "failed", LastError: ierr.Error()})
		return false, nil, jobs.Permanent(ierr)
	}
	return false, nil, nil
}

func (w *workspaceCertJobHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	var p workspaceCertJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return nil, jobs.Permanent(err)
	}
	ws, err := w.st.GetWorkspace(ctx, p.Workspace)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return map[string]any{"skipped": "workspace_deleted"}, nil
		}
		return nil, err
	}
	runCtx := withCheckpointHook(ctx, h)
	if err := w.certs.IssueNow(runCtx, ws); err != nil {
		if isPermanentCertError(err) {
			return nil, jobs.Permanent(err)
		}
		return nil, err
	}
	return map[string]any{"workspace": ws.Name, "domain": ws.BaseDomain}, nil
}

func (w *workspaceCertJobHandler) PostCheck(ctx context.Context, h *jobs.Handle, execRes any) (any, error) {
	var p workspaceCertJobPayload
	_ = h.DecodePayload(&p)
	cert, err := w.st.GetCert(ctx, p.Workspace)
	if err != nil {
		return nil, fmt.Errorf("verify stored workspace cert: %w", err)
	}
	if cert.State != "ready" || len(cert.ChainPEM) == 0 {
		return nil, fmt.Errorf("workspace cert not ready after execute (state=%s)", cert.State)
	}
	blk, _ := pem.Decode(cert.ChainPEM)
	if blk == nil {
		return nil, errors.New("stored workspace cert chain is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse stored workspace leaf cert: %w", err)
	}
	return map[string]any{
		"workspace":  p.Workspace,
		"issuer":     cert.Issuer,
		"not_before": leaf.NotBefore.UTC().Format(time.RFC3339),
		"not_after":  leaf.NotAfter.UTC().Format(time.RFC3339),
		"dns_names":  leaf.DNSNames,
	}, nil
}

// ---------------------------------------------------------------- cert.issue.relay

type relayCertJobHandler struct {
	st    *store.Store
	certs *CertManager
}

func (r *relayCertJobHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	var p relayCertJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return false, nil, jobs.Permanent(err)
	}
	relay, err := r.st.GetRelay(ctx, p.RelayName)
	if errors.Is(err, store.ErrNotFound) {
		return true, map[string]any{"skipped": "relay_deleted", "relay": p.RelayName}, nil
	}
	if err != nil {
		return false, nil, err
	}
	host := RelayHost(relay.URL)
	if host == "" {
		return true, map[string]any{"skipped": "no_hostname", "relay": relay.Name}, nil
	}
	is, _, ierr := r.certs.issuerForDomain(ctx, host)
	if ierr == nil {
		cleanupCheckpointTXTs(ctx, h, dnsClientForIssuer(is))
	}
	if !p.Force && !r.certs.relayNeedsRenewal(ctx, host) {
		return true, map[string]any{"skipped": "up_to_date", "host": host}, nil
	}
	if ierr != nil && isPermanentCertError(ierr) {
		return false, nil, jobs.Permanent(ierr)
	}
	return false, nil, nil
}

func (r *relayCertJobHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	var p relayCertJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return nil, jobs.Permanent(err)
	}
	relay, err := r.st.GetRelay(ctx, p.RelayName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return map[string]any{"skipped": "relay_deleted"}, nil
		}
		return nil, err
	}
	runCtx := withCheckpointHook(ctx, h)
	if err := r.certs.IssueRelayNow(runCtx, relay); err != nil {
		if isPermanentCertError(err) {
			return nil, jobs.Permanent(err)
		}
		return nil, err
	}
	return map[string]any{"relay": relay.Name, "host": RelayHost(relay.URL)}, nil
}

func (r *relayCertJobHandler) PostCheck(ctx context.Context, h *jobs.Handle, execRes any) (any, error) {
	var p relayCertJobPayload
	_ = h.DecodePayload(&p)
	host := p.Host
	if host == "" {
		if relay, err := r.st.GetRelay(ctx, p.RelayName); err == nil {
			host = RelayHost(relay.URL)
		}
	}
	cert, err := r.certs.GetRelayTLSCert(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("verify stored relay TLS cert: %w", err)
	}
	if len(cert.ChainPEM) == 0 {
		return nil, errors.New("stored relay TLS cert chain is empty")
	}
	blk, _ := pem.Decode(cert.ChainPEM)
	if blk == nil {
		return nil, errors.New("stored relay TLS cert is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse stored relay leaf cert: %w", err)
	}
	return map[string]any{
		"relay":      p.RelayName,
		"host":       host,
		"issuer":     cert.Issuer,
		"not_before": leaf.NotBefore.UTC().Format(time.RFC3339),
		"not_after":  leaf.NotAfter.UTC().Format(time.RFC3339),
	}, nil
}

// ---------------------------------------------------------------- dns.upsert / dns.delete

type dnsUpsertJobHandler struct {
	certs *CertManager
}

type dnsJobCheckpoint struct {
	Zone     string `json:"zone,omitempty"`
	RecordID string `json:"record_id,omitempty"`
}

func (d *dnsUpsertJobHandler) resolveMutator(ctx context.Context, name string) (DNSMutator, string, error) {
	dns, provName, err := d.certs.dnsClientForDomain(ctx, name)
	if err != nil {
		if isPermanentCertError(err) {
			return nil, provName, jobs.Permanent(err)
		}
		return nil, provName, err
	}
	mut, ok := dns.(DNSMutator)
	if !ok {
		return nil, provName, jobs.Permanent(fmt.Errorf("dns provider %q does not support record upsert/delete", provName))
	}
	return mut, provName, nil
}

func (d *dnsUpsertJobHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	var p DNSRecordJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return false, nil, jobs.Permanent(err)
	}
	p.RecordType = strings.ToUpper(strings.TrimSpace(p.RecordType))
	p.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Name), "."))
	if p.RecordType == "" || p.Name == "" || strings.TrimSpace(p.Content) == "" {
		return false, nil, jobs.Permanent(errors.New("record_type, name, and content are required"))
	}
	mut, _, err := d.resolveMutator(ctx, p.Name)
	if err != nil {
		return false, nil, err
	}
	zone, err := mut.ZoneFor(ctx, p.Name)
	if err != nil {
		if isPermanentCertError(err) {
			return false, nil, jobs.Permanent(err)
		}
		return false, nil, err
	}
	var cp dnsJobCheckpoint
	_ = h.LoadCheckpoint(&cp)
	cp.Zone = zone
	_ = h.SaveCheckpoint(ctx, cp)
	return false, nil, nil
}

func (d *dnsUpsertJobHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	var p DNSRecordJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return nil, jobs.Permanent(err)
	}
	p.RecordType = strings.ToUpper(strings.TrimSpace(p.RecordType))
	p.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Name), "."))
	mut, provName, err := d.resolveMutator(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	var cp dnsJobCheckpoint
	_ = h.LoadCheckpoint(&cp)
	zone := cp.Zone
	if zone == "" {
		zone, err = mut.ZoneFor(ctx, p.Name)
		if err != nil {
			return nil, err
		}
	}
	id, err := mut.UpsertRecord(ctx, zone, DNSRecord{
		Type:    p.RecordType,
		Name:    p.Name,
		Content: p.Content,
		TTL:     p.TTL,
		Proxied: p.Proxied,
	})
	if err != nil {
		return nil, err
	}
	cp.Zone = zone
	cp.RecordID = id
	_ = h.SaveCheckpoint(ctx, cp)
	return map[string]any{
		"provider":    provName,
		"zone":        zone,
		"record_id":   id,
		"record_type": p.RecordType,
		"name":        p.Name,
		"content":     p.Content,
	}, nil
}

func (d *dnsUpsertJobHandler) PostCheck(_ context.Context, h *jobs.Handle, execRes any) (any, error) {
	var cp dnsJobCheckpoint
	_ = h.LoadCheckpoint(&cp)
	if cp.Zone == "" || cp.RecordID == "" {
		return nil, errors.New("dns upsert checkpoint missing zone or record_id")
	}
	return execRes, nil
}

type dnsDeleteJobHandler struct {
	certs *CertManager
}

func (d *dnsDeleteJobHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	var p DNSRecordJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return false, nil, jobs.Permanent(err)
	}
	p.RecordType = strings.ToUpper(strings.TrimSpace(p.RecordType))
	p.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Name), "."))
	if p.RecordType == "" || p.Name == "" {
		return false, nil, jobs.Permanent(errors.New("record_type and name are required"))
	}
	dns, provName, err := d.certs.dnsClientForDomain(ctx, p.Name)
	if err != nil {
		if isPermanentCertError(err) {
			return false, nil, jobs.Permanent(err)
		}
		return false, nil, err
	}
	mut, ok := dns.(DNSMutator)
	if !ok {
		return false, nil, jobs.Permanent(fmt.Errorf("dns provider %q does not support record delete", provName))
	}
	zone, err := mut.ZoneFor(ctx, p.Name)
	if err != nil {
		if isPermanentCertError(err) {
			return false, nil, jobs.Permanent(err)
		}
		return false, nil, err
	}
	_ = h.SaveCheckpoint(ctx, dnsJobCheckpoint{Zone: zone})
	return false, nil, nil
}

func (d *dnsDeleteJobHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	var p DNSRecordJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return nil, jobs.Permanent(err)
	}
	p.RecordType = strings.ToUpper(strings.TrimSpace(p.RecordType))
	p.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Name), "."))
	dns, provName, err := d.certs.dnsClientForDomain(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	mut := dns.(DNSMutator)
	var cp dnsJobCheckpoint
	_ = h.LoadCheckpoint(&cp)
	zone := cp.Zone
	if zone == "" {
		zone, err = mut.ZoneFor(ctx, p.Name)
		if err != nil {
			return nil, err
		}
	}
	deleted, err := mut.DeleteRecordsByName(ctx, zone, p.RecordType, p.Name)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"provider":    provName,
		"zone":        zone,
		"record_type": p.RecordType,
		"name":        p.Name,
		"deleted":     deleted,
	}, nil
}

func (d *dnsDeleteJobHandler) PostCheck(_ context.Context, _ *jobs.Handle, execRes any) (any, error) {
	return execRes, nil
}

// ---------------------------------------------------------------- maintenance.gc

type maintenanceGCJobHandler struct {
	st *store.Store
}

func (g *maintenanceGCJobHandler) PreCheck(_ context.Context, _ *jobs.Handle) (bool, any, error) {
	return false, nil, nil
}

func (g *maintenanceGCJobHandler) Execute(ctx context.Context, _ *jobs.Handle) (any, error) {
	if err := g.st.PruneControlEvents(ctx, 15*time.Minute); err != nil {
		return nil, err
	}
	if err := g.st.PruneExpiredOIDC(ctx); err != nil {
		return nil, err
	}
	prunedJobs, err := g.st.PruneAsyncJobs(ctx, 7*24*time.Hour)
	if err != nil {
		return nil, err
	}
	return map[string]any{"pruned_jobs": prunedJobs}, nil
}

func (g *maintenanceGCJobHandler) PostCheck(_ context.Context, _ *jobs.Handle, execRes any) (any, error) {
	return execRes, nil
}

// ---------------------------------------------------------------- provider.verify.dns & provider.verify.issuer

func updateInstanceSettingsAtomic(ctx context.Context, st *store.Store, mutate func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (changed bool, becameReady bool)) (bool, error) {
	var anyReady bool
	err := st.WithAdvisoryLock(ctx, "instance-settings-verify", func(lctx context.Context) error {
		settings, err := st.GetInstanceSettings(lctx)
		if err != nil {
			return err
		}
		var domains []adminapi.InstanceDomain
		var providers []adminapi.DNSProvider
		var issuers []adminapi.CertificateIssuer
		if len(settings.DomainsJSON) > 0 {
			_ = json.Unmarshal(settings.DomainsJSON, &domains)
			domains = canonicalizeInstanceDomains(domains)
		}
		if len(settings.DNSProvidersJSON) > 0 {
			_ = json.Unmarshal(settings.DNSProvidersJSON, &providers)
		}
		if len(settings.CertificateIssuersJSON) > 0 {
			_ = json.Unmarshal(settings.CertificateIssuersJSON, &issuers)
		}
		changed, becameReady := mutate(&domains, &providers, &issuers)
		if !changed {
			return nil
		}
		anyReady = becameReady
		settings.DomainsJSON, _ = json.Marshal(domains)
		settings.DNSProvidersJSON, _ = json.Marshal(providers)
		settings.CertificateIssuersJSON, _ = json.Marshal(issuers)
		return st.SetInstanceSettings(lctx, settings)
	})
	return anyReady, err
}

type verifyDNSProviderJobHandler struct {
	st    *store.Store
	certs *CertManager
}

func (v *verifyDNSProviderJobHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	var p verifyDNSProviderJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return false, nil, jobs.Permanent(err)
	}
	if p.ProviderID == "" {
		return false, nil, jobs.Permanent(errors.New("provider_id is required"))
	}
	found := false
	_, err := updateInstanceSettingsAtomic(ctx, v.st, func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (bool, bool) {
		for i := range *providers {
			dp := &(*providers)[i]
			if dp.Id != nil && *dp.Id == p.ProviderID {
				found = true
				st := adminapi.DNSProviderStatusVerifying
				dp.Status = &st
				dp.LastError = nil
				recomputeDomainStatuses(*domains, *providers, *issuers, time.Now())
				return true, false
			}
		}
		return false, false
	})
	if err != nil {
		return false, nil, err
	}
	if !found {
		return true, map[string]any{"skipped": "provider_deleted", "provider_id": p.ProviderID}, nil
	}
	return false, nil, nil
}

func (v *verifyDNSProviderJobHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	var p verifyDNSProviderJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return nil, jobs.Permanent(err)
	}
	settings, err := v.st.GetInstanceSettings(ctx)
	if err != nil {
		return nil, err
	}
	var providers []adminapi.DNSProvider
	if len(settings.DNSProvidersJSON) > 0 {
		_ = json.Unmarshal(settings.DNSProvidersJSON, &providers)
	}
	var target *adminapi.DNSProvider
	for i := range providers {
		if providers[i].Id != nil && *providers[i].Id == p.ProviderID {
			target = &providers[i]
			break
		}
	}
	if target == nil {
		return map[string]any{"skipped": "provider_deleted"}, nil
	}

	markFailed := func(verr error) {
		msg := verr.Error()
		_, _ = updateInstanceSettingsAtomic(context.Background(), v.st, func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (bool, bool) {
			for i := range *providers {
				if (*providers)[i].Id != nil && *(*providers)[i].Id == p.ProviderID {
					st := adminapi.DNSProviderStatusFailed
					(*providers)[i].Status = &st
					(*providers)[i].LastError = &msg
					recomputeDomainStatuses(*domains, *providers, *issuers, time.Now())
					return true, false
				}
			}
			return false, false
		})
	}

	dnsClient, err := v.certs.dynamic.buildDNSClientFromDynamic(*target)
	if err != nil {
		markFailed(err)
		return nil, jobs.Permanent(err)
	}
	verifiedZones := make(map[string]string, len(target.Zones))
	for _, z := range target.Zones {
		resolved, zerr := dnsClient.ZoneFor(ctx, z)
		if zerr != nil {
			verr := fmt.Errorf("verify zone %q: %w", z, zerr)
			markFailed(verr)
			if isPermanentCertError(verr) {
				return nil, jobs.Permanent(verr)
			}
			return nil, verr
		}
		verifiedZones[z] = resolved
	}

	now := time.Now().UTC()
	anyReady, err := updateInstanceSettingsAtomic(ctx, v.st, func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (bool, bool) {
		for i := range *providers {
			if (*providers)[i].Id != nil && *(*providers)[i].Id == p.ProviderID {
				st := adminapi.DNSProviderStatusReady
				(*providers)[i].Status = &st
				(*providers)[i].LastError = nil
				(*providers)[i].VerifiedAt = &now
				ready := recomputeDomainStatuses(*domains, *providers, *issuers, now)
				return true, ready
			}
		}
		return false, false
	})
	if err != nil {
		return nil, err
	}
	if anyReady && v.certs != nil {
		v.certs.Reconcile(ctx)
	}
	return map[string]any{
		"provider_id": p.ProviderID,
		"name":        target.Name,
		"zones":       verifiedZones,
		"verified_at": now.Format(time.RFC3339),
	}, nil
}

func (v *verifyDNSProviderJobHandler) PostCheck(_ context.Context, _ *jobs.Handle, execRes any) (any, error) {
	return execRes, nil
}

type verifyCertIssuerJobHandler struct {
	st    *store.Store
	certs *CertManager
}

func (v *verifyCertIssuerJobHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	var p verifyCertIssuerJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return false, nil, jobs.Permanent(err)
	}
	if p.IssuerID == "" {
		return false, nil, jobs.Permanent(errors.New("issuer_id is required"))
	}
	found := false
	_, err := updateInstanceSettingsAtomic(ctx, v.st, func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (bool, bool) {
		for i := range *issuers {
			ci := &(*issuers)[i]
			if ci.Id != nil && *ci.Id == p.IssuerID {
				found = true
				st := adminapi.CertificateIssuerStatusVerifying
				ci.Status = &st
				ci.LastError = nil
				acct := adminapi.IssuerAccountStatusCreating
				ci.AccountStatus = &acct
				recomputeDomainStatuses(*domains, *providers, *issuers, time.Now())
				return true, false
			}
		}
		return false, false
	})
	if err != nil {
		return false, nil, err
	}
	if !found {
		return true, map[string]any{"skipped": "issuer_deleted", "issuer_id": p.IssuerID}, nil
	}
	return false, nil, nil
}

func (v *verifyCertIssuerJobHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	var p verifyCertIssuerJobPayload
	if err := h.DecodePayload(&p); err != nil {
		return nil, jobs.Permanent(err)
	}
	settings, err := v.st.GetInstanceSettings(ctx)
	if err != nil {
		return nil, err
	}
	var issuers []adminapi.CertificateIssuer
	if len(settings.CertificateIssuersJSON) > 0 {
		_ = json.Unmarshal(settings.CertificateIssuersJSON, &issuers)
	}
	var target *adminapi.CertificateIssuer
	for i := range issuers {
		if issuers[i].Id != nil && *issuers[i].Id == p.IssuerID {
			target = &issuers[i]
			break
		}
	}
	if target == nil {
		return map[string]any{"skipped": "issuer_deleted"}, nil
	}

	markFailed := func(verr error) {
		msg := verr.Error()
		_, _ = updateInstanceSettingsAtomic(context.Background(), v.st, func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (bool, bool) {
			for i := range *issuers {
				if (*issuers)[i].Id != nil && *(*issuers)[i].Id == p.IssuerID {
					st := adminapi.CertificateIssuerStatusFailed
					(*issuers)[i].Status = &st
					(*issuers)[i].LastError = &msg
					acct := adminapi.IssuerAccountStatusFailed
					(*issuers)[i].AccountStatus = &acct
					recomputeDomainStatuses(*domains, *providers, *issuers, time.Now())
					return true, false
				}
			}
			return false, false
		})
	}

	acmeIssuer, err := v.certs.dynamic.buildACMEIssuer(*target, nil)
	if err != nil {
		markFailed(err)
		return nil, jobs.Permanent(err)
	}
	if _, err := acmeIssuer.client(ctx); err != nil {
		markFailed(err)
		if isPermanentCertError(err) {
			return nil, jobs.Permanent(err)
		}
		return nil, err
	}

	now := time.Now().UTC()
	anyReady, err := updateInstanceSettingsAtomic(ctx, v.st, func(domains *[]adminapi.InstanceDomain, providers *[]adminapi.DNSProvider, issuers *[]adminapi.CertificateIssuer) (bool, bool) {
		for i := range *issuers {
			if (*issuers)[i].Id != nil && *(*issuers)[i].Id == p.IssuerID {
				st := adminapi.CertificateIssuerStatusReady
				(*issuers)[i].Status = &st
				(*issuers)[i].LastError = nil
				(*issuers)[i].VerifiedAt = &now
				acct := adminapi.IssuerAccountStatusReady
				(*issuers)[i].AccountStatus = &acct
				if (*issuers)[i].AccountCreatedAt == nil {
					(*issuers)[i].AccountCreatedAt = &now
				}
				ready := recomputeDomainStatuses(*domains, *providers, *issuers, now)
				return true, ready
			}
		}
		return false, false
	})
	if err != nil {
		return nil, err
	}
	if anyReady && v.certs != nil {
		v.certs.Reconcile(ctx)
	}
	return map[string]any{
		"issuer_id":   p.IssuerID,
		"name":        target.Name,
		"directory":   acmeIssuer.directory(),
		"verified_at": now.Format(time.RFC3339),
	}, nil
}

func (v *verifyCertIssuerJobHandler) PostCheck(_ context.Context, _ *jobs.Handle, execRes any) (any, error) {
	return execRes, nil
}
