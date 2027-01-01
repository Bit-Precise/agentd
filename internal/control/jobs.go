package control

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"agentd/internal/jobs"
	"agentd/internal/store"
)

// Async job kinds handled by agentserver's durable PostgreSQL job queue.
const (
	JobKindCertWorkspace = "cert.issue.workspace"
	JobKindCertRelay     = "cert.issue.relay"
	JobKindDNSUpsert     = "dns.upsert"
	JobKindDNSDelete     = "dns.delete"
	JobKindMaintenanceGC = "maintenance.gc"
)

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
		if isSelfSignedIssuer(is) {
			return true, map[string]any{"skipped": "selfsigned_issuer", "host": host}, nil
		}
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
