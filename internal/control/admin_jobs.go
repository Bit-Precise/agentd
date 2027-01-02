package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"agentd/internal/adminapi"
	"agentd/internal/store"
)

func apiAsyncJob(j store.AsyncJob) adminapi.AsyncJob {
	out := adminapi.AsyncJob{
		Id:             j.ID,
		Kind:           adminapi.AsyncJobKind(j.Kind),
		DedupeKey:      j.DedupeKey,
		Status:         adminapi.AsyncJobStatus(j.Status),
		Phase:          adminapi.AsyncJobPhase(j.Phase),
		Attempt:        j.Attempt,
		MaxAttempts:    j.MaxAttempts,
		RunAt:          j.RunAt,
		CreatedAt:      j.CreatedAt,
		UpdatedAt:      j.UpdatedAt,
		LeaseExpiresAt: j.LeaseExpiresAt,
		FinishedAt:     j.FinishedAt,
	}
	if j.LockedBy != "" {
		out.LockedBy = ptr(j.LockedBy)
	}
	if j.LastError != "" {
		out.LastError = ptr(j.LastError)
	}
	if m := decodeJSONMap(j.Payload); len(m) > 0 {
		out.Payload = &m
	}
	if m := decodeJSONMap(j.Checkpoint); len(m) > 0 {
		out.Checkpoint = &m
	}
	if m := decodeJSONMap(j.Result); len(m) > 0 {
		out.Result = &m
	}
	return out
}

func decodeJSONMap(raw json.RawMessage) map[string]any {
	if len(raw) == 0 || string(raw) == "{}" || string(raw) == "null" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

// ListJobs lists durable PostgreSQL async jobs for instance admins.
func (a *Admin) ListJobs(ctx context.Context, req adminapi.ListJobsRequestObject) (adminapi.ListJobsResponseObject, error) {
	f := store.ListJobsFilter{Limit: 100}
	if req.Params.Kind != nil {
		f.Kind = strings.TrimSpace(*req.Params.Kind)
	}
	if req.Params.Status != nil {
		f.Status = strings.TrimSpace(string(*req.Params.Status))
	}
	if req.Params.Limit != nil && *req.Params.Limit > 0 {
		f.Limit = *req.Params.Limit
	}
	rows, err := a.C.st.ListAsyncJobs(ctx, f)
	if err != nil {
		return nil, err
	}
	out := make([]adminapi.AsyncJob, 0, len(rows))
	for _, j := range rows {
		out = append(out, apiAsyncJob(j))
	}
	return adminapi.ListJobs200JSONResponse(out), nil
}

// CreateJob enqueues a new durable async job (with global deduplication).
func (a *Admin) CreateJob(ctx context.Context, req adminapi.CreateJobRequestObject) (adminapi.CreateJobResponseObject, error) {
	if req.Body == nil {
		return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	enqueue := func(r store.EnqueueJobRequest) (store.AsyncJob, error) {
		if a.Jobs != nil {
			j, _, err := a.Jobs.Enqueue(ctx, r)
			return j, err
		}
		j, _, err := a.C.st.EnqueueAsyncJob(ctx, r)
		return j, err
	}

	b := req.Body
	force := b.Force != nil && *b.Force
	switch b.Kind {
	case adminapi.ProviderVerifyDns:
		if b.ProviderId == nil || strings.TrimSpace(*b.ProviderId) == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("provider_id is required")}, nil
		}
		v, ok := a.ListDNSProviderByID(ctx, strings.TrimSpace(*b.ProviderId))
		if !ok || v.Id == nil {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("unknown dns provider")}, nil
		}
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:      JobKindVerifyDNSProvider,
			DedupeKey: "verify-dns:" + *v.Id,
			Payload:   verifyDNSProviderJobPayload{ProviderID: *v.Id},
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	case adminapi.ProviderVerifyIssuer:
		if b.IssuerId == nil || strings.TrimSpace(*b.IssuerId) == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("issuer_id is required")}, nil
		}
		v, ok := a.ListCertificateIssuerByID(ctx, strings.TrimSpace(*b.IssuerId))
		if !ok || v.Id == nil {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("unknown certificate issuer")}, nil
		}
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:      JobKindVerifyCertIssuer,
			DedupeKey: "verify-issuer:" + *v.Id,
			Payload:   verifyCertIssuerJobPayload{IssuerID: *v.Id},
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	case adminapi.CertIssueWorkspace:
		if b.Workspace == nil || strings.TrimSpace(*b.Workspace) == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("workspace is required")}, nil
		}
		ws, err := a.resolveWorkspace(ctx, strings.TrimSpace(*b.Workspace))
		if err != nil {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("unknown workspace")}, nil
		}
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:      JobKindCertWorkspace,
			DedupeKey: "workspace:" + ws.Name,
			Payload:   workspaceCertJobPayload{Workspace: ws.Name, Force: force},
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	case adminapi.CertIssueRelay:
		if b.RelayName == nil || strings.TrimSpace(*b.RelayName) == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("relay_name is required")}, nil
		}
		r, err := a.resolveRelay(ctx, strings.TrimSpace(*b.RelayName))
		if err != nil {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("unknown relay")}, nil
		}
		host := RelayHost(r.URL)
		if host == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("relay URL has no hostname")}, nil
		}
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:      JobKindCertRelay,
			DedupeKey: "relay:" + host,
			Payload:   relayCertJobPayload{RelayName: r.Name, Host: host, Force: force},
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	case adminapi.DnsUpsert:
		if b.RecordType == nil || b.Name == nil || b.Content == nil ||
			strings.TrimSpace(string(*b.RecordType)) == "" ||
			strings.TrimSpace(*b.Name) == "" ||
			strings.TrimSpace(*b.Content) == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("record_type, name, and content are required for dns.upsert")}, nil
		}
		rt := strings.ToUpper(strings.TrimSpace(string(*b.RecordType)))
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*b.Name), "."))
		ttl := 0
		if b.Ttl != nil {
			ttl = *b.Ttl
		}
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:      JobKindDNSUpsert,
			DedupeKey: fmt.Sprintf("dns:%s:%s", rt, name),
			Payload: DNSRecordJobPayload{
				RecordType: rt,
				Name:       name,
				Content:    strings.TrimSpace(*b.Content),
				TTL:        ttl,
				Proxied:    b.Proxied,
			},
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	case adminapi.DnsDelete:
		if b.RecordType == nil || b.Name == nil ||
			strings.TrimSpace(string(*b.RecordType)) == "" ||
			strings.TrimSpace(*b.Name) == "" {
			return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("record_type and name are required for dns.delete")}, nil
		}
		rt := strings.ToUpper(strings.TrimSpace(string(*b.RecordType)))
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*b.Name), "."))
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:      JobKindDNSDelete,
			DedupeKey: fmt.Sprintf("dns:%s:%s", rt, name),
			Payload: DNSRecordJobPayload{
				RecordType: rt,
				Name:       name,
			},
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	case adminapi.MaintenanceGc:
		j, err := enqueue(store.EnqueueJobRequest{
			Kind:        JobKindMaintenanceGC,
			DedupeKey:   "maintenance:gc",
			MaxAttempts: 2,
		})
		if err != nil {
			return nil, err
		}
		return adminapi.CreateJob202JSONResponse(apiAsyncJob(j)), nil

	default:
		return adminapi.CreateJob400JSONResponse{BadRequestJSONResponse: badRequest("unsupported job kind")}, nil
	}
}

// GetJob returns a single async job by ID.
func (a *Admin) GetJob(ctx context.Context, req adminapi.GetJobRequestObject) (adminapi.GetJobResponseObject, error) {
	j, err := a.C.st.GetAsyncJob(ctx, req.JobId)
	if errors.Is(err, store.ErrNotFound) {
		return adminapi.GetJob404JSONResponse{NotFoundJSONResponse: notFoundErr("job")}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.GetJob200JSONResponse(apiAsyncJob(j)), nil
}

// RetryJob resets a failed/dead/cancelled job back to pending (phase=pre_check).
func (a *Admin) RetryJob(ctx context.Context, req adminapi.RetryJobRequestObject) (adminapi.RetryJobResponseObject, error) {
	j, err := a.C.st.RetryAsyncJob(ctx, req.JobId)
	if errors.Is(err, store.ErrConflict) {
		return adminapi.RetryJob409JSONResponse{ConflictJSONResponse: conflictErr("CONFLICT", "an active job with the same dedupe_key already exists")}, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		if _, gerr := a.C.st.GetAsyncJob(ctx, req.JobId); gerr == nil {
			return adminapi.RetryJob409JSONResponse{ConflictJSONResponse: conflictErr("CONFLICT", "only failed, dead, or cancelled jobs can be retried")}, nil
		}
		return adminapi.RetryJob404JSONResponse{NotFoundJSONResponse: notFoundErr("job")}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.RetryJob200JSONResponse(apiAsyncJob(j)), nil
}

// CancelJob cancels a pending or running job.
func (a *Admin) CancelJob(ctx context.Context, req adminapi.CancelJobRequestObject) (adminapi.CancelJobResponseObject, error) {
	j, err := a.C.st.CancelAsyncJob(ctx, req.JobId)
	if errors.Is(err, store.ErrNotFound) {
		if _, gerr := a.C.st.GetAsyncJob(ctx, req.JobId); gerr == nil {
			return adminapi.CancelJob409JSONResponse{ConflictJSONResponse: conflictErr("CONFLICT", "only pending or running jobs can be cancelled")}, nil
		}
		return adminapi.CancelJob404JSONResponse{NotFoundJSONResponse: notFoundErr("job")}, nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.CancelJob200JSONResponse(apiAsyncJob(j)), nil
}
