package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const asyncJobsNotifyChannel = "agentd_async_jobs"

// AsyncJobStatus values for durable background jobs.
const (
	JobStatusPending   = "pending"
	JobStatusRunning   = "running"
	JobStatusSucceeded = "succeeded"
	JobStatusFailed    = "failed"
	JobStatusDead      = "dead"
	JobStatusCancelled = "cancelled"
)

// AsyncJobPhase values for 3-phase encapsulated job execution.
const (
	JobPhasePreCheck  = "pre_check"
	JobPhaseExecute   = "execute"
	JobPhasePostCheck = "post_check"
	JobPhaseDone      = "done"
)

// AsyncJob represents a durable multi-replica background job stored in PostgreSQL.
type AsyncJob struct {
	ID             string
	Kind           string
	DedupeKey      string
	Status         string
	Phase          string
	Payload        json.RawMessage
	Checkpoint     json.RawMessage
	Result         json.RawMessage
	Attempt        int
	MaxAttempts    int
	RunAt          time.Time
	LockedBy       string
	LeaseExpiresAt *time.Time
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	FinishedAt     *time.Time
}

// EnqueueJobRequest defines parameters for creating or deduplicating an AsyncJob.
type EnqueueJobRequest struct {
	Kind        string
	DedupeKey   string
	Payload     any
	MaxAttempts int
	RunAt       time.Time
}

// ListJobsFilter narrows ListAsyncJobs queries.
type ListJobsFilter struct {
	Kind   string
	Status string
	Limit  int
}

func scanAsyncJob(row pgx.Row) (AsyncJob, error) {
	var j AsyncJob
	var payload, checkpoint, result []byte
	err := row.Scan(
		&j.ID, &j.Kind, &j.DedupeKey, &j.Status, &j.Phase,
		&payload, &checkpoint, &result,
		&j.Attempt, &j.MaxAttempts, &j.RunAt,
		&j.LockedBy, &j.LeaseExpiresAt, &j.LastError,
		&j.CreatedAt, &j.UpdatedAt, &j.FinishedAt,
	)
	if err != nil {
		return AsyncJob{}, notFound(err)
	}
	j.Payload = payload
	j.Checkpoint = checkpoint
	j.Result = result
	return j, nil
}

const asyncJobColumns = `id, kind, dedupe_key, status, phase, payload, checkpoint, result, attempt, max_attempts, run_at, locked_by, lease_expires_at, last_error, created_at, updated_at, finished_at`

// EnqueueAsyncJob inserts a pending job or returns the existing active
// (pending/running) job with the same (kind, dedupe_key).
// created is true when a new job row was inserted.
func (s *Store) EnqueueAsyncJob(ctx context.Context, req EnqueueJobRequest) (job AsyncJob, created bool, err error) {
	if strings.TrimSpace(req.Kind) == "" {
		return AsyncJob{}, false, errors.New("job kind is required")
	}
	if strings.TrimSpace(req.DedupeKey) == "" {
		return AsyncJob{}, false, errors.New("job dedupe_key is required")
	}
	maxAttempts := req.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	runAt := req.RunAt
	if runAt.IsZero() {
		runAt = time.Now()
	}
	payload := []byte("{}")
	if req.Payload != nil {
		if raw, ok := req.Payload.(json.RawMessage); ok {
			if len(raw) > 0 {
				payload = raw
			}
		} else {
			payload, err = json.Marshal(req.Payload)
			if err != nil {
				return AsyncJob{}, false, fmt.Errorf("marshal job payload: %w", err)
			}
		}
	}

	id := uuid.NewString()
	row := s.pool.QueryRow(ctx, `INSERT INTO async_jobs(id, kind, dedupe_key, status, phase, payload, max_attempts, run_at)
		VALUES ($1, $2, $3, 'pending', 'pre_check', $4, $5, $6)
		ON CONFLICT (kind, dedupe_key) WHERE status IN ('pending', 'running') DO NOTHING
		RETURNING `+asyncJobColumns,
		id, req.Kind, req.DedupeKey, payload, maxAttempts, runAt)
	job, err = scanAsyncJob(row)
	if err == nil {
		_, _ = s.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, asyncJobsNotifyChannel, job.ID)
		return job, true, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return AsyncJob{}, false, err
	}
	// Conflict: an active job already exists for (kind, dedupe_key).
	row = s.pool.QueryRow(ctx, `SELECT `+asyncJobColumns+` FROM async_jobs
		WHERE kind=$1 AND dedupe_key=$2 AND status IN ('pending', 'running')
		ORDER BY created_at DESC LIMIT 1`, req.Kind, req.DedupeKey)
	job, err = scanAsyncJob(row)
	return job, false, err
}

// ClaimNextAsyncJob atomically claims one runnable job using FOR UPDATE SKIP LOCKED.
// It claims either a due pending job or a running job whose lease expired.
// Returns (job, true, nil) when a job was claimed, or (zero, false, nil) when none is ready.
func (s *Store) ClaimNextAsyncJob(ctx context.Context, workerID string, leaseTTL time.Duration) (AsyncJob, bool, error) {
	if strings.TrimSpace(workerID) == "" {
		return AsyncJob{}, false, errors.New("workerID is required")
	}
	if leaseTTL <= 0 {
		leaseTTL = 45 * time.Second
	}
	leaseUntil := time.Now().Add(leaseTTL)
	row := s.pool.QueryRow(ctx, `WITH candidate AS (
		SELECT id FROM async_jobs
		WHERE (status = 'pending' AND run_at <= now())
		   OR (status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= now())
		ORDER BY run_at ASC, created_at ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	)
	UPDATE async_jobs j
	SET status = 'running',
	    attempt = j.attempt + 1,
	    locked_by = $1,
	    lease_expires_at = $2,
	    updated_at = now()
	FROM candidate
	WHERE j.id = candidate.id
	RETURNING j.id, j.kind, j.dedupe_key, j.status, j.phase, j.payload, j.checkpoint, j.result,
	          j.attempt, j.max_attempts, j.run_at, j.locked_by, j.lease_expires_at, j.last_error,
	          j.created_at, j.updated_at, j.finished_at`, workerID, leaseUntil)
	job, err := scanAsyncJob(row)
	if errors.Is(err, ErrNotFound) {
		return AsyncJob{}, false, nil
	}
	if err != nil {
		return AsyncJob{}, false, err
	}
	return job, true, nil
}

// HeartbeatAsyncJob extends the lease of a currently running job owned by workerID.
// Returns false if the lease was lost (reclaimed or cancelled).
func (s *Store) HeartbeatAsyncJob(ctx context.Context, id, workerID string, leaseTTL time.Duration) (bool, error) {
	if leaseTTL <= 0 {
		leaseTTL = 45 * time.Second
	}
	tag, err := s.pool.Exec(ctx, `UPDATE async_jobs
		SET lease_expires_at = $3, updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2`,
		id, workerID, time.Now().Add(leaseTTL))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// UpdateAsyncJobProgress persists the current phase and checkpoint JSONB for a
// running job owned by workerID.
func (s *Store) UpdateAsyncJobProgress(ctx context.Context, id, workerID, phase string, checkpoint json.RawMessage) error {
	if len(checkpoint) == 0 {
		checkpoint = json.RawMessage("{}")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE async_jobs
		SET phase = $3, checkpoint = $4, updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2`,
		id, workerID, phase, []byte(checkpoint))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CompleteAsyncJob marks a running job succeeded with final result JSONB.
func (s *Store) CompleteAsyncJob(ctx context.Context, id, workerID string, result json.RawMessage) error {
	if len(result) == 0 {
		result = json.RawMessage("{}")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE async_jobs
		SET status = 'succeeded',
		    phase = 'done',
		    result = $3,
		    last_error = '',
		    locked_by = '',
		    lease_expires_at = NULL,
		    finished_at = now(),
		    updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2`,
		id, workerID, []byte(result))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// FailAsyncJob records a failure for a running job. If retryable and attempt <
// max_attempts, the job returns to pending with run_at = nextRunAt and phase
// reset to pre_check (so retries always re-validate preconditions and clean any
// leaked external resources recorded in checkpoint). Otherwise it enters dead.
func (s *Store) FailAsyncJob(ctx context.Context, id, workerID, errMsg string, retryable bool, nextRunAt time.Time) (finalStatus string, err error) {
	if nextRunAt.IsZero() {
		nextRunAt = time.Now().Add(5 * time.Second)
	}
	err = s.pool.QueryRow(ctx, `UPDATE async_jobs
		SET status = CASE WHEN $4 AND attempt < max_attempts THEN 'pending' ELSE 'dead' END,
		    phase = CASE WHEN $4 AND attempt < max_attempts THEN 'pre_check' ELSE phase END,
		    run_at = CASE WHEN $4 AND attempt < max_attempts THEN $5 ELSE run_at END,
		    last_error = $3,
		    locked_by = '',
		    lease_expires_at = NULL,
		    finished_at = CASE WHEN $4 AND attempt < max_attempts THEN NULL ELSE now() END,
		    updated_at = now()
		WHERE id = $1 AND status = 'running' AND locked_by = $2
		RETURNING status`,
		id, workerID, errMsg, retryable, nextRunAt).Scan(&finalStatus)
	if err != nil {
		return "", notFound(err)
	}
	return finalStatus, nil
}

// GetAsyncJob fetches a single job by ID.
func (s *Store) GetAsyncJob(ctx context.Context, id string) (AsyncJob, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+asyncJobColumns+` FROM async_jobs WHERE id=$1`, id)
	return scanAsyncJob(row)
}

// ListAsyncJobs returns recent jobs ordered newest first.
func (s *Store) ListAsyncJobs(ctx context.Context, f ListJobsFilter) ([]AsyncJob, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var conds []string
	var args []any
	if f.Kind != "" {
		args = append(args, f.Kind)
		conds = append(conds, fmt.Sprintf("kind = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}
	q := `SELECT ` + asyncJobColumns + ` FROM async_jobs`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	q += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AsyncJob
	for rows.Next() {
		j, err := scanAsyncJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// RetryAsyncJob resets a dead/failed/cancelled job back to pending (attempt=0,
// phase=pre_check, run_at=now()) unless another active job already owns the
// same (kind, dedupe_key).
func (s *Store) RetryAsyncJob(ctx context.Context, id string) (AsyncJob, error) {
	row := s.pool.QueryRow(ctx, `UPDATE async_jobs
		SET status = 'pending',
		    phase = 'pre_check',
		    attempt = 0,
		    run_at = now(),
		    locked_by = '',
		    lease_expires_at = NULL,
		    last_error = '',
		    finished_at = NULL,
		    updated_at = now()
		WHERE id = $1 AND status IN ('failed', 'dead', 'cancelled')
		RETURNING `+asyncJobColumns, id)
	j, err := scanAsyncJob(row)
	if err != nil {
		if isUnique(err) {
			return AsyncJob{}, ErrConflict
		}
		return AsyncJob{}, err
	}
	_, _ = s.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, asyncJobsNotifyChannel, j.ID)
	return j, nil
}

// CancelAsyncJob marks a pending or running job as cancelled.
func (s *Store) CancelAsyncJob(ctx context.Context, id string) (AsyncJob, error) {
	row := s.pool.QueryRow(ctx, `UPDATE async_jobs
		SET status = 'cancelled',
		    locked_by = '',
		    lease_expires_at = NULL,
		    finished_at = now(),
		    updated_at = now()
		WHERE id = $1 AND status IN ('pending', 'running')
		RETURNING `+asyncJobColumns, id)
	return scanAsyncJob(row)
}

// PruneAsyncJobs removes terminal jobs older than olderThan.
func (s *Store) PruneAsyncJobs(ctx context.Context, olderThan time.Duration) (int64, error) {
	if olderThan <= 0 {
		olderThan = 7 * 24 * time.Hour
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM async_jobs
		WHERE status IN ('succeeded', 'dead', 'cancelled')
		  AND finished_at IS NOT NULL
		  AND finished_at < $1`, time.Now().Add(-olderThan))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ListenAsyncJobs listens on PostgreSQL NOTIFY for newly enqueued jobs so
// workers wake up immediately without polling latency.
func (s *Store) ListenAsyncJobs(ctx context.Context, onNotify func()) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `LISTEN `+asyncJobsNotifyChannel); err != nil {
		return err
	}
	for {
		if _, err := conn.Conn().WaitForNotification(ctx); err != nil {
			return err
		}
		onNotify()
	}
}

// WithAdvisoryLock executes fn while holding a PostgreSQL transaction-scoped
// advisory lock derived from key, serializing critical external side effects
// (such as one-time ACME EAB account registration) across all agentserver replicas.
func (s *Store) WithAdvisoryLock(ctx context.Context, key string, fn func(context.Context) error) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	lockID := advisoryKey64(key)
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, lockID)
	return fn(ctx)
}

func advisoryKey64(key string) int64 {
	h := HashToken("agentd-lock:" + key)
	var v uint64
	for i := 0; i < 8; i++ {
		v = (v << 8) | uint64(h[i])
	}
	return int64(v)
}

// PruneExpiredOIDC removes expired OIDC CSRF states and browser sessions.
func (s *Store) PruneExpiredOIDC(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM oidc_states WHERE expires_at <= now()`); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM oidc_sessions WHERE expires_at <= now()`)
	return err
}
