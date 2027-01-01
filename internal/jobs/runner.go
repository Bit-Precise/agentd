// Package jobs implements a PostgreSQL-backed durable async job runner for
// stateless multi-replica agentserver instances.
//
// Every job runs through an encapsulated three-phase state machine:
//
//	PRE_CHECK -> EXECUTE -> POST_CHECK
//
// On retries or crash recovery (lease takeover), execution always re-enters
// PRE_CHECK so stale preconditions are re-verified and any external resources
// persisted in the job's checkpoint can be cleaned up idempotently.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"

	"agentd/internal/store"
)

// permanentError wraps errors that must not be retried (e.g. invalid
// credentials, domain outside managed zones, deleted target resource).
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

// Permanent marks err as non-retryable so the job transitions directly to dead.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err: err}
}

// IsPermanent reports whether err was marked non-retryable via Permanent.
func IsPermanent(err error) bool {
	var pe permanentError
	return errors.As(err, &pe)
}

// Handler executes a single job kind across three encapsulated phases.
type Handler interface {
	// PreCheck verifies preconditions before any external mutation and cleans
	// up any leaked resources recorded in h's checkpoint from a previous
	// crashed attempt. Returning skip=true short-circuits the job to succeeded.
	PreCheck(ctx context.Context, h *Handle) (skip bool, result any, err error)
	// Execute performs the core mutation, calling h.SaveCheckpoint whenever an
	// external side effect creates a resource (such as a DNS TXT record ID).
	Execute(ctx context.Context, h *Handle) (result any, err error)
	// PostCheck verifies that the mutation converged in local state / downstream
	// systems before the job is marked succeeded.
	PostCheck(ctx context.Context, h *Handle, execResult any) (finalResult any, err error)
}

// Handle exposes the claimed job and durable checkpoint helpers to a Handler.
type Handle struct {
	st       *store.Store
	workerID string

	mu         sync.Mutex
	job        store.AsyncJob
	phase      string
	checkpoint json.RawMessage
}

// Job returns a snapshot of the claimed job metadata.
func (h *Handle) Job() store.AsyncJob {
	h.mu.Lock()
	defer h.mu.Unlock()
	j := h.job
	j.Phase = h.phase
	j.Checkpoint = append(json.RawMessage(nil), h.checkpoint...)
	return j
}

// DecodePayload unmarshals the job's payload JSON into dst.
func (h *Handle) DecodePayload(dst any) error {
	h.mu.Lock()
	raw := h.job.Payload
	h.mu.Unlock()
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// LoadCheckpoint unmarshals the job's persisted checkpoint JSON into dst.
func (h *Handle) LoadCheckpoint(dst any) error {
	h.mu.Lock()
	raw := h.checkpoint
	h.mu.Unlock()
	if len(raw) == 0 || string(raw) == "{}" {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// SaveCheckpoint durably persists cp into async_jobs.checkpoint under the
// worker's active lease.
func (h *Handle) SaveCheckpoint(ctx context.Context, cp any) error {
	raw, err := marshalJSON(cp)
	if err != nil {
		return fmt.Errorf("marshal checkpoint: %w", err)
	}
	h.mu.Lock()
	phase := h.phase
	id := h.job.ID
	h.mu.Unlock()
	if err := h.st.UpdateAsyncJobProgress(ctx, id, h.workerID, phase, raw); err != nil {
		return err
	}
	h.mu.Lock()
	h.checkpoint = raw
	h.mu.Unlock()
	return nil
}

func (h *Handle) setPhase(ctx context.Context, phase string) error {
	h.mu.Lock()
	cp := h.checkpoint
	id := h.job.ID
	h.mu.Unlock()
	if err := h.st.UpdateAsyncJobProgress(ctx, id, h.workerID, phase, cp); err != nil {
		return err
	}
	h.mu.Lock()
	h.phase = phase
	h.mu.Unlock()
	return nil
}

// Options configures a Runner.
type Options struct {
	WorkerID          string
	Concurrency       int
	LeaseTTL          time.Duration
	HeartbeatInterval time.Duration
	PollInterval      time.Duration
	BaseBackoff       time.Duration
	MaxBackoff        time.Duration
	Logger            *slog.Logger
}

// Runner claims and executes jobs from PostgreSQL across one or more workers.
type Runner struct {
	st       *store.Store
	workerID string
	conc     int
	leaseTTL time.Duration
	hbEvery  time.Duration
	poll     time.Duration
	baseBO   time.Duration
	maxBO    time.Duration
	log      *slog.Logger

	mu       sync.RWMutex
	handlers map[string]Handler

	wake chan struct{}
}

// NewRunner constructs a durable PostgreSQL job runner.
func NewRunner(st *store.Store, o Options) *Runner {
	wid := o.WorkerID
	if wid == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "agentserver"
		}
		wid = fmt.Sprintf("%s-%s", host, uuid.NewString()[:8])
	}
	conc := o.Concurrency
	if conc <= 0 {
		conc = 4
	}
	leaseTTL := o.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 45 * time.Second
	}
	hb := o.HeartbeatInterval
	if hb <= 0 {
		hb = leaseTTL / 3
		if hb < time.Second {
			hb = time.Second
		}
	}
	poll := o.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	baseBO := o.BaseBackoff
	if baseBO <= 0 {
		baseBO = 5 * time.Second
	}
	maxBO := o.MaxBackoff
	if maxBO <= 0 {
		maxBO = 5 * time.Minute
	}
	lg := o.Logger
	if lg == nil {
		lg = slog.Default()
	}
	return &Runner{
		st:       st,
		workerID: wid,
		conc:     conc,
		leaseTTL: leaseTTL,
		hbEvery:  hb,
		poll:     poll,
		baseBO:   baseBO,
		maxBO:    maxBO,
		log:      lg,
		handlers: map[string]Handler{},
		wake:     make(chan struct{}, 1),
	}
}

// WorkerID returns this runner's unique lease holder identifier.
func (r *Runner) WorkerID() string { return r.workerID }

// Register attaches a Handler for kind.
func (r *Runner) Register(kind string, h Handler) {
	r.mu.Lock()
	r.handlers[kind] = h
	r.mu.Unlock()
}

func (r *Runner) handler(kind string) (Handler, bool) {
	r.mu.RLock()
	h, ok := r.handlers[kind]
	r.mu.RUnlock()
	return h, ok
}

// Enqueue inserts a job (or returns the existing active job with the same
// kind + dedupe_key) and wakes local workers immediately.
func (r *Runner) Enqueue(ctx context.Context, req store.EnqueueJobRequest) (store.AsyncJob, bool, error) {
	job, created, err := r.st.EnqueueAsyncJob(ctx, req)
	if err == nil && created {
		r.signalWake()
	}
	return job, created, err
}

func (r *Runner) signalWake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run starts the PostgreSQL NOTIFY listener and worker goroutines until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.listenLoop(ctx)
	}()
	for i := 0; i < r.conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.workerLoop(ctx)
		}()
	}
	<-ctx.Done()
	wg.Wait()
}

func (r *Runner) listenLoop(ctx context.Context) {
	for {
		err := r.st.ListenAsyncJobs(ctx, r.signalWake)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			r.log.Warn("async jobs listen failed, retrying", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (r *Runner) workerLoop(ctx context.Context) {
	t := time.NewTicker(r.poll)
	defer t.Stop()
	for {
		// Drain all immediately claimable jobs before waiting.
		for {
			if ctx.Err() != nil {
				return
			}
			processed, err := r.ProcessOne(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				r.log.Warn("async job claim/execute error", "err", err)
				break
			}
			if !processed {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-t.C:
		}
	}
}

// ProcessOne claims and executes at most one due job. It returns processed=false
// when no runnable job is available.
func (r *Runner) ProcessOne(ctx context.Context) (bool, error) {
	job, ok, err := r.st.ClaimNextAsyncJob(ctx, r.workerID, r.leaseTTL)
	if err != nil || !ok {
		return false, err
	}
	r.executeClaimed(ctx, job)
	return true, nil
}

func (r *Runner) executeClaimed(ctx context.Context, job store.AsyncJob) {
	h, ok := r.handler(job.Kind)
	if !ok {
		_, _ = r.st.FailAsyncJob(context.Background(), job.ID, r.workerID, fmt.Sprintf("no handler registered for job kind %q", job.Kind), false, time.Time{})
		r.log.Error("async job has no registered handler", "job_id", job.ID, "kind", job.Kind)
		return
	}

	jobCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		t := time.NewTicker(r.hbEvery)
		defer t.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-t.C:
				ok, err := r.st.HeartbeatAsyncJob(jobCtx, job.ID, r.workerID, r.leaseTTL)
				if err != nil {
					if jobCtx.Err() == nil {
						r.log.Warn("async job heartbeat error", "job_id", job.ID, "err", err)
					}
					continue
				}
				if !ok {
					cancel(errLeaseLost)
					return
				}
			}
		}
	}()

	handle := &Handle{
		st:         r.st,
		workerID:   r.workerID,
		job:        job,
		phase:      store.JobPhasePreCheck,
		checkpoint: append(json.RawMessage(nil), job.Checkpoint...),
	}

	r.log.Info("async job started", "job_id", job.ID, "kind", job.Kind, "dedupe_key", job.DedupeKey, "attempt", job.Attempt, "worker", r.workerID)

	res, err := r.runThreePhases(jobCtx, h, handle)
	cancel(nil)
	<-hbDone

	if errors.Is(context.Cause(jobCtx), errLeaseLost) {
		r.log.Warn("async job lease lost (reclaimed or cancelled)", "job_id", job.ID, "kind", job.Kind, "worker", r.workerID)
		return
	}
	if err != nil {
		// If the process itself is shutting down, do not permanently fail the job;
		// let the lease expire (or another replica reclaim it immediately on restart).
		if ctx.Err() != nil {
			r.log.Warn("async job interrupted by shutdown", "job_id", job.ID, "kind", job.Kind)
			return
		}
		retryable := !IsPermanent(err)
		nextRun := time.Now().Add(r.backoff(job.Attempt))
		status, ferr := r.st.FailAsyncJob(context.Background(), job.ID, r.workerID, err.Error(), retryable, nextRun)
		if ferr != nil {
			r.log.Warn("async job fail transition error", "job_id", job.ID, "err", ferr)
			return
		}
		r.log.Warn("async job failed",
			"job_id", job.ID, "kind", job.Kind, "dedupe_key", job.DedupeKey,
			"attempt", job.Attempt, "status", status, "retryable", retryable, "err", err)
		return
	}

	rawRes, merr := marshalJSON(res)
	if merr != nil {
		rawRes = json.RawMessage("{}")
	}
	if cerr := r.st.CompleteAsyncJob(context.Background(), job.ID, r.workerID, rawRes); cerr != nil {
		r.log.Warn("async job complete transition error", "job_id", job.ID, "err", cerr)
		return
	}
	r.log.Info("async job succeeded", "job_id", job.ID, "kind", job.Kind, "dedupe_key", job.DedupeKey, "attempt", job.Attempt)
}

var errLeaseLost = errors.New("async job lease lost")

func (r *Runner) runThreePhases(ctx context.Context, h Handler, handle *Handle) (any, error) {
	// Phase 1: PRE_CHECK (always runs, including retries and crash takeovers).
	if err := handle.setPhase(ctx, store.JobPhasePreCheck); err != nil {
		return nil, err
	}
	skip, preRes, err := h.PreCheck(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("pre_check: %w", err)
	}
	if skip {
		return preRes, nil
	}

	// Phase 2: EXECUTE.
	if err := handle.setPhase(ctx, store.JobPhaseExecute); err != nil {
		return nil, err
	}
	execRes, err := h.Execute(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("execute: %w", err)
	}

	// Phase 3: POST_CHECK.
	if err := handle.setPhase(ctx, store.JobPhasePostCheck); err != nil {
		return nil, err
	}
	finalRes, err := h.PostCheck(ctx, handle, execRes)
	if err != nil {
		return nil, fmt.Errorf("post_check: %w", err)
	}
	if finalRes == nil {
		finalRes = execRes
	}
	return finalRes, nil
}

func (r *Runner) backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := r.baseBO
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= r.maxBO {
			return r.maxBO
		}
	}
	if d > r.maxBO {
		return r.maxBO
	}
	return d
}

func marshalJSON(v any) (json.RawMessage, error) {
	if v == nil {
		return json.RawMessage("{}"), nil
	}
	if raw, ok := v.(json.RawMessage); ok {
		if len(raw) == 0 {
			return json.RawMessage("{}"), nil
		}
		return raw, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}
