package jobs_test

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentd/internal/jobs"
	"agentd/internal/pgtest"
	"agentd/internal/store"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), pgtest.NewDB(t), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

type funcHandler struct {
	pre  func(ctx context.Context, h *jobs.Handle) (bool, any, error)
	exec func(ctx context.Context, h *jobs.Handle) (any, error)
	post func(ctx context.Context, h *jobs.Handle, execRes any) (any, error)
}

func (f funcHandler) PreCheck(ctx context.Context, h *jobs.Handle) (bool, any, error) {
	if f.pre != nil {
		return f.pre(ctx, h)
	}
	return false, nil, nil
}
func (f funcHandler) Execute(ctx context.Context, h *jobs.Handle) (any, error) {
	if f.exec != nil {
		return f.exec(ctx, h)
	}
	return nil, nil
}
func (f funcHandler) PostCheck(ctx context.Context, h *jobs.Handle, execRes any) (any, error) {
	if f.post != nil {
		return f.post(ctx, h, execRes)
	}
	return execRes, nil
}

func TestDeduplicationAndMultiReplicaClaiming(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	var execCount atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	h := funcHandler{
		exec: func(ctx context.Context, h *jobs.Handle) (any, error) {
			execCount.Add(1)
			close(started)
			<-release
			return map[string]any{"ok": true}, nil
		},
	}

	r1 := jobs.NewRunner(st, jobs.Options{WorkerID: "replica-1", Concurrency: 1, LeaseTTL: 10 * time.Second})
	r2 := jobs.NewRunner(st, jobs.Options{WorkerID: "replica-2", Concurrency: 1, LeaseTTL: 10 * time.Second})
	r1.Register("test.op", h)
	r2.Register("test.op", h)

	// Enqueue the same dedupe_key concurrently from both replicas.
	j1, created1, err := r1.Enqueue(ctx, store.EnqueueJobRequest{Kind: "test.op", DedupeKey: "ws:demo"})
	if err != nil || !created1 {
		t.Fatalf("first enqueue: created=%v err=%v", created1, err)
	}
	j2, created2, err := r2.Enqueue(ctx, store.EnqueueJobRequest{Kind: "test.op", DedupeKey: "ws:demo"})
	if err != nil || created2 || j2.ID != j1.ID {
		t.Fatalf("dedupe enqueue: created=%v id=%s want=%s err=%v", created2, j2.ID, j1.ID, err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		processed, err := r1.ProcessOne(ctx)
		if err != nil || !processed {
			t.Errorf("replica-1 ProcessOne: processed=%v err=%v", processed, err)
		}
	}()

	<-started
	// While replica-1 holds the lease, replica-2 must see no claimable job.
	if processed, err := r2.ProcessOne(ctx); err != nil || processed {
		t.Fatalf("replica-2 should not steal leased job: processed=%v err=%v", processed, err)
	}
	close(release)
	wg.Wait()

	if got := execCount.Load(); got != 1 {
		t.Fatalf("execCount = %d, want 1", got)
	}
	got, err := st.GetAsyncJob(ctx, j1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.JobStatusSucceeded || got.Phase != store.JobPhaseDone {
		t.Fatalf("final job state = %s/%s, want succeeded/done", got.Status, got.Phase)
	}

	// Once succeeded, a new job with the same dedupe_key is allowed.
	j3, created3, err := r2.Enqueue(ctx, store.EnqueueJobRequest{Kind: "test.op", DedupeKey: "ws:demo"})
	if err != nil || !created3 || j3.ID == j1.ID {
		t.Fatalf("post-completion enqueue: created=%v id=%s err=%v", created3, j3.ID, err)
	}
}

func TestCrashTakeoverAndPreCheckCheckpointCleanup(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	type cpData struct {
		LeakedRecordID string `json:"leaked_record_id,omitempty"`
	}

	// Simulate replica-1 claiming the job, creating an external record, saving checkpoint, and crashing (lease expires).
	j, _, err := st.EnqueueAsyncJob(ctx, store.EnqueueJobRequest{Kind: "dns.op", DedupeKey: "rec:1"})
	if err != nil {
		t.Fatal(err)
	}
	claimed, ok, err := st.ClaimNextAsyncJob(ctx, "crashed-replica", 100*time.Millisecond)
	if err != nil || !ok || claimed.ID != j.ID {
		t.Fatalf("claim: ok=%v err=%v", ok, err)
	}
	if err := st.UpdateAsyncJobProgress(ctx, j.ID, "crashed-replica", store.JobPhaseExecute, []byte(`{"leaked_record_id":"rec-999"}`)); err != nil {
		t.Fatal(err)
	}

	// Wait for lease to expire so replica-2 can take over.
	time.Sleep(150 * time.Millisecond)

	var cleanedID string
	var phases []string
	r2 := jobs.NewRunner(st, jobs.Options{WorkerID: "replica-2", LeaseTTL: 10 * time.Second})
	r2.Register("dns.op", funcHandler{
		pre: func(ctx context.Context, h *jobs.Handle) (bool, any, error) {
			phases = append(phases, "pre")
			var cp cpData
			if err := h.LoadCheckpoint(&cp); err != nil {
				return false, nil, err
			}
			cleanedID = cp.LeakedRecordID
			cp.LeakedRecordID = ""
			if err := h.SaveCheckpoint(ctx, cp); err != nil {
				return false, nil, err
			}
			return false, nil, nil
		},
		exec: func(ctx context.Context, h *jobs.Handle) (any, error) {
			phases = append(phases, "exec")
			return map[string]string{"record_id": "rec-1000"}, nil
		},
		post: func(ctx context.Context, h *jobs.Handle, execRes any) (any, error) {
			phases = append(phases, "post")
			return execRes, nil
		},
	})

	processed, err := r2.ProcessOne(ctx)
	if err != nil || !processed {
		t.Fatalf("replica-2 takeover: processed=%v err=%v", processed, err)
	}
	if cleanedID != "rec-999" {
		t.Fatalf("cleaned leaked record = %q, want rec-999", cleanedID)
	}
	if len(phases) != 3 || phases[0] != "pre" || phases[1] != "exec" || phases[2] != "post" {
		t.Fatalf("phases = %v, want [pre exec post]", phases)
	}
	got, err := st.GetAsyncJob(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.JobStatusSucceeded || got.Attempt != 2 {
		t.Fatalf("job = %s attempt=%d, want succeeded attempt=2", got.Status, got.Attempt)
	}
}

func TestRetryBackoffAndPermanentError(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	r := jobs.NewRunner(st, jobs.Options{
		WorkerID:    "w1",
		BaseBackoff: 50 * time.Millisecond,
		MaxBackoff:  100 * time.Millisecond,
	})

	var calls int
	r.Register("flaky.op", funcHandler{
		exec: func(ctx context.Context, h *jobs.Handle) (any, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("temporary dns timeout")
			}
			return map[string]bool{"ok": true}, nil
		},
	})
	r.Register("bad.op", funcHandler{
		pre: func(ctx context.Context, h *jobs.Handle) (bool, any, error) {
			return false, nil, jobs.Permanent(errors.New("invalid credentials"))
		},
	})

	j1, _, _ := r.Enqueue(ctx, store.EnqueueJobRequest{Kind: "flaky.op", DedupeKey: "k1", MaxAttempts: 3})
	j2, _, _ := r.Enqueue(ctx, store.EnqueueJobRequest{Kind: "bad.op", DedupeKey: "k2", MaxAttempts: 5})

	// Run both jobs once.
	_, _ = r.ProcessOne(ctx)
	_, _ = r.ProcessOne(ctx)

	got1, _ := st.GetAsyncJob(ctx, j1.ID)
	got2, _ := st.GetAsyncJob(ctx, j2.ID)
	if got1.Status != store.JobStatusPending || got1.Attempt != 1 {
		t.Fatalf("flaky after attempt 1: status=%s attempt=%d", got1.Status, got1.Attempt)
	}
	if got2.Status != store.JobStatusDead || got2.Attempt != 1 {
		t.Fatalf("permanent error job: status=%s attempt=%d, want dead/1", got2.Status, got2.Attempt)
	}

	time.Sleep(80 * time.Millisecond)
	if ok, err := r.ProcessOne(ctx); err != nil || !ok {
		t.Fatalf("retry run: ok=%v err=%v", ok, err)
	}
	got1, _ = st.GetAsyncJob(ctx, j1.ID)
	if got1.Status != store.JobStatusSucceeded || got1.Attempt != 2 {
		t.Fatalf("flaky after retry: status=%s attempt=%d", got1.Status, got1.Attempt)
	}

	// Admin retry of dead job resets it back to pending.
	retried, err := st.RetryAsyncJob(ctx, j2.ID)
	if err != nil || retried.Status != store.JobStatusPending || retried.Attempt != 0 {
		t.Fatalf("RetryAsyncJob: status=%s attempt=%d err=%v", retried.Status, retried.Attempt, err)
	}
}
