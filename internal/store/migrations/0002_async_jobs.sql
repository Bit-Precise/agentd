-- Durable PostgreSQL-backed async job queue for stateless multi-replica agentserver.
-- Handles long-running external side-effecting operations (ACME cert issuance/renewal,
-- DNS record CRUD, periodic maintenance) with global deduplication, SKIP LOCKED
-- claiming, lease-based crash recovery, and 3-phase (pre_check -> execute -> post_check)
-- checkpointing.

CREATE TABLE async_jobs (
    id text PRIMARY KEY,
    kind text NOT NULL,
    dedupe_key text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'dead', 'cancelled')),
    phase text NOT NULL DEFAULT 'pre_check' CHECK (phase IN ('pre_check', 'execute', 'post_check', 'done')),
    payload jsonb NOT NULL DEFAULT '{}',
    checkpoint jsonb NOT NULL DEFAULT '{}',
    result jsonb NOT NULL DEFAULT '{}',
    attempt int NOT NULL DEFAULT 0,
    max_attempts int NOT NULL DEFAULT 5,
    run_at timestamptz NOT NULL DEFAULT now(),
    locked_by text NOT NULL DEFAULT '',
    lease_expires_at timestamptz,
    last_error text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz
);

-- At most one active (pending or running) job per (kind, dedupe_key) across all replicas.
CREATE UNIQUE INDEX async_jobs_active_dedupe_idx
    ON async_jobs (kind, dedupe_key)
    WHERE status IN ('pending', 'running');

CREATE INDEX async_jobs_claim_idx
    ON async_jobs (status, run_at)
    WHERE status IN ('pending', 'running');

CREATE INDEX async_jobs_created_idx
    ON async_jobs (created_at DESC, id DESC);
