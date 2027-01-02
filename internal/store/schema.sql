-- Brand-new idempotent agentserver PostgreSQL schema (design v1.0).
-- Applied directly on startup with CREATE TABLE / INDEX IF NOT EXISTS; no migration history table.

CREATE TABLE IF NOT EXISTS server_state (id int PRIMARY KEY CHECK (id = 1), private_key bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS control_ca (id int PRIMARY KEY CHECK (id = 1), cert_pem bytea NOT NULL, key_seed bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS ca (id int PRIMARY KEY CHECK (id = 1), cert_pem bytea NOT NULL, key_pem bytea NOT NULL);
CREATE TABLE IF NOT EXISTS relays (
    name text PRIMARY KEY, public_key bytea UNIQUE, domain text NOT NULL DEFAULT '', url text NOT NULL,
    status text NOT NULL DEFAULT 'registering' CHECK (status IN ('registering', 'cert_pending', 'active', 'draining', 'disabled', 'failed', 'deleted')),
    ready boolean NOT NULL DEFAULT false, last_error text NOT NULL DEFAULT '',
    transports jsonb NOT NULL DEFAULT '{}', stun text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(), last_seen timestamptz
);
CREATE TABLE IF NOT EXISTS edges (
    name text PRIMARY KEY, public_key bytea UNIQUE, internal_url text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'registering' CHECK (status IN ('registering', 'active', 'draining', 'disabled', 'failed', 'deleted')),
    created_at timestamptz NOT NULL DEFAULT now(), last_seen timestamptz
);
ALTER TABLE edges ALTER COLUMN public_key DROP NOT NULL;
ALTER TABLE edges ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'active';
CREATE TABLE IF NOT EXISTS edge_tokens (
    id text PRIMARY KEY, edge_name text NOT NULL REFERENCES edges(name) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE, expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(), used_at timestamptz
);
CREATE INDEX IF NOT EXISTS edge_tokens_edge_idx ON edge_tokens (edge_name);
CREATE TABLE IF NOT EXISTS component_leases (
    kind text NOT NULL CHECK (kind IN ('relay', 'edge')),
    name text NOT NULL,
    ready boolean NOT NULL DEFAULT false,
    peer_state jsonb NOT NULL DEFAULT '{}',
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, name)
);
ALTER TABLE component_leases ADD COLUMN IF NOT EXISTS peer_state jsonb NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS node_leases (
    node_key bytea PRIMARY KEY,
    workspace text NOT NULL,
    relay_name text NOT NULL,
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS node_leases_relay_idx ON node_leases (relay_name);
CREATE INDEX IF NOT EXISTS node_leases_workspace_idx ON node_leases (workspace);
CREATE TABLE IF NOT EXISTS control_events (
    version bigserial PRIMARY KEY,
    target_kind text NOT NULL DEFAULT 'all' CHECK (target_kind IN ('all', 'relay', 'edge')),
    target_name text NOT NULL DEFAULT '',
    workspace text NOT NULL DEFAULT '',
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS control_events_created_idx ON control_events (created_at);
CREATE TABLE IF NOT EXISTS relay_tokens (
    id text PRIMARY KEY, relay_name text NOT NULL REFERENCES relays(name) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE, expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(), used_at timestamptz
);
CREATE INDEX IF NOT EXISTS relay_tokens_relay_idx ON relay_tokens (relay_name);
CREATE TABLE IF NOT EXISTS workspaces (
    name text PRIMARY KEY, base_domain text NOT NULL UNIQUE, private_key bytea NOT NULL,
    public_key bytea NOT NULL UNIQUE, relay text REFERENCES relays(name),
    routes_version bigint NOT NULL DEFAULT 1, routes_default text NOT NULL DEFAULT 'direct',
    directory_version bigint NOT NULL DEFAULT 1, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS join_tokens (
    id text PRIMARY KEY, workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE, name text NOT NULL DEFAULT '', roles text[] NOT NULL DEFAULT '{}',
    expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), used_at timestamptz
);
CREATE TABLE IF NOT EXISTS nodes (
    workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE, name text NOT NULL,
    public_key bytea NOT NULL UNIQUE, role_caps text[] NOT NULL DEFAULT '{}', joined_at timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz, handshake_ts bytea, policy_sources jsonb NOT NULL DEFAULT '{}',
    advertised_policy bytea, executor bytea, p2p_enabled boolean NOT NULL DEFAULT false,
    policy_version bigint NOT NULL DEFAULT 0, policy_hash bytea, policy_applied bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace, name)
);
CREATE TABLE IF NOT EXISTS groups (
    workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE, name text NOT NULL,
    private_key bytea NOT NULL, public_key bytea NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace, name)
);
CREATE TABLE IF NOT EXISTS group_members (
    workspace text NOT NULL, group_name text NOT NULL, node_name text NOT NULL,
    PRIMARY KEY (workspace, group_name, node_name),
    FOREIGN KEY (workspace, group_name) REFERENCES groups(workspace, name) ON DELETE CASCADE,
    FOREIGN KEY (workspace, node_name) REFERENCES nodes(workspace, name) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE TABLE IF NOT EXISTS routes (
    workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE, id text NOT NULL, position int NOT NULL,
    from_subject text NOT NULL, protos text[] NOT NULL DEFAULT '{}', domains jsonb NOT NULL, to_target text NOT NULL,
    PRIMARY KEY (workspace, id)
);
CREATE TABLE IF NOT EXISTS policies (
    workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE, id text NOT NULL, position int NOT NULL,
    statement jsonb NOT NULL, PRIMARY KEY (workspace, id)
);
CREATE TABLE IF NOT EXISTS services (
    workspace text NOT NULL, name text NOT NULL, node_name text NOT NULL, proto text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (workspace, name),
    FOREIGN KEY (workspace, node_name) REFERENCES nodes(workspace, name) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE TABLE IF NOT EXISTS certs (
    workspace text PRIMARY KEY REFERENCES workspaces(name) ON DELETE CASCADE, state text NOT NULL DEFAULT 'pending',
    cert_chain_pem bytea, key_pem bytea, not_before timestamptz, not_after timestamptz,
    issuer text NOT NULL DEFAULT '', last_error text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS revocations (
    workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE, member bytea NOT NULL, issuer bytea NOT NULL,
    until_at timestamptz NOT NULL, PRIMARY KEY (workspace, member, issuer)
);
CREATE TABLE IF NOT EXISTS acme_accounts (id text PRIMARY KEY, key_pem bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS autocert_cache (key text PRIMARY KEY, data bytea NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS oidc_states (
    state_hash bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oidc_sessions (
    token_hash bytea PRIMARY KEY,
    payload bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS instance_settings (
    id int PRIMARY KEY CHECK (id = 1), domain text NOT NULL, domains jsonb NOT NULL DEFAULT '[]',
    dns_providers jsonb NOT NULL DEFAULT '[]', certificate_issuers jsonb NOT NULL DEFAULT '[]',
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS users (
    id text NOT NULL UNIQUE, subject text PRIMARY KEY, provider text NOT NULL, display_name text NOT NULL DEFAULT '',
    email text NOT NULL DEFAULT '', name text NOT NULL DEFAULT '', picture text NOT NULL DEFAULT '',
    instance_admin boolean NOT NULL DEFAULT false, status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS workspace_members (
    id text NOT NULL UNIQUE, workspace text NOT NULL REFERENCES workspaces(name) ON DELETE CASCADE,
    subject text NOT NULL, user_id text NOT NULL DEFAULT '', role text NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace, subject)
);
CREATE TABLE IF NOT EXISTS user_identities (
    id text PRIMARY KEY, user_subject text NOT NULL REFERENCES users(subject) ON DELETE CASCADE,
    provider_id text NOT NULL, subject text NOT NULL, status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleted')),
    email_verified boolean, last_login_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider_id, subject)
);
CREATE TABLE IF NOT EXISTS audit_events (
    id text PRIMARY KEY, occurred_at timestamptz NOT NULL DEFAULT now(), actor_kind text NOT NULL, actor_id text NOT NULL,
    action text NOT NULL, resource_type text NOT NULL, resource_id text, workspace_id text, request_id text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('success', 'failure')), error_code text NOT NULL DEFAULT '', metadata jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_events_time_idx ON audit_events (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_events_resource_idx ON audit_events (resource_type, resource_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_workspace_idx ON audit_events (workspace_id, occurred_at DESC);

-- Durable PostgreSQL-backed async job queue for stateless multi-replica agentserver.
CREATE TABLE IF NOT EXISTS async_jobs (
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
CREATE UNIQUE INDEX IF NOT EXISTS async_jobs_active_dedupe_idx
    ON async_jobs (kind, dedupe_key)
    WHERE status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS async_jobs_claim_idx
    ON async_jobs (status, run_at)
    WHERE status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS async_jobs_created_idx
    ON async_jobs (created_at DESC, id DESC);
