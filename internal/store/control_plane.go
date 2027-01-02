package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	"agentd/internal/wire/pb"
)

const controlNotifyChannel = "agentd_control_events"

// Edge is a registered stateless HTTP edge site (one or more stateless
// replicas sharing a logical site identity and ML-DSA-65 key).
type Edge struct {
	Name        string
	PublicKey   []byte
	InternalURL string
	Status      string
	CreatedAt   time.Time
	LastSeen    *time.Time
}

// EdgeToken is a one-time registration token bound to a specific edge site.
type EdgeToken struct {
	ID        string
	EdgeName  string
	Hash      []byte
	ExpiresAt time.Time
	CreatedAt time.Time
}

// PeerFailureState records a relay's most recent failed dial attempt to a peer.
type PeerFailureState struct {
	Peer     string `json:"peer"`
	Error    string `json:"error,omitempty"`
	FailedAt int64  `json:"failed_at,omitempty"`
}

// RelayPeerState is persisted in component_leases.peer_state for each relay so
// every stateless agentserver replica sees the live peer connectivity graph
// and measured link RTTs for bounded multi-hop Dijkstra routing.
type RelayPeerState struct {
	Connected []string           `json:"connected,omitempty"`
	Failed    []PeerFailureState `json:"failed,omitempty"`
	RTTMs     map[string]uint32  `json:"rtt_ms,omitempty"`
}

// ComponentLease is an active lease for a relay or edge process.
type ComponentLease struct {
	Kind      string // "relay" | "edge"
	Name      string
	Ready     bool
	PeerState RelayPeerState
	ExpiresAt time.Time
	UpdatedAt time.Time
}

// NodeLease records which relay currently holds an online node's session.
type NodeLease struct {
	NodeKey   []byte
	Workspace string
	RelayName string
	ExpiresAt time.Time
}

// ControlEventRecord is a persisted monotonic WatchEvent.
type ControlEventRecord struct {
	Version    uint64
	TargetKind string // "all" | "relay" | "edge"
	TargetName string
	Workspace  string
	Event      *pb.WatchEvent
}

// ControlCA loads the persisted ML-DSA-65 control-plane CA certificate and
// 32-byte seed.
func (s *Store) ControlCA(ctx context.Context) (certPEM, keySeed []byte, err error) {
	var sealed []byte
	err = s.pool.QueryRow(ctx, `SELECT cert_pem, key_seed FROM control_ca WHERE id=1`).Scan(&certPEM, &sealed)
	if err != nil {
		return nil, nil, notFound(err)
	}
	keySeed, err = s.box.open(sealed)
	return certPEM, keySeed, err
}

// SetControlCA stores the ML-DSA-65 control-plane CA if none exists yet.
func (s *Store) SetControlCA(ctx context.Context, certPEM, keySeed []byte) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO control_ca(id, cert_pem, key_seed) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING`, certPEM, s.box.seal(keySeed))
	return err
}

const edgeCols = `name, public_key, internal_url, status, created_at, last_seen`

func scanEdge(row pgx.Row) (Edge, error) {
	var e Edge
	err := row.Scan(&e.Name, &e.PublicKey, &e.InternalURL, &e.Status, &e.CreatedAt, &e.LastSeen)
	return e, notFound(err)
}

// CreateEdge pre-registers a standalone edge site. PublicKey may be nil while
// status is registering (waiting for agentedge to enroll with its bound token).
func (s *Store) CreateEdge(ctx context.Context, e Edge) error {
	st := e.Status
	if st == "" {
		if len(e.PublicKey) > 0 {
			st = "active"
		} else {
			st = "registering"
		}
	}
	var pub any
	if len(e.PublicKey) > 0 {
		pub = e.PublicKey
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO edges(name, public_key, internal_url, status) VALUES ($1, $2, $3, $4)`,
		e.Name, pub, e.InternalURL, st)
	if isUnique(err) {
		return fmt.Errorf("%w: edge name or key already registered", ErrConflict)
	}
	return err
}

// BindEdgeKey binds an enrolling agentedge's ML-DSA-65 public key onto a
// pre-registered edge site. If the site already has a public key, it must
// match. If the site already has a configured internal_url, it is preserved
// unless empty; otherwise the enrolling edge's reported internal_url is saved.
func (s *Store) BindEdgeKey(ctx context.Context, name string, pubKey []byte, internalURL string) (Edge, error) {
	row := s.pool.QueryRow(ctx, `UPDATE edges
		SET public_key = COALESCE(public_key, $2),
		    internal_url = CASE WHEN internal_url <> '' THEN internal_url ELSE $3 END,
		    status = CASE WHEN status IN ('draining', 'disabled', 'deleted') THEN status ELSE 'active' END,
		    last_seen = now()
		WHERE name = $1 AND (public_key IS NULL OR public_key = $2)
		RETURNING `+edgeCols, name, pubKey, internalURL)
	e, err := scanEdge(row)
	if err != nil {
		if isUnique(err) {
			return Edge{}, fmt.Errorf("%w: edge key already bound to another edge", ErrConflict)
		}
		if errors.Is(err, ErrNotFound) {
			if existing, gerr := s.GetEdge(ctx, name); gerr == nil && len(existing.PublicKey) > 0 {
				return Edge{}, fmt.Errorf("%w: edge %q is bound to a different public key", ErrConflict, name)
			}
		}
		return Edge{}, err
	}
	return e, nil
}

// UpsertEdge registers or updates an edge instance (shared bootstrap token path).
func (s *Store) UpsertEdge(ctx context.Context, e Edge) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO edges(name, public_key, internal_url, status, last_seen)
		VALUES ($1, $2, $3, 'active', now())
		ON CONFLICT (name) DO UPDATE SET public_key=EXCLUDED.public_key,
			internal_url=CASE WHEN EXCLUDED.internal_url <> '' THEN EXCLUDED.internal_url ELSE edges.internal_url END,
			status='active', last_seen=now()`,
		e.Name, e.PublicKey, e.InternalURL)
	return err
}

// UpdateEdge updates an existing edge site's internal_url by name.
func (s *Store) UpdateEdge(ctx context.Context, name, internalURL string) (Edge, error) {
	row := s.pool.QueryRow(ctx, `UPDATE edges SET internal_url=$2 WHERE name=$1 RETURNING `+edgeCols, name, internalURL)
	return scanEdge(row)
}

// TouchEdge records that an edge connected.
func (s *Store) TouchEdge(ctx context.Context, name string) error {
	_, err := s.pool.Exec(ctx, `UPDATE edges SET last_seen=now() WHERE name=$1`, name)
	return err
}

// GetEdge returns an edge by name.
func (s *Store) GetEdge(ctx context.Context, name string) (Edge, error) {
	return scanEdge(s.pool.QueryRow(ctx, `SELECT `+edgeCols+` FROM edges WHERE name=$1`, name))
}

// GetEdgeByKey returns an edge by its bound ML-DSA-65 public key.
func (s *Store) GetEdgeByKey(ctx context.Context, key []byte) (Edge, error) {
	return scanEdge(s.pool.QueryRow(ctx, `SELECT `+edgeCols+` FROM edges WHERE public_key=$1`, key))
}

// ListEdges returns all registered edges ordered by name.
func (s *Store) ListEdges(ctx context.Context) ([]Edge, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+edgeCols+` FROM edges ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		e, err := scanEdge(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteEdge deletes an edge and its lease.
func (s *Store) DeleteEdge(ctx context.Context, name string) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM component_leases WHERE kind='edge' AND name=$1`, name)
	tag, err := s.pool.Exec(ctx, `DELETE FROM edges WHERE name=$1`, name)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// CreateEdgeToken stores a one-time registration token hash bound to t.EdgeName.
func (s *Store) CreateEdgeToken(ctx context.Context, t EdgeToken) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO edge_tokens(id, edge_name, token_hash, expires_at) VALUES ($1,$2,$3,$4)`, t.ID, t.EdgeName, t.Hash, t.ExpiresAt)
	if isFK(err) {
		return ErrNotFound
	}
	return err
}

// ListEdgeTokens lists unused edge registration tokens.
func (s *Store) ListEdgeTokens(ctx context.Context) ([]EdgeToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, edge_name, expires_at, created_at FROM edge_tokens WHERE used_at IS NULL ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EdgeToken
	for rows.Next() {
		var t EdgeToken
		if err := rows.Scan(&t.ID, &t.EdgeName, &t.ExpiresAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteEdgeToken revokes an edge registration token.
func (s *Store) DeleteEdgeToken(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM edge_tokens WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ConsumeEdgeToken atomically consumes a valid unused edge token and returns
// the bound edge name.
func (s *Store) ConsumeEdgeToken(ctx context.Context, hash []byte) (string, error) {
	var edgeName string
	err := s.pool.QueryRow(ctx, `UPDATE edge_tokens SET used_at=now()
		WHERE token_hash=$1 AND used_at IS NULL AND expires_at > now()
		RETURNING edge_name`, hash).Scan(&edgeName)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: edge registration token invalid, used or expired", ErrNotFound)
	}
	if err != nil {
		return "", err
	}
	return edgeName, nil
}

// RenewComponentLease refreshes a relay or edge lease in PostgreSQL.
func (s *Store) RenewComponentLease(ctx context.Context, kind, name string, ttl time.Duration, ready ...bool) error {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	isReady := false
	if len(ready) > 0 {
		isReady = ready[0]
	}
	exp := time.Now().Add(ttl)
	_, err := s.pool.Exec(ctx, `INSERT INTO component_leases(kind, name, ready, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (kind, name) DO UPDATE SET ready=EXCLUDED.ready, expires_at=EXCLUDED.expires_at, updated_at=now()`, kind, name, isReady, exp)
	return err
}

// UpdateComponentPeerState persists a relay's reported connected and failed peer
// sets onto its active component_leases row.
func (s *Store) UpdateComponentPeerState(ctx context.Context, kind, name string, state RelayPeerState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE component_leases SET peer_state=$3, updated_at=now() WHERE kind=$1 AND name=$2`, kind, name, raw)
	return err
}

// ActiveComponentLeases returns all unexpired leases of the given kind ("relay" or "edge").
func (s *Store) ActiveComponentLeases(ctx context.Context, kind string) (map[string]ComponentLease, error) {
	rows, err := s.pool.Query(ctx, `SELECT kind, name, ready, peer_state, expires_at, updated_at FROM component_leases WHERE kind=$1 AND expires_at > now()`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ComponentLease{}
	for rows.Next() {
		var l ComponentLease
		var rawPeer []byte
		if err := rows.Scan(&l.Kind, &l.Name, &l.Ready, &rawPeer, &l.ExpiresAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		if len(rawPeer) > 0 {
			_ = json.Unmarshal(rawPeer, &l.PeerState)
		}
		out[l.Name] = l
	}
	return out, rows.Err()
}

// ExpireComponentLease removes a component lease and (for relays) its node leases.
func (s *Store) ExpireComponentLease(ctx context.Context, kind, name string) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM component_leases WHERE kind=$1 AND name=$2`, kind, name)
	if kind == "relay" {
		_, _ = s.pool.Exec(ctx, `DELETE FROM node_leases WHERE relay_name=$1`, name)
	}
	return nil
}

// SyncRelayNodeLeases updates the PostgreSQL node_leases table for a relay.
// Returns the keys that newly came online, went offline, or moved from another relay.
func (s *Store) SyncRelayNodeLeases(ctx context.Context, relayName string, ttl time.Duration, fullSync bool, allKeys, newlyOnline, newlyOffline [][]byte) (becameOnline, becameOffline [][]byte, movedFrom map[string][][]byte, err error) {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	exp := time.Now().Add(ttl)
	movedFrom = map[string][][]byte{}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	defer tx.Rollback(ctx)

	// Load existing live leases for this relay to diff.
	prevMine := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT node_key FROM node_leases WHERE relay_name=$1 AND expires_at > now()`, relayName)
	if err != nil {
		return nil, nil, nil, err
	}
	for rows.Next() {
		var k []byte
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		prevMine[string(k)] = true
	}
	rows.Close()

	upsertOne := func(k []byte) error {
		var ws string
		if err := tx.QueryRow(ctx, `SELECT workspace FROM nodes WHERE public_key=$1`, k).Scan(&ws); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var prevRelay string
		err := tx.QueryRow(ctx, `SELECT relay_name FROM node_leases WHERE node_key=$1 AND expires_at > now()`, k).Scan(&prevRelay)
		if errors.Is(err, pgx.ErrNoRows) {
			becameOnline = append(becameOnline, append([]byte(nil), k...))
		} else if err != nil {
			return err
		} else if prevRelay != relayName {
			movedFrom[prevRelay] = append(movedFrom[prevRelay], append([]byte(nil), k...))
		}
		_, err = tx.Exec(ctx, `INSERT INTO node_leases(node_key, workspace, relay_name, expires_at, updated_at)
			VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (node_key) DO UPDATE SET workspace=EXCLUDED.workspace, relay_name=EXCLUDED.relay_name, expires_at=EXCLUDED.expires_at, updated_at=now()`,
			k, ws, relayName, exp)
		return err
	}

	if fullSync {
		curr := map[string]bool{}
		for _, k := range allKeys {
			curr[string(k)] = true
			if err := upsertOne(k); err != nil {
				return nil, nil, nil, err
			}
		}
		for k := range prevMine {
			if !curr[k] {
				if _, err := tx.Exec(ctx, `DELETE FROM node_leases WHERE node_key=$1 AND relay_name=$2`, []byte(k), relayName); err != nil {
					return nil, nil, nil, err
				}
				becameOffline = append(becameOffline, []byte(k))
			}
		}
	} else {
		// Extend TTL on all existing leases owned by this relay.
		if _, err := tx.Exec(ctx, `UPDATE node_leases SET expires_at=$2, updated_at=now() WHERE relay_name=$1 AND expires_at > now()`, relayName, exp); err != nil {
			return nil, nil, nil, err
		}
		for _, k := range newlyOnline {
			if err := upsertOne(k); err != nil {
				return nil, nil, nil, err
			}
		}
		for _, k := range newlyOffline {
			tag, err := tx.Exec(ctx, `DELETE FROM node_leases WHERE node_key=$1 AND relay_name=$2`, k, relayName)
			if err != nil {
				return nil, nil, nil, err
			}
			if tag.RowsAffected() > 0 {
				becameOffline = append(becameOffline, append([]byte(nil), k...))
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, nil, err
	}
	return becameOnline, becameOffline, movedFrom, nil
}

// GetNodeLease returns the active relay lease for a node key, if online.
func (s *Store) GetNodeLease(ctx context.Context, nodeKey []byte) (NodeLease, error) {
	var l NodeLease
	err := s.pool.QueryRow(ctx, `SELECT node_key, workspace, relay_name, expires_at FROM node_leases WHERE node_key=$1 AND expires_at > now()`, nodeKey).
		Scan(&l.NodeKey, &l.Workspace, &l.RelayName, &l.ExpiresAt)
	return l, notFound(err)
}

// ListActiveNodeLeases returns all unexpired node leases (optionally filtered by workspace).
func (s *Store) ListActiveNodeLeases(ctx context.Context, workspace string) ([]NodeLease, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if workspace == "" {
		rows, err = s.pool.Query(ctx, `SELECT node_key, workspace, relay_name, expires_at FROM node_leases WHERE expires_at > now()`)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT node_key, workspace, relay_name, expires_at FROM node_leases WHERE workspace=$1 AND expires_at > now()`, workspace)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeLease
	for rows.Next() {
		var l NodeLease
		if err := rows.Scan(&l.NodeKey, &l.Workspace, &l.RelayName, &l.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// AppendControlEvent persists a WatchEvent, assigns a globally monotonic
// version, and triggers PostgreSQL NOTIFY so every agentserver replica pushes
// it to connected Watch streams immediately.
func (s *Store) AppendControlEvent(ctx context.Context, targetKind, targetName, workspace string, ev *pb.WatchEvent) (uint64, error) {
	if targetKind == "" {
		targetKind = "all"
	}
	payload, err := proto.Marshal(ev)
	if err != nil {
		return 0, err
	}
	var version int64
	err = s.pool.QueryRow(ctx, `INSERT INTO control_events(target_kind, target_name, workspace, payload)
		VALUES ($1, $2, $3, $4) RETURNING version`, targetKind, targetName, workspace, payload).Scan(&version)
	if err != nil {
		return 0, err
	}
	_, _ = s.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, controlNotifyChannel, fmt.Sprintf("%d", version))
	return uint64(version), nil
}

// LatestControlEventVersion returns the latest control_events version (0 if empty).
func (s *Store) LatestControlEventVersion(ctx context.Context) (uint64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM control_events`).Scan(&v)
	return uint64(v), err
}

// ListControlEventsSince returns persisted watch events after sinceVersion
// visible to a specific component (enforcing target_kind/target_name scoping).
func (s *Store) ListControlEventsSince(ctx context.Context, sinceVersion uint64, kind, name string, limit int) ([]ControlEventRecord, error) {
	if limit <= 0 {
		limit = 256
	}
	rows, err := s.pool.Query(ctx, `SELECT version, target_kind, target_name, workspace, payload
		FROM control_events
		WHERE version > $1
		  AND (target_kind = 'all' OR target_kind = $2)
		  AND (target_name = '' OR target_name = $3)
		ORDER BY version ASC LIMIT $4`, int64(sinceVersion), kind, name, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ControlEventRecord
	for rows.Next() {
		var r ControlEventRecord
		var v int64
		var payload []byte
		if err := rows.Scan(&v, &r.TargetKind, &r.TargetName, &r.Workspace, &payload); err != nil {
			return nil, err
		}
		ev := &pb.WatchEvent{}
		if err := proto.Unmarshal(payload, ev); err != nil {
			continue
		}
		ev.Version = uint64(v)
		r.Version = uint64(v)
		r.Event = ev
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneControlEvents removes old control_events entries beyond retention.
func (s *Store) PruneControlEvents(ctx context.Context, olderThan time.Duration) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM control_events WHERE created_at < $1`, time.Now().Add(-olderThan))
	return err
}

// ListenControlEvents acquires a dedicated connection and invokes onNotify
// whenever PostgreSQL emits an agentd_control_events notification.
func (s *Store) ListenControlEvents(ctx context.Context, onNotify func()) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `LISTEN `+controlNotifyChannel); err != nil {
		return err
	}
	for {
		if _, err := conn.Conn().WaitForNotification(ctx); err != nil {
			return err
		}
		onNotify()
	}
}

// ---------------------------------------------------------------- OIDC state & browser sessions (stateless multi-replica)

// PutOIDCState records a short-lived OIDC CSRF state hash in PostgreSQL.
func (s *Store) PutOIDCState(ctx context.Context, state string, expiresAt time.Time) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM oidc_states WHERE expires_at <= now()`)
	_, err := s.pool.Exec(ctx, `INSERT INTO oidc_states(state_hash, expires_at) VALUES ($1, $2) ON CONFLICT (state_hash) DO UPDATE SET expires_at=EXCLUDED.expires_at`, HashToken(state), expiresAt)
	return err
}

// ConsumeOIDCState atomically deletes and validates an unexpired OIDC state.
func (s *Store) ConsumeOIDCState(ctx context.Context, state string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM oidc_states WHERE state_hash=$1 AND expires_at > now()`, HashToken(state))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// PutOIDCSession persists a sealed browser OIDC session payload in PostgreSQL.
func (s *Store) PutOIDCSession(ctx context.Context, token string, payload []byte, expiresAt time.Time) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM oidc_sessions WHERE expires_at <= now()`)
	_, err := s.pool.Exec(ctx, `INSERT INTO oidc_sessions(token_hash, payload, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (token_hash) DO UPDATE SET payload=EXCLUDED.payload, expires_at=EXCLUDED.expires_at`,
		HashToken(token), s.box.seal(payload), expiresAt)
	return err
}

// GetOIDCSession loads and decrypts an unexpired browser OIDC session.
func (s *Store) GetOIDCSession(ctx context.Context, token string) ([]byte, error) {
	var sealed []byte
	err := s.pool.QueryRow(ctx, `SELECT payload FROM oidc_sessions WHERE token_hash=$1 AND expires_at > now()`, HashToken(token)).Scan(&sealed)
	if err != nil {
		return nil, notFound(err)
	}
	return s.box.open(sealed)
}

// DeleteOIDCSession removes a browser OIDC session.
func (s *Store) DeleteOIDCSession(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM oidc_sessions WHERE token_hash=$1`, HashToken(token))
	return err
}
