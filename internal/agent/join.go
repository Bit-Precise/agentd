package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"agentd/internal/atomicfile"
	"agentd/internal/identity"
	"agentd/internal/session"
	"agentd/internal/tlsutil"
	"agentd/internal/transport"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// JoinOptions configure Join.
type JoinOptions struct {
	Name    string // proposed instance name when the token does not fix one
	Replace bool   // overwrite an existing membership in this instance directory
	Relay   string // optional override: only consider this candidate relay URL
	Dial    transport.Options
}

// JoinResult reports what agentserver assigned.
type JoinResult struct {
	Name      string
	Workspace string
	Relay     string
	RelayURL  string
	Key       []byte
}

// JoinCandidate is one relay candidate returned by GET /api/v1/join/candidates.
type JoinCandidate struct {
	RelayID    string `json:"relay_id"`
	URL        string `json:"url"`
	Status     string `json:"status"`
	Connected  bool   `json:"connected"`
	Preference int    `json:"preference"`
}

// JoinCandidates is the read-only response from GET /api/v1/join/candidates.
type JoinCandidates struct {
	WorkspaceID        string          `json:"workspace_id"`
	WorkspaceDomain    string          `json:"workspace_domain"`
	WorkspacePublicKey string          `json:"workspace_public_key"`
	Name               string          `json:"name,omitempty"`
	Roles              []string        `json:"roles,omitempty"`
	Candidates         []JoinCandidate `json:"candidates"`
	ExpiresAt          time.Time       `json:"expires_at"`
}

// DiscoverJoinCandidates queries GET <serverURL>/api/v1/join/candidates with
// the join token as a Bearer credential. This call is strictly read-only and
// does not consume the token.
func DiscoverJoinCandidates(ctx context.Context, serverURL, token string, opts transport.Options) (*JoinCandidates, error) {
	serverURL = strings.TrimSpace(serverURL)
	token = strings.TrimSpace(token)
	if serverURL == "" {
		return nil, errors.New("agentserver URL is required")
	}
	if token == "" {
		return nil, errors.New("join token is required")
	}
	u, err := url.Parse(serverURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("agentserver URL must be http(s), got %q", serverURL)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: opts.RootCAs, MinVersion: tls.VersionTLS12}}
	if opts.NetDial != nil {
		tr.DialContext = opts.NetDial
	}
	defer tr.CloseIdleConnections()
	endpoint := strings.TrimSuffix(serverURL, "/") + "/api/v1/join/candidates"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if opts.UserAgent != "" {
		req.Header.Set("User-Agent", opts.UserAgent)
	}
	resp, err := (&http.Client{Transport: tr, Timeout: transport.DialTimeout}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("discover join candidates: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var apiErr struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Error.Code != "" {
			return nil, fmt.Errorf("join discovery failed (%s): %s", apiErr.Error.Code, apiErr.Error.Message)
		}
		return nil, fmt.Errorf("join discovery failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out JoinCandidates
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode join candidates: %w", err)
	}
	if !identity.ValidDomain(out.WorkspaceDomain) {
		return nil, fmt.Errorf("invalid workspace_domain %q in join discovery response", out.WorkspaceDomain)
	}
	if len(out.Candidates) == 0 {
		return nil, errors.New("agentserver returned no relay candidates")
	}
	return &out, nil
}

type probedCandidate struct {
	candidate JoinCandidate
	cert      *pb.RelayCert
	body      *pb.RelayCertBody
	rtt       time.Duration
}

// probeCandidates concurrently probes all candidate relays'
// /.well-known/agentd endpoint (without sending the join token), verifies each
// RelayCert against wsKey, and returns reachable relays sorted by best quality
// (connected first, then lowest RTT, then server preference).
func probeCandidates(ctx context.Context, candidates []JoinCandidate, workspace string, wsKey []byte, opts transport.Options) ([]probedCandidate, error) {
	type result struct {
		p   probedCandidate
		err error
	}
	results := make([]result, len(candidates))
	var wg sync.WaitGroup
	for i, cand := range candidates {
		if cand.Status != "" && cand.Status != "active" {
			results[i].err = fmt.Errorf("relay %s status %s", cand.URL, cand.Status)
			continue
		}
		wg.Add(1)
		go func(idx int, c JoinCandidate) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, transport.DialTimeout)
			defer cancel()
			start := time.Now()
			cert, body, err := FetchRelayCert(pctx, c.URL, workspace, wsKey, opts)
			rtt := time.Since(start)
			if err != nil {
				results[idx].err = fmt.Errorf("%s: %w", c.URL, err)
				return
			}
			results[idx].p = probedCandidate{candidate: c, cert: cert, body: body, rtt: rtt}
		}(i, cand)
	}
	wg.Wait()

	var ok []probedCandidate
	var errs []string
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err.Error())
			continue
		}
		if r.p.body != nil {
			ok = append(ok, r.p)
		}
	}
	if len(ok) == 0 {
		return nil, fmt.Errorf("no reachable relay candidates (%s)", strings.Join(errs, "; "))
	}
	sort.SliceStable(ok, func(i, j int) bool {
		if ok[i].candidate.Connected != ok[j].candidate.Connected {
			return ok[i].candidate.Connected
		}
		if ok[i].rtt != ok[j].rtt {
			return ok[i].rtt < ok[j].rtt
		}
		return ok[i].candidate.Preference < ok[j].candidate.Preference
	})
	return ok, nil
}

// Join enrolls an instance using a one-time join token against agentserver:
//  1. Calls GET <serverURL>/api/v1/join/candidates (read-only, non-consuming).
//  2. Concurrently probes candidate relays' /.well-known/agentd (no token sent)
//     and verifies each RelayCert with workspace_public_key.
//  3. Picks the best reachable relay, presents the join token in the Noise_IK
//     handshake (atomically consuming it once on agentserver), verifies Welcome,
//     and persists state + config.yaml (with no hardcoded single relay).
func Join(ctx context.Context, dir, serverURL, token string, o JoinOptions) (*JoinResult, error) {
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, err := os.Stat(cfgPath); err == nil && !o.Replace {
		return nil, fmt.Errorf("%s already belongs to a workspace; use --replace or another instance (-i)", dir)
	}
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}
	key, _, err := identity.LoadOrCreateKey(KeyPath(dir))
	if err != nil {
		return nil, err
	}
	dialOpts := o.Dial
	if dialOpts.RootCAs == nil {
		if dialOpts.RootCAs, err = tlsutil.RootsWithExtra("AGENTD_EXTRA_ROOTS"); err != nil {
			return nil, err
		}
	}
	if dialOpts.UserAgent == "" {
		dialOpts.UserAgent = "agentd/" + Version
	}

	disc, err := DiscoverJoinCandidates(ctx, serverURL, token, dialOpts)
	if err != nil {
		return nil, err
	}
	wsKey, err := identity.DecodeKey(disc.WorkspacePublicKey)
	if err != nil {
		return nil, fmt.Errorf("workspace_public_key: %w", err)
	}

	candidates := disc.Candidates
	if o.Relay != "" {
		want := strings.TrimSuffix(strings.TrimSpace(o.Relay), "/")
		var filtered []JoinCandidate
		for _, c := range candidates {
			if strings.TrimSuffix(strings.TrimSpace(c.URL), "/") == want {
				filtered = append(filtered, c)
			}
		}
		if len(filtered) == 0 {
			return nil, fmt.Errorf("requested relay %q is not in agentserver candidate pool", o.Relay)
		}
		candidates = filtered
	}

	probed, err := probeCandidates(ctx, candidates, disc.WorkspaceDomain, wsKey, dialOpts)
	if err != nil {
		return nil, err
	}
	chosen := probed[0]

	proposed := o.Name
	if proposed == "" && disc.Name == "" {
		host, _ := os.Hostname()
		proposed = identity.SanitizeLabel(strings.Split(host, ".")[0])
	}
	pub := identity.Public(key)
	conn, sh, err := dialSession(ctx, pub, key, chosen.body, transport.WebSocket, dialOpts, &pb.ClientHello{
		JoinToken:    strings.TrimSpace(token),
		ProposedName: proposed,
		Workspace:    disc.WorkspaceDomain,
	})
	if err != nil {
		var he *session.HelloError
		if errors.As(err, &he) {
			return nil, fmt.Errorf("join refused: %s %s", he.Hello.Status, he.Hello.Message)
		}
		return nil, err
	}
	mux, err := session.NewMux(conn, true)
	if err != nil {
		conn.Close()
		return nil, err
	}
	defer mux.Close()
	ctrl, err := openControl(ctx, mux, key, pub, chosen.body.Identity, disc.WorkspaceDomain)
	if err != nil {
		return nil, err
	}
	ctrl.SetReadDeadline(time.Now().Add(10 * time.Second))
	st := newState()
	for {
		var m pb.ControlMessage
		if err := wire.ReadMsg(ctrl, &m, wire.ControlMsgMax); err != nil {
			return nil, fmt.Errorf("waiting for the welcome: %w", err)
		}
		msg, err := wire.OpenSigned(wsKey, pub, m.GetSigned(), time.Now())
		if err != nil {
			continue
		}
		if w := msg.GetWelcome(); w != nil {
			st.applyWelcome(w, wsKey, disc.WorkspaceDomain)
			break
		}
	}
	if len(st.relays) == 0 {
		for _, p := range probed {
			st.relays = append(st.relays, p.cert)
		}
	}
	if len(st.assigned) == 0 {
		st.assigned = chosen.body.Identity
	}
	name := sh.Name
	if err := writeJoinedConfig(dir, name, disc.WorkspaceDomain, identity.EncodeKey(wsKey)); err != nil {
		return nil, err
	}
	if err := st.save(StatePath(dir)); err != nil {
		return nil, err
	}
	return &JoinResult{
		Name:      name,
		Workspace: disc.WorkspaceDomain,
		Relay:     chosen.body.Name,
		RelayURL:  chosen.candidate.URL,
		Key:       pub,
	}, nil
}

const configTemplate = `# agentd instance configuration. Every field is documented in
# docs/agentd-config.yaml. Enable the roles this machine should play, then
# run: agentd reload (or restart agentd).
apiVersion: agentd/v1
kind: AgentdConfiguration
metadata:
  name: %s
workspace:
  domain: %s
  public_key: "%s"
  relay:
    transport:
      type: ws
      sessions: 1
roles:
  ingress:
    enabled: false
    http: { enabled: true, address: 127.0.0.1, port: 7890 }
    socks5: { enabled: true, address: 127.0.0.1, port: 7891 }
    fallback: direct
  submitter:
    enabled: false
    mcp: { address: 127.0.0.1, port: 7900 }
  egress:
    enabled: false
    policy_source: local
    policies: []
  service:
    enabled: false
    policy_source: local
    servers: []
    policies: []
  executor:
    enabled: false
    policy_source: local
    workdir: %q
    policies: []
`

// writeJoinedConfig writes a fresh config, or updates metadata and workspace
// in an existing one (keeping its roles).
func writeJoinedConfig(dir, name, domain, wsKey string) error {
	path := filepath.Join(dir, "config.yaml")
	if b, err := os.ReadFile(path); err == nil {
		var doc yaml.Node
		if yaml.Unmarshal(b, &doc) == nil && len(doc.Content) > 0 {
			root := doc.Content[0]
			set := func(m *yaml.Node, k, v string) {
				for i := 0; i+1 < len(m.Content); i += 2 {
					if m.Content[i].Value == k {
						m.Content[i+1].Value = v
						return
					}
				}
				m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, &yaml.Node{Kind: yaml.ScalarNode, Value: v})
			}
			del := func(m *yaml.Node, k string) {
				for i := 0; i+1 < len(m.Content); i += 2 {
					if m.Content[i].Value == k {
						m.Content = append(m.Content[:i], m.Content[i+2:]...)
						return
					}
				}
			}
			child := func(m *yaml.Node, k string) *yaml.Node {
				for i := 0; i+1 < len(m.Content); i += 2 {
					if m.Content[i].Value == k {
						return m.Content[i+1]
					}
				}
				n := &yaml.Node{Kind: yaml.MappingNode}
				m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, n)
				return n
			}
			set(child(root, "metadata"), "name", name)
			ws := child(root, "workspace")
			set(ws, "domain", domain)
			set(ws, "public_key", wsKey)
			del(child(ws, "relay"), "url")
			out, err := yaml.Marshal(&doc)
			if err != nil {
				return err
			}
			return atomicfile.WriteFile(path, out, 0o600)
		}
	}
	home, _ := os.UserHomeDir()
	return atomicfile.WriteFile(path, []byte(fmt.Sprintf(configTemplate, name, domain, wsKey, home)), 0o600)
}
