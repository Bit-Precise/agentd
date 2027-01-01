package control

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"agentd/internal/adminapi"
	"agentd/internal/pgtest"
	"agentd/internal/store"
)

// mutableMemDNS extends memDNS with DNSMutator (UpsertRecord & DeleteRecordsByName)
// and tracks total CreateRecord calls for multi-replica concurrency assertions.
type mutableMemDNS struct {
	memDNS
	creates atomic.Int32
}

func (m *mutableMemDNS) CreateRecord(ctx context.Context, zone string, r DNSRecord) (string, error) {
	m.creates.Add(1)
	return m.memDNS.CreateRecord(ctx, zone, r)
}

func (m *mutableMemDNS) UpsertRecord(ctx context.Context, zone string, r DNSRecord) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if zone != m.zone {
		return "", fmt.Errorf("unknown zone %s", zone)
	}
	if m.records == nil {
		m.records = map[string]DNSRecord{}
	}
	for id, existing := range m.records {
		if strings.EqualFold(existing.Type, r.Type) && strings.EqualFold(existing.Name, r.Name) {
			r.ID = id
			m.records[id] = r
			return id, nil
		}
	}
	m.next++
	r.ID = fmt.Sprint(m.next)
	m.records[r.ID] = r
	return r.ID, nil
}

func (m *mutableMemDNS) DeleteRecordsByName(ctx context.Context, zone, recordType, name string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if zone != m.zone {
		return 0, fmt.Errorf("unknown zone %s", zone)
	}
	deleted := 0
	for id, existing := range m.records {
		if strings.EqualFold(existing.Type, recordType) && strings.EqualFold(existing.Name, name) {
			delete(m.records, id)
			deleted++
		}
	}
	return deleted, nil
}

func TestMultiReplicaAsyncCertAndDNSJobs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Setenv("AGENTSERVER_ADMIN_TOKEN", testAdminToken)

	dbURL := pgtest.NewDB(t)
	stateKey := []byte("0123456789abcdef0123456789abcdef")

	st1, err := store.Open(ctx, dbURL, stateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st1.Close)
	st2, err := store.Open(ctx, dbURL, stateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st2.Close)

	cfg, err := ParseServerConfig([]byte(`
apiVersion: agentd/v1
kind: AgentserverConfiguration
domain: agentsrv.test
listen: 127.0.0.1:0
admin_listen: 127.0.0.1:0
tls: { mode: selfsigned, names: ["127.0.0.1"] }
`))
	if err != nil {
		t.Fatal(err)
	}

	dns := &mutableMemDNS{memDNS: memDNS{zone: "example.test"}}
	eabKey := []byte("multi-replica-one-time-eab-hmac-key")
	ca := newFakeACME(t, map[string][]byte{"multi-kid": eabKey}, &dns.memDNS)
	ca.lookupDelay = 30 * time.Millisecond

	makeIssuers := func(st *store.Store) map[string]Issuer {
		return map[string]Issuer{
			"selfsigned": &SelfSignedIssuer{Store: st},
			"acme-test": &ACMEIssuer{
				Store:           st,
				Directory:       ca.srv.URL + "/directory",
				Email:           "ops@example.test",
				DNS:             dns,
				PropagationWait: 10 * time.Millisecond,
				http:            ca.srv.Client(),
			},
		}
	}

	cfg.DefaultDNSProvider = "acme-test"
	srv1, err := NewServer(ctx, cfg, ServerOptions{Store: st1, Issuers: makeIssuers(st1)})
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(ctx, cfg, ServerOptions{Store: st2, Issuers: makeIssuers(st2)})
	if err != nil {
		t.Fatal(err)
	}

	// Attach one-time EAB to both replicas' ACME issuers.
	for _, s := range []*Server{srv1, srv2} {
		ai := s.Certs.issuers["acme-test"].(*ACMEIssuer)
		ai.EAB = &acme.ExternalAccountBinding{KID: "multi-kid", Key: eabKey}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = srv1.Run(ctx) }()
	go func() { defer wg.Done(); _ = srv2.Run(ctx) }()
	t.Cleanup(func() { cancel(); wg.Wait() })

	cl1, err := adminapi.NewClientWithResponses("http://"+srv1.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+testAdminToken)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	cl2, err := adminapi.NewClientWithResponses("http://"+srv2.AdminAddr().String()+"/api/v1/admin", adminapi.WithRequestEditorFn(func(ctx context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+testAdminToken)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Create workspace on replica-1 and concurrently trigger Reconcile on both replicas.
	base := "multi.example.test"
	if resp, err := cl1.CreateWorkspaceWithResponse(ctx, adminapi.WorkspaceCreate{Name: "multi", BaseDomain: &base}); err != nil || resp.JSON201 == nil {
		t.Fatalf("create workspace: %v %s", err, resp.Body)
	}
	srv1.Certs.Reconcile(ctx)
	srv2.Certs.Reconcile(ctx)

	// Wait for the workspace cert to become ready via the shared PG job queue.
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := st1.GetCert(ctx, "multi")
		if err == nil && c.State == "ready" {
			checkChain(t, ca, c.ChainPEM, "multi.example.test")
			break
		}
		if err == nil && c.State == "failed" {
			t.Fatalf("cert failed: %s", c.LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for multi-replica cert: %+v (%v)", c, err)
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Verify global deduplication + cross-replica advisory lock:
	// - ACME account registered strictly once (single-use EAB was never raced).
	// - No leaked DNS-01 TXT records remain.
	if got := ca.regs(); got != 1 {
		t.Fatalf("ACME registrations across 2 replicas = %d, want 1", got)
	}
	if left := dns.len(); left != 0 {
		t.Fatalf("leaked DNS-01 TXT records = %d, want 0", left)
	}

	// 2. Submit a durable dns.upsert job via replica-2's Admin API and verify execution.
	recType := adminapi.A
	recName := "relay-1.example.test"
	recVal := "203.0.113.10"
	ttl := 300
	upResp, err := cl2.CreateJobWithResponse(ctx, adminapi.AsyncJobCreate{
		Kind:       adminapi.DnsUpsert,
		RecordType: &recType,
		Name:       &recName,
		Content:    &recVal,
		Ttl:        &ttl,
	})
	if err != nil || upResp.JSON202 == nil {
		t.Fatalf("create dns.upsert job: %v %s", err, upResp.Body)
	}
	upJobID := upResp.JSON202.Id

	deadline = time.Now().Add(10 * time.Second)
	for {
		got, err := cl1.GetJobWithResponse(ctx, upJobID)
		if err != nil || got.JSON200 == nil {
			t.Fatalf("get dns.upsert job: %v %s", err, got.Body)
		}
		if got.JSON200.Status == adminapi.AsyncJobStatusSucceeded {
			if got.JSON200.Phase != adminapi.Done {
				t.Fatalf("phase = %s, want done", got.JSON200.Phase)
			}
			break
		}
		if got.JSON200.Status == adminapi.AsyncJobStatusDead {
			t.Fatalf("dns.upsert job died: %v", got.JSON200.LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for dns.upsert job: %+v", got.JSON200)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if dns.len() != 1 {
		t.Fatalf("dns record count after upsert = %d, want 1", dns.len())
	}

	// 3. Submit dns.delete job via replica-1 and verify cleanup.
	delResp, err := cl1.CreateJobWithResponse(ctx, adminapi.AsyncJobCreate{
		Kind:       adminapi.DnsDelete,
		RecordType: &recType,
		Name:       &recName,
	})
	if err != nil || delResp.JSON202 == nil {
		t.Fatalf("create dns.delete job: %v %s", err, delResp.Body)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		got, err := cl2.GetJobWithResponse(ctx, delResp.JSON202.Id)
		if err != nil || got.JSON200 == nil {
			t.Fatalf("get dns.delete job: %v %s", err, got.Body)
		}
		if got.JSON200.Status == adminapi.AsyncJobStatusSucceeded {
			break
		}
		if got.JSON200.Status == adminapi.AsyncJobStatusDead {
			t.Fatalf("dns.delete job died: %v", got.JSON200.LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for dns.delete job: %+v", got.JSON200)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if dns.len() != 0 {
		t.Fatalf("dns record count after delete = %d, want 0", dns.len())
	}

	// 4. List jobs via Admin API and confirm all job kinds are visible.
	listResp, err := cl1.ListJobsWithResponse(ctx, &adminapi.ListJobsParams{})
	if err != nil || listResp.JSON200 == nil || len(*listResp.JSON200) < 3 {
		t.Fatalf("list jobs: %v len=%d", err, len(*listResp.JSON200))
	}
}
