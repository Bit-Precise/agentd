package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"agentd/internal/health"
	"agentd/internal/identity"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

func TestIsLoopbackAddr(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"[::1]:443", true},
		{"localhost:7900", true},
		{"0.0.0.0:53", true},
		{"192.168.1.1:443", false},
		{"relay-1.agent.ucas.cs.ac.cn:443", false},
	} {
		if got := isLoopbackAddr(tc.addr); got != tc.want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestNetcheckHysteresisAndLocalAPIWatch(t *testing.T) {
	wsKey, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r1Key, _ := identity.GenerateKey()
	r2Key, _ := identity.GenerateKey()

	var r1Delay, r2Delay time.Duration
	r1Delay = 40 * time.Millisecond
	r2Delay = 1 * time.Millisecond

	makeRelaySrv := func(name string, pub []byte, delay *time.Duration) (*httptest.Server, *pb.RelayCert) {
		var srv *httptest.Server
		var cert *pb.RelayCert
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if *delay > 0 {
				time.Sleep(*delay)
			}
			b, _ := proto.Marshal(cert)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"relay_cert": base64.RawURLEncoding.EncodeToString(b),
			})
		}))
		t.Cleanup(srv.Close)
		now := time.Now()
		var err error
		cert, err = wire.IssueRelayCert(wsKey, &pb.RelayCertBody{
			Identity:  pub,
			Name:      name,
			Urls:      map[string]string{"ws": srv.URL + "/ws"},
			IssuedAt:  uint64(now.Unix()),
			ExpiresAt: uint64(now.Add(time.Hour).Unix()),
			Workspace: "home.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv, cert
	}

	s1, c1 := makeRelaySrv("relay-slow", identity.Public(r1Key), &r1Delay)
	s2, c2 := makeRelaySrv("relay-fast", identity.Public(r2Key), &r2Delay)

	roots := x509.NewCertPool()
	roots.AddCert(s1.Certificate())
	roots.AddCert(s2.Certificate())

	dir := t.TempDir()
	if err := writeJoinedConfig(dir, "laptop", "home.test", identity.EncodeKey(identity.Public(wsKey))); err != nil {
		t.Fatal(err)
	}
	a, err := New(dir, Options{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	a.state.setRelays([]*pb.RelayCert{c1, c2}, identity.Public(wsKey), "home.test")

	// Start LocalAPI and verify CSRF protection + GET /v1/watch NDJSON + GET /v1/netcheck.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.startLocalAPI(ctx); err != nil {
		t.Fatal(err)
	}
	defer a.apiLn.Close()

	cl := NewLocalClient(dir)

	// 1. CSRF Origin header must be rejected with 403.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://agentd/v1/status", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := cl.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on Origin header, got %d", resp.StatusCode)
	}

	// 2. Watch stream receives initial snapshot and subsequent health event.
	events := make(chan WatchEvent, 8)
	watchCtx, watchCancel := context.WithCancel(ctx)
	go func() {
		_ = cl.Watch(watchCtx, func(ev WatchEvent) { events <- ev })
	}()

	select {
	case ev := <-events:
		if ev.Type != "snapshot" {
			t.Fatalf("first watch event = %q, want snapshot", ev.Type)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial watch snapshot")
	}

	a.health.SetUnhealthy(health.WarnClockSkew, "skew 90s")
	select {
	case ev := <-events:
		if ev.Type != "health" {
			t.Fatalf("second watch event = %q, want health", ev.Type)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for health watch event")
	}
	watchCancel()

	// 3. Netcheck switches from slow relay (40ms) to fast relay (1ms) (>20% & >15ms improvement).
	best, rep := a.probeAllRelays(ctx, identity.Public(r1Key))
	if len(rep.Relays) != 2 || rep.PreferredName != "relay-fast" || string(best) != string(identity.Public(r2Key)) {
		t.Fatalf("expected switch to relay-fast, got preferred=%q relays=%+v", rep.PreferredName, rep.Relays)
	}

	// 4. Hysteresis: when latencies are close (both ~2ms), keep current relay (relay-slow) to avoid ping-pong.
	r1Delay = 3 * time.Millisecond
	r2Delay = 2 * time.Millisecond
	best2, rep2 := a.probeAllRelays(ctx, identity.Public(r1Key))
	if rep2.PreferredName != "relay-slow" || string(best2) != string(identity.Public(r1Key)) {
		t.Fatalf("hysteresis should keep current relay-slow, got preferred=%q relays=%+v", rep2.PreferredName, rep2.Relays)
	}

	// 5. LocalAPI /v1/netcheck returns the report over the unix socket.
	apiRep, err := cl.Netcheck(ctx)
	if err != nil || len(apiRep.Relays) != 2 {
		t.Fatalf("localapi netcheck: %v %+v", err, apiRep)
	}
	_ = tls.VersionTLS12
}

func TestPickRelayReconnectSkipsUnreachableCandidates(t *testing.T) {
	wsKey, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rDead1, _ := identity.GenerateKey()
	rDead2, _ := identity.GenerateKey()
	rAlive, _ := identity.GenerateKey()

	var aliveCert *pb.RelayCert
	aliveSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := proto.Marshal(aliveCert)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"relay_cert": base64.RawURLEncoding.EncodeToString(b),
		})
	}))
	defer aliveSrv.Close()

	// Closed servers simulate unreachable relays (connection refused immediately).
	deadSrv1 := httptest.NewTLSServer(http.NotFoundHandler())
	deadURL1 := deadSrv1.URL
	deadSrv1.Close()
	deadSrv2 := httptest.NewTLSServer(http.NotFoundHandler())
	deadURL2 := deadSrv2.URL
	deadSrv2.Close()

	now := time.Now()
	makeCert := func(name string, pub []byte, baseURL string) *pb.RelayCert {
		c, err := wire.IssueRelayCert(wsKey, &pb.RelayCertBody{
			Identity:  pub,
			Name:      name,
			Urls:      map[string]string{"ws": baseURL + "/ws"},
			IssuedAt:  uint64(now.Unix()),
			ExpiresAt: uint64(now.Add(time.Hour).Unix()),
			Workspace: "home.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cDead1 := makeCert("relay-dead-1", identity.Public(rDead1), deadURL1)
	cDead2 := makeCert("relay-dead-2", identity.Public(rDead2), deadURL2)
	aliveCert = makeCert("relay-alive", identity.Public(rAlive), aliveSrv.URL)

	roots := x509.NewCertPool()
	roots.AddCert(aliveSrv.Certificate())

	dir := t.TempDir()
	if err := writeJoinedConfig(dir, "dev-nj", "home.test", identity.EncodeKey(identity.Public(wsKey))); err != nil {
		t.Fatal(err)
	}
	a, err := New(dir, Options{RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	// Put unreachable relays first in the roster AND mark relay-alive with stale
	// failures >= 3 (as if it had just gone through a rolling restart).
	a.state.setRelays([]*pb.RelayCert{cDead1, cDead2, aliveCert}, identity.Public(wsKey), "home.test")
	failures := map[string]int{
		string(identity.Public(rAlive)): 3,
	}

	ctx := context.Background()
	_, body, err := a.pickRelay(ctx, a.config(), failures, true)
	if err != nil {
		t.Fatalf("pickRelay(probeLive=true) failed: %v", err)
	}
	if body.Name != "relay-alive" {
		t.Fatalf("pickRelay picked %q, want relay-alive", body.Name)
	}
	if failures[string(identity.Public(rAlive))] != 0 {
		t.Fatalf("expected stale failure counter for relay-alive to be cleared, got %d", failures[string(identity.Public(rAlive))])
	}

	// When ALL candidate relays are unreachable, pickRelay returns an error
	// immediately instead of returning a dead candidate for slow dial retries.
	aliveSrv.Close()
	_, _, err = a.pickRelay(ctx, a.config(), failures, true)
	if err == nil {
		t.Fatal("expected error when all relays are unreachable during reconnect netcheck")
	}
}
