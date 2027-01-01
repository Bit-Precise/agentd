package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"agentd/internal/pgtest"
	"agentd/internal/store"
)

func TestOIDCMultiReplicaStateAndSessionViaPostgres(t *testing.T) {
	ctx := context.Background()
	dbURL := pgtest.NewDB(t)
	st1, err := store.Open(ctx, dbURL, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st1.Close)
	st2, err := store.Open(ctx, dbURL, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st2.Close)

	var provider *httptest.Server
	provider = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": provider.URL + "/authorize",
				"token_endpoint":         provider.URL + "/token",
				"userinfo_endpoint":      provider.URL + "/userinfo",
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "access", "token_type": "Bearer"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{"sub": "oidc-sub", "email": "Admin@Example.com"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer provider.Close()

	cfg := OIDCConfig{Enabled: true, Issuer: provider.URL, ClientID: "client", RedirectURL: "https://agent.test/auth/callback"}
	replicaA := NewOIDCAuth(cfg)
	replicaA.SetStore(st1)
	replicaB := NewOIDCAuth(cfg)
	replicaB.SetStore(st2)
	replicaB.SetIdentityHook(func(_ context.Context, _ OIDCIdentity) (bool, error) { return true, nil })

	// 1. /auth/login hits replica A
	loginRec := httptest.NewRecorder()
	if err := replicaA.Login(loginRec, httptest.NewRequest(http.MethodGet, "/auth/login", nil)); err != nil {
		t.Fatal(err)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatal("missing state in redirect")
	}

	// 2. /auth/callback hits replica B -> must succeed and consume state once
	cbRec := httptest.NewRecorder()
	id, err := replicaB.Callback(cbRec, httptest.NewRequest(http.MethodGet, "/auth/callback?state="+state+"&code=abc", nil))
	if err != nil {
		t.Fatalf("cross-replica callback failed: %v", err)
	}
	if id.Email != "admin@example.com" || !id.InstanceAdmin {
		t.Fatalf("unexpected identity: %+v", id)
	}
	// Replaying the same state must fail.
	if _, err := replicaA.Callback(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/auth/callback?state="+state+"&code=abc", nil)); err == nil {
		t.Fatal("expected replayed state to be rejected")
	}

	// 3. Subsequent authenticated request hits replica A -> session must be valid!
	cookies := cbRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	meReq := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	meReq.AddCookie(cookies[0])
	got, ok := replicaA.Session(meReq)
	if !ok || got.Email != "admin@example.com" || !got.InstanceAdmin {
		t.Fatalf("cross-replica session lookup failed: ok=%v got=%+v", ok, got)
	}

	// 4. Logout on replica B invalidates session on replica A.
	logoutReq := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	logoutReq.AddCookie(cookies[0])
	replicaB.Logout(httptest.NewRecorder(), logoutReq)
	if _, ok := replicaA.Session(meReq); ok {
		t.Fatal("expected session to be invalidated across replicas after logout")
	}
}

func TestOIDCCallbackPersistsUserSubjectInSession(t *testing.T) {
	var provider *httptest.Server
	provider = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": provider.URL + "/authorize",
				"token_endpoint":         provider.URL + "/token",
				"userinfo_endpoint":      provider.URL + "/userinfo",
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "access", "token_type": "Bearer"})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer access" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sub": "oidc-sub", "email": "Admin@Example.com"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer provider.Close()

	oidc := NewOIDCAuth(OIDCConfig{Enabled: true, Issuer: provider.URL, ClientID: "client", RedirectURL: "http://127.0.0.1/callback"})
	oidc.states["state"] = time.Now().Add(time.Minute)
	oidc.SetIdentityHook(func(_ context.Context, _ OIDCIdentity) (bool, error) { return true, nil })
	req := httptest.NewRequest(http.MethodGet, "/auth/callback?state=state&code=code", nil)
	response := httptest.NewRecorder()
	identity, err := oidc.Callback(response, req)
	if err != nil {
		t.Fatal(err)
	}
	if identity.UserSubject != "email|admin@example.com" || !identity.InstanceAdmin {
		t.Fatalf("callback identity: %+v", identity)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("session cookie count: %d", len(cookies))
	}
	sessionRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	sessionRequest.AddCookie(cookies[0])
	got, ok := oidc.Session(sessionRequest)
	if !ok || got.UserSubject != "email|admin@example.com" {
		t.Fatalf("session identity: ok=%v identity=%+v", ok, got)
	}
}
