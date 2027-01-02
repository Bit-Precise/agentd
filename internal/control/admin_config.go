package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"agentd/internal/adminapi"
	"agentd/internal/identity"
	"agentd/internal/routes"
	"agentd/internal/store"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

func apiMatches(ms []*pb.Match) []adminapi.Match {
	out := make([]adminapi.Match, 0, len(ms))
	for _, m := range ms {
		kind := "domain"
		if m.Kind == pb.Match_SUFFIX {
			kind = "suffix"
		}
		out = append(out, adminapi.Match{Kind: adminapi.MatchKind(kind), Value: m.Value})
	}
	return out
}
func apiRoute(ws string, r routes.Route) adminapi.Route {
	protos := make([]adminapi.Proto, 0, len(r.Protos))
	for _, p := range r.Protos {
		if p == pb.Proto_PROTO_SSH {
			protos = append(protos, adminapi.ProtoSsh)
		} else {
			protos = append(protos, adminapi.ProtoTls)
		}
	}
	return adminapi.Route{Id: idFor("route", ws+"/"+r.ID), From: r.From, Proto: protos, Domains: apiMatches(r.Domains), To: r.To, Status: adminapi.RouteStatus("active")}
}
func routeFromAPI(w adminapi.RouteWrite) (routes.Route, error) {
	r := routes.Route{From: w.From, To: w.To}
	if w.Proto != nil {
		for _, p := range *w.Proto {
			pp, err := ProtoFromName(string(p))
			if err != nil {
				return r, err
			}
			r.Protos = append(r.Protos, pp)
		}
	}
	for _, m := range w.Domains {
		kind := pb.Match_DOMAIN
		if m.Kind == adminapi.Suffix {
			kind = pb.Match_SUFFIX
		}
		r.Domains = append(r.Domains, &pb.Match{Kind: kind, Value: strings.ToLower(strings.TrimSuffix(m.Value, "."))})
	}
	return r, r.Validate()
}
func apiTable(ws string, t routes.Table) adminapi.RouteTable {
	out := adminapi.RouteTable{Version: int(t.Version), Default: adminapi.RouteTableDefault(t.Default), Routes: []adminapi.Route{}}
	for _, r := range t.Routes {
		out.Routes = append(out.Routes, apiRoute(ws, r))
	}
	return out
}

func (a *Admin) workspaceFor(ctx context.Context, id string) (store.Workspace, error) {
	return a.resolveWorkspace(ctx, id)
}

func statementFromAPI(w adminapi.PolicyStatementWrite) (json.RawMessage, error) {
	b, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	var st Statement
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(st)
}
func apiStatement(r store.PolicyRecord) adminapi.PolicyStatement {
	var out adminapi.PolicyStatement
	_ = json.Unmarshal(r.Statement, &out)
	out.Id = idFor("policy", r.ID)
	out.Status = adminapi.PolicyStatus("active")
	if out.Subjects == nil {
		out.Subjects = []string{}
	}
	return out
}

// ---------------------------------------------------------------- relay resources

func (a *Admin) apiRelay(ctx context.Context, r store.Relay) adminapi.Relay {
	connected, since := a.C.RelayConnected(r.Name)
	leaseReady := a.C.RelayReady(r.Name)
	domain := r.Domain
	if domain == "" {
		domain = RelayHost(r.URL)
	}
	var status adminapi.RelayStatus
	ready := false
	switch {
	case len(r.PublicKey) == 0:
		status = adminapi.RelayStatusRegistering
	case !connected:
		if r.Status == "registering" || r.Status == "cert_pending" {
			status = adminapi.RelayStatus(r.Status)
		} else {
			status = adminapi.RelayStatusFailed
		}
	case !leaseReady:
		status = adminapi.RelayStatusCertPending
	default:
		status = adminapi.RelayStatusActive
		ready = true
	}
	out := adminapi.Relay{
		Id:        idFor("relay", r.Name),
		Name:      r.Name,
		Domain:    domain,
		Url:       r.URL,
		Connected: connected,
		Ready:     ready,
		Status:    status,
	}
	if len(r.PublicKey) > 0 {
		pk := wireKey(r.PublicKey)
		out.PublicKey = &pk
	}
	if r.LastError != "" {
		out.LastError = &r.LastError
	}
	if len(r.Transports) > 0 {
		tr := r.Transports
		out.Transports = &tr
	}
	if r.STUN != "" {
		out.Stun = &r.STUN
	}
	if connected {
		out.ConnectedSince = &since
	}
	wss, _ := a.C.st.WorkspacesOfRelay(ctx, r.Name)
	online := 0
	for _, ws := range wss {
		online += a.C.OnlineCount(ws.Name)
	}
	out.NodesOnline = &online
	return out
}
func wireKey(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func (a *Admin) ListRelays(ctx context.Context, _ adminapi.ListRelaysRequestObject) (adminapi.ListRelaysResponseObject, error) {
	rs, err := a.C.st.ListRelays(ctx)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListRelays200JSONResponse{}
	for _, r := range rs {
		out = append(out, a.apiRelay(ctx, r))
	}
	return out, nil
}
func (a *Admin) RegisterRelay(ctx context.Context, req adminapi.RegisterRelayRequestObject) (adminapi.RegisterRelayResponseObject, error) {
	b := req.Body
	if b == nil || !identity.ValidLabel(b.Name) {
		return adminapi.RegisterRelay400JSONResponse{BadRequestJSONResponse: badRequest("relay name must be an RFC 1123 label")}, nil
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b.Domain), "."))
	if !identity.ValidDomain(domain) {
		return adminapi.RegisterRelay400JSONResponse{BadRequestJSONResponse: badRequest("domain must be a valid hostname")}, nil
	}
	ttl, err := parseTTL(b.Ttl, 24*time.Hour)
	if err != nil || ttl <= 0 {
		return adminapi.RegisterRelay400JSONResponse{BadRequestJSONResponse: badRequest("invalid ttl duration")}, nil
	}
	// Hard gate: target relay domain MUST match a ready InstanceDomain (both DNS provider & certificate issuer ready).
	if a.C.certs != nil {
		if err := a.C.certs.ValidateDomainReady(ctx, domain); err != nil {
			return adminapi.RegisterRelay409JSONResponse(apiErr("DOMAIN_NOT_READY", err.Error())), nil
		}
	}
	// Ensure no other relay already uses this domain.
	if existing, err := a.C.st.ListRelays(ctx); err == nil {
		for _, er := range existing {
			erDom := er.Domain
			if erDom == "" {
				erDom = RelayHost(er.URL)
			}
			if strings.EqualFold(erDom, domain) {
				return adminapi.RegisterRelay409JSONResponse(apiErr("NAME_TAKEN", "domain is already assigned to relay "+er.Name)), nil
			}
		}
	}
	tr := DefaultTransports
	if b.Transports != nil && len(*b.Transports) > 0 {
		tr = *b.Transports
	}
	stun := ""
	if b.Stun != nil {
		stun = *b.Stun
	}
	r := store.Relay{
		Name:       b.Name,
		Domain:     domain,
		URL:        "https://" + domain,
		Transports: tr,
		STUN:       stun,
		Status:     "registering",
		Ready:      false,
	}
	if err := a.C.st.CreateRelay(ctx, r); err != nil {
		code, c := classify(err)
		if code == 409 {
			if c == "CONFLICT" {
				c = "NAME_TAKEN"
			}
			return adminapi.RegisterRelay409JSONResponse(apiErr(c, err.Error())), nil
		}
		return nil, err
	}
	plain := randomToken()
	exp := time.Now().Add(ttl)
	tok := store.RelayToken{
		ID:        uuid.NewString(),
		RelayName: b.Name,
		Hash:      store.HashToken(plain),
		ExpiresAt: exp,
	}
	if err := a.C.st.CreateRelayToken(ctx, tok); err != nil {
		return nil, err
	}
	r, _ = a.C.st.GetRelay(ctx, b.Name)
	if a.C.certs != nil {
		a.C.certs.EnsureRelay(context.Background(), r, false)
	}
	view := a.apiRelay(ctx, r)
	return adminapi.RegisterRelay201JSONResponse{
		Id:             view.Id,
		Name:           view.Name,
		Domain:         view.Domain,
		PublicKey:      view.PublicKey,
		Url:            view.Url,
		Transports:     view.Transports,
		Stun:           view.Stun,
		Connected:      view.Connected,
		Ready:          view.Ready,
		Status:         view.Status,
		LastError:      view.LastError,
		ConnectedSince: view.ConnectedSince,
		NodesOnline:    view.NodesOnline,
		JoinToken:      plain,
		TokenExpiresAt: exp,
	}, nil
}
func (a *Admin) resolveRelay(ctx context.Context, id string) (store.Relay, error) {
	if r, err := a.C.st.GetRelay(ctx, id); err == nil {
		return r, nil
	}
	rs, err := a.C.st.ListRelays(ctx)
	if err != nil {
		return store.Relay{}, err
	}
	for _, r := range rs {
		if idFor("relay", r.Name) == id {
			return r, nil
		}
	}
	return store.Relay{}, store.ErrNotFound
}
func (a *Admin) GetRelay(ctx context.Context, req adminapi.GetRelayRequestObject) (adminapi.GetRelayResponseObject, error) {
	r, err := a.resolveRelay(ctx, req.RelayId)
	if err != nil {
		return adminapi.GetRelay404JSONResponse{NotFoundJSONResponse: notFoundErr("relay")}, nil
	}
	return adminapi.GetRelay200JSONResponse(a.apiRelay(ctx, r)), nil
}
func (a *Admin) RemoveRelay(ctx context.Context, req adminapi.RemoveRelayRequestObject) (adminapi.RemoveRelayResponseObject, error) {
	r, err := a.resolveRelay(ctx, req.RelayId)
	if err != nil {
		return adminapi.RemoveRelay404JSONResponse{NotFoundJSONResponse: notFoundErr("relay")}, nil
	}
	if connected, _ := a.C.RelayConnected(r.Name); connected {
		return adminapi.RemoveRelay409JSONResponse(apiErr("RELAY_IN_USE", "relay is still connected")), nil
	}
	if err := a.C.st.DeleteRelay(ctx, r.Name); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return adminapi.RemoveRelay409JSONResponse(apiErr("RELAY_IN_USE", err.Error())), nil
		}
		return nil, err
	}
	return adminapi.RemoveRelay204Response{}, nil
}
func (a *Admin) ListRelayCerts(ctx context.Context, req adminapi.ListRelayCertsRequestObject) (adminapi.ListRelayCertsResponseObject, error) {
	r, err := a.resolveRelay(ctx, req.RelayId)
	if err != nil {
		return adminapi.ListRelayCerts404JSONResponse{NotFoundJSONResponse: notFoundErr("relay")}, nil
	}
	wss, _ := a.C.st.ListWorkspaces(ctx)
	out := adminapi.ListRelayCerts200JSONResponse{}
	for _, ws := range wss {
		c, err := a.C.relayCert(ws, r)
		if err != nil {
			continue
		}
		rb, _ := wire.DecodeRelayCert(c)
		raw, _ := proto.Marshal(c)
		out = append(out, adminapi.RelayCert{Id: idFor("relay-cert", r.Name+"/"+ws.Name), RelayId: idFor("relay", r.Name), WorkspaceId: idFor("workspace", ws.Name), IssuedAt: time.Unix(int64(rb.IssuedAt), 0), ExpiresAt: time.Unix(int64(rb.ExpiresAt), 0), State: adminapi.CertificateStateReady, Cert: base64.RawURLEncoding.EncodeToString(raw)})
	}
	return out, nil
}
func (a *Admin) ListRelayTokens(ctx context.Context, _ adminapi.ListRelayTokensRequestObject) (adminapi.ListRelayTokensResponseObject, error) {
	ts, err := a.C.st.ListRelayTokens(ctx)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListRelayTokens200JSONResponse{}
	for _, t := range ts {
		out = append(out, adminapi.RelayToken{
			Id:        idFor("relay-token", t.ID),
			RelayId:   ptr(idFor("relay", t.RelayName)),
			RelayName: t.RelayName,
			ExpiresAt: t.ExpiresAt,
			CreatedAt: t.CreatedAt,
			Status:    adminapi.RelayTokenStatus("active"),
		})
	}
	return out, nil
}
func (a *Admin) CreateRelayToken(ctx context.Context, req adminapi.CreateRelayTokenRequestObject) (adminapi.CreateRelayTokenResponseObject, error) {
	r, err := a.resolveRelay(ctx, req.RelayId)
	if err != nil {
		return adminapi.CreateRelayToken404JSONResponse{NotFoundJSONResponse: notFoundErr("relay")}, nil
	}
	var p *string
	if req.Body != nil {
		p = req.Body.Ttl
	}
	ttl, err := parseTTL(p, 24*time.Hour)
	if err != nil || ttl <= 0 {
		return nil, err
	}
	plain := randomToken()
	now := time.Now()
	t := store.RelayToken{ID: uuid.NewString(), RelayName: r.Name, Hash: store.HashToken(plain), ExpiresAt: now.Add(ttl)}
	if err := a.C.st.CreateRelayToken(ctx, t); err != nil {
		return nil, err
	}
	return adminapi.CreateRelayToken201JSONResponse{
		Id:        idFor("relay-token", t.ID),
		RelayId:   ptr(idFor("relay", r.Name)),
		RelayName: r.Name,
		ExpiresAt: t.ExpiresAt,
		CreatedAt: now,
		Status:    adminapi.RelayTokenStatus("active"),
		Token:     plain,
	}, nil
}
func (a *Admin) RevokeRelayToken(ctx context.Context, req adminapi.RevokeRelayTokenRequestObject) (adminapi.RevokeRelayTokenResponseObject, error) {
	ts, _ := a.C.st.ListRelayTokens(ctx)
	for _, t := range ts {
		if t.ID == req.TokenId || idFor("relay-token", t.ID) == req.TokenId {
			if err := a.C.st.DeleteRelayToken(ctx, t.ID); err != nil {
				return nil, err
			}
			return adminapi.RevokeRelayToken204Response{}, nil
		}
	}
	return adminapi.RevokeRelayToken404JSONResponse{NotFoundJSONResponse: notFoundErr("relay token")}, nil
}
