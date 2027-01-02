package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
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
		peers := a.C.RelayConnectedPeers(r.Name)
		out.ConnectedPeers = &peers
		if rtts := a.C.RelayPeerRTTs(r.Name); len(rtts) > 0 {
			out.PeerRttMs = &rtts
		}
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

// normalizeRelayEndpoint resolves a relay's canonical hostname (`domain`) and
// external HTTPS base URL (`url`, preserving non-443 ports such as :10062 or
// :7443) from optional domain (accepting "host" or "host:port"), port, and url
// inputs.
func normalizeRelayEndpoint(rawDomain string, port *int, rawURL *string) (domain string, baseURL string, err error) {
	domInput := strings.TrimSpace(rawDomain)
	var inlinePort int
	if strings.Contains(domInput, ":") {
		h, pStr, serr := net.SplitHostPort(domInput)
		if serr != nil {
			return "", "", fmt.Errorf("domain must be a valid hostname or host:port: %w", serr)
		}
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid port %q in domain", pStr)
		}
		domInput = h
		inlinePort = p
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domInput), "."))
	if !identity.ValidDomain(domain) {
		return "", "", errors.New("domain must be a valid hostname")
	}

	resolvedPort := inlinePort
	if port != nil {
		if *port < 1 || *port > 65535 {
			return "", "", errors.New("port must be between 1 and 65535")
		}
		if inlinePort != 0 && inlinePort != *port {
			return "", "", fmt.Errorf("conflicting ports: domain has :%d but port=%d", inlinePort, *port)
		}
		resolvedPort = *port
	}

	if rawURL != nil && strings.TrimSpace(*rawURL) != "" {
		u, uerr := url.Parse(strings.TrimSpace(*rawURL))
		if uerr != nil || u.Scheme != "https" || u.Hostname() == "" {
			return "", "", errors.New("url must be a valid https URL")
		}
		if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return "", "", errors.New("url must be a base https URL without path, query, or fragment")
		}
		uHost := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if uHost != domain {
			return "", "", fmt.Errorf("url host %q does not match domain %q", uHost, domain)
		}
		uPort := 443
		if ps := u.Port(); ps != "" {
			p, perr := strconv.Atoi(ps)
			if perr != nil || p < 1 || p > 65535 {
				return "", "", fmt.Errorf("invalid port %q in url", ps)
			}
			uPort = p
		}
		if resolvedPort != 0 && resolvedPort != uPort {
			return "", "", fmt.Errorf("conflicting ports: url has :%d but port=%d", uPort, resolvedPort)
		}
		resolvedPort = uPort
	}

	if resolvedPort == 0 || resolvedPort == 443 {
		return domain, "https://" + domain, nil
	}
	return domain, fmt.Sprintf("https://%s:%d", domain, resolvedPort), nil
}

func (a *Admin) RegisterRelay(ctx context.Context, req adminapi.RegisterRelayRequestObject) (adminapi.RegisterRelayResponseObject, error) {
	b := req.Body
	if b == nil || !identity.ValidLabel(b.Name) {
		return adminapi.RegisterRelay400JSONResponse{BadRequestJSONResponse: badRequest("relay name must be an RFC 1123 label")}, nil
	}
	domain, relayURL, err := normalizeRelayEndpoint(b.Domain, b.Port, b.Url)
	if err != nil {
		return adminapi.RegisterRelay400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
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
		URL:        relayURL,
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
func (a *Admin) UpdateRelay(ctx context.Context, req adminapi.UpdateRelayRequestObject) (adminapi.UpdateRelayResponseObject, error) {
	if req.Body == nil {
		return adminapi.UpdateRelay400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	cur, err := a.resolveRelay(ctx, req.RelayId)
	if err != nil {
		return adminapi.UpdateRelay404JSONResponse{NotFoundJSONResponse: notFoundErr("relay")}, nil
	}
	rawDom := cur.Domain
	if rawDom == "" {
		rawDom = RelayHost(cur.URL)
	}
	if req.Body.Domain != nil && strings.TrimSpace(*req.Body.Domain) != "" {
		rawDom = *req.Body.Domain
	}
	// Preserve existing port when caller updates other fields without touching port/url/domain.
	port := req.Body.Port
	rawURL := req.Body.Url
	if port == nil && (rawURL == nil || strings.TrimSpace(*rawURL) == "") && !strings.Contains(rawDom, ":") {
		if u, uerr := url.Parse(cur.URL); uerr == nil && u.Port() != "" {
			if p, perr := strconv.Atoi(u.Port()); perr == nil && p >= 1 && p <= 65535 {
				port = &p
			}
		}
	}
	domain, relayURL, err := normalizeRelayEndpoint(rawDom, port, rawURL)
	if err != nil {
		return adminapi.UpdateRelay400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
	}
	if !strings.EqualFold(domain, cur.Domain) {
		if a.C.certs != nil {
			if err := a.C.certs.ValidateDomainReady(ctx, domain); err != nil {
				return adminapi.UpdateRelay409JSONResponse(apiErr("DOMAIN_NOT_READY", err.Error())), nil
			}
		}
		if existing, err := a.C.st.ListRelays(ctx); err == nil {
			for _, er := range existing {
				if er.Name == cur.Name {
					continue
				}
				erDom := er.Domain
				if erDom == "" {
					erDom = RelayHost(er.URL)
				}
				if strings.EqualFold(erDom, domain) {
					return adminapi.UpdateRelay409JSONResponse(apiErr("NAME_TAKEN", "domain is already assigned to relay "+er.Name)), nil
				}
			}
		}
	}
	tr := cur.Transports
	if req.Body.Transports != nil && len(*req.Body.Transports) > 0 {
		tr = *req.Body.Transports
	}
	stun := cur.STUN
	if req.Body.Stun != nil {
		stun = *req.Body.Stun
	}
	updated, err := a.C.st.UpdateRelay(ctx, store.Relay{
		Name:       cur.Name,
		Domain:     domain,
		URL:        relayURL,
		Transports: tr,
		STUN:       stun,
	})
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(domain, cur.Domain) && a.C.certs != nil {
		a.C.certs.EnsureRelay(context.Background(), updated, false)
	}
	// Broadcast refreshed roster (new peer URL) and re-issue workspace RelayCerts
	// so every relay, edge, and online node learns the updated port immediately.
	go a.C.BroadcastRoster(context.Background())
	go a.C.NotifyAllWorkspacesChanged(context.Background())
	return adminapi.UpdateRelay200JSONResponse(a.apiRelay(ctx, updated)), nil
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

// ---------------------------------------------------------------- edge resources

func normalizeEdgeInternalURL(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	v = strings.TrimPrefix(v, "tls://")
	v = strings.TrimPrefix(v, "https://")
	v = strings.TrimPrefix(v, "tcp://")
	v = strings.TrimSuffix(v, "/")
	host, portStr, err := net.SplitHostPort(v)
	if err != nil {
		return "", fmt.Errorf("internal_url must be host:port: %w", err)
	}
	if strings.TrimSpace(host) == "" {
		return "", errors.New("internal_url host must not be empty")
	}
	p, perr := strconv.Atoi(portStr)
	if perr != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid port %q in internal_url", portStr)
	}
	return net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), portStr), nil
}

func (a *Admin) apiEdge(e store.Edge) adminapi.Edge {
	connected, since := a.C.EdgeConnected(e.Name)
	var status adminapi.EdgeStatus
	switch {
	case len(e.PublicKey) == 0:
		status = adminapi.EdgeStatusRegistering
	case !connected:
		if e.Status == "registering" || e.Status == "draining" || e.Status == "disabled" {
			status = adminapi.EdgeStatus(e.Status)
		} else {
			status = adminapi.EdgeStatusFailed
		}
	default:
		status = adminapi.EdgeStatusActive
	}
	out := adminapi.Edge{
		Id:          idFor("edge", e.Name),
		Name:        e.Name,
		InternalUrl: e.InternalURL,
		Connected:   connected,
		Status:      status,
	}
	if len(e.PublicKey) > 0 {
		pk := wireKey(e.PublicKey)
		out.PublicKey = &pk
	}
	if connected {
		out.ConnectedSince = &since
		relays := a.C.EdgeConnectedRelays(e.Name)
		out.ConnectedRelays = &relays
		if rtts := a.C.EdgeRelayRTTs(e.Name); len(rtts) > 0 {
			out.RelayRttMs = &rtts
		}
	}
	return out
}

func (a *Admin) resolveEdge(ctx context.Context, id string) (store.Edge, error) {
	if e, err := a.C.st.GetEdge(ctx, id); err == nil {
		return e, nil
	}
	es, err := a.C.st.ListEdges(ctx)
	if err != nil {
		return store.Edge{}, err
	}
	for _, e := range es {
		if idFor("edge", e.Name) == id {
			return e, nil
		}
	}
	return store.Edge{}, store.ErrNotFound
}

func (a *Admin) ListEdges(ctx context.Context, _ adminapi.ListEdgesRequestObject) (adminapi.ListEdgesResponseObject, error) {
	es, err := a.C.st.ListEdges(ctx)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListEdges200JSONResponse{}
	for _, e := range es {
		out = append(out, a.apiEdge(e))
	}
	return out, nil
}

func (a *Admin) RegisterEdge(ctx context.Context, req adminapi.RegisterEdgeRequestObject) (adminapi.RegisterEdgeResponseObject, error) {
	b := req.Body
	if b == nil || !identity.ValidLabel(b.Name) {
		return adminapi.RegisterEdge400JSONResponse{BadRequestJSONResponse: badRequest("edge name must be an RFC 1123 label")}, nil
	}
	internalURL := ""
	if b.InternalUrl != nil {
		u, err := normalizeEdgeInternalURL(*b.InternalUrl)
		if err != nil {
			return adminapi.RegisterEdge400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
		}
		internalURL = u
	}
	ttl, err := parseTTL(b.Ttl, 24*time.Hour)
	if err != nil || ttl <= 0 {
		return adminapi.RegisterEdge400JSONResponse{BadRequestJSONResponse: badRequest("invalid ttl duration")}, nil
	}
	e := store.Edge{
		Name:        b.Name,
		InternalURL: internalURL,
		Status:      "registering",
	}
	if err := a.C.st.CreateEdge(ctx, e); err != nil {
		code, c := classify(err)
		if code == 409 {
			if c == "CONFLICT" {
				c = "NAME_TAKEN"
			}
			return adminapi.RegisterEdge409JSONResponse(apiErr(c, err.Error())), nil
		}
		return nil, err
	}
	plain := randomToken()
	exp := time.Now().Add(ttl)
	tok := store.EdgeToken{
		ID:        uuid.NewString(),
		EdgeName:  b.Name,
		Hash:      store.HashToken(plain),
		ExpiresAt: exp,
	}
	if err := a.C.st.CreateEdgeToken(ctx, tok); err != nil {
		return nil, err
	}
	e, _ = a.C.st.GetEdge(ctx, b.Name)
	view := a.apiEdge(e)
	return adminapi.RegisterEdge201JSONResponse{
		Id:              view.Id,
		Name:            view.Name,
		PublicKey:       view.PublicKey,
		InternalUrl:     view.InternalUrl,
		Connected:       view.Connected,
		Status:          view.Status,
		ConnectedSince:  view.ConnectedSince,
		ConnectedRelays: view.ConnectedRelays,
		RelayRttMs:      view.RelayRttMs,
		JoinToken:       plain,
		TokenExpiresAt:  exp,
	}, nil
}

func (a *Admin) GetEdge(ctx context.Context, req adminapi.GetEdgeRequestObject) (adminapi.GetEdgeResponseObject, error) {
	e, err := a.resolveEdge(ctx, req.EdgeId)
	if err != nil {
		return adminapi.GetEdge404JSONResponse{NotFoundJSONResponse: notFoundErr("edge")}, nil
	}
	return adminapi.GetEdge200JSONResponse(a.apiEdge(e)), nil
}

func (a *Admin) UpdateEdge(ctx context.Context, req adminapi.UpdateEdgeRequestObject) (adminapi.UpdateEdgeResponseObject, error) {
	if req.Body == nil {
		return adminapi.UpdateEdge400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	cur, err := a.resolveEdge(ctx, req.EdgeId)
	if err != nil {
		return adminapi.UpdateEdge404JSONResponse{NotFoundJSONResponse: notFoundErr("edge")}, nil
	}
	internalURL := cur.InternalURL
	if req.Body.InternalUrl != nil {
		u, uerr := normalizeEdgeInternalURL(*req.Body.InternalUrl)
		if uerr != nil {
			return adminapi.UpdateEdge400JSONResponse{BadRequestJSONResponse: badRequest(uerr.Error())}, nil
		}
		internalURL = u
	}
	updated, err := a.C.st.UpdateEdge(ctx, cur.Name, internalURL)
	if err != nil {
		return nil, err
	}
	go a.C.BroadcastRoster(context.Background())
	return adminapi.UpdateEdge200JSONResponse(a.apiEdge(updated)), nil
}

func (a *Admin) RemoveEdge(ctx context.Context, req adminapi.RemoveEdgeRequestObject) (adminapi.RemoveEdgeResponseObject, error) {
	e, err := a.resolveEdge(ctx, req.EdgeId)
	if err != nil {
		return adminapi.RemoveEdge404JSONResponse{NotFoundJSONResponse: notFoundErr("edge")}, nil
	}
	if connected, _ := a.C.EdgeConnected(e.Name); connected {
		return adminapi.RemoveEdge409JSONResponse(apiErr("EDGE_IN_USE", "edge is still connected")), nil
	}
	if err := a.C.st.DeleteEdge(ctx, e.Name); err != nil {
		return nil, err
	}
	go a.C.BroadcastRoster(context.Background())
	go a.C.NotifyAllWorkspacesChanged(context.Background())
	return adminapi.RemoveEdge204Response{}, nil
}

func (a *Admin) ListEdgeTokens(ctx context.Context, _ adminapi.ListEdgeTokensRequestObject) (adminapi.ListEdgeTokensResponseObject, error) {
	ts, err := a.C.st.ListEdgeTokens(ctx)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListEdgeTokens200JSONResponse{}
	for _, t := range ts {
		out = append(out, adminapi.EdgeToken{
			Id:        idFor("edge-token", t.ID),
			EdgeId:    ptr(idFor("edge", t.EdgeName)),
			EdgeName:  t.EdgeName,
			ExpiresAt: t.ExpiresAt,
			CreatedAt: t.CreatedAt,
			Status:    adminapi.EdgeTokenStatus("active"),
		})
	}
	return out, nil
}

func (a *Admin) CreateEdgeToken(ctx context.Context, req adminapi.CreateEdgeTokenRequestObject) (adminapi.CreateEdgeTokenResponseObject, error) {
	e, err := a.resolveEdge(ctx, req.EdgeId)
	if err != nil {
		return adminapi.CreateEdgeToken404JSONResponse{NotFoundJSONResponse: notFoundErr("edge")}, nil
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
	t := store.EdgeToken{ID: uuid.NewString(), EdgeName: e.Name, Hash: store.HashToken(plain), ExpiresAt: now.Add(ttl)}
	if err := a.C.st.CreateEdgeToken(ctx, t); err != nil {
		return nil, err
	}
	return adminapi.CreateEdgeToken201JSONResponse{
		Id:        idFor("edge-token", t.ID),
		EdgeId:    ptr(idFor("edge", e.Name)),
		EdgeName:  e.Name,
		ExpiresAt: t.ExpiresAt,
		CreatedAt: now,
		Status:    adminapi.EdgeTokenStatus("active"),
		Token:     plain,
	}, nil
}

func (a *Admin) RevokeEdgeToken(ctx context.Context, req adminapi.RevokeEdgeTokenRequestObject) (adminapi.RevokeEdgeTokenResponseObject, error) {
	ts, _ := a.C.st.ListEdgeTokens(ctx)
	for _, t := range ts {
		if t.ID == req.TokenId || idFor("edge-token", t.ID) == req.TokenId {
			if err := a.C.st.DeleteEdgeToken(ctx, t.ID); err != nil {
				return nil, err
			}
			return adminapi.RevokeEdgeToken204Response{}, nil
		}
	}
	return adminapi.RevokeEdgeToken404JSONResponse{NotFoundJSONResponse: notFoundErr("edge token")}, nil
}
