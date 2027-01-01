package control

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"agentd/internal/adminapi"
	"agentd/internal/identity"
	"agentd/internal/routes"
	"agentd/internal/store"
	"agentd/internal/userapi"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

var _ userapi.StrictServerInterface = (*Admin)(nil)

func userWorkspace(ctx context.Context, a *Admin, id string, allowed ...store.WorkspaceRole) (store.Workspace, bool) {
	ws, err := a.resolveWorkspace(ctx, id)
	if err != nil {
		return store.Workspace{}, false
	}
	role, ok := userRole(ctx, a, ws.Name)
	if !ok {
		return store.Workspace{}, false
	}
	for _, want := range allowed {
		if role == want {
			return ws, true
		}
	}
	return store.Workspace{}, false
}

func userWorkspaceNotFound() adminapi.NotFoundJSONResponse {
	return notFoundErr("workspace")
}

// ---------------------------------------------------------------- workspaces

func (a *Admin) ListMyWorkspaces(ctx context.Context, _ userapi.ListMyWorkspacesRequestObject) (userapi.ListMyWorkspacesResponseObject, error) {
	wss, err := a.C.st.ListWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	out := userapi.ListMyWorkspaces200JSONResponse{}
	for _, ws := range wss {
		if _, ok := userRole(ctx, a, ws.Name); ok {
			out = append(out, a.apiWorkspace(ctx, ws))
		}
	}
	return out, nil
}

func (a *Admin) GetMyWorkspace(ctx context.Context, req userapi.GetMyWorkspaceRequestObject) (userapi.GetMyWorkspaceResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.GetMyWorkspace404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	return userapi.GetMyWorkspace200JSONResponse(a.apiWorkspace(ctx, ws)), nil
}

// ---------------------------------------------------------------- members

func (a *Admin) ListMyWorkspaceMembers(ctx context.Context, req userapi.ListMyWorkspaceMembersRequestObject) (userapi.ListMyWorkspaceMembersResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.ListMyWorkspaceMembers404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	items, err := a.C.st.ListWorkspaceMembers(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	out := userapi.ListMyWorkspaceMembers200JSONResponse{}
	for _, item := range items {
		out = append(out, apiWorkspaceMember(item))
	}
	return out, nil
}

func (a *Admin) UpsertMyWorkspaceMember(ctx context.Context, req userapi.UpsertMyWorkspaceMemberRequestObject) (userapi.UpsertMyWorkspaceMemberResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner)
	if !ok {
		return userapi.UpsertMyWorkspaceMember404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	if req.Body == nil {
		return userapi.UpsertMyWorkspaceMember400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	subject := string(req.Body.UserId)
	if req.Body.Subject != "" {
		subject = req.Body.Subject
	}
	if u, e := a.resolveUser(ctx, req.Body.UserId); e == nil {
		subject = u.Subject
	}
	role := store.WorkspaceRole(req.Body.Role)
	if role != store.WorkspaceOwner && role != store.WorkspaceMaintainer && role != store.WorkspaceRoleMember {
		return userapi.UpsertMyWorkspaceMember409JSONResponse{ConflictJSONResponse: conflictErr("CONFLICT", "invalid role")}, nil
	}
	if err := a.C.st.UpsertWorkspaceMember(ctx, store.WorkspaceMember{Workspace: ws.Name, Subject: subject, Role: role}); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return userapi.UpsertMyWorkspaceMember409JSONResponse{ConflictJSONResponse: conflictErr("CONFLICT", err.Error())}, nil
		}
		return nil, err
	}
	m, _ := a.C.st.GetWorkspaceMember(ctx, ws.Name, subject)
	return userapi.UpsertMyWorkspaceMember200JSONResponse(apiWorkspaceMember(m)), nil
}

func (a *Admin) RemoveMyWorkspaceMember(ctx context.Context, req userapi.RemoveMyWorkspaceMemberRequestObject) (userapi.RemoveMyWorkspaceMemberResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner)
	if !ok {
		return userapi.RemoveMyWorkspaceMember404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	m, err := a.resolveMember(ctx, ws, req.MemberId)
	if err != nil {
		return userapi.RemoveMyWorkspaceMember404JSONResponse{NotFoundJSONResponse: notFoundErr("workspace member")}, nil
	}
	if err := a.C.st.DeleteWorkspaceMember(ctx, ws.Name, m.Subject); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return userapi.RemoveMyWorkspaceMember409JSONResponse{ConflictJSONResponse: conflictErr("CONFLICT", err.Error())}, nil
		}
		return nil, err
	}
	return userapi.RemoveMyWorkspaceMember204Response{}, nil
}

// ---------------------------------------------------------------- join tokens

func (a *Admin) ListMyTokens(ctx context.Context, req userapi.ListMyTokensRequestObject) (userapi.ListMyTokensResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.ListMyTokens404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	ts, err := a.C.st.ListJoinTokens(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	out := userapi.ListMyTokens200JSONResponse{}
	for _, t := range ts {
		id := idFor("token", ws.Name+"/"+t.ID)
		tok := adminapi.Token{Id: id, Roles: apiRoles(t.Roles), Status: joinStatus(t), ExpiresAt: t.ExpiresAt, CreatedAt: t.CreatedAt}
		if t.Name != "" {
			tok.Name = &t.Name
		}
		out = append(out, tok)
	}
	return out, nil
}

func (a *Admin) CreateMyToken(ctx context.Context, req userapi.CreateMyTokenRequestObject) (userapi.CreateMyTokenResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.CreateMyToken404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	b := req.Body
	if b == nil {
		b = &userapi.CreateMyTokenJSONRequestBody{}
	}
	name := ""
	if b.Name != nil {
		name = *b.Name
		if !identity.ValidLabel(name) || store.ReservedNames[name] {
			return userapi.CreateMyToken400JSONResponse{BadRequestJSONResponse: badRequest("invalid instance name")}, nil
		}
	}
	roles := []string{}
	if b.Roles != nil {
		roles = roleNames(*b.Roles)
	}
	ttl, err := parseTTL(b.Ttl, 24*time.Hour)
	if err != nil || ttl <= 0 {
		return userapi.CreateMyToken400JSONResponse{BadRequestJSONResponse: badRequest("invalid ttl")}, nil
	}
	tok := randomToken()
	t := store.JoinToken{ID: uuid.NewString(), Workspace: ws.Name, Hash: store.HashToken(tok), Name: name, Roles: roles, ExpiresAt: time.Now().Add(ttl)}
	if err := a.C.st.CreateJoinToken(ctx, t); err != nil {
		code, c := classify(err)
		if code == 409 {
			return userapi.CreateMyToken409JSONResponse{ConflictJSONResponse: conflictErr(c, err.Error())}, nil
		}
		return nil, err
	}
	out := adminapi.TokenCreated{Id: idFor("token", ws.Name+"/"+t.ID), Roles: apiRoles(roles), Status: adminapi.JoinTokenStatus("active"), ExpiresAt: t.ExpiresAt, CreatedAt: time.Now(), JoinToken: tok}
	if name != "" {
		out.Name = &name
	}
	return userapi.CreateMyToken201JSONResponse(out), nil
}

func (a *Admin) RevokeMyToken(ctx context.Context, req userapi.RevokeMyTokenRequestObject) (userapi.RevokeMyTokenResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.RevokeMyToken404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	raw := req.TokenId
	ts, _ := a.C.st.ListJoinTokens(ctx, ws.Name)
	for _, t := range ts {
		if t.ID == raw || idFor("token", ws.Name+"/"+t.ID) == raw {
			if err := a.C.st.DeleteJoinToken(ctx, ws.Name, t.ID); err != nil {
				return nil, err
			}
			return userapi.RevokeMyToken204Response{}, nil
		}
	}
	return userapi.RevokeMyToken404JSONResponse{NotFoundJSONResponse: notFoundErr("token")}, nil
}

// ---------------------------------------------------------------- nodes

func (a *Admin) ListMyWorkspaceNodes(ctx context.Context, req userapi.ListMyWorkspaceNodesRequestObject) (userapi.ListMyWorkspaceNodesResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.ListMyWorkspaceNodes404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	nodes, err := a.C.st.ListNodes(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	services, _ := a.C.st.ListServices(ctx, ws.Name)
	out := userapi.ListMyWorkspaceNodes200JSONResponse{}
	for _, node := range nodes {
		v := apiNode(ctx, a, ws, node, services)
		if req.Params.Online != nil && v.Online != *req.Params.Online {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func (a *Admin) GetMyWorkspaceNode(ctx context.Context, req userapi.GetMyWorkspaceNodeRequestObject) (userapi.GetMyWorkspaceNodeResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.GetMyWorkspaceNode404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	n, err := a.resolveNode(ctx, ws, req.NodeId)
	if err != nil {
		return userapi.GetMyWorkspaceNode404JSONResponse{NotFoundJSONResponse: notFoundErr("node")}, nil
	}
	svcs, _ := a.C.st.ListServices(ctx, ws.Name)
	return userapi.GetMyWorkspaceNode200JSONResponse(apiNode(ctx, a, ws, n, svcs)), nil
}

func (a *Admin) UpdateMyWorkspaceNode(ctx context.Context, req userapi.UpdateMyWorkspaceNodeRequestObject) (userapi.UpdateMyWorkspaceNodeResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.UpdateMyWorkspaceNode404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	n, err := a.resolveNode(ctx, ws, req.NodeId)
	if err != nil {
		return userapi.UpdateMyWorkspaceNode404JSONResponse{NotFoundJSONResponse: notFoundErr("node")}, nil
	}
	if req.Body == nil {
		return userapi.UpdateMyWorkspaceNode400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	b := req.Body
	if b.RoleCaps != nil {
		roles := roleNames(*b.RoleCaps)
		for _, r := range roles {
			if _, ok := roleByName[r]; !ok {
				return userapi.UpdateMyWorkspaceNode400JSONResponse{BadRequestJSONResponse: badRequest("unknown role " + r)}, nil
			}
		}
		if err := a.C.st.SetRoleCaps(ctx, ws.Name, n.Name, roles); err != nil {
			return nil, err
		}
		a.C.notify(ws, n.PublicKey, &pb.Notice{Kind: pb.Notice_ROLES_CHANGED, RoleCaps: pbRoles(roles)})
	}
	if b.Name != nil && *b.Name != n.Name {
		if err := a.C.st.RenameNode(ctx, ws.Name, n.Name, *b.Name); err != nil {
			code, c := classify(err)
			if code == 409 {
				return userapi.UpdateMyWorkspaceNode409JSONResponse{ConflictJSONResponse: conflictErr(c, err.Error())}, nil
			}
			return userapi.UpdateMyWorkspaceNode400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
		}
		a.C.notify(ws, n.PublicKey, &pb.Notice{Kind: pb.Notice_RENAMED, NewName: *b.Name})
		n.Name = *b.Name
	}
	a.C.Changed(ctx, ws.Name)
	n, _ = a.C.st.GetNode(ctx, ws.Name, n.Name)
	svcs, _ := a.C.st.ListServices(ctx, ws.Name)
	return userapi.UpdateMyWorkspaceNode200JSONResponse(apiNode(ctx, a, ws, n, svcs)), nil
}

func (a *Admin) RemoveMyWorkspaceNode(ctx context.Context, req userapi.RemoveMyWorkspaceNodeRequestObject) (userapi.RemoveMyWorkspaceNodeResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.RemoveMyWorkspaceNode404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	n, err := a.resolveNode(ctx, ws, req.NodeId)
	if err != nil {
		return userapi.RemoveMyWorkspaceNode404JSONResponse{NotFoundJSONResponse: notFoundErr("node")}, nil
	}
	a.C.notify(ws, n.PublicKey, &pb.Notice{Kind: pb.Notice_REMOVED, Message: "removed by the workspace maintainer"})
	until := time.Now().Add(wire.MembershipTTL)
	_ = a.C.st.AddRevocation(ctx, ws.Name, n.PublicKey, ws.PublicKey, until)
	groups, _ := a.C.st.ListGroups(ctx, ws.Name)
	for _, g := range groups {
		for _, m := range g.Members {
			if m == n.Name {
				_ = a.C.st.AddRevocation(ctx, ws.Name, n.PublicKey, g.PublicKey, until)
			}
		}
	}
	if err := a.C.st.DeleteNode(ctx, ws.Name, n.Name); err != nil {
		return nil, err
	}
	a.C.invalidate(ws, n.PublicKey)
	a.C.broadcastRevocations(ctx, ws)
	a.C.Changed(ctx, ws.Name)
	return userapi.RemoveMyWorkspaceNode204Response{}, nil
}

// ---------------------------------------------------------------- groups

func (a *Admin) ListMyGroups(ctx context.Context, req userapi.ListMyGroupsRequestObject) (userapi.ListMyGroupsResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.ListMyGroups404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	gs, err := a.C.st.ListGroups(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	out := userapi.ListMyGroups200JSONResponse{}
	for _, g := range gs {
		out = append(out, apiGroup(ws, g))
	}
	return out, nil
}

func (a *Admin) CreateMyGroup(ctx context.Context, req userapi.CreateMyGroupRequestObject) (userapi.CreateMyGroupResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.CreateMyGroup404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	if req.Body == nil || !identity.ValidLabel(req.Body.Name) {
		return userapi.CreateMyGroup400JSONResponse{BadRequestJSONResponse: badRequest("group name must be an RFC 1123 label")}, nil
	}
	key, err := identity.GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := a.C.st.CreateGroup(ctx, store.Group{Workspace: ws.Name, Name: req.Body.Name, PrivateKey: key}); err != nil {
		code, c := classify(err)
		if code == 409 {
			if c == "CONFLICT" {
				c = "NAME_TAKEN"
			}
			return userapi.CreateMyGroup409JSONResponse{ConflictJSONResponse: conflictErr(c, err.Error())}, nil
		}
		return nil, err
	}
	if req.Body.Members != nil {
		for _, m := range *req.Body.Members {
			if err := a.C.st.AddGroupMember(ctx, ws.Name, req.Body.Name, m); err != nil {
				return userapi.CreateMyGroup400JSONResponse{BadRequestJSONResponse: badRequest("unknown member " + m)}, nil
			}
		}
	}
	a.C.Changed(ctx, ws.Name)
	g, _ := a.C.st.GetGroup(ctx, ws.Name, req.Body.Name)
	return userapi.CreateMyGroup201JSONResponse(apiGroup(ws, g)), nil
}

func (a *Admin) GetMyGroup(ctx context.Context, req userapi.GetMyGroupRequestObject) (userapi.GetMyGroupResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.GetMyGroup404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	g, err := a.resolveGroup(ctx, ws, req.GroupId)
	if err != nil {
		return userapi.GetMyGroup404JSONResponse{NotFoundJSONResponse: notFoundErr("group")}, nil
	}
	return userapi.GetMyGroup200JSONResponse(apiGroup(ws, g)), nil
}

func (a *Admin) DeleteMyGroup(ctx context.Context, req userapi.DeleteMyGroupRequestObject) (userapi.DeleteMyGroupResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.DeleteMyGroup404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	g, err := a.resolveGroup(ctx, ws, req.GroupId)
	if err != nil {
		return userapi.DeleteMyGroup404JSONResponse{NotFoundJSONResponse: notFoundErr("group")}, nil
	}
	_ = a.C.st.AddRevocation(ctx, ws.Name, nil, g.PublicKey, time.Now().Add(wire.MembershipTTL))
	if err := a.C.st.DeleteGroup(ctx, ws.Name, g.Name); err != nil {
		return nil, err
	}
	a.C.broadcastRevocations(ctx, ws)
	a.C.Changed(ctx, ws.Name)
	return userapi.DeleteMyGroup204Response{}, nil
}

func (a *Admin) AddMyGroupNode(ctx context.Context, req userapi.AddMyGroupNodeRequestObject) (userapi.AddMyGroupNodeResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.AddMyGroupNode404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	g, err := a.resolveGroup(ctx, ws, req.GroupId)
	if err != nil {
		return userapi.AddMyGroupNode404JSONResponse{NotFoundJSONResponse: notFoundErr("group")}, nil
	}
	n, err := a.resolveNode(ctx, ws, req.NodeId)
	if err != nil {
		return userapi.AddMyGroupNode404JSONResponse{NotFoundJSONResponse: notFoundErr("node")}, nil
	}
	if err := a.C.st.AddGroupMember(ctx, ws.Name, g.Name, n.Name); err != nil {
		return nil, err
	}
	a.C.Changed(ctx, ws.Name)
	return userapi.AddMyGroupNode204Response{}, nil
}

func (a *Admin) RemoveMyGroupNode(ctx context.Context, req userapi.RemoveMyGroupNodeRequestObject) (userapi.RemoveMyGroupNodeResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.RemoveMyGroupNode404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	g, err := a.resolveGroup(ctx, ws, req.GroupId)
	if err != nil {
		return userapi.RemoveMyGroupNode404JSONResponse{NotFoundJSONResponse: notFoundErr("group")}, nil
	}
	n, err := a.resolveNode(ctx, ws, req.NodeId)
	if err != nil {
		return userapi.RemoveMyGroupNode404JSONResponse{NotFoundJSONResponse: notFoundErr("node")}, nil
	}
	if err := a.C.st.RemoveGroupMember(ctx, ws.Name, g.Name, n.Name); err != nil {
		return userapi.RemoveMyGroupNode404JSONResponse{NotFoundJSONResponse: notFoundErr("membership")}, nil
	}
	_ = a.C.st.AddRevocation(ctx, ws.Name, n.PublicKey, g.PublicKey, time.Now().Add(wire.MembershipTTL))
	a.C.broadcastRevocations(ctx, ws)
	a.C.Changed(ctx, ws.Name)
	return userapi.RemoveMyGroupNode204Response{}, nil
}

// ---------------------------------------------------------------- routes

func (a *Admin) GetMyRouteTable(ctx context.Context, req userapi.GetMyRouteTableRequestObject) (userapi.GetMyRouteTableResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.GetMyRouteTable404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	table, err := a.C.st.GetRouteTable(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	return userapi.GetMyRouteTable200JSONResponse(apiTable(ws.Name, table)), nil
}

func (a *Admin) ReplaceMyRouteTable(ctx context.Context, req userapi.ReplaceMyRouteTableRequestObject) (userapi.ReplaceMyRouteTableResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.ReplaceMyRouteTable404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	if req.Body == nil {
		return userapi.ReplaceMyRouteTable400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	rs := make([]routes.Route, 0, len(req.Body.Routes))
	for _, r := range req.Body.Routes {
		rr, err := routeFromAPI(r)
		if err != nil {
			return userapi.ReplaceMyRouteTable400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
		}
		rs = append(rs, rr)
	}
	def := "direct"
	if req.Body.Default != nil {
		def = string(*req.Body.Default)
	}
	if def != routes.Direct && def != routes.Reject {
		return userapi.ReplaceMyRouteTable400JSONResponse{BadRequestJSONResponse: badRequest("default must be direct or reject")}, nil
	}
	if err := a.C.st.ReplaceRoutes(ctx, ws.Name, rs, def); err != nil {
		return nil, err
	}
	a.C.Changed(ctx, ws.Name)
	t, _ := a.C.st.GetRouteTable(ctx, ws.Name)
	return userapi.ReplaceMyRouteTable200JSONResponse(apiTable(ws.Name, t)), nil
}

func (a *Admin) AddMyRoute(ctx context.Context, req userapi.AddMyRouteRequestObject) (userapi.AddMyRouteResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.AddMyRoute404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	if req.Body == nil {
		return userapi.AddMyRoute400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	r, err := routeFromAPI(*req.Body)
	if err != nil {
		return userapi.AddMyRoute400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
	}
	id, err := a.C.st.AddRoute(ctx, ws.Name, r)
	if err != nil {
		return nil, err
	}
	a.C.Changed(ctx, ws.Name)
	r.ID = id
	return userapi.AddMyRoute201JSONResponse(apiRoute(ws.Name, r)), nil
}

func (a *Admin) DeleteMyRoute(ctx context.Context, req userapi.DeleteMyRouteRequestObject) (userapi.DeleteMyRouteResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.DeleteMyRoute404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	raw := req.RouteId
	rs, _ := a.C.st.GetRouteTable(ctx, ws.Name)
	for _, r := range rs.Routes {
		if r.ID == raw || idFor("route", ws.Name+"/"+r.ID) == raw {
			if err := a.C.st.DeleteRoute(ctx, ws.Name, r.ID); err != nil {
				return nil, err
			}
			a.C.Changed(ctx, ws.Name)
			return userapi.DeleteMyRoute204Response{}, nil
		}
	}
	return userapi.DeleteMyRoute404JSONResponse{NotFoundJSONResponse: notFoundErr("route")}, nil
}

// ---------------------------------------------------------------- policies

func (a *Admin) ListMyPolicies(ctx context.Context, req userapi.ListMyPoliciesRequestObject) (userapi.ListMyPoliciesResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.ListMyPolicies404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	items, err := a.C.st.ListPolicies(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	out := userapi.ListMyPolicies200JSONResponse{}
	for _, item := range items {
		out = append(out, apiStatement(item))
	}
	return out, nil
}

func (a *Admin) ReplaceMyPolicies(ctx context.Context, req userapi.ReplaceMyPoliciesRequestObject) (userapi.ReplaceMyPoliciesResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.ReplaceMyPolicies404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	if req.Body == nil {
		return userapi.ReplaceMyPolicies400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	raws := make([]json.RawMessage, 0, len(*req.Body))
	for _, st := range *req.Body {
		raw, err := statementFromAPI(st)
		if err != nil {
			return userapi.ReplaceMyPolicies400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
		}
		raws = append(raws, raw)
	}
	ids, err := a.C.st.ReplacePolicies(ctx, ws.Name, raws)
	if err != nil {
		return nil, err
	}
	a.C.Changed(ctx, ws.Name)
	out := userapi.ReplaceMyPolicies200JSONResponse{}
	for i, id := range ids {
		out = append(out, apiStatement(store.PolicyRecord{ID: id, Statement: raws[i]}))
	}
	return out, nil
}

func (a *Admin) AddMyPolicy(ctx context.Context, req userapi.AddMyPolicyRequestObject) (userapi.AddMyPolicyResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.AddMyPolicy404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	if req.Body == nil {
		return userapi.AddMyPolicy400JSONResponse{BadRequestJSONResponse: badRequest("empty body")}, nil
	}
	raw, err := statementFromAPI(*req.Body)
	if err != nil {
		return userapi.AddMyPolicy400JSONResponse{BadRequestJSONResponse: badRequest(err.Error())}, nil
	}
	id, err := a.C.st.AddPolicy(ctx, ws.Name, raw)
	if err != nil {
		return nil, err
	}
	a.C.Changed(ctx, ws.Name)
	return userapi.AddMyPolicy201JSONResponse(apiStatement(store.PolicyRecord{ID: id, Statement: raw})), nil
}

func (a *Admin) DeleteMyPolicy(ctx context.Context, req userapi.DeleteMyPolicyRequestObject) (userapi.DeleteMyPolicyResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer)
	if !ok {
		return userapi.DeleteMyPolicy404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	recs, _ := a.C.st.ListPolicies(ctx, ws.Name)
	for _, r := range recs {
		if r.ID == req.PolicyId || idFor("policy", r.ID) == req.PolicyId {
			if err := a.C.st.DeletePolicy(ctx, ws.Name, r.ID); err != nil {
				return nil, err
			}
			a.C.Changed(ctx, ws.Name)
			return userapi.DeleteMyPolicy204Response{}, nil
		}
	}
	return userapi.DeleteMyPolicy404JSONResponse{NotFoundJSONResponse: notFoundErr("policy")}, nil
}

// ---------------------------------------------------------------- services

func (a *Admin) ListMyServices(ctx context.Context, req userapi.ListMyServicesRequestObject) (userapi.ListMyServicesResponseObject, error) {
	ws, ok := userWorkspace(ctx, a, req.WorkspaceId, store.WorkspaceOwner, store.WorkspaceMaintainer, store.WorkspaceRoleMember)
	if !ok {
		return userapi.ListMyServices404JSONResponse{NotFoundJSONResponse: userWorkspaceNotFound()}, nil
	}
	svcs, err := a.C.st.ListServices(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	ready := a.C.certReady(ctx, ws)
	out := userapi.ListMyServices200JSONResponse{}
	for _, sv := range svcs {
		n, nerr := a.C.st.GetNode(ctx, ws.Name, sv.Node)
		online := false
		if nerr == nil {
			online, _ = a.C.NodeOnline(n.PublicKey)
		}
		protoName := adminapi.ServiceProto(sv.Proto)
		state := adminapi.ServiceState("ready")
		if sv.Proto == "http" && !ready {
			state = adminapi.ServiceState("cert_pending")
		}
		s := adminapi.Service{Name: sv.Name, Id: idFor("service", ws.Name+"/"+sv.Name), Fqdn: sv.Name + "." + ws.BaseDomain, Proto: protoName, NodeOnline: &online, State: state, Status: adminapi.ServiceStatus("ready")}
		if nerr == nil {
			nid := idFor("node", ws.Name+"/"+n.Name)
			s.NodeId = &nid
		}
		if sv.Proto == "http" {
			p := 443
			s.Port = &p
			pub := false
			if nerr == nil {
				if pol, e := a.C.effectivePolicy(ctx, ws, n, "service"); e == nil {
					for _, r := range pol.Services {
						if r.Name == sv.Name && r.Action == pb.Action_ACTION_ALLOW && len(r.PublicKey) == 0 {
							pub = true
						}
					}
				}
			}
			s.Public = &pub
		} else {
			p := 22
			s.Port = &p
		}
		out = append(out, s)
	}
	return out, nil
}
