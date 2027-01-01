package control

import (
	"context"
	"errors"

	"agentd/internal/adminapi"
	"agentd/internal/identity"
	"agentd/internal/store"
)

func apiNode(ctx context.Context, a *Admin, ws store.Workspace, n store.Node, svcs []store.Service) adminapi.Node {
	online, relay := a.C.NodeOnline(n.PublicKey)
	out := adminapi.Node{Id: idFor("node", ws.Name+"/"+n.Name), Name: n.Name, PublicKey: identity.EncodeKey(n.PublicKey), RoleCaps: apiRoles(n.RoleCaps), Online: online, JoinedAt: n.JoinedAt, LastSeen: n.LastSeen, Status: adminapi.NodeStatus("active")}
	if online {
		rid := idFor("relay", relay)
		out.RelayId = &rid
	}
	if len(n.PolicySources) > 0 {
		ps := &struct {
			Egress   *adminapi.PolicySource `json:"egress,omitempty"`
			Executor *adminapi.PolicySource `json:"executor,omitempty"`
			Service  *adminapi.PolicySource `json:"service,omitempty"`
		}{}
		if v, ok := n.PolicySources["egress"]; ok {
			x := adminapi.PolicySource(v)
			ps.Egress = &x
		}
		if v, ok := n.PolicySources["executor"]; ok {
			x := adminapi.PolicySource(v)
			ps.Executor = &x
		}
		if v, ok := n.PolicySources["service"]; ok {
			x := adminapi.PolicySource(v)
			ps.Service = &x
		}
		out.PolicySources = ps
	}
	var names []string
	for _, s := range svcs {
		if s.Node == n.Name {
			names = append(names, s.Name)
		}
	}
	if len(names) > 0 {
		out.Services = &names
	}
	if n.Executor != nil {
		ex := &struct {
			Description *string   `json:"description,omitempty"`
			Tools       *[]string `json:"tools,omitempty"`
		}{Description: &n.Executor.Description}
		var tools []string
		for _, t := range n.Executor.Tools {
			tools = append(tools, t.Name)
		}
		ex.Tools = &tools
		out.Executor = ex
	}
	if n.PolicyApplied > 0 {
		v := int(n.PolicyApplied)
		out.PolicyVersionApplied = &v
	}
	return out
}

func (a *Admin) resolveNode(ctx context.Context, ws store.Workspace, id string) (store.Node, error) {
	if n, err := a.C.st.GetNode(ctx, ws.Name, id); err == nil {
		return n, nil
	}
	ns, err := a.C.st.ListNodes(ctx, ws.Name)
	if err != nil {
		return store.Node{}, err
	}
	for _, n := range ns {
		if idFor("node", ws.Name+"/"+n.Name) == id {
			return n, nil
		}
	}
	return store.Node{}, store.ErrNotFound
}

func apiGroup(ws store.Workspace, g store.Group) adminapi.Group {
	members := g.Members
	if members == nil {
		members = []string{}
	}
	return adminapi.Group{Id: idFor("group", ws.Name+"/"+g.Name), Name: g.Name, PublicKey: identity.EncodeKey(g.PublicKey), Members: members, Status: adminapi.GroupStatus("active"), Uri: ptr("agentd://" + ws.BaseDomain + "/group/" + g.Name)}
}

func (a *Admin) resolveGroup(ctx context.Context, ws store.Workspace, id string) (store.Group, error) {
	if g, err := a.C.st.GetGroup(ctx, ws.Name, id); err == nil {
		return g, nil
	}
	gs, err := a.C.st.ListGroups(ctx, ws.Name)
	if err != nil {
		return store.Group{}, err
	}
	for _, g := range gs {
		if idFor("group", ws.Name+"/"+g.Name) == id {
			return g, nil
		}
	}
	return store.Group{}, store.ErrNotFound
}

func apiWorkspaceMember(m store.WorkspaceMember) adminapi.WorkspaceMember {
	return adminapi.WorkspaceMember{Id: idFor("membership", m.Workspace+"/"+m.Subject), UserId: idFor("user", m.Subject), Subject: m.Subject, Role: adminapi.WorkspaceRole(m.Role), Status: ptr(adminapi.WorkspaceMemberStatus("active")), CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

func (a *Admin) ListWorkspaceMembers(ctx context.Context, req adminapi.ListWorkspaceMembersRequestObject) (adminapi.ListWorkspaceMembersResponseObject, error) {
	ws, err := a.workspaceFor(ctx, req.WorkspaceId)
	if err != nil {
		return adminapi.ListWorkspaceMembers404JSONResponse{NotFoundJSONResponse: notFoundErr("workspace")}, nil
	}
	ms, err := a.C.st.ListWorkspaceMembers(ctx, ws.Name)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListWorkspaceMembers200JSONResponse{}
	for _, m := range ms {
		out = append(out, apiWorkspaceMember(m))
	}
	return out, nil
}

func (a *Admin) UpsertWorkspaceMember(ctx context.Context, req adminapi.UpsertWorkspaceMemberRequestObject) (adminapi.UpsertWorkspaceMemberResponseObject, error) {
	ws, err := a.workspaceFor(ctx, req.WorkspaceId)
	if err != nil {
		return adminapi.UpsertWorkspaceMember404JSONResponse{NotFoundJSONResponse: notFoundErr("workspace")}, nil
	}
	if req.Body == nil {
		return adminapi.UpsertWorkspaceMember404JSONResponse{NotFoundJSONResponse: notFoundErr("user")}, nil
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
		return adminapi.UpsertWorkspaceMember409JSONResponse(apiErr("CONFLICT", "invalid role")), nil
	}
	if err := a.C.st.UpsertWorkspaceMember(ctx, store.WorkspaceMember{Workspace: ws.Name, Subject: subject, Role: role}); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return adminapi.UpsertWorkspaceMember409JSONResponse(apiErr("CONFLICT", err.Error())), nil
		}
		return nil, err
	}
	m, _ := a.C.st.GetWorkspaceMember(ctx, ws.Name, subject)
	return adminapi.UpsertWorkspaceMember200JSONResponse(apiWorkspaceMember(m)), nil
}

func (a *Admin) resolveMember(ctx context.Context, ws store.Workspace, id string) (store.WorkspaceMember, error) {
	ms, err := a.C.st.ListWorkspaceMembers(ctx, ws.Name)
	if err != nil {
		return store.WorkspaceMember{}, err
	}
	for _, m := range ms {
		if m.Subject == id || idFor("membership", ws.Name+"/"+m.Subject) == id {
			return m, nil
		}
	}
	return store.WorkspaceMember{}, store.ErrNotFound
}

func (a *Admin) RemoveWorkspaceMember(ctx context.Context, req adminapi.RemoveWorkspaceMemberRequestObject) (adminapi.RemoveWorkspaceMemberResponseObject, error) {
	ws, err := a.workspaceFor(ctx, req.WorkspaceId)
	if err != nil {
		return adminapi.RemoveWorkspaceMember404JSONResponse{NotFoundJSONResponse: notFoundErr("workspace")}, nil
	}
	m, err := a.resolveMember(ctx, ws, req.MemberId)
	if err != nil {
		return adminapi.RemoveWorkspaceMember404JSONResponse{NotFoundJSONResponse: notFoundErr("workspace member")}, nil
	}
	if err := a.C.st.DeleteWorkspaceMember(ctx, ws.Name, m.Subject); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return adminapi.RemoveWorkspaceMember409JSONResponse(apiErr("CONFLICT", err.Error())), nil
		}
		return nil, err
	}
	return adminapi.RemoveWorkspaceMember204Response{}, nil
}
