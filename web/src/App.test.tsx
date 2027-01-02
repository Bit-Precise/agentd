// Renders the console against fake admin (/api/v1/admin/*) and workspace
// (/api/v1/workspaces/*) APIs and walks every generated resource on both surfaces.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { App } from "./App";
import { meta } from "./api/meta.gen";
import { userMeta } from "./api/user-meta.gen";

const key = "A".repeat(2603);
const wsID = "11111111-1111-4111-8111-111111111111";
const fixtures: Record<string, unknown> = {
  // Instance admin API (/api/v1/admin/*)
  "GET /api/v1/admin/instance": { domains: [{ name: "agentsrv.test", default: true }], dns_providers: [], certificate_issuers: [], auth_providers: [], rbac: { audiences: ["web_user", "agentd", "relay"], instance_roles: ["instance_admin"], workspace_roles: ["owner", "maintainer", "member"] } },
  "GET /api/v1/admin/domains": [{ name: "agentsrv.test", default: true }],
  "GET /api/v1/admin/dns-providers": [],
  "GET /api/v1/admin/certificate-issuers": [{ id: "letsencrypt", kind: "lets_encrypt", directory: "https://acme-v02.api.letsencrypt.org/directory", enabled: true }],
  "GET /api/v1/admin/auth-providers": [{ id: "corp", kind: "oidc", issuer: "https://login.control.test", client_id: "agentserver", enabled: true }],
  "GET /api/v1/admin/users": [{ subject: "corp|alice", provider: "corp", status: "active", created_at: "2026-11-09T10:00:00Z", updated_at: "2026-11-09T10:00:00Z" }],
  "GET /api/v1/admin/certificates": [{ id: "workspace:home", kind: "workspace_wildcard", workspace: "home", subject: "*.home.agentsrv.test", issuer: "letsencrypt", state: "ready", not_after: "2027-01-01T00:00:00Z" }],
  "GET /api/v1/admin/server": { version: "test", public_key: key, domain: "agentsrv.test", protocol: { major: 1, min: 1, max: 1 } },
  "GET /api/v1/admin/status": { workspaces: 1, nodes_total: 2, nodes_online: 1, relays_registered: 1, relays_connected: 1, certs_pending: 0, uptime_seconds: 3700 },
  "GET /api/v1/admin/workspaces": [{ name: "home", base_domain: "home.agentsrv.test", relay: "relay-1", public_key: key, created_at: "2026-11-09T10:00:00Z", members: 2, cert: { state: "ready", domain: "*.home.agentsrv.test", workspace: "home" } }],
  "GET /api/v1/admin/workspaces/home/members": [{ subject: "corp|alice", role: "owner", created_at: "2026-11-09T10:00:00Z", updated_at: "2026-11-09T10:00:00Z" }],
  "GET /api/v1/admin/relays": [{ id: "rel1", name: "relay-1", domain: "relay-1.agentsrv.test", url: "https://relay-1.agentsrv.test", public_key: key, status: "active", connected: true, ready: true }],
  "GET /api/v1/admin/relays/tokens": [{ id: "rt1", relay_name: "relay-1", status: "active", created_at: "2026-11-09T10:00:00Z", expires_at: "2026-11-10T10:00:00Z" }],
  "GET /api/v1/admin/edges": [{ id: "edg1", name: "edge-1", internal_url: "edge-1.agentsrv.test:443", public_key: key, status: "active", connected: true }],
  "GET /api/v1/admin/edges/tokens": [{ id: "et1", edge_name: "edge-1", status: "active", created_at: "2026-11-09T10:00:00Z", expires_at: "2026-11-10T10:00:00Z" }],

  // Workspace user API (/api/v1/workspaces/*)
  "GET /api/v1/workspaces": [{ id: wsID, name: "home", domain_id: "22222222-2222-4222-8222-222222222222", base_domain: "home.agentsrv.test", public_key: key, status: "active", created_at: "2026-11-09T10:00:00Z" }],
  [`GET /api/v1/workspaces/${wsID}/tokens`]: [{ id: "t1", name: "laptop", roles: ["ingress"], created_at: "2026-11-09T10:00:00Z", expires_at: "2026-11-10T10:00:00Z" }],
  [`POST /api/v1/workspaces/${wsID}/tokens`]: { id: "t2", name: "dorm", roles: [], status: "active", created_at: "2026-11-09T10:00:00Z", expires_at: "2026-11-10T10:00:00Z", join_token: "abc123secretToken" },
  [`GET /api/v1/workspaces/${wsID}/members`]: [{ subject: "corp|alice", role: "owner", created_at: "2026-11-09T10:00:00Z", updated_at: "2026-11-09T10:00:00Z" }],
  [`GET /api/v1/workspaces/${wsID}/nodes`]: [{ name: "laptop", public_key: key, online: true, role_caps: ["ingress", "submitter"], joined_at: "2026-11-09T10:00:00Z" }],
  [`GET /api/v1/workspaces/${wsID}/groups`]: [{ name: "pc", public_key: key, members: ["laptop"] }],
  [`GET /api/v1/workspaces/${wsID}/routes`]: { version: 3, default: "direct", routes: [{ id: "r1", from: "workspace", proto: ["tls"], domains: [{ kind: "suffix", value: "example.com" }], to: "dorm" }] },
  [`GET /api/v1/workspaces/${wsID}/policies`]: [{ id: "p1", subjects: ["group:pc"], allow: [{ exec: "office", argv: ["git", "status"] }] }],
  [`GET /api/v1/workspaces/${wsID}/services`]: [{ name: "nas", fqdn: "nas.home.agentsrv.test", proto: "http", node: "homepc", state: "ready", public: false }],
};

let calls: { method: string; url: string; body: string; auth: string | null }[] = [];

beforeEach(() => {
  calls = [];
  localStorage.setItem("agentd.adminToken", "secret-token");
  history.replaceState({}, "", "/");
  vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
    const request = input instanceof Request ? input : null;
    const url = new URL(request ? request.url : String(input), location.origin);
    const method = request?.method || "GET";
    const k = `${method} ${url.pathname}`;
    if (url.pathname === "/auth/me") {
      if (localStorage.getItem("agentd.adminToken")) return new Response("", { status: 401 });
      return new Response(JSON.stringify({ email: "user@example.com", subject: "oidc|alice", instance_admin: false }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (url.pathname === "/auth/config") return new Response(JSON.stringify({ oidc_enabled: false }), { status: 200, headers: { "Content-Type": "application/json" } });
    calls.push({ method, url: url.pathname, body: method === "GET" ? "" : request ? await request.clone().text() : "", auth: request?.headers.get("Authorization") || null });
    if (!(k in fixtures)) return new Response(JSON.stringify(k.includes("/audit/events") ? { items: [] } : []), { status: 200, headers: { "Content-Type": "application/json" } });
    return new Response(JSON.stringify(fixtures[k]), { status: method === "POST" ? 201 : 200, headers: { "Content-Type": "application/json" } });
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("console", () => {
  it("shows the overview with the bearer token", async () => {
    render(<App />);
    await screen.findByText("1 / 2");
    expect(screen.getByText(key)).toBeTruthy();
    expect(calls.every((c) => c.auth === "Bearer secret-token")).toBe(true);
  });

  it("keeps /admin instance-scoped without workspace switcher or workspace submenu", async () => {
    history.replaceState({}, "", "/admin");
    render(<App />);
    await screen.findByRole("heading", { name: "Overview" });
    expect(location.pathname).toBe("/admin");
    expect(screen.queryByText("Select workspace")).toBeNull();
    expect(screen.queryByRole("link", { name: "tokens" })).toBeNull();
    expect(screen.queryByRole("link", { name: "nodes" })).toBeNull();
    expect(screen.getByRole("link", { name: "workspaces" })).toBeTruthy();
  });

  it("redirects a bootstrap admin away from the user API surface", async () => {
    history.replaceState({}, "", "/workspaces/home/members");
    render(<App />);
    await screen.findByRole("heading", { name: "members" });
    expect(location.pathname).toBe("/admin/members/home");
    expect(calls.some((call) => call.url.startsWith("/api/v1/") && !call.url.startsWith("/api/v1/admin/"))).toBe(false);
  });

  it("renders the user workspace index and all workspace resources on /api/v1/workspaces/*", async () => {
    localStorage.removeItem("agentd.adminToken");
    history.replaceState({}, "", "/workspaces");
    render(<App />);
    await screen.findByRole("heading", { name: "workspaces" });
    expect((await screen.findAllByText("home")).length).toBeGreaterThan(0);
    expect(location.pathname).toBe("/workspaces");

    const expectText: Record<string, string> = {
      workspaces: "home.agentsrv.test", members: "corp|alice", tokens: "t1", nodes: "laptop", groups: "pc", routes: "suffix:example.com", policies: "p1", services: "nas.home.agentsrv.test",
    };
    for (const r of userMeta.resources) {
      history.pushState({}, "", r.scope === "workspace" ? `/workspaces/${wsID}/${r.key}` : "/workspaces");
      window.dispatchEvent(new PopStateEvent("popstate"));
      await screen.findByRole("heading", { name: r.label });
      await screen.findAllByText(expectText[r.key] ?? "nothing here yet", { exact: false });
    }
    expect(calls.every((call) => call.url.startsWith("/api/v1/workspaces"))).toBe(true);
  });

  it("renders every generated instance admin resource on /api/v1/admin/*", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Overview" });
    const expectText: Record<string, string> = {
      domains: "agentsrv.test", "dns-providers": "nothing here yet", "certificate-issuers": "letsencrypt", "auth-providers": "corp", users: "corp|alice", certificates: "workspace:home", server: "test", workspaces: "home.agentsrv.test", members: "corp|alice", relays: "relay-1", "relays-tokens": "rt1", edges: "edge-1", "edges-tokens": "et1",
    };
    for (const r of meta.resources) {
      history.pushState({}, "", r.scope === "workspace" ? `/admin/${r.key}/home` : `/admin/${r.key}`);
      window.dispatchEvent(new PopStateEvent("popstate"));
      await screen.findByRole("heading", { name: r.label });
      await screen.findAllByText(expectText[r.key] ?? "nothing here yet", { exact: false });
    }
    expect(calls.every((call) => call.url.startsWith("/api/v1/admin/"))).toBe(true);
  });

  it("creates a join token from the workspace surface and shows the join command once", async () => {
    localStorage.removeItem("agentd.adminToken");
    history.pushState({}, "", `/workspaces/${wsID}/tokens`);
    render(<App />);
    await screen.findByText("t1");
    fireEvent.click(screen.getByText("New"));
    const name = await screen.findByLabelText("name");
    fireEvent.change(name, { target: { value: "dorm" } });
    fireEvent.click(screen.getByText("Submit"));
    await screen.findByText(/agentd join --server .* abc123secretToken/);
    const post = calls.find((c) => c.method === "POST");
    expect(post?.url).toBe(`/api/v1/workspaces/${wsID}/tokens`);
    expect(JSON.parse(post!.body)).toEqual({ name: "dorm" });
  });

  it("renders string fields of nested policy targets as inputs on the workspace surface", async () => {
    localStorage.removeItem("agentd.adminToken");
    history.pushState({}, "", `/workspaces/${wsID}/policies`);
    render(<App />);
    await screen.findByText("p1");
    fireEvent.click(screen.getByText("New"));
    fireEvent.click((await screen.findAllByText("Add PolicyTarget", { exact: false }))[0]);
    for (const field of ["egress", "exec", "service"]) {
      const input = await screen.findByLabelText(field);
      expect(input, `${field} should be a text input`).toBeTruthy();
      expect((input as HTMLInputElement).type).toBe("text");
    }
  });
});
