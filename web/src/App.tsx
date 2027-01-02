import { useCallback, useEffect, useState, type ComponentType } from "react";
import {
  Activity,
  Award,
  ChevronsUpDown,
  FileCheck2,
  FolderKanban,
  Globe,
  KeyRound,
  Laptop,
  LayoutDashboard,
  ListTodo,
  Lock,
  LogOut,
  Moon,
  Network,
  Radio,
  Route,
  ScrollText,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  Ticket,
  Users,
  Waypoints,
} from "lucide-react";
import { meta } from "./api/meta.gen";
import { userMeta } from "./api/user-meta.gen";
import {
  ApiError,
  authConfig,
  authMe,
  getToken,
  setToken,
  type AuthMe,
  userWorkspaces,
  workspaces,
} from "./api/client";
import { Dashboard } from "./components/Dashboard";
import { ResourceView } from "./components/ResourceView";
import { Alert, AlertDescription } from "./components/ui/alert";
import { Avatar, AvatarFallback, AvatarImage } from "./components/ui/avatar";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "./components/ui/breadcrumb";
import { Button } from "./components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "./components/ui/dropdown-menu";
import { Input } from "./components/ui/input";
import { Separator } from "./components/ui/separator";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarSeparator,
  SidebarTrigger,
} from "./components/ui/sidebar";
import { Toaster } from "./components/ui/sonner";
import { TooltipProvider } from "./components/ui/tooltip";

type WorkspaceOption = { id: string; name: string };
type RouteState = { admin: boolean; view: string; ws: string };

const RESOURCE_ICONS: Record<string, ComponentType<{ className?: string }>> = {
  overview: LayoutDashboard,
  domains: Globe,
  "dns-providers": Network,
  "certificate-issuers": Award,
  "auth-providers": Lock,
  users: Users,
  certificates: FileCheck2,
  workspaces: FolderKanban,
  relays: Radio,
  "relays-tokens": Ticket,
  edges: Server,
  "edges-tokens": Ticket,
  jobs: ListTodo,
  "audit-events": ScrollText,
  members: Users,
  tokens: KeyRound,
  nodes: Laptop,
  groups: Waypoints,
  routes: Route,
  policies: Shield,
  services: Server,
  certs: FileCheck2,
};

function readRoute(): RouteState {
  const path = decodeURIComponent(location.pathname).replace(/^\/+|\/+$/g, "");
  if (!path) return { admin: false, view: "overview", ws: "" };
  const parts = path.split("/");
  if (parts[0] === "admin") return { admin: true, view: parts[1] || "overview", ws: parts[2] || "" };
  if (parts[0] === "workspaces") {
    if (!parts[1]) return { admin: false, view: "workspaces", ws: "" };
    return { admin: false, view: parts[2] || "members", ws: parts[1] };
  }
  return { admin: false, view: "overview", ws: "" };
}

function routePath(view: string, ws: string, admin: boolean) {
  if (admin) {
    return view === "overview"
      ? `/admin${ws ? `/overview/${encodeURIComponent(ws)}` : ""}`
      : `/admin/${encodeURIComponent(view)}${ws ? `/${encodeURIComponent(ws)}` : ""}`;
  }
  if (view === "workspaces") return "/workspaces";
  if (view === "overview" || !ws) return "/";
  return `/workspaces/${encodeURIComponent(ws)}/${encodeURIComponent(view)}`;
}

export function App() {
  const initialToken = getToken();
  const initialRoute = readRoute();
  const [token, setTok] = useState(initialToken);
  const [authenticated, setAuthenticated] = useState(() => Boolean(initialToken));
  const [authError, setAuthError] = useState("");
  const [identity, setIdentity] = useState<AuthMe | null>(null);
  const [adminMode, setAdminMode] = useState(() => initialRoute.admin || Boolean(initialToken));
  const [dark, setDark] = useState(() => localStorage.getItem("agentd.theme") === "dark");
  const [wsList, setWsList] = useState<WorkspaceOption[]>([]);
  const [{ admin, view, ws }, setRoute] = useState<RouteState>(initialRoute);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("agentd.theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    const update = () => setRoute(readRoute());
    window.addEventListener("popstate", update);
    return () => window.removeEventListener("popstate", update);
  }, []);

  useEffect(() => {
    void authMe()
      .then((me) => {
        setIdentity(me);
        if (me) {
          setToken("");
          setTok("");
          setAuthenticated(true);
          if (me.instance_admin && initialRoute.admin) setAdminMode(true);
          else if (!initialRoute.admin) setAdminMode(false);
        }
      })
      .catch(() => undefined);
    void authConfig().catch(() => undefined);
  }, []);

  const go = useCallback(
    (nextView: string, nextWs = ws, mode = adminMode) => {
      const nextPath = routePath(nextView, nextWs, mode);
      if (location.pathname !== nextPath) history.pushState({}, "", nextPath);
      window.dispatchEvent(new PopStateEvent("popstate"));
    },
    [adminMode, ws],
  );

  useEffect(() => {
    const instanceAdmin = Boolean(token) || Boolean(identity?.instance_admin);
    if (admin || !token || !instanceAdmin) return;
    const nextView = view === "workspaces" ? "workspaces" : view === "overview" ? "overview" : view;
    const nextWs = nextView === "workspaces" || nextView === "overview" ? "" : ws;
    setAdminMode(true);
    localStorage.setItem("agentd.adminMode", "true");
    go(nextView, nextWs, true);
  }, [admin, go, identity?.instance_admin, token, view, ws]);

  const loadWs = useCallback(async () => {
    try {
      const list = adminMode ? await workspaces() : await userWorkspaces();
      const items = list.map((w) => ({ id: w.id || w.name, name: w.name }));
      setWsList(items);
      setAuthError("");
      const activeMeta = adminMode ? meta : userMeta;
      const isScopedView = activeMeta.resources.some((r) => r.key === view && r.scope === "workspace");
      if (adminMode && !isScopedView && ws) {
        go(view, "", true);
        return;
      }
      const current = items.find((item) => item.id === ws || item.name === ws);
      if (current && current.id !== ws) go(view, current.id);
      else if (!ws && !adminMode && view === "overview") go("workspaces", "", false);
      else if (!ws && items.length && isScopedView) go(view, items[0].id);
      else if (ws && !current && isScopedView) go(adminMode ? "overview" : "workspaces", "");
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        setAuthError("Your session has expired.");
        setAuthenticated(false);
        setTok("");
      }
    }
  }, [adminMode, go, view, ws]);

  useEffect(() => {
    if (authenticated) void loadWs();
  }, [authenticated, loadWs]);

  const logout = () => {
    void fetch("/auth/logout", { credentials: "same-origin" });
    setToken("");
    setTok("");
    setAuthenticated(false);
    setIdentity(null);
    setAdminMode(false);
    localStorage.removeItem("agentd.adminMode");
    go("overview", "", false);
  };

  if (!authenticated) {
    return (
      <>
        <Login
          error={authError}
          onLogin={(value) => {
            setToken(value);
            setTok(value);
            setAuthenticated(true);
            setAdminMode(true);
          }}
        />
        <Toaster theme={dark ? "dark" : "light"} />
      </>
    );
  }

  const surfaceMeta = adminMode ? meta : userMeta;
  const global = adminMode ? surfaceMeta.resources.filter((r) => r.scope === "global") : [];
  const scoped = surfaceMeta.resources.filter((r) => r.scope === "workspace");
  const current = surfaceMeta.resources.find((r) => r.key === view);
  const readOnly = !adminMode && view === "services";
  const workspaceView = view !== "overview" && surfaceMeta.resources.some((r) => r.key === view && r.scope === "workspace");
  const selectedWorkspace = wsList.find((item) => item.id === ws || item.name === ws);
  const workspaceLabel = selectedWorkspace?.name || ws || "Select workspace";

  const selectWorkspace = (nextWs: string) => {
    go(workspaceView ? view : adminMode ? "workspaces" : "members", nextWs);
  };

  const setMode = (nextAdmin: boolean) => {
    if (!nextAdmin) {
      setToken("");
      setTok("");
    }
    setAdminMode(nextAdmin);
    localStorage.setItem("agentd.adminMode", String(nextAdmin));
    go(nextAdmin ? "overview" : "workspaces", "", nextAdmin);
  };

  const navItem = (key: string, label: string, workspace = "") => {
    const Icon = RESOURCE_ICONS[key] ?? Activity;
    return (
      <SidebarMenuItem key={key}>
        <SidebarMenuButton asChild isActive={view === key} tooltip={label}>
          <a
            href={routePath(key, workspace, adminMode)}
            onClick={(event) => {
              event.preventDefault();
              go(key, workspace);
            }}
          >
            <Icon />
            <span>{label}</span>
          </a>
        </SidebarMenuButton>
      </SidebarMenuItem>
    );
  };

  return (
    <TooltipProvider>
      <SidebarProvider>
        <Sidebar collapsible="icon" variant="inset">
          <SidebarHeader>
            <SidebarMenu>
              <SidebarMenuItem>
                <SidebarMenuButton size="lg" asChild tooltip="agentserver">
                  <a
                    href={routePath("overview", "", adminMode)}
                    onClick={(event) => {
                      event.preventDefault();
                      go("overview", "", adminMode);
                    }}
                  >
                    <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground">
                      <ShieldCheck className="size-4" />
                    </div>
                    <div className="grid flex-1 text-left text-sm leading-tight">
                      <span className="truncate font-semibold">agentserver</span>
                      <span className="truncate text-xs text-muted-foreground">
                        {adminMode ? "Instance admin" : "Workspace"}
                      </span>
                    </div>
                  </a>
                </SidebarMenuButton>
              </SidebarMenuItem>
              {!adminMode && (
                <SidebarMenuItem>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <SidebarMenuButton
                        size="lg"
                        tooltip={workspaceLabel}
                        className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
                      >
                        <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-accent text-sidebar-accent-foreground">
                          <FolderKanban className="size-4" />
                        </div>
                        <div className="grid flex-1 text-left text-sm leading-tight">
                          <span className="truncate font-semibold">{workspaceLabel}</span>
                          <span className="truncate text-xs text-muted-foreground">
                            {wsList.length ? "Workspace" : "No workspaces"}
                          </span>
                        </div>
                        <ChevronsUpDown className="ml-auto size-4" />
                      </SidebarMenuButton>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent
                      side="bottom"
                      align="start"
                      className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg"
                    >
                      <DropdownMenuLabel className="text-xs text-muted-foreground">Workspaces</DropdownMenuLabel>
                      {wsList.length ? (
                        wsList.map((workspace) => (
                          <DropdownMenuItem key={workspace.id} onSelect={() => selectWorkspace(workspace.id)}>
                            <FolderKanban />
                            <span className="truncate">{workspace.name}</span>
                          </DropdownMenuItem>
                        ))
                      ) : (
                        <DropdownMenuItem disabled>No workspaces</DropdownMenuItem>
                      )}
                    </DropdownMenuContent>
                  </DropdownMenu>
                </SidebarMenuItem>
              )}
            </SidebarMenu>
          </SidebarHeader>

          <SidebarContent>
            {adminMode ? (
              <SidebarGroup>
                <SidebarGroupLabel>Administration</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu>
                    {navItem("overview", "Overview")}
                    {global.map((resource) => navItem(resource.key, resource.label))}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            ) : (
              <SidebarGroup>
                <SidebarGroupLabel>Workspace</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu>
                    {surfaceMeta.resources.some((resource) => resource.key === "workspaces") &&
                      navItem("workspaces", "Workspaces")}
                    {scoped.map((resource) => navItem(resource.key, resource.label, ws))}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            )}
          </SidebarContent>

          <SidebarSeparator />
          <SidebarFooter>
            <SidebarMenu>
              <SidebarMenuItem>
                <UserMenu
                  identity={identity}
                  adminMode={adminMode}
                  canSwitchMode={Boolean(identity?.instance_admin)}
                  dark={dark}
                  onDark={setDark}
                  onMode={() => setMode(!adminMode)}
                  onLogout={logout}
                />
              </SidebarMenuItem>
            </SidebarMenu>
          </SidebarFooter>
          <SidebarRail />
        </Sidebar>

        <SidebarInset>
          <header className="flex h-14 shrink-0 items-center gap-2 border-b px-4">
            <SidebarTrigger className="-ml-1" />
            <Separator orientation="vertical" className="mr-2 data-[orientation=vertical]:h-4" />
            <Breadcrumb>
              <BreadcrumbList>
                <BreadcrumbItem className="hidden md:block">
                  <BreadcrumbLink
                    href={routePath(adminMode ? "overview" : "workspaces", "", adminMode)}
                    onClick={(event) => {
                      event.preventDefault();
                      go(adminMode ? "overview" : "workspaces", "", adminMode);
                    }}
                  >
                    {adminMode ? "Admin" : "Workspaces"}
                  </BreadcrumbLink>
                </BreadcrumbItem>
                {workspaceView && selectedWorkspace && (
                  <>
                    <BreadcrumbSeparator className="hidden md:block" />
                    <BreadcrumbItem className="hidden md:block">
                      <BreadcrumbLink
                        href={routePath(adminMode ? "workspaces" : "members", selectedWorkspace.id, adminMode)}
                        onClick={(event) => {
                          event.preventDefault();
                          go(adminMode ? "workspaces" : "members", selectedWorkspace.id, adminMode);
                        }}
                      >
                        {selectedWorkspace.name}
                      </BreadcrumbLink>
                    </BreadcrumbItem>
                  </>
                )}
                <BreadcrumbSeparator className="hidden md:block" />
                <BreadcrumbItem>
                  <BreadcrumbPage>{current ? current.label : adminMode ? "Overview" : "Workspace"}</BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
          </header>
          <main className="min-w-0 flex-1 p-4 md:p-6">
            {current ? (
              <ResourceView
                key={`${current.key}:${ws}:${adminMode}`}
                r={current}
                ws={ws}
                surface={adminMode ? "admin" : "user"}
                readOnly={readOnly}
                onChanged={current.key === "workspaces" ? loadWs : undefined}
              />
            ) : adminMode ? (
              <Dashboard />
            ) : (
              <UserHome identity={identity} />
            )}
          </main>
        </SidebarInset>
      </SidebarProvider>
      <Toaster theme={dark ? "dark" : "light"} />
    </TooltipProvider>
  );
}

function UserHome({ identity }: { identity: AuthMe | null }) {
  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-6">
      <header className="grid gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">Workspace</h1>
        <p className="text-sm text-muted-foreground">
          {identity?.name || identity?.email || "Signed in"}. Choose a workspace from the sidebar.
        </p>
      </header>
      <Card>
        <CardHeader>
          <CardTitle>No workspace selected</CardTitle>
          <CardDescription>Select a workspace from the sidebar to view its resources.</CardDescription>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground">
            Your access is limited to the workspaces where you have membership.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}

function UserMenu({
  identity,
  adminMode,
  canSwitchMode,
  dark,
  onDark,
  onMode,
  onLogout,
}: {
  identity: AuthMe | null;
  adminMode: boolean;
  canSwitchMode: boolean;
  dark: boolean;
  onDark: (value: boolean) => void;
  onMode: () => void;
  onLogout: () => void;
}) {
  const label = identity?.name || identity?.email || (canSwitchMode ? "Instance admin" : "User");
  const initials = label.slice(0, 1).toUpperCase();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <SidebarMenuButton
          size="lg"
          tooltip={label}
          className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
        >
          <Avatar size="sm" className="rounded-lg">
            <AvatarImage src={identity?.picture} alt="" />
            <AvatarFallback className="rounded-lg">{initials}</AvatarFallback>
          </Avatar>
          <div className="grid flex-1 text-left text-sm leading-tight">
            <span className="truncate font-semibold">{label}</span>
            {identity?.email && <span className="truncate text-xs text-muted-foreground">{identity.email}</span>}
          </div>
          <ChevronsUpDown className="ml-auto size-4" />
        </SidebarMenuButton>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg" side="top" align="start" sideOffset={4}>
        <DropdownMenuLabel className="p-0 font-normal">
          <div className="flex items-center gap-2 px-1 py-1.5 text-left text-sm">
            <Avatar size="sm" className="rounded-lg">
              <AvatarImage src={identity?.picture} alt="" />
              <AvatarFallback className="rounded-lg">{initials}</AvatarFallback>
            </Avatar>
            <div className="grid flex-1 text-left text-sm leading-tight">
              <span className="truncate font-semibold">{label}</span>
              {identity?.email && <span className="truncate text-xs text-muted-foreground">{identity.email}</span>}
            </div>
          </div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => onDark(!dark)}>
          {dark ? <Sun /> : <Moon />}
          {dark ? "Light mode" : "Dark mode"}
        </DropdownMenuItem>
        {canSwitchMode && (
          <DropdownMenuItem onSelect={onMode}>
            <ShieldCheck />
            {adminMode ? "Workspace mode" : "Admin mode"}
          </DropdownMenuItem>
        )}
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={onLogout}>
          <LogOut />
          Log out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function Login({ onLogin, error }: { onLogin: (token: string) => void; error: string }) {
  const [value, setValue] = useState("");
  const [oidc, setOidc] = useState(false);
  useEffect(() => {
    void fetch("/auth/config", { credentials: "same-origin" })
      .then((response) => response.json())
      .then((config) => setOidc(Boolean(config.oidc_enabled)))
      .catch(() => undefined);
  }, []);
  return (
    <div className="flex min-h-svh items-center justify-center bg-muted/30 p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle>Sign in to agentserver</CardTitle>
          <CardDescription>
            {oidc ? "Use the configured organization identity provider." : "Use the instance admin token to continue."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {oidc ? (
            <Button asChild className="w-full">
              <a href="/auth/login">Sign in with OIDC</a>
            </Button>
          ) : (
            <form
              className="grid gap-4"
              onSubmit={(event) => {
                event.preventDefault();
                if (value.trim()) onLogin(value.trim());
              }}
            >
              <Input
                type="password"
                autoFocus
                value={value}
                onChange={(event) => setValue(event.target.value)}
                placeholder="Admin token"
                aria-label="Admin token"
              />
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              <Button type="submit" className="w-full">
                Sign in
              </Button>
              <Button asChild variant="link" className="w-full">
                <a href="/auth/login">Sign in with OIDC</a>
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
