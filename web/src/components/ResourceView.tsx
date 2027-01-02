// ResourceView renders one generated OpenAPI resource using official shadcn/ui
// Table, Dialog, AlertDialog, Sheet, Skeleton, Badge, and Button primitives.
import { useCallback, useEffect, useMemo, useState } from "react";
import { Copy, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { call, ApiError } from "../api/client";
import { meta } from "../api/meta.gen";
import { userMeta } from "../api/user-meta.gen";
import type { Operation, Resource, Schema } from "../api/meta";
import { emptyValue, prune, SchemaForm } from "./SchemaForm";
import { Cell, columns, copy, Detail } from "./format";
import { Alert, AlertDescription } from "./ui/alert";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "./ui/alert-dialog";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Checkbox } from "./ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./ui/dialog";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import { Separator } from "./ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "./ui/sheet";
import { Skeleton } from "./ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./ui/table";

function fit(s: Schema | undefined, v: unknown): unknown {
  if (!s || v === undefined || v === null) return v;
  if (s.type === "array" && Array.isArray(v)) return v.map((x) => fit(s.items, x));
  if ((s.type === "object" || s.properties) && typeof v === "object" && s.properties) {
    const output: Record<string, unknown> = {};
    for (const key of Object.keys(s.properties)) {
      const value = (v as Record<string, unknown>)[key];
      if (value !== undefined) output[key] = fit(s.properties[key], value);
    }
    return output;
  }
  return v;
}

function displayValue(row: Record<string, unknown>, key: string): unknown {
  if (row[key] !== undefined) return row[key];
  if (key === "id") return row.name ?? row.subject ?? row.workspace ?? row.token;
  if (key === "domain") return row.name;
  if (key === "email") return row.subject;
  if (key === "name") return row.subject;
  if (key === "node_id") return row.node;
  return undefined;
}

function verb(op: Operation): string {
  const summary = op.summary.replace(/[。.]$/, "");
  return summary.length > 40 ? op.id : summary;
}

interface DialogState {
  op: Operation;
  path: Record<string, string>;
  body: unknown;
  query: Record<string, unknown>;
  title: string;
  surface: "admin" | "user";
}

export function ResourceView({
  r,
  ws,
  surface = "admin",
  readOnly = false,
  onChanged,
}: {
  r: Resource;
  ws: string;
  surface?: "admin" | "user";
  readOnly?: boolean;
  onChanged?: () => void;
}) {
  const [data, setData] = useState<unknown>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<Record<string, unknown> | null>(null);
  const [dialog, setDialog] = useState<DialogState | null>(null);
  const [result, setResult] = useState<{ title: string; value: unknown } | null>(null);
  const ops = (surface === "user" ? userMeta : meta).operations;

  const baseParams = useMemo((): Record<string, string> => {
    if (r.scope !== "workspace") return {};
    const names = ops[r.list]?.pathParams || [];
    const key = names.includes("workspaceId") ? "workspaceId" : names.includes("ws") ? "ws" : names[0];
    return key ? { [key]: ws } : {};
  }, [ops, r.list, r.scope, ws]);

  const load = useCallback(async () => {
    if (r.scope === "workspace" && !ws) return;
    setLoading(true);
    setError("");
    try {
      setData(await call(r.list, { path: baseParams, surface }));
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setLoading(false);
    }
  }, [baseParams, r.list, r.scope, surface, ws]);

  useEffect(() => {
    setSelected(null);
    setData(null);
    void load();
  }, [load]);

  const rows = useMemo(() => {
    const value = r.listField ? (data as Record<string, unknown> | null)?.[r.listField] : data;
    return (Array.isArray(value) ? value : []) as Record<string, unknown>[];
  }, [data, r.listField]);
  const cols = useMemo(() => columns(r.item), [r.item]);
  const extra = useMemo(() => {
    if (!r.listField || !data) return [] as [string, unknown][];
    return Object.entries(data as Record<string, unknown>).filter(([key]) => key !== r.listField);
  }, [data, r.listField]);
  const itemPath = (row: Record<string, unknown>) =>
    r.idParam ? { ...baseParams, [r.idParam]: String(displayValue(row, r.idField)) } : baseParams;

  const open = (opId: string, path: Record<string, string>, body: unknown, title?: string) => {
    const op = ops[opId];
    const query: Record<string, unknown> = {};
    for (const parameter of op.query) query[parameter.name] = parameter.schema.type === "boolean" ? false : "";
    setDialog({
      op,
      path,
      body: body ?? (op.body ? emptyValue(op.body) : undefined),
      query,
      title: title || verb(op),
      surface,
    });
  };

  const finish = async (op: Operation, response: unknown) => {
    setDialog(null);
    await load();
    onChanged?.();
    const name = op.response?.$name;
    const showResult =
      response !== null &&
      response !== undefined &&
      (op.method === "GET" || (name && name !== r.item.$name && op.method === "POST"));
    if (showResult) setResult({ title: verb(op), value: response });
    if (op.method === "DELETE") setSelected(null);
  };

  const joinToken =
    result?.value &&
    typeof result.value === "object" &&
    !Array.isArray(result.value) &&
    typeof (result.value as Record<string, unknown>).join_token === "string"
      ? String((result.value as Record<string, unknown>).join_token)
      : "";
  const isRelayJoinToken = r.key === "relays" && joinToken !== "";
  const relayTokenPlain =
    result?.value &&
    typeof result.value === "object" &&
    !Array.isArray(result.value) &&
    typeof (result.value as Record<string, unknown>).token === "string"
      ? String((result.value as Record<string, unknown>).token)
      : "";
  const joinCmd = !isRelayJoinToken && joinToken ? `agentd join --server ${location.origin} ${joinToken}` : "";
  const relaySecretToken = isRelayJoinToken ? joinToken : relayTokenPlain;

  return (
    <section className="mx-auto flex w-full max-w-7xl flex-col gap-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="grid gap-1">
          <h1 className="text-2xl font-semibold tracking-tight">{r.label}</h1>
          <p className="max-w-3xl text-sm text-muted-foreground">{r.title}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={loading ? "animate-spin" : undefined} />
            {loading ? "Loading…" : "Refresh"}
          </Button>
          {!readOnly &&
            r.collectionActions.map((id) => (
              <Button key={id} variant="outline" onClick={() => open(id, baseParams, undefined)}>
                {verb(ops[id])}
              </Button>
            ))}
          {r.replace && !readOnly && (
            <Button variant="outline" onClick={() => open(r.replace!, baseParams, fit(ops[r.replace!].body, data), "Edit all")}>
              <Pencil />
              Edit all
            </Button>
          )}
          {r.create && !readOnly && (
            <Button onClick={() => open(r.create!, baseParams, undefined, "Create")}>
              <Plus />
              New
            </Button>
          )}
        </div>
      </header>

      {r.scope === "workspace" && !ws && (
        <Alert>
          <AlertDescription>Choose or create a workspace first.</AlertDescription>
        </Alert>
      )}
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {extra.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {extra.map(([key, value]) => (
            <Badge key={key} variant="secondary" className="h-auto max-w-full gap-1 px-2.5 py-1 font-normal">
              <span className="text-muted-foreground">{key}:</span> <Cell value={value} />
            </Badge>
          ))}
        </div>
      )}

      <div className="overflow-hidden rounded-lg border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              {cols.map((column) => (
                <TableHead key={column} className="px-4 capitalize">
                  {column.replace(/_/g, " ")}
                </TableHead>
              ))}
              <TableHead className="w-[1%] px-4 text-right" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading && !rows.length &&
              Array.from({ length: 3 }).map((_, rowIndex) => (
                <TableRow key={`skeleton-${rowIndex}`}>
                  {cols.map((column) => (
                    <TableCell key={column} className="px-4 py-3">
                      <Skeleton className="h-4 w-24" />
                    </TableCell>
                  ))}
                  <TableCell className="px-4 py-3" />
                </TableRow>
              ))}
            {rows.map((row, index) => (
              <TableRow
                key={String(displayValue(row, r.idField) ?? index)}
                onClick={() => setSelected(row)}
                data-state={selected === row ? "selected" : undefined}
                className="cursor-pointer"
              >
                {cols.map((column) => (
                  <TableCell key={column} className="px-4 py-2.5">
                    <Cell value={displayValue(row, column)} />
                  </TableCell>
                ))}
                <TableCell className="px-4 py-2.5 text-right">
                  {r.remove && !readOnly && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-destructive hover:text-destructive"
                      onClick={(event) => {
                        event.stopPropagation();
                        open(r.remove!, itemPath(row), undefined, `${verb(ops[r.remove!])}: ${displayValue(row, r.idField)}`);
                      }}
                    >
                      <Trash2 />
                      Delete
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
            {!rows.length && !loading && (
              <TableRow>
                <TableCell colSpan={cols.length + 1} className="h-24 text-center text-muted-foreground">
                  Nothing here yet
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      {selected && (
        <Sheet
          open
          onOpenChange={(openState) => {
            if (!openState) setSelected(null);
          }}
        >
          <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-xl">
            <SheetHeader>
              <SheetTitle>{String(displayValue(selected, r.idField) ?? "Details")}</SheetTitle>
              <SheetDescription>Resource details and available actions.</SheetDescription>
            </SheetHeader>
            {(!readOnly && (r.update || r.itemActions.length > 0)) && (
              <>
                <div className="flex flex-wrap gap-2 px-4">
                  {r.update && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => open(r.update!, itemPath(selected), fit(ops[r.update!].body, selected), "Edit")}
                    >
                      <Pencil />
                      Edit
                    </Button>
                  )}
                  {r.itemActions.map((id) => (
                    <Button key={id} variant="outline" size="sm" onClick={() => open(id, itemPath(selected), undefined)}>
                      {verb(ops[id])}
                    </Button>
                  ))}
                </div>
                <Separator />
              </>
            )}
            <div className="px-4 pb-6">
              <Detail value={selected} />
            </div>
          </SheetContent>
        </Sheet>
      )}

      {dialog && <OpDialog d={dialog} setD={setDialog} onDone={(response) => void finish(dialog.op, response)} />}

      {result && (
        <Dialog open onOpenChange={(openState) => { if (!openState) setResult(null); }}>
          <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
            <DialogHeader>
              <DialogTitle>{result.title}</DialogTitle>
              <DialogDescription>Shown once where it contains a secret. Copy it now.</DialogDescription>
            </DialogHeader>
            {relaySecretToken && (
              <div className="grid gap-1.5 rounded-lg border bg-muted/40 p-3">
                <p className="text-xs font-medium text-muted-foreground">
                  Bound relay join token (pass to standalone agentrelay via deploy/helm/agentrelay --set joinToken=…)
                </p>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 break-all font-mono text-xs">{relaySecretToken}</code>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    aria-label="Copy relay join token"
                    onClick={() => copy(relaySecretToken, "Relay join token copied")}
                  >
                    <Copy />
                  </Button>
                </div>
              </div>
            )}
            {joinCmd && (
              <div className="grid gap-1.5 rounded-lg border bg-muted/40 p-3">
                <p className="text-xs font-medium text-muted-foreground">
                  Join command (agentd discovers &amp; probes all relays automatically)
                </p>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 break-all font-mono text-xs">{joinCmd}</code>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    aria-label="Copy join command"
                    onClick={() => copy(joinCmd, "Join command copied")}
                  >
                    <Copy />
                  </Button>
                </div>
              </div>
            )}
            {Array.isArray(result.value) ? (
              <pre className="max-h-96 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs">
                {JSON.stringify(result.value, null, 2)}
              </pre>
            ) : (
              <Detail value={result.value} />
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setResult(null)}>
                Done
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </section>
  );
}

function OpDialog({
  d,
  setD,
  onDone,
}: {
  d: DialogState;
  setD: (value: DialogState | null) => void;
  onDone: (result: unknown) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const missing = d.op.pathParams.filter((parameter) => !(parameter in d.path));
  const [extraPath, setExtraPath] = useState<Record<string, string>>(
    Object.fromEntries(missing.map((parameter) => [parameter, ""])),
  );

  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      const query: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(d.query)) if (value !== "" && value !== false) query[key] = value;
      const body = d.op.body ? prune(d.op.body, d.body) : undefined;
      onDone(await call(d.op.id, { path: { ...d.path, ...extraPath }, query, body, surface: d.surface }));
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setBusy(false);
    }
  };

  const destructive = d.op.method === "DELETE";

  if (destructive && !d.op.body && !missing.length && !d.op.query.length) {
    return (
      <AlertDialog open onOpenChange={(openState) => { if (!openState) setD(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{d.title}</AlertDialogTitle>
            <AlertDialogDescription>
              {d.op.description ? d.op.description.trim().split("\n")[0] : "This action cannot be undone."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <Button variant="destructive" disabled={busy} onClick={() => void submit()}>
              {busy ? "Deleting…" : "Delete"}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    );
  }

  return (
    <Dialog open onOpenChange={(openState) => { if (!openState) setD(null); }}>
      <DialogContent className={d.op.body ? "max-h-[85vh] overflow-y-auto sm:max-w-2xl" : "max-h-[85vh] overflow-y-auto sm:max-w-lg"}>
        <DialogHeader>
          <DialogTitle>{d.title}</DialogTitle>
          <DialogDescription>
            {d.op.description ? d.op.description.trim().split("\n")[0] : d.op.summary}
          </DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          {missing.map((parameter) => (
            <div key={parameter} className="grid gap-2">
              <Label htmlFor={`path-${parameter}`}>
                {parameter}
                <span className="ml-0.5 text-destructive">*</span>
              </Label>
              <Input
                id={`path-${parameter}`}
                value={extraPath[parameter]}
                onChange={(event) => setExtraPath({ ...extraPath, [parameter]: event.target.value })}
                required
              />
            </div>
          ))}
          {d.op.query.map((query) =>
            query.schema.type === "boolean" ? (
              <Label key={query.name} className="flex items-center gap-2 font-normal">
                <Checkbox
                  checked={Boolean(d.query[query.name])}
                  onCheckedChange={(checked) => setD({ ...d, query: { ...d.query, [query.name]: checked === true } })}
                />
                <span>{query.name}</span>
                {query.description && <span className="text-xs text-muted-foreground">{query.description}</span>}
              </Label>
            ) : (
              <div key={query.name} className="grid gap-2">
                <Label htmlFor={`query-${query.name}`}>{query.name}</Label>
                <Input
                  id={`query-${query.name}`}
                  value={String(d.query[query.name] ?? "")}
                  onChange={(event) => setD({ ...d, query: { ...d.query, [query.name]: event.target.value } })}
                />
              </div>
            ),
          )}
          {d.op.body && <SchemaForm schema={d.op.body} value={d.body} onChange={(value) => setD({ ...d, body: value })} />}
          {destructive && (
            <Alert variant="destructive">
              <AlertDescription>This cannot be undone.</AlertDescription>
            </Alert>
          )}
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setD(null)}>
              Cancel
            </Button>
            <Button type="submit" variant={destructive ? "destructive" : "default"} disabled={busy}>
              {busy ? "…" : destructive ? "Delete" : "Submit"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
