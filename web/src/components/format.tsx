// Cell and detail rendering for arbitrary API values using shadcn/ui primitives.
import { Copy } from "lucide-react";
import { toast } from "sonner";
import type { Schema } from "../api/meta";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Separator } from "./ui/separator";

const KEY_RE = /^[A-Za-z0-9_-]{2603}$/;
const TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;

export function copy(text: string, label = "Copied to clipboard") {
  navigator.clipboard?.writeText(text).then(
    () => toast.success(label),
    () => toast.error("Failed to copy"),
  );
}

export function Cell({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <span className="text-muted-foreground">—</span>;
  if (typeof value === "boolean") {
    return (
      <Badge variant={value ? "default" : "secondary"} title={value ? "yes" : "no"}>
        {value ? "Yes" : "No"}
      </Badge>
    );
  }
  if (typeof value === "number") return <span className="tabular-nums">{value}</span>;
  if (typeof value === "string") {
    if (KEY_RE.test(value)) {
      return (
        <Button
          type="button"
          variant="ghost"
          size="xs"
          className="h-auto px-1.5 py-0.5 font-mono text-xs"
          title={`${value} (click to copy)`}
          onClick={(e) => {
            e.stopPropagation();
            copy(value, "Public key copied");
          }}
        >
          {value.slice(0, 12)}…
          <Copy className="size-3 text-muted-foreground" />
        </Button>
      );
    }
    if (TIME_RE.test(value)) return <span title={value}>{new Date(value).toLocaleString()}</span>;
    return <span>{value}</span>;
  }
  if (Array.isArray(value)) {
    if (!value.length) return <span className="text-muted-foreground">—</span>;
    return (
      <span className="inline-flex flex-wrap gap-1">
        {value.map((v, i) => (
          <Badge key={i} variant="secondary" className="font-normal">
            {summarize(v)}
          </Badge>
        ))}
      </span>
    );
  }
  return <span>{summarize(value)}</span>;
}

export function summarize(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v !== "object") return String(v);
  if (Array.isArray(v)) return v.map(summarize).join(", ");
  const o = v as Record<string, unknown>;
  if ("kind" in o && "value" in o) return `${o.kind}:${o.value}`;
  if ("state" in o) return String(o.state);
  if ("status" in o) return String(o.status);
  const parts = Object.entries(o)
    .filter(([, x]) => x !== undefined && x !== null && x !== "" && !(Array.isArray(x) && !x.length) && x !== false)
    .map(([k, x]) => (x === true ? k : `${k}=${summarize(x)}`));
  return parts.join(" ");
}

// columns picks up to eight properties worth a table column.
export function columns(s: Schema): string[] {
  const props = s.properties || {};
  const req = s.required || [];
  const names = Object.keys(props).sort((a, b) => Number(req.includes(b)) - Number(req.includes(a)));
  const good = names.filter((n) => {
    const p = props[n];
    if (p.type === "object" && p.properties && !("state" in p.properties) && !("status" in p.properties)) return false;
    return !["uri_key", "uri_name", "joined_at", "created_at", "connected_since", "policy_sources", "executor"].includes(n);
  });
  return good.slice(0, 8);
}

export function Detail({ value }: { value: unknown }) {
  if (!value || typeof value !== "object") return <Cell value={value} />;
  const entries = Object.entries(value as Record<string, unknown>);
  return (
    <dl className="grid gap-0">
      {entries.map(([k, v], idx) => (
        <div key={k}>
          <div className="grid gap-2 py-3 sm:grid-cols-[9rem_1fr]">
            <dt className="text-sm capitalize text-muted-foreground">{k.replace(/_/g, " ")}</dt>
            <dd className="min-w-0 break-words">
              {typeof v === "object" && v !== null && !Array.isArray(v) ? (
                <pre className="max-h-72 overflow-auto rounded-md border bg-muted/50 p-3 font-mono text-xs">
                  {JSON.stringify(v, null, 2)}
                </pre>
              ) : Array.isArray(v) && v.some((x) => typeof x === "object") ? (
                <pre className="max-h-72 overflow-auto rounded-md border bg-muted/50 p-3 font-mono text-xs">
                  {JSON.stringify(v, null, 2)}
                </pre>
              ) : typeof v === "string" && (KEY_RE.test(v) || v.startsWith("agentd://") || k.includes("token") || v.length > 60) ? (
                <div className="flex items-start gap-2 rounded-md border bg-muted/40 p-2">
                  <code className="min-w-0 flex-1 break-all font-mono text-xs">{v}</code>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={`Copy ${k}`}
                    onClick={() => copy(v, `Copied ${k.replace(/_/g, " ")}`)}
                  >
                    <Copy className="size-3.5" />
                  </Button>
                </div>
              ) : (
                <Cell value={v} />
              )}
            </dd>
          </div>
          {idx < entries.length - 1 && <Separator />}
        </div>
      ))}
    </dl>
  );
}
