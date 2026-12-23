import { useStore } from "./store";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type J = any;
export class ApiError extends Error { constructor(public status: number, msg: string) { super(msg); } }

async function refresh(): Promise<boolean> {
  const a = useStore.getState().auth; if (!a) return false;
  const r = await fetch("/api/v1/auth/refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ refresh_token: a.refresh }) });
  if (!r.ok) return false;
  const d = await r.json(); useStore.getState().setAuth({ access: d.access_token, refresh: d.refresh_token, role: d.role, username: d.username }); return true;
}

export async function api<T = J>(path: string, opts: { method?: string; body?: unknown; raw?: boolean } = {}, retry = true): Promise<T> {
  const a = useStore.getState().auth;
  const r = await fetch("/api/v1" + path, { method: opts.method || (opts.body ? "POST" : "GET"),
    headers: { ...(opts.body ? { "Content-Type": "application/json" } : {}), ...(a ? { Authorization: "Bearer " + a.access } : {}) }, body: opts.body ? JSON.stringify(opts.body) : undefined });
  if (r.status === 401 && retry && a && (await refresh())) return api<T>(path, opts, false);
  if (r.status === 401) { useStore.getState().setAuth(null); throw new ApiError(401, "Session expired"); }
  if (!r.ok) { let m = r.statusText; try { const j = await r.json(); m = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* ignore */ } throw new ApiError(r.status, m); }
  return (r.status === 204 ? null : await r.json()) as T;
}

export async function download(path: string, filename: string) {
  const a = useStore.getState().auth;
  const r = await fetch("/api/v1" + path, { headers: a ? { Authorization: "Bearer " + a.access } : {} });
  if (!r.ok) throw new ApiError(r.status, "Export failed");
  const url = URL.createObjectURL(await r.blob()); const el = document.createElement("a"); el.href = url; el.download = filename; el.click(); URL.revokeObjectURL(url);
}

export const SEV_COLOR: Record<string, string> = { critical: "#F43F5E", high: "#F97316", medium: "#FACC15", low: "#22C55E", info: "#7aa2c0" };
export const riskColor = (r: number) => (r >= 85 ? SEV_COLOR.critical : r >= 70 ? SEV_COLOR.high : r >= 50 ? SEV_COLOR.medium : r >= 30 ? "#a3e635" : SEV_COLOR.low);
export const can = (role: string | undefined, need: "analyst" | "admin") => role === "admin" || (need === "analyst" && role === "analyst");
export const fmtTime = (s: string) => new Date(s + (s.endsWith("Z") || s.includes("+") ? "" : "Z")).toLocaleTimeString([], { hour12: false });
export const fmtDT = (s: string) => new Date(s + (s.endsWith("Z") || s.includes("+") ? "" : "Z")).toLocaleString([], { hour12: false, month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
export const fmtBytes = (b: number) => (b > 1e9 ? (b / 1e9).toFixed(2) + " GB" : b > 1e6 ? (b / 1e6).toFixed(1) + " MB" : b > 1e3 ? (b / 1e3).toFixed(0) + " KB" : b + " B");
