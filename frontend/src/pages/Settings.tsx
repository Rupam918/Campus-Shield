import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Line, LineChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis, Legend } from "recharts";
import { api, can, J, fmtDT } from "../lib/api";
import { useStore } from "../lib/store";
import { Panel, Tabs, Loading } from "../components/ui";

export default function Settings() {
  const [tab, setTab] = useState("detection"); const role = useStore((s) => s.auth?.role); const admin = can(role, "admin");
  return (
    <div><h1 className="text-2xl font-bold text-white mb-1">Settings & Model</h1><div className="label mb-4">{admin ? "administrator" : "read-only view · admin role required to change"}</div>
      <Tabs value={tab} onChange={setTab} tabs={[["detection", "Thresholds"], ["rules", "Alert rules"], ["sources", "Data sources"], ["model", "ML model"], ["users", "User management"], ["privacy", "Privacy"]]} />
      {tab === "detection" && <Detection admin={admin} />}{tab === "rules" && <Rules admin={admin} />}{tab === "sources" && <Sources admin={admin} />}
      {tab === "model" && <Model admin={admin} />}{tab === "users" && <Accounts admin={admin} />}{tab === "privacy" && <Privacy admin={admin} />}
    </div>
  );
}

function useSettings() { return useQuery({ queryKey: ["settings"], queryFn: () => api<J>("/settings") }); }

function Detection({ admin }: { admin: boolean }) {
  const s = useSettings(); const toast = useStore((x) => x.toast); const qc = useQueryClient(); const [f, setF] = useState<J | null>(null);
  useEffect(() => { if (s.data) setF(s.data); }, [s.data]);
  if (!f) return <Loading />;
  const save = async () => { try { await api("/settings", { method: "PUT", body: { thresholds: f.thresholds, cooldown_minutes: f.cooldown_minutes } }); toast({ kind: "info", title: "Settings saved" }); qc.invalidateQueries({ queryKey: ["settings"] }); } catch (e) { toast({ kind: "high", title: "Rejected", body: (e as Error).message }); } };
  return (
    <Panel title="Severity thresholds (risk score 0–100)"><div className="grid sm:grid-cols-4 gap-4 max-w-2xl">
      {["low", "medium", "high", "critical"].map((k) => <label key={k} className="text-sm capitalize">{k}<input type="number" className="input mt-1 mono" disabled={!admin} value={f.thresholds[k]} onChange={(e) => setF({ ...f, thresholds: { ...f.thresholds, [k]: Number(e.target.value) } })} /></label>)}</div>
      <label className="text-sm block mt-4 max-w-[220px]">Cool-down after closed alert (min)<input type="number" className="input mt-1 mono" disabled={!admin} value={f.cooldown_minutes} onChange={(e) => setF({ ...f, cooldown_minutes: Number(e.target.value) })} /></label>
      <button className="btn btn-solid mt-5" disabled={!admin} onClick={save}>Save</button>
      <p className="text-xs text-slate-500 mt-3 max-w-xl">Alerts for the same user merge into one incident (de-duplication) while it is open; after it is closed the cool-down suppresses repeats of equal or lower severity.</p></Panel>
  );
}

function Rules({ admin }: { admin: boolean }) {
  const r = useQuery({ queryKey: ["rules"], queryFn: () => api<J[]>("/rules") }); const qc = useQueryClient(); const toast = useStore((x) => x.toast);
  const put = async (id: string, body: J) => { try { await api(`/rules/${id}`, { method: "PUT", body }); qc.invalidateQueries({ queryKey: ["rules"] }); toast({ kind: "info", title: `Rule ${id} updated` }); } catch (e) { toast({ kind: "high", title: "Update failed", body: (e as Error).message }); } };
  if (!r.data) return <Loading />;
  return (
    <Panel title="Detection rules (run alongside the ML model)"><div className="overflow-auto"><table className="t"><thead><tr><th>On</th><th>Rule</th><th>Points</th><th>Parameters</th><th>MITRE ATT&CK</th></tr></thead>
      <tbody>{r.data.map((x) => <RuleRow key={x.id} r={x} admin={admin} put={put} />)}</tbody></table></div></Panel>
  );
}
function RuleRow({ r, admin, put }: { r: J; admin: boolean; put: (id: string, b: J) => void }) {
  const [pts, setPts] = useState(r.points); const [params, setParams] = useState<J>(r.params);
  return (<tr><td><input type="checkbox" disabled={!admin} checked={r.enabled} onChange={(e) => put(r.id, { enabled: e.target.checked })} aria-label={`enable ${r.id}`} /></td><td><div className="text-white">{r.name}</div><div className="mono text-[10px] text-slate-500">{r.id}</div></td>
    <td><input className="input mono !w-16" type="number" disabled={!admin} value={pts} onChange={(e) => setPts(Number(e.target.value))} onBlur={() => pts !== r.points && put(r.id, { points: pts })} /></td>
    <td><div className="flex gap-2 flex-wrap">{Object.keys(params).length === 0 ? <span className="text-slate-600 text-xs">—</span> : Object.entries(params).map(([k, v]) => <label key={k} className="text-[10px] text-slate-500">{k}<input className="input mono !w-20 !py-0.5 block" type="number" step="any" disabled={!admin} value={v as number} onChange={(e) => setParams({ ...params, [k]: Number(e.target.value) })} onBlur={() => JSON.stringify(params) !== JSON.stringify(r.params) && put(r.id, { params })} /></label>)}</div></td>
    <td className="text-xs text-slate-400">{r.mitre}</td></tr>);
}

function Sources({ admin }: { admin: boolean }) {
  const s = useSettings(); const qc = useQueryClient(); const toast = useStore((x) => x.toast);
  const info: Record<string, string> = { windows: "Windows login monitor (4624/4625)", file_monitor: "File activity monitor (watchdog, test dir)", linux_auth: "Linux auth.log parser", simulator: "Synthetic activity generator", import: "CSV / JSON importer", api: "Direct API clients", demo: "Rahul demo scenario" };
  if (!s.data) return <Loading />;
  return <Panel title="Data sources"><div className="space-y-2 max-w-xl">{Object.entries(s.data.sources).map(([k, v]) => <label key={k} className="flex items-center justify-between p-3 border border-cy/10 rounded-lg"><span><b className="text-white">{k}</b><span className="text-xs text-slate-500 block">{info[k]}</span></span>
    <input type="checkbox" className="scale-125" disabled={!admin} checked={v as boolean} onChange={async (e) => { try { await api("/settings", { method: "PUT", body: { sources: { [k]: e.target.checked } } }); qc.invalidateQueries({ queryKey: ["settings"] }); } catch (x) { toast({ kind: "high", title: "Failed", body: (x as Error).message }); } }} /></label>)}</div>
    <p className="text-xs text-slate-500 mt-3">A disabled source is rejected at the ingest API, so a paused collector cannot feed the detection pipeline.</p></Panel>;
}

function Model({ admin }: { admin: boolean }) {
  const st = useQuery({ queryKey: ["model-status"], queryFn: () => api<J>("/model/status"), refetchInterval: 4000 }); const m = useQuery({ queryKey: ["model-metrics", st.data?.active_version], queryFn: () => api<J>("/model/metrics"), enabled: !!st.data?.ready });
  const toast = useStore((x) => x.toast); const [cont, setCont] = useState(0.03);
  const cm = m.data?.confusion;
  const retrain = async () => { try { await api(`/model/retrain?contamination=${cont}`, { method: "POST" }); toast({ kind: "info", title: "Retraining started", body: "A new model version will become active when training finishes." }); } catch (e) { toast({ kind: "high", title: "Failed", body: (e as Error).message }); } };
  return (
    <div className="space-y-4">
      <Panel title="Isolation Forest · active model" right={<div className="flex gap-2 items-center"><label className="text-xs text-slate-400">contamination<input type="number" step="0.005" min="0.001" max="0.2" className="input mono !w-20 !py-0.5 ml-1 inline-block" value={cont} onChange={(e) => setCont(Number(e.target.value))} disabled={!admin} /></label><button className="btn btn-solid" disabled={!admin || st.data?.training} onClick={retrain}>{st.data?.training ? "Training…" : "⟳ Retrain model"}</button></div>}>
        {!m.data ? <Loading /> : (<div className="grid lg:grid-cols-3 gap-6">
          <div><div className="mono text-sm text-cy">{m.data.version}</div><div className="text-xs text-slate-500 mb-3">trained {fmtDT(m.data.ts)} · {m.data.n_windows.toLocaleString()} feature windows · {m.data.n_positive} labelled-malicious · {m.data.train_seconds}s</div>
            <div className="grid grid-cols-2 gap-3">{[["Precision", m.data.precision], ["Recall", m.data.recall], ["F1", m.data.f1], ["ROC AUC", m.data.auc]].map(([l, v]) => <div key={l as string} className="border border-cy/15 rounded-lg p-3"><div className="label">{l as string}</div><div className="mono text-2xl text-cy">{v == null ? "—" : (v as number).toFixed(3)}</div></div>)}</div>
            <div className="text-[11px] text-slate-500 mt-2">Held-out 30 % of windows, threshold {m.data.threshold}. Labels come from the synthetic generator ground truth.</div></div>
          <div><div className="label mb-2">Confusion matrix (test set, n={m.data.n_test})</div>
            <div className="grid grid-cols-[auto_1fr_1fr] gap-1 text-center text-sm max-w-xs"><div /><div className="label">pred normal</div><div className="label">pred anomaly</div>
              <div className="label self-center">actual normal</div><div className="p-4 rounded bg-low/20 mono text-lg">{cm?.tn}<div className="label !text-[9px]">TN</div></div><div className="p-4 rounded bg-med/20 mono text-lg">{cm?.fp}<div className="label !text-[9px]">FP</div></div>
              <div className="label self-center">actual attack</div><div className="p-4 rounded bg-crit/20 mono text-lg">{cm?.fn}<div className="label !text-[9px]">FN</div></div><div className="p-4 rounded bg-cy/20 mono text-lg">{cm?.tp}<div className="label !text-[9px]">TP</div></div></div></div>
          <div><div className="label mb-2">Threshold sweep</div><div className="h-[190px]"><ResponsiveContainer><LineChart data={m.data.sweep}><CartesianGrid stroke="#12264a" vertical={false} /><XAxis dataKey="threshold" tick={{ fill: "#6b8cab", fontSize: 10 }} /><YAxis domain={[0, 1]} tick={{ fill: "#6b8cab", fontSize: 10 }} width={26} /><Tooltip contentStyle={{ background: "#0a1226", border: "1px solid #22d3ee44", fontSize: 12 }} /><Legend wrapperStyle={{ fontSize: 10 }} /><Line dataKey="precision" stroke="#22D3EE" dot={false} /><Line dataKey="recall" stroke="#F97316" dot={false} /><Line dataKey="f1" stroke="#22C55E" dot={false} strokeWidth={2} /></LineChart></ResponsiveContainer></div></div>
        </div>)}
      </Panel>
      <Panel title="Model versions"><table className="t mono"><thead><tr><th>Version</th><th>Trained</th><th>Windows</th><th>P</th><th>R</th><th>F1</th><th></th></tr></thead><tbody>{st.data?.runs.map((r: J) => <tr key={r.id}><td>{r.version}</td><td className="text-slate-400">{fmtDT(r.ts)}</td><td>{r.n_train}</td><td>{r.precision?.toFixed(2)}</td><td>{r.recall?.toFixed(2)}</td><td>{r.f1?.toFixed(2)}</td><td>{r.active && <span className="chip sev-low">active</span>}</td></tr>)}</tbody></table></Panel>
    </div>
  );
}

function Accounts({ admin }: { admin: boolean }) {
  const q = useQuery({ queryKey: ["accounts"], queryFn: () => api<J[]>("/admin/accounts"), enabled: admin }); const qc = useQueryClient(); const toast = useStore((x) => x.toast);
  const [f, setF] = useState({ username: "", password: "", role: "analyst" });
  if (!admin) return <Panel>User management is available to administrators only.</Panel>;
  const run = async (fn: () => Promise<unknown>, msg: string) => { try { await fn(); qc.invalidateQueries({ queryKey: ["accounts"] }); toast({ kind: "info", title: msg }); } catch (e) { toast({ kind: "high", title: "Failed", body: (e as Error).message }); } };
  return (
    <div className="grid lg:grid-cols-3 gap-4"><Panel title="Console accounts" className="lg:col-span-2"><table className="t"><thead><tr><th>User</th><th>Role</th><th>Status</th><th></th></tr></thead><tbody>{q.data?.map((a) => <tr key={a.id}><td className="mono text-cy">{a.username}</td>
      <td><select className="input !w-auto !py-0.5" value={a.role} onChange={(e) => run(() => api(`/admin/accounts/${a.id}`, { method: "PATCH", body: { role: e.target.value } }), "Role updated")}>{["admin", "analyst", "viewer"].map((r) => <option key={r}>{r}</option>)}</select></td>
      <td>{a.active ? <span className="chip sev-low">active</span> : <span className="chip sev-critical">disabled</span>}</td><td><button className="btn !py-0.5" onClick={() => run(() => api(`/admin/accounts/${a.id}`, { method: "PATCH", body: { active: !a.active } }), a.active ? "Disabled" : "Enabled")}>{a.active ? "Disable" : "Enable"}</button></td></tr>)}</tbody></table></Panel>
      <Panel title="Create account"><div className="space-y-2"><input className="input" placeholder="username" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /><input className="input" type="password" placeholder="password (8+ chars)" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
        <select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["admin", "analyst", "viewer"].map((r) => <option key={r}>{r}</option>)}</select><button className="btn btn-solid w-full justify-center" onClick={() => run(async () => { await api("/admin/accounts", { body: f }); setF({ username: "", password: "", role: "analyst" }); }, "Account created")}>Create</button></div></Panel></div>
  );
}

function Privacy({ admin }: { admin: boolean }) {
  const s = useSettings(); const { pseudo, setPseudo } = useStore(); const toast = useStore((x) => x.toast); const qc = useQueryClient(); const [days, setDays] = useState<number | null>(null);
  if (!s.data) return <Loading />;
  const d = days ?? s.data.retention_days;
  return (
    <Panel title="Privacy & data minimisation"><div className="space-y-5 max-w-xl">
      <label className="flex items-center gap-3"><input type="checkbox" className="scale-125" checked={pseudo} onChange={(e) => setPseudo(e.target.checked)} /><span><b className="text-white">Pseudonymise user IDs in the UI</b><span className="block text-xs text-slate-500">Usernames are replaced by stable hashed aliases (U-XXXXXX) on every screen. Stored data is unchanged.</span></span></label>
      <div><div className="text-white text-sm mb-1">Data retention (days)</div><div className="flex gap-2"><input type="number" className="input mono !w-28" min={1} value={d} disabled={!admin} onChange={(e) => setDays(Number(e.target.value))} />
        <button className="btn" disabled={!admin} onClick={async () => { try { await api("/settings", { method: "PUT", body: { retention_days: d } }); toast({ kind: "info", title: "Retention saved" }); qc.invalidateQueries({ queryKey: ["settings"] }); } catch (e) { toast({ kind: "high", title: "Failed", body: (e as Error).message }); } }}>Save</button>
        <button className="btn btn-danger" disabled={!admin} onClick={async () => { if (!confirm(`Delete all events older than ${d} days that are not evidence for an alert?`)) return; try { const r = await api<J>("/settings/apply-retention", { method: "POST" }); toast({ kind: "info", title: `Purged ${r.deleted} events` }); } catch (e) { toast({ kind: "high", title: "Failed", body: (e as Error).message }); } }}>Purge now</button></div>
        <div className="text-xs text-slate-500 mt-1">Events linked to alerts are kept as evidence.</div></div>
      <div className="text-xs text-slate-500 border-t border-cy/10 pt-3">Collectors print a consent notice and require <span className="mono text-cy">--consent</span>. Only a designated test directory is monitored by the file collector.</div></div></Panel>
  );
}
