import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams, Link } from "react-router-dom";
import { Bar, BarChart, Cell, ResponsiveContainer, XAxis, YAxis, Tooltip } from "recharts";
import { api, can, download, J, SEV_COLOR, riskColor, fmtDT, fmtBytes } from "../lib/api";
import { useName, useStore } from "../lib/store";
import { Panel, RiskGauge, SevChip, Loading, Empty } from "../components/ui";

const FLOW: [string, string][] = [["new", "New"], ["investigating", "Investigating"], ["confirmed", "Confirmed"], ["false_positive", "False positive"], ["resolved", "Resolved"]];

export default function Alerts() {
  const name = useName(); const role = useStore((s) => s.auth?.role); const me = useStore((s) => s.auth?.username); const toast = useStore((s) => s.toast);
  const [sp, setSp] = useSearchParams(); const qc = useQueryClient(); const [filter, setFilter] = useState("open"); const [note, setNote] = useState("");
  const list = useQuery({ queryKey: ["alerts", filter], queryFn: () => api<J[]>(`/alerts?limit=200${filter === "open" ? "&status=new,investigating,confirmed" : filter === "closed" ? "&status=resolved,false_positive" : ""}`) });
  const sel = Number(sp.get("open")) || list.data?.[0]?.id;
  useEffect(() => { if (!sp.get("open") && list.data?.[0]) setSp({ open: String(list.data[0].id) }, { replace: true }); }, [list.data]); // eslint-disable-line
  const det = useQuery({ queryKey: ["alert", sel], queryFn: () => api<J>(`/alerts/${sel}`), enabled: !!sel, refetchInterval: 6000 });
  const refresh = () => { qc.invalidateQueries({ queryKey: ["alerts"] }); qc.invalidateQueries({ queryKey: ["alert", sel] }); qc.invalidateQueries({ queryKey: ["stats"] }); };
  const act = async (f: () => Promise<unknown>) => { try { await f(); refresh(); } catch (e) { toast({ kind: "high", title: "Action failed", body: (e as Error).message }); } };
  const a = det.data; const ex = a?.explanation; const canAct = can(role, "analyst");
  return (
    <div className="grid grid-cols-12 gap-4">
      <div className="col-span-12 lg:col-span-4 xl:col-span-3">
        <Panel title="Alert queue" className="lg:sticky lg:top-20" right={<select className="input !py-0.5 !w-auto text-xs" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Queue filter"><option value="open">open</option><option value="closed">closed</option><option value="all">all</option></select>}>
          <div className="max-h-[75vh] overflow-auto space-y-2 pr-1">
            {list.isLoading ? <Loading /> : list.data?.length === 0 ? <Empty>No alerts. Run the Rahul demo from the Overview.</Empty> : list.data?.map((x) => (
              <button key={x.id} onClick={() => setSp({ open: String(x.id) })} className={`w-full text-left p-3 rounded-lg border-l-4 border ${x.id === sel ? "border-cy/50 bg-cy/10" : "border-cy/10 hover:bg-white/5"} ${x.severity === "critical" && x.status === "new" ? "crit-glow" : ""}`} style={{ borderLeftColor: SEV_COLOR[x.severity] }}>
                <div className="flex justify-between items-center"><SevChip s={x.severity} /><span className="mono text-sm" style={{ color: riskColor(x.risk_score) }}>{Math.round(x.risk_score)}</span></div>
                <div className="text-sm mt-1 text-white truncate">{x.title}</div><div className="text-[11px] text-slate-500 flex justify-between"><span>{name(x.username)} · {x.department}</span><span>{x.status.replace("_", " ")}</span></div></button>))}
          </div>
        </Panel>
      </div>
      <div className="col-span-12 lg:col-span-8 xl:col-span-9 space-y-4">
        {!a ? (sel ? <Loading /> : null) : (<>
          <Panel>
            <div className="flex flex-wrap justify-between gap-4 items-center">
              <div className="min-w-0 flex-1"><div className="flex items-center gap-2"><SevChip s={a.severity} /><span className="label">incident #{a.id} · opened {fmtDT(a.created)}</span></div>
                <h1 className="text-xl font-bold text-white mt-1">{a.title}</h1>
                <div className="text-sm text-slate-400 mt-1">User <Link className="text-cy underline" to={`/console/ueba?user=${a.user_id}`}>{name(a.username)}</Link> · {a.department}{a.mitre_tag && <> · MITRE <span className="chip sev-info">{a.mitre_tag}</span></>}</div></div>
              <RiskGauge value={a.risk_score} />
            </div>
            <div className="mt-4 flex flex-wrap gap-2 items-center">
              {FLOW.map(([k, l]) => <button key={k} disabled={!canAct || a.status === k} className={`btn !py-1 ${a.status === k ? "btn-solid" : ""} ${k === "false_positive" ? "" : ""}`} onClick={() => act(() => api(`/alerts/${a.id}`, { method: "PATCH", body: { status: k } }))}>{l}</button>)}
              <span className="flex-1" />
              <button className="btn !py-1" disabled={!canAct || a.assignee === me} onClick={() => act(() => api(`/alerts/${a.id}`, { method: "PATCH", body: { assignee: me } }))}>{a.assignee ? `Assignee: ${a.assignee}` : "Assign to me"}</button>
              <button className="btn !py-1" disabled={!canAct} onClick={() => act(() => download(`/reports/incident/${a.id}.pdf`, `incident_${a.id}.pdf`))}>⬇ PDF</button>
              <button className="btn !py-1" disabled={!canAct} onClick={() => act(() => download(`/reports/incident/${a.id}.csv`, `incident_${a.id}.csv`))}>⬇ CSV</button>
            </div>
            {!canAct && <div className="text-xs text-slate-500 mt-2">Read-only role: status changes, notes and exports need analyst or admin.</div>}
          </Panel>
          <div className="grid xl:grid-cols-5 gap-4">
            <Panel title="Why is this suspicious?" className="xl:col-span-3">
              <ul className="space-y-2">{(ex?.reasons ?? []).map((r: string, i: number) => <li key={i} className="flex gap-2 text-sm"><span className="text-crit mt-0.5">▸</span><span className={r.startsWith("Rule hit") ? "text-orange-300" : "text-slate-200"}>{r}</span></li>)}</ul>
              <div className="label mt-5 mb-2">Top contributing features (model explanation)</div>
              <div className="h-[170px]"><ResponsiveContainer><BarChart layout="vertical" data={(ex?.contributions ?? []).map((c: J) => ({ n: c.label, v: Math.round(c.share * 100) }))} margin={{ left: 10 }}>
                <XAxis type="number" hide domain={[0, 100]} /><YAxis type="category" dataKey="n" width={190} tick={{ fill: "#9fbad0", fontSize: 11 }} /><Tooltip formatter={(v) => `${v}%`} contentStyle={{ background: "#0a1226", border: "1px solid #22d3ee44", fontSize: 12 }} />
                <Bar dataKey="v" radius={4}>{(ex?.contributions ?? []).map((_: J, i: number) => <Cell key={i} fill={i === 0 ? "#F43F5E" : i === 1 ? "#F97316" : "#22D3EE"} />)}</Bar></BarChart></ResponsiveContainer></div>
            </Panel>
            <Panel title="Risk score breakdown" className="xl:col-span-2">
              <table className="t mono"><tbody>{Object.entries(ex?.components ?? {}).map(([k, v]) => <tr key={k}><td className="text-slate-400">{k.replace("_", " ")}</td><td className="text-right text-cy">{String(v)}</td></tr>)}</tbody></table>
              <div className="text-[11px] text-slate-500 mt-2 leading-relaxed">risk = 50·anomaly + min(35, 0.8·rule points) + 10·peer·anomaly, with recency decay (half-life 6 h).</div>
              <div className="label mt-4 mb-1">Rule hits</div>
              {(ex?.rules ?? []).length ? ex.rules.map((r: J) => <div key={r.id} className="text-xs flex justify-between py-0.5"><span>{r.name}</span><span className="mono text-orange-300">+{r.points}</span></div>) : <div className="text-xs text-slate-500">none (ML-only detection)</div>}
              <div className="text-[10px] text-slate-600 mt-3">model {ex?.model_version}</div>
            </Panel>
          </div>
          <div className="grid xl:grid-cols-5 gap-4">
            <Panel title={`Evidence timeline · ${a.events.length} linked events`} className="xl:col-span-3">
              <div className="max-h-[360px] overflow-auto relative pl-4 border-l border-cy/20 space-y-2">
                {a.events.map((e: J) => <div key={e.id} className="relative text-xs mono"><span className="absolute -left-[21px] top-1.5 w-2 h-2 rounded-full" style={{ background: SEV_COLOR[e.severity] }} /><span className="text-slate-500">{fmtDT(e.ts)}</span> <span className="text-cy">{e.event_type}</span> <span className="text-slate-300">{e.resource}</span> <span className="text-slate-500">{e.device} {e.bytes > 1e6 ? fmtBytes(e.bytes) : ""}</span></div>)}
              </div>
            </Panel>
            <Panel title="Analyst notes" className="xl:col-span-2">
              <div className="space-y-2 max-h-[240px] overflow-auto">{a.notes.length === 0 && <div className="text-xs text-slate-500">No notes yet.</div>}{a.notes.map((n: J) => <div key={n.id} className="text-sm border border-cy/10 rounded-lg p-2"><div className="text-[11px] text-slate-500">{n.author} · {fmtDT(n.ts)}</div>{n.text}</div>)}</div>
              {canAct && <div className="mt-3 flex gap-2"><input className="input" placeholder="Add investigation note…" value={note} onChange={(e) => setNote(e.target.value)} onKeyDown={(e) => e.key === "Enter" && note.trim() && act(async () => { await api(`/alerts/${a.id}/notes`, { body: { text: note } }); setNote(""); })} aria-label="Note" />
                <button className="btn" disabled={!note.trim()} onClick={() => act(async () => { await api(`/alerts/${a.id}/notes`, { body: { text: note } }); setNote(""); })}>Add</button></div>}
            </Panel>
          </div>
        </>)}
      </div>
    </div>
  );
}
