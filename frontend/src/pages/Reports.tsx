import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, can, download, J, SEV_COLOR, fmtDT } from "../lib/api";
import { useName, useStore } from "../lib/store";
import { Kpi, Panel, SevChip, Empty } from "../components/ui";

export default function Reports() {
  const name = useName(); const role = useStore((s) => s.auth?.role); const toast = useStore((s) => s.toast);
  const w = useQuery({ queryKey: ["weekly"], queryFn: () => api<J>("/reports/weekly") });
  const al = useQuery({ queryKey: ["alerts", "all"], queryFn: () => api<J[]>("/alerts?limit=100") });
  const ok = can(role, "analyst");
  const dl = (p: string, f: string) => download(p, f).catch((e) => toast({ kind: "high", title: "Export failed", body: e.message }));
  const d = w.data;
  return (
    <div className="space-y-4">
      <div className="flex justify-between items-end flex-wrap gap-3"><div><h1 className="text-2xl font-bold text-white">Reports</h1><div className="label">weekly summary & incident exports</div></div>
        <button className="btn" disabled={!ok} onClick={() => dl("/reports/weekly.csv", "weekly_summary.csv")}>⬇ Weekly summary CSV</button></div>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Kpi label="Alerts (7 days)" value={d?.total_alerts} accent="#F97316" /><Kpi label="Events ingested" value={d?.events_ingested} accent="#22D3EE" />
        <Kpi label="Critical alerts" value={d?.by_severity?.critical ?? 0} accent="#F43F5E" /><Kpi label="False-positive rate" value={d?.false_positive_rate == null ? null : d.false_positive_rate * 100} decimals={0} suffix="%" accent="#3B82F6" sub="of closed alerts" />
      </div>
      <div className="grid lg:grid-cols-3 gap-4">
        <Panel title="Alerts per day" className="lg:col-span-2"><div className="h-[220px]"><ResponsiveContainer><BarChart data={d?.daily ?? []}><CartesianGrid stroke="#12264a" vertical={false} /><XAxis dataKey="day" tick={{ fill: "#6b8cab", fontSize: 10 }} /><YAxis allowDecimals={false} tick={{ fill: "#6b8cab", fontSize: 10 }} width={24} /><Tooltip contentStyle={{ background: "#0a1226", border: "1px solid #22d3ee44" }} /><Bar dataKey="alerts" fill="#22D3EE" radius={4} /></BarChart></ResponsiveContainer></div></Panel>
        <Panel title="Most-alerted users">{!d?.top_users?.length ? <Empty>No alerts this week.</Empty> : d.top_users.map((u: J) => <div key={u.username} className="flex justify-between text-sm py-1 border-b border-cy/5"><span>{name(u.username)} <span className="text-xs text-slate-500">{u.department}</span></span><span className="mono text-cy">{u.alerts}</span></div>)}
          <div className="flex gap-2 flex-wrap mt-3">{Object.entries(d?.by_severity ?? {}).map(([k, v]) => <span key={k} className="chip" style={{ color: SEV_COLOR[k], borderColor: SEV_COLOR[k] + "66" }}>{k} {String(v)}</span>)}</div></Panel>
      </div>
      <Panel title="Export incident reports">
        <table className="t"><thead><tr><th>#</th><th>Severity</th><th>User</th><th>Title</th><th>Status</th><th>Opened</th><th></th></tr></thead>
          <tbody>{al.data?.map((a) => <tr key={a.id}><td className="mono">{a.id}</td><td><SevChip s={a.severity} /></td><td>{name(a.username)}</td><td>{a.title}</td><td className="text-slate-400">{a.status.replace("_", " ")}</td><td className="mono text-xs text-slate-500">{fmtDT(a.created)}</td>
            <td className="text-right whitespace-nowrap"><button className="btn !py-0.5 mr-1" disabled={!ok} onClick={() => dl(`/reports/incident/${a.id}.pdf`, `incident_${a.id}.pdf`)}>PDF</button><button className="btn !py-0.5" disabled={!ok} onClick={() => dl(`/reports/incident/${a.id}.csv`, `incident_${a.id}.csv`)}>CSV</button></td></tr>)}</tbody></table>
        {al.data?.length === 0 && <Empty>No incidents yet.</Empty>}
      </Panel>
    </div>
  );
}
