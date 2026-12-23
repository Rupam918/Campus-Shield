import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams, Link } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis, ReferenceLine, Bar, BarChart, Legend } from "recharts";
import { api, J, riskColor, fmtDT } from "../lib/api";
import { useName } from "../lib/store";
import { Panel, RiskGauge, RiskBar, SevChip, Loading, Empty } from "../components/ui";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const tt = { contentStyle: { background: "#0a1226", border: "1px solid #22d3ee44", fontSize: 12 } };

function Heatmap({ data }: { data: number[][] }) {
  const max = Math.max(1, ...data.flat());
  return (
    <div className="overflow-x-auto"><div className="min-w-[520px]">
      <div className="grid gap-[3px]" style={{ gridTemplateColumns: "34px repeat(24, 1fr)" }}>
        <div />{Array.from({ length: 24 }, (_, h) => <div key={h} className="text-[9px] text-slate-500 text-center">{h % 3 === 0 ? h : ""}</div>)}
        {data.map((row, d) => [<div key={"l" + d} className="text-[10px] text-slate-500 leading-5">{DAYS[d]}</div>, ...row.map((v, h) => <div key={d + "-" + h} title={`${DAYS[d]} ${h}:00 - ${v} events`} className="h-5 rounded-[3px]" style={{ background: v ? `rgba(34,211,238,${0.12 + 0.88 * (v / max)})` : "#0c1830" }} />)])}
      </div></div></div>
  );
}

export default function Ueba() {
  const name = useName(); const [sp, setSp] = useSearchParams(); const [q, setQ] = useState("");
  const users = useQuery({ queryKey: ["users", q], queryFn: () => api<J[]>(`/users?limit=60${q ? `&q=${encodeURIComponent(q)}` : ""}`) });
  const uid = Number(sp.get("user")) || users.data?.[0]?.id;
  const prof = useQuery({ queryKey: ["user-profile", uid], queryFn: () => api<J>(`/users/${uid}/profile`), enabled: !!uid, refetchInterval: 10000 });
  useEffect(() => { if (!sp.get("user") && users.data?.[0]) setSp({ user: String(users.data[0].id) }, { replace: true }); }, [users.data]); // eslint-disable-line
  const p = prof.data;
  return (
    <div className="grid grid-cols-12 gap-4">
      <div className="col-span-12 lg:col-span-3">
        <Panel title="Monitored identities" className="lg:sticky lg:top-20">
          <input className="input mb-3" placeholder="Search users…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search users" />
          <div className="max-h-[70vh] overflow-auto space-y-1 pr-1">
            {users.isLoading ? <Loading /> : users.data?.map((u) => (
              <button key={u.id} onClick={() => setSp({ user: String(u.id) })} className={`w-full text-left p-2 rounded-lg border ${u.id === uid ? "border-cy/50 bg-cy/10" : "border-transparent hover:bg-white/5"}`}>
                <div className="flex justify-between text-sm"><span>{name(u.username)}</span><span className="mono" style={{ color: riskColor(u.risk) }}>{Math.round(u.risk)}</span></div>
                <div className="text-[11px] text-slate-500">{u.role} · {u.department}</div><RiskBar value={u.risk} /></button>))}
          </div>
        </Panel>
      </div>
      <div className="col-span-12 lg:col-span-9 space-y-4">
        {!p ? <Loading label="Loading profile" /> : (<>
          <div className="grid md:grid-cols-3 gap-4">
            <Panel className="md:col-span-2" delay={0.05}>
              <div className="flex items-center justify-between flex-wrap gap-4">
                <div><div className="label">User behaviour profile</div><h1 className="text-2xl font-bold text-white">{p.user.full_name && !useNameIsPseudo(name, p.user.username) ? p.user.full_name : name(p.user.username)}</h1>
                  <div className="mono text-xs text-slate-400">{name(p.user.username)} · {p.user.role} · {p.user.department}</div>
                  <div className="text-xs text-slate-500 mt-1">baseline from {p.baseline.n_events?.toLocaleString()} events · last activity {fmtDT(p.last_activity)}</div></div>
                <RiskGauge value={p.user.risk} />
              </div>
            </Panel>
            <Panel title="Peer-group comparison" delay={0.1}>
              <div className="h-[130px]"><ResponsiveContainer><BarChart data={[{ k: "files/h", user: p.peer.user_files_mu, peer: p.peer.files_mu }, { k: "MB/h", user: p.peer.user_mb_mu, peer: p.peer.mb_mu }, { k: "restr./h", user: p.peer.user_restricted_mu, peer: p.peer.restricted_mu }]}>
                <XAxis dataKey="k" tick={{ fill: "#6b8cab", fontSize: 10 }} /><YAxis hide /><Tooltip {...tt} /><Legend wrapperStyle={{ fontSize: 10 }} /><Bar dataKey="user" fill="#22D3EE" name="this user" /><Bar dataKey="peer" fill="#3B82F6" name={`${p.peer.role} avg (n=${p.peer.n})`} /></BarChart></ResponsiveContainer></div>
              <div className="text-[11px] text-slate-500">peer average risk now: <span className="mono text-slate-300">{p.peer.avg_risk}</span></div>
            </Panel>
          </div>
          <Panel title="Activity heatmap · 30 days (local time)" delay={0.12}><Heatmap data={p.heatmap} /></Panel>
          <div className="grid md:grid-cols-2 gap-4">
            <Panel title="Files accessed / hour vs baseline (last 48 h)" delay={0.15}>
              <div className="h-[200px]"><ResponsiveContainer><AreaChart data={p.series.map((s: J) => ({ ...s, h: new Date(s.t + "Z").getHours() + ":00" }))}>
                <CartesianGrid stroke="#12264a" vertical={false} /><XAxis dataKey="h" tick={{ fill: "#6b8cab", fontSize: 10 }} interval={5} /><YAxis tick={{ fill: "#6b8cab", fontSize: 10 }} width={26} /><Tooltip {...tt} />
                <Area dataKey="files" stroke="#22D3EE" fill="#22D3EE33" name="distinct files" /><Line dataKey="baseline_files" stroke="#FACC15" dot={false} strokeDasharray="4 3" name="baseline" /></AreaChart></ResponsiveContainer></div>
            </Panel>
            <Panel title="Data volume MB / hour (last 48 h)" delay={0.18}>
              <div className="h-[200px]"><ResponsiveContainer><AreaChart data={p.series.map((s: J) => ({ ...s, h: new Date(s.t + "Z").getHours() + ":00" }))}>
                <CartesianGrid stroke="#12264a" vertical={false} /><XAxis dataKey="h" tick={{ fill: "#6b8cab", fontSize: 10 }} interval={5} /><YAxis tick={{ fill: "#6b8cab", fontSize: 10 }} width={32} /><Tooltip {...tt} />
                <Area dataKey="mb" stroke="#3B82F6" fill="#3B82F633" name="MB" />{p.baseline.mb_mu != null && <ReferenceLine y={p.baseline.mb_mu} stroke="#FACC15" strokeDasharray="4 3" />}</AreaChart></ResponsiveContainer></div>
            </Panel>
          </div>
          <div className="grid md:grid-cols-2 gap-4">
            <Panel title="Risk score trend" delay={0.2}>
              {p.risk_trend.length < 2 ? <Empty>No scored activity yet for this user.</Empty> : <div className="h-[200px]"><ResponsiveContainer><LineChart data={p.risk_trend.map((r: J) => ({ ...r, h: fmtDT(r.t) }))}><CartesianGrid stroke="#12264a" vertical={false} /><XAxis dataKey="h" hide /><YAxis domain={[0, 100]} tick={{ fill: "#6b8cab", fontSize: 10 }} width={26} /><Tooltip {...tt} /><ReferenceLine y={85} stroke="#F43F5E" strokeDasharray="3 3" /><ReferenceLine y={50} stroke="#FACC15" strokeDasharray="3 3" /><Line dataKey="score" stroke="#F43F5E" dot={false} strokeWidth={2} /></LineChart></ResponsiveContainer></div>}
            </Panel>
            <Panel title="Devices & locations: baseline vs current" delay={0.22}>
              <div className="space-y-2 text-xs">
                <div className="label">Devices (48 h)</div><div className="flex flex-wrap gap-1.5">{p.current.devices.map((d: J) => <span key={d.name} className={`chip ${d.known ? "sev-low" : "sev-critical"}`}>{d.name} {d.known ? "known" : "NEW"}</span>)}</div>
                <div className="label mt-2">IPs</div><div className="flex flex-wrap gap-1.5">{p.current.ips.map((d: J) => <span key={d.ip} className={`chip ${d.known ? "sev-low" : "sev-high"}`}>{d.ip} {d.known ? "" : "NEW"}</span>)}</div>
                <div className="label mt-2">Countries</div><div className="flex flex-wrap gap-1.5">{p.current.countries.map((d: J) => <span key={d.country} className={`chip ${d.known ? "sev-low" : "sev-critical"}`}>{d.country} {d.known ? "" : "NEW"}</span>)}</div>
                <div className="text-slate-500 pt-2">baseline devices: {p.baseline.devices?.join(", ") || "—"}</div>
              </div>
            </Panel>
          </div>
          <Panel title="Anomaly timeline" delay={0.25}>
            {p.alerts.length === 0 ? <Empty>No alerts for this user.</Empty> : <div className="space-y-2">{p.alerts.map((a: J) => <Link key={a.id} to={`/console/alerts?open=${a.id}`} className="flex gap-3 items-center text-sm hover:bg-cy/5 p-2 rounded"><SevChip s={a.severity} /><span className="mono text-slate-400 text-xs">{fmtDT(a.created)}</span><span className="flex-1">{a.title}</span><span className="mono" style={{ color: riskColor(a.risk_score) }}>{Math.round(a.risk_score)}</span><span className="text-xs text-slate-500">{a.status.replace("_", " ")}</span></Link>)}</div>}
          </Panel>
        </>)}
      </div>
    </div>
  );
}
function useNameIsPseudo(name: (u: string) => string, u: string) { return name(u) !== u; }
