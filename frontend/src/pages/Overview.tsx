import { lazy, Suspense, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, Link } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis, Bar, BarChart } from "recharts";
import { api, can, J, SEV_COLOR, fmtTime, fmtBytes } from "../lib/api";
import { useName, useStore } from "../lib/store";
import { Kpi, Panel, RiskBar, SevChip, ErrorBox, Loading } from "../components/ui";
const CampusNetwork = lazy(() => import("../components/Scene3D").then((m) => ({ default: m.CampusNetwork })));

const SCEN = [["bulk_download", "After-hours bulk download"], ["credential_stuffing", "Brute force then success"], ["privilege_abuse", "Privilege abuse"], ["usb_exfiltration", "USB / external exfil"], ["compromised_account", "Compromised account"], ["slow_and_low", "Slow-and-low drift"]];

export default function Overview() {
  const role = useStore((s) => s.auth?.role); const nav = useNavigate(); const name = useName(); const toast = useStore((s) => s.toast);
  const events = useStore((s) => s.events); const qc = useQueryClient();
  const stats = useQuery({ queryKey: ["stats"], queryFn: () => api<J>("/stats"), refetchInterval: 5000 });
  const graph = useQuery({ queryKey: ["graph"], queryFn: () => api<J>("/graph"), refetchInterval: 15000 });
  const demo = useQuery({ queryKey: ["demo"], queryFn: () => api<J>("/simulate/demo"), refetchInterval: (q) => (q.state.data?.running ? 1000 : 4000) });
  const [menu, setMenu] = useState(false);
  const s = stats.data;
  const run = async (f: () => Promise<unknown>, msg: string) => { try { await f(); toast({ kind: "info", title: msg }); qc.invalidateQueries(); } catch (e) { toast({ kind: "high", title: "Action failed", body: (e as Error).message }); } };
  if (stats.isError) return <ErrorBox error={stats.error} />;
  const sevData = s ? Object.entries(s.severity).map(([k, v]) => ({ name: k, value: v as number })) : [];
  const total = sevData.reduce((a, b) => a + b.value, 0);
  return (
    <div className="space-y-4">
      <div className="flex items-end justify-between flex-wrap gap-3">
        <div><h1 className="text-2xl font-bold text-white">SOC Overview</h1><div className="label">campus-wide insider-risk posture{s?.model ? ` · model ${s.model}` : ""}</div></div>
        {can(role, "analyst") && (
          <div className="flex gap-2 relative">
            <button className="btn btn-solid" disabled={demo.data?.running} onClick={() => run(() => api("/simulate/demo", { method: "POST" }), "Rahul demo started")}>{demo.data?.running ? `Demo ${demo.data.step}/${demo.data.total}...` : "▶ Run Rahul demo"}</button>
            <button className="btn" onClick={() => setMenu(!menu)}>Simulate attack ▾</button>
            {menu && <div className="absolute right-0 top-11 glass p-2 z-30 w-60">{SCEN.map(([k, l]) => <button key={k} className="block w-full text-left text-sm px-3 py-1.5 rounded hover:bg-cy/10" onClick={() => { setMenu(false); run(() => api("/simulate/scenario", { body: { scenario: k } }), `Simulating: ${l}`); }}>{l}</button>)}</div>}
          </div>
        )}
      </div>
      {demo.data?.running && <div className="glass p-3 mono text-xs text-cy border-cy/40">DEMO · {demo.data.narration}</div>}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Kpi label="Events / min" value={s?.events_per_min} accent="#22D3EE" live sub={`${s?.total_events?.toLocaleString() ?? "-"} total events`} />
        <Kpi label="Open alerts" value={s?.open_alerts} accent="#F97316" sub={`${s?.total_alerts ?? "-"} all-time`} />
        <Kpi label="High-risk users" value={s?.high_risk_users} accent="#F43F5E" sub={`of ${s?.total_users ?? "-"} monitored`} />
        <Kpi label="Mean time to detect" value={s?.mttd_minutes} decimals={1} suffix=" min" accent="#3B82F6" sub="first anomalous event → alert" />
      </div>

      <div className="grid grid-cols-12 gap-4">
        <div className="col-span-12 xl:col-span-8 space-y-4">
          <Panel title="Campus network · live threat topology" delay={0.1} className="!p-0 overflow-hidden" right={<Link className="text-xs text-cy pr-4" to="/console/map">expand ↗</Link>}>
            <div className="h-[360px]"><Suspense fallback={<Loading label="Loading 3D view" />}><CampusNetwork data={graph.data} onSelect={(u) => nav(`/console/ueba?user=${u.id}`)} /></Suspense></div>
          </Panel>
          <div className="grid md:grid-cols-5 gap-4">
            <Panel title="Alerts · last 24 h" className="md:col-span-3" delay={0.15}>
              <div className="h-[190px]"><ResponsiveContainer>
                <BarChart data={(s?.timeline ?? []).map((t: J) => ({ ...t, h: new Date(t.t + "Z").getHours() + ":00" }))}>
                  <CartesianGrid stroke="#12264a" vertical={false} /><XAxis dataKey="h" tick={{ fill: "#6b8cab", fontSize: 10 }} interval={3} /><YAxis allowDecimals={false} tick={{ fill: "#6b8cab", fontSize: 10 }} width={22} />
                  <Tooltip contentStyle={{ background: "#0a1226", border: "1px solid #22d3ee44", fontSize: 12 }} />
                  {["low", "medium", "high", "critical"].map((k) => <Bar key={k} dataKey={k} stackId="a" fill={SEV_COLOR[k]} />)}
                </BarChart></ResponsiveContainer></div>
            </Panel>
            <Panel title="Open alerts by severity" className="md:col-span-2" delay={0.2}>
              <div className="h-[190px] relative"><ResponsiveContainer>
                <PieChart><Pie data={total ? sevData : [{ name: "none", value: 1 }]} dataKey="value" innerRadius={52} outerRadius={74} paddingAngle={3} stroke="none">
                  {(total ? sevData : [{ name: "none" }]).map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name] || "#12264a"} />)}</Pie><Tooltip contentStyle={{ background: "#0a1226", border: "1px solid #22d3ee44", fontSize: 12 }} /></PieChart></ResponsiveContainer>
                <div className="absolute inset-0 grid place-items-center pointer-events-none"><div className="text-center"><div className="mono text-2xl text-white">{total}</div><div className="label">open</div></div></div></div>
              <div className="flex justify-center gap-3 text-[10px] mt-1">{sevData.map((d) => <span key={d.name} style={{ color: SEV_COLOR[d.name] }}>● {d.name} {d.value}</span>)}</div>
            </Panel>
          </div>
        </div>
        <div className="col-span-12 xl:col-span-4 space-y-4">
          <Panel title="Top risky users" delay={0.1}>
            {!s ? <Loading /> : s.top_users.length === 0 ? <div className="text-slate-500 text-sm">No elevated risk.</div> :
              <div className="space-y-3">{s.top_users.map((u: J) => (
                <Link key={u.id} to={`/console/ueba?user=${u.id}`} className="block group"><div className="flex justify-between text-sm"><span className="group-hover:text-cy">{name(u.username)} <span className="text-slate-500 text-xs">{u.department}</span></span><span className="mono" style={{ color: u.risk >= 70 ? "#F43F5E" : "#cfe3f1" }}>{Math.round(u.risk)}</span></div><RiskBar value={u.risk} /></Link>))}</div>}
          </Panel>
          <Panel title="Real-time event stream" delay={0.2} right={<span className="live-dot" />}>
            <div className="h-[330px] overflow-hidden mono text-[11px] space-y-1">
              {events.length === 0 && <div className="text-slate-500 text-sm font-sans pt-6 text-center">Waiting for events… run the demo or a collector.</div>}
              {events.slice(0, 14).map((e) => (
                <div key={e.id} className="flex gap-2 items-center border-b border-cy/5 pb-1"><span className="text-slate-500">{fmtTime(e.ts)}</span><SevChip s={e.severity} /><span className="text-cy">{name(e.user)}</span><span className="text-slate-300 truncate">{e.event_type}{e.bytes > 1e6 ? ` ${fmtBytes(e.bytes)}` : ""}</span></div>))}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
