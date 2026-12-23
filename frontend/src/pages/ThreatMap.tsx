import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, J, riskColor } from "../lib/api";
import { useName } from "../lib/store";
import { Panel, RiskBar } from "../components/ui";
import { CampusNetwork } from "../components/Scene3D";

export default function ThreatMap() {
  const name = useName(); const g = useQuery({ queryKey: ["graph"], queryFn: () => api<J>("/graph"), refetchInterval: 10000 });
  const [sel, setSel] = useState<J | null>(null);
  const prof = useQuery({ queryKey: ["user-profile", sel?.id], queryFn: () => api<J>(`/users/${sel!.id}/profile`), enabled: !!sel });
  return (
    <div className="space-y-4">
      <div><h1 className="text-2xl font-bold text-white">Threat Map · 3D</h1><div className="label">departments (hubs) → users · drag to orbit, scroll to zoom, click a node to drill down</div></div>
      <div className="grid grid-cols-12 gap-4">
        <Panel className="col-span-12 xl:col-span-9 !p-0 overflow-hidden"><div className="h-[68vh] min-h-[420px]"><CampusNetwork data={g.data} onSelect={setSel} /></div>
          <div className="flex gap-4 text-[11px] p-3 border-t border-cy/10 flex-wrap"><span><b className="text-cy">●</b> SOC core</span><span><b className="text-bl">●</b> department hub</span>{[["low", "#22C55E"], ["medium", "#FACC15"], ["high", "#F97316"], ["critical", "#F43F5E"]].map(([l, c]) => <span key={l} style={{ color: c }}>● {l} risk user</span>)}<span className="text-slate-500">pulsing = open alert / live activity</span></div></Panel>
        <div className="col-span-12 xl:col-span-3 space-y-4">
          <Panel title="Selected node">
            {!sel ? <div className="text-sm text-slate-500">Click a user node to drill into their behaviour.</div> : (
              <div className="space-y-2"><div className="text-lg text-white">{name(sel.username)}</div><div className="text-xs text-slate-400">{sel.role} · {sel.department}</div>
                <div className="mono text-3xl" style={{ color: riskColor(sel.risk) }}>{Math.round(sel.risk)}<span className="text-xs text-slate-500"> / 100</span></div><RiskBar value={sel.risk} />
                {prof.data && <div className="text-xs text-slate-400 space-y-1 pt-2"><div>Devices seen: {prof.data.current.devices.map((d: J) => d.name + (d.known ? "" : " (NEW)")).join(", ") || "—"}</div><div>Open alerts: {prof.data.alerts.filter((a: J) => ["new", "investigating"].includes(a.status)).length}</div></div>}
                <Link className="btn btn-solid w-full justify-center mt-2" to={`/console/ueba?user=${sel.id}`}>Open user analytics</Link></div>)}
          </Panel>
          <Panel title="Departments">
            <div className="space-y-3">{g.data?.departments.sort((a: J, b: J) => b.max_risk - a.max_risk).map((d: J) => <div key={d.name}><div className="flex justify-between text-sm"><span>{d.name} <span className="text-slate-500 text-xs">{d.users} users</span></span><span className="mono" style={{ color: riskColor(d.max_risk) }}>max {Math.round(d.max_risk)}</span></div><RiskBar value={d.max_risk} /></div>)}</div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
