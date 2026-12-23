import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, J, fmtBytes, fmtDT } from "../lib/api";
import { LiveEvent, useName, useStore } from "../lib/store";
import { Panel, SevChip } from "../components/ui";

const TYPES = ["login_success", "login_failure", "logoff", "file_read", "file_write", "file_delete", "file_copy_usb", "privilege_use", "restricted_access", "bulk_download", "after_hours_activity"];
const SOURCES = ["windows", "file_monitor", "linux_auth", "simulator", "import", "api", "demo"];

export default function Live() {
  const name = useName(); const live = useStore((s) => s.events); const setEvents = useStore((s) => s.setEvents);
  const [paused, setPaused] = useState(false); const [frozen, setFrozen] = useState<LiveEvent[]>([]);
  const [f, setF] = useState({ user: "", source: "", type: "", sev: "" }); const [sel, setSel] = useState<LiveEvent | null>(null);
  const seed = useQuery({ queryKey: ["events-seed"], queryFn: () => api<J>("/events?limit=80"), staleTime: 60000 });
  useEffect(() => { if (seed.data && live.length === 0) setEvents(seed.data.items); }, [seed.data]); // eslint-disable-line
  useEffect(() => { if (!paused) setFrozen(live); }, [live, paused]);
  const shown = useMemo(() => (paused ? frozen : live).filter((e) => (!f.user || e.user.toLowerCase().includes(f.user.toLowerCase())) && (!f.source || e.source === f.source) && (!f.type || e.event_type === f.type) && (!f.sev || e.severity === f.sev)).slice(0, 200), [live, frozen, paused, f]);
  return (
    <div className="space-y-4">
      <div className="flex justify-between items-end flex-wrap gap-3"><div><h1 className="text-2xl font-bold text-white">Live Monitoring</h1><div className="label">websocket event feed · {shown.length} shown</div></div>
        <button className={`btn ${paused ? "btn-solid" : ""}`} onClick={() => setPaused(!paused)}>{paused ? "▶ Resume" : "❚❚ Pause"}</button></div>
      <Panel>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <input className="input" placeholder="Filter user…" value={f.user} onChange={(e) => setF({ ...f, user: e.target.value })} aria-label="Filter user" />
          <select className="input" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} aria-label="Source"><option value="">All sources</option>{SOURCES.map((x) => <option key={x}>{x}</option>)}</select>
          <select className="input" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })} aria-label="Type"><option value="">All event types</option>{TYPES.map((x) => <option key={x}>{x}</option>)}</select>
          <select className="input" value={f.sev} onChange={(e) => setF({ ...f, sev: e.target.value })} aria-label="Severity"><option value="">All severities</option>{["high", "medium", "low", "info"].map((x) => <option key={x}>{x}</option>)}</select>
        </div>
      </Panel>
      <div className="grid grid-cols-12 gap-4">
        <Panel className={sel ? "col-span-12 xl:col-span-8" : "col-span-12"}>
          <div className="overflow-auto max-h-[62vh]"><table className="t mono"><thead><tr><th>Time</th><th>Sev</th><th>User</th><th>Type</th><th>Resource</th><th>Device</th><th>Source</th><th>Size</th></tr></thead>
            <tbody>{shown.map((e) => <tr key={e.id} className="row" onClick={() => setSel(e)}><td className="text-slate-400">{fmtDT(e.ts)}</td><td><SevChip s={e.severity} /></td><td className="text-cy">{name(e.user)}</td><td>{e.event_type}</td><td className="max-w-[260px] truncate text-slate-300">{e.resource}</td><td className="text-slate-400">{e.device}</td><td className="text-slate-500">{e.source}</td><td>{e.bytes ? fmtBytes(e.bytes) : ""}</td></tr>)}</tbody></table>
            {shown.length === 0 && <div className="text-center text-slate-500 py-10 text-sm">No events match. Start a collector or press “Run Rahul demo” on the Overview.</div>}</div>
        </Panel>
        {sel && <Panel title="Raw event" className="col-span-12 xl:col-span-4" right={<button className="text-slate-400" onClick={() => setSel(null)}>close ✕</button>}><pre className="mono text-[11px] whitespace-pre-wrap break-all text-cy/90">{JSON.stringify({ ...sel, user: name(sel.user) }, null, 2)}</pre></Panel>}
      </div>
    </div>
  );
}
