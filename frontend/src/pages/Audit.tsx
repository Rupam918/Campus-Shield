import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, J, fmtDT } from "../lib/api";
import { Panel, ErrorBox, Loading } from "../components/ui";

export default function Audit() {
  const [action, setAction] = useState("");
  const q = useQuery({ queryKey: ["audit", action], queryFn: () => api<J>(`/audit-log?limit=300${action ? `&action=${action}` : ""}`), refetchInterval: 8000 });
  if (q.isError) return <ErrorBox error={q.error} />;
  const ok = q.data?.integrity?.valid;
  return (
    <div className="space-y-4">
      <div className="flex justify-between items-end flex-wrap gap-3"><div><h1 className="text-2xl font-bold text-white">Audit Trail</h1><div className="label">append-only · SHA-256 hash chain</div></div>
        {q.data && <div className={`chip ${ok ? "sev-low" : "sev-critical"} !text-xs !px-3 !py-1`}>{ok ? `✓ chain intact · ${q.data.integrity.checked} entries verified` : `✗ TAMPERING DETECTED at entry ${q.data.integrity.broken_at}`}</div>}</div>
      <Panel right={<select className="input !py-0.5 !w-auto text-xs" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Action filter"><option value="">all actions</option>{["login", "login_failed", "alert_update", "alert_note", "report_export", "rule_change", "settings_change", "model_retrain", "account_create", "account_update", "simulate_scenario", "demo_started", "import_events"].map((a) => <option key={a}>{a}</option>)}</select>}>
        {q.isLoading ? <Loading /> : <div className="overflow-auto max-h-[70vh]"><table className="t mono"><thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th><th>Hash</th></tr></thead>
          <tbody>{q.data.items.map((a: J) => <tr key={a.id}><td className="text-slate-500">{a.id}</td><td className="text-slate-400 whitespace-nowrap">{fmtDT(a.ts)}</td><td className="text-cy">{a.actor}</td><td>{a.action}</td><td className="text-slate-300">{a.target}</td><td className="text-slate-500 max-w-[320px] truncate" title={JSON.stringify(a.detail)}>{JSON.stringify(a.detail)}</td><td className="text-slate-600">{a.hash}</td></tr>)}</tbody></table></div>}
      </Panel>
    </div>
  );
}
