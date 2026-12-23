import { ReactNode, useEffect, useRef, useState } from "react";
import { animate, motion } from "framer-motion";
import { SEV_COLOR, riskColor } from "../lib/api";
import { useStore } from "../lib/store";
import { Link } from "react-router-dom";

export const Panel = ({ title, right, children, className = "", delay = 0 }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string; delay?: number }) => (
  <motion.section initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45, delay }} className={`glass p-4 relative ${className}`}>
    {(title || right) && <div className="flex items-center justify-between mb-3"><h3 className="label">{title}</h3><div>{right}</div></div>}
    {children}
  </motion.section>
);

export const SevChip = ({ s }: { s: string }) => <span className={`chip sev-${s}`}>{s}</span>;
export const Empty = ({ children }: { children: ReactNode }) => <div className="text-center text-slate-500 text-sm py-8">{children}</div>;
export const Loading = ({ label = "Loading" }: { label?: string }) => <div className="mono text-xs text-cy/70 py-8 text-center animate-pulse">{label}...</div>;
export const ErrorBox = ({ error }: { error: unknown }) => <div className="text-crit text-sm p-3 border border-crit/40 rounded-lg bg-crit/10">{(error as Error)?.message || "Something went wrong"}</div>;

export function CountUp({ value, decimals = 0, suffix = "" }: { value: number; decimals?: number; suffix?: string }) {
  const [v, setV] = useState(0); const prev = useRef(0);
  useEffect(() => { const c = animate(prev.current, value, { duration: 0.9, onUpdate: (x) => setV(x) }); prev.current = value; return () => c.stop(); }, [value]);
  return <span>{v.toFixed(decimals)}{suffix}</span>;
}

export function Kpi({ label, value, decimals = 0, suffix = "", accent = "#22D3EE", sub, live }: { label: string; value: number | null | undefined; decimals?: number; suffix?: string; accent?: string; sub?: string; live?: boolean }) {
  return (
    <div className="glass p-4 relative overflow-hidden">
      <div className="absolute -right-6 -top-6 w-20 h-20 rounded-full blur-2xl opacity-30" style={{ background: accent }} />
      <div className="flex items-center gap-2 label">{live && <span className="live-dot" />}{label}</div>
      <div className="mono text-3xl font-semibold mt-1" style={{ color: accent }}>{value == null ? "--" : <CountUp value={value} decimals={decimals} suffix={suffix} />}</div>
      {sub && <div className="text-[11px] text-slate-500 mt-0.5">{sub}</div>}
    </div>
  );
}

/** Animated semicircular risk gauge (0-100). */
export function RiskGauge({ value, size = 150 }: { value: number; size?: number }) {
  const c = riskColor(value); const R = 52, L = Math.PI * R;
  return (
    <div style={{ width: size }} className="relative">
      <svg viewBox="0 0 120 70" className="w-full">
        <path d="M8 64 A52 52 0 0 1 112 64" fill="none" stroke="#12264a" strokeWidth="10" strokeLinecap="round" />
        <motion.path d="M8 64 A52 52 0 0 1 112 64" fill="none" stroke={c} strokeWidth="10" strokeLinecap="round" strokeDasharray={L}
          initial={{ strokeDashoffset: L }} animate={{ strokeDashoffset: L * (1 - Math.min(100, value) / 100) }} transition={{ duration: 1, ease: "easeOut" }} style={{ filter: `drop-shadow(0 0 6px ${c})` }} />
      </svg>
      <div className="absolute inset-x-0 bottom-0 text-center mono text-2xl font-semibold" style={{ color: c }}><CountUp value={value} /></div>
    </div>
  );
}

export function RiskBar({ value }: { value: number }) {
  return <div className="h-1.5 w-full bg-[#12264a] rounded"><div className="h-full rounded" style={{ width: `${Math.min(100, value)}%`, background: riskColor(value), boxShadow: `0 0 8px ${riskColor(value)}` }} /></div>;
}

export function Toasts() {
  const { toasts, dismiss } = useStore();
  return (
    <div className="fixed top-4 right-4 z-50 flex flex-col gap-2 w-[340px]">
      {toasts.map((t) => (
        <motion.div key={t.id} initial={{ x: 380, opacity: 0 }} animate={{ x: 0, opacity: 1 }} className={`glass p-3 border-l-4 ${t.kind === "critical" ? "crit-glow" : ""}`} style={{ borderLeftColor: SEV_COLOR[t.kind] }}>
          <div className="flex justify-between gap-2"><b className="text-sm" style={{ color: SEV_COLOR[t.kind] }}>{t.title}</b><button onClick={() => dismiss(t.id)} className="text-slate-500 hover:text-white">x</button></div>
          {t.body && <div className="text-xs text-slate-300 mt-1">{t.body}</div>}
          {t.alertId && <Link to={`/console/alerts?open=${t.alertId}`} onClick={() => dismiss(t.id)} className="text-xs text-cy underline mt-1 inline-block">Investigate</Link>}
        </motion.div>
      ))}
    </div>
  );
}

export function Tabs({ tabs, value, onChange }: { tabs: [string, string][]; value: string; onChange: (v: string) => void }) {
  return <div className="flex gap-1 flex-wrap mb-4">{tabs.map(([k, l]) => <button key={k} onClick={() => onChange(k)} className={`px-3 py-1.5 rounded-lg text-sm border ${value === k ? "border-cy/60 text-cy bg-cy/10" : "border-transparent text-slate-400 hover:text-white"}`}>{l}</button>)}</div>;
}
