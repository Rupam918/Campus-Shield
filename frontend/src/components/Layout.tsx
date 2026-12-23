import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useStore } from "../lib/store";
import { useLive } from "../lib/useLive";
import { Toasts } from "./ui";
import { motion } from "framer-motion";

const NAV: [string, string, string][] = [
  ["/console", "Overview", "M3 12l9-9 9 9M5 10v10h14V10"], ["/console/live", "Live Monitoring", "M3 12h4l3-8 4 16 3-8h4"],
  ["/console/ueba", "User Analytics", "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21a8 8 0 0116 0"], ["/console/alerts", "Alerts & Incidents", "M12 3l10 18H2zM12 10v5M12 18v.01"],
  ["/console/map", "Threat Map 3D", "M12 2a10 10 0 100 20 10 10 0 000-20zM2 12h20M12 2c3 3 3 17 0 20M12 2c-3 3-3 17 0 20"],
  ["/console/reports", "Reports", "M6 3h9l4 4v14H6zM9 12h7M9 16h7"], ["/console/audit", "Audit Trail", "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"], ["/console/settings", "Settings & Model", "M12 15a3 3 0 100-6 3 3 0 000 6zM19 12l2-1-2-4-2 .6-1.5-1L15 4H9l-.5 2.6L7 7.6 5 7 3 11l2 1v1l-2 1 2 4 2-.6 1.500 1L9 20h6l.5-2.600 1.500-1 2 .6 2-4-2-1z"],
];

export default function Layout() {
  useLive();
  const { auth, setAuth, wsUp, pseudo, setPseudo, sound, setSound } = useStore(); const nav = useNavigate();
  return (
    <div className="bg-grid min-h-screen flex">
      <aside className="w-[218px] shrink-0 border-r border-cy/10 bg-ink/60 backdrop-blur sticky top-0 h-screen flex flex-col z-10 max-lg:w-[62px]">
        <div className="px-4 py-5 flex items-center gap-2 cursor-pointer" onClick={() => nav("/")}>
          <svg width="26" height="26" viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 8 5 13 12 15 7-2 12-7 12-15V7z" fill="none" stroke="#22D3EE" strokeWidth="2" /><path d="M11 16l4 4 7-8" stroke="#22D3EE" strokeWidth="2.200" fill="none" /></svg>
          <div className="max-lg:hidden leading-tight"><div className="font-bold text-white tracking-wide">CampusShield</div><div className="label !text-[9px]">insider threat AI</div></div>
        </div>
        <nav className="flex-1 px-2 space-y-1">
          {NAV.map(([to, label, d]) => (
            <NavLink key={to} to={to} end={to === "/console"} className={({ isActive }) => `flex items-center gap-3 px-3 py-2 rounded-lg text-[13px] transition ${isActive ? "bg-cy/12 text-cy border border-cy/30" : "text-slate-400 hover:text-white border border-transparent hover:bg-white/5"}`}>
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.700" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg><span className="max-lg:hidden">{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="p-3 text-[11px] text-slate-500 max-lg:hidden">v1.0 · hybrid ML + rules</div>
      </aside>
      <div className="flex-1 min-w-0 relative z-[1]">
        <header className="sticky top-0 z-20 flex items-center justify-between gap-3 px-6 h-14 border-b border-cy/10 bg-ink/70 backdrop-blur flex-wrap">
          <div className="flex items-center gap-2 text-xs mono"><span className={`live-dot ${wsUp ? "" : "!bg-crit"}`} />{wsUp ? <span className="text-low">LIVE STREAM</span> : <span className="text-crit">RECONNECTING</span>}</div>
          <div className="flex items-center gap-4 text-xs">
            <label className="flex items-center gap-1.5 cursor-pointer text-slate-400" title="Replace user IDs with stable pseudonyms in the UI"><input type="checkbox" checked={pseudo} onChange={(e) => setPseudo(e.target.checked)} />Pseudonymise</label>
            <label className="flex items-center gap-1.5 cursor-pointer text-slate-400"><input type="checkbox" checked={sound} onChange={(e) => setSound(e.target.checked)} />Alert sound</label>
            <span className="mono text-slate-300">{auth?.username} <span className="chip sev-info ml-1">{auth?.role}</span></span>
            <button className="btn !py-1" onClick={() => { setAuth(null); nav("/login"); }}>Sign out</button>
          </div>
        </header>
        <motion.main key={location.pathname} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.25 }} className="p-6 max-lg:p-4"><Outlet /></motion.main>
      </div>
      <Toasts />
    </div>
  );
}
