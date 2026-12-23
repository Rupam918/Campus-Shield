import { FormEvent, useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { motion } from "framer-motion";
import { api } from "../lib/api";
import { useStore } from "../lib/store";

const DEMO = [["admin", "Admin@123", "full control"], ["analyst", "Analyst@123", "investigate & export"], ["viewer", "Viewer@123", "read-only"]];
export default function Login() {
  const nav = useNavigate(); const setAuth = useStore((s) => s.setAuth);
  const [u, setU] = useState("analyst"); const [p, setP] = useState("Analyst@123"); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  async function go(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErr("");
    try { const d = await api("/auth/login", { body: { username: u, password: p } }); setAuth({ access: d.access_token, refresh: d.refresh_token, role: d.role, username: d.username }); nav("/console"); }
    catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  }
  return (
    <div className="bg-grid min-h-screen grid place-items-center p-4">
      <motion.form onSubmit={go} initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="glass p-8 w-full max-w-[400px] relative z-[1]">
        <Link to="/" className="flex items-center gap-2 mb-6 text-white font-bold text-xl"><svg width="28" height="28" viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 8 5 13 12 15 7-2 12-7 12-15V7z" fill="none" stroke="#22D3EE" strokeWidth="2" /></svg>CampusShield <span className="text-cy">AI</span></Link>
        <div className="label mb-1">Secure sign-in</div>
        <input className="input mb-3" value={u} onChange={(e) => setU(e.target.value)} placeholder="Username" autoFocus aria-label="Username" />
        <input className="input mb-3" type="password" value={p} onChange={(e) => setP(e.target.value)} placeholder="Password" aria-label="Password" />
        {err && <div className="text-crit text-sm mb-3" role="alert">{err}</div>}
        <button className="btn btn-solid w-full justify-center" disabled={busy}>{busy ? "Authenticating..." : "Launch Console"}</button>
        <div className="mt-6 label">Demo accounts</div>
        <div className="mt-2 space-y-1">{DEMO.map(([a, b, c]) => <button type="button" key={a} onClick={() => { setU(a); setP(b); }} className="w-full text-left text-xs mono flex justify-between px-2 py-1.5 rounded hover:bg-cy/10 border border-cy/10"><span className="text-cy">{a}</span><span className="text-slate-500">{c}</span></button>)}</div>
      </motion.form>
    </div>
  );
}
