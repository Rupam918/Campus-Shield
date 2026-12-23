import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import { useQuery } from "@tanstack/react-query";
import { CountUp } from "../components/ui";
import { HeroGlobe } from "../components/Scene3D";

const FEATS = [
  ["Behavioural baselines", "Per-user and peer-group profiles of login hours, devices, IPs, file volume and restricted-resource access - updated incrementally from benign activity only."],
  ["Hybrid detection", "An Isolation Forest scores every sliding-window feature vector while an editable rule engine catches known tradecraft. Both feed one 0-100 insider risk score."],
  ["Explainable by design", "Every alert says why: top contributing features, rule hits, and plain-English reasons such as “47 restricted files in 5 min (baseline 3)”."],
  ["Investigation workflow", "Prioritised queue, status workflow, notes, evidence timeline, MITRE ATT&CK tags and one-click PDF/CSV incident reports."],
  ["Tamper-evident audit", "Every login, status change, rule edit and export lands in a SHA-256 hash-chained log you can verify in one click."],
  ["Privacy first", "Pseudonymisation toggle, retention controls, consent-gated collectors and a monitored-directory allowlist."],
];
const FLOW = ["Collectors", "Ingest API", "Normalise", "Feature engine", "Isolation Forest + Rules", "Risk engine", "Alert engine", "WebSocket → SOC console"];

export default function Landing() {
  const st = useQuery({ queryKey: ["public-stats"], queryFn: async () => (await fetch("/api/v1/public-stats")).json(), retry: false, refetchInterval: 15000 });
  const d = st.data;
  return (
    <div className="bg-grid min-h-screen relative overflow-x-hidden">
      <nav className="relative z-10 flex items-center justify-between px-8 py-5 max-w-7xl mx-auto">
        <div className="flex items-center gap-2 text-white font-bold text-lg"><svg width="28" height="28" viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 8 5 13 12 15 7-2 12-7 12-15V7z" fill="none" stroke="#22D3EE" strokeWidth="2" /><path d="M11 16l4 4 7-8" stroke="#22D3EE" strokeWidth="2.200" fill="none" /></svg>CampusShield <span className="text-cy">AI</span></div>
        <div className="flex gap-3 items-center text-sm"><a href="#features" className="text-slate-400 hover:text-white max-sm:hidden">Features</a><a href="#architecture" className="text-slate-400 hover:text-white max-sm:hidden">Architecture</a><Link to="/login" className="btn btn-solid">Launch Console</Link></div>
      </nav>
      <header className="relative z-[1] max-w-7xl mx-auto px-8 grid lg:grid-cols-2 items-center min-h-[78vh] gap-6">
        <motion.div initial={{ opacity: 0, y: 24 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.7 }}>
          <div className="mono text-xs text-cy mb-4 flex items-center gap-2"><span className="live-dot" />INSIDER THREAT & USER BEHAVIOUR DETECTION</div>
          <h1 className="text-5xl md:text-6xl font-bold text-white leading-[1.05]">The threat is already <span className="bg-gradient-to-r from-cy to-bl bg-clip-text text-transparent">inside the network.</span></h1>
          <p className="mt-5 text-lg text-slate-400 max-w-xl">CampusShield AI learns what normal looks like for every student, faculty and staff account, then flags the moment behaviour drifts - with a score, a reason, and the evidence.</p>
          <div className="mt-8 flex gap-3 flex-wrap"><Link to="/login" className="btn btn-solid !px-6 !py-3 !text-base">Launch Console →</Link><a href="#architecture" className="btn !px-6 !py-3 !text-base">See how it works</a></div>
        </motion.div>
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.3, duration: 1 }} className="h-[460px] lg:h-[560px]"><HeroGlobe /></motion.div>
      </header>

      <section className="relative z-[1] max-w-7xl mx-auto px-8 -mt-4">
        <div className="glass grid grid-cols-2 md:grid-cols-5 divide-x divide-cy/10">
          {[["Events analysed", d?.events], ["Identities monitored", d?.users], ["Alerts raised", d?.alerts], ["Detection rules", d?.rules], ["Model F1", d?.f1 != null ? d.f1 * 100 : undefined, "%"]].map(([l, v, sfx]) => (
            <div key={l as string} className="p-5 text-center"><div className="mono text-3xl text-cy">{v == null ? "--" : <CountUp value={v as number} decimals={sfx ? 0 : 0} suffix={(sfx as string) || ""} />}</div><div className="label mt-1">{l as string}</div></div>))}
        </div>
      </section>

      <section id="features" className="relative z-[1] max-w-7xl mx-auto px-8 py-24">
        <div className="label mb-2">capabilities</div><h2 className="text-3xl font-bold text-white mb-10 max-w-xl">Built like a SOC product, explainable like a research paper.</h2>
        <div className="grid md:grid-cols-6 gap-4">{FEATS.map(([t, b], i) => (
          <motion.div key={t} initial={{ opacity: 0, y: 20 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} transition={{ delay: i * 0.06 }} className={`glass p-6 ${i === 0 || i === 3 ? "md:col-span-4" : "md:col-span-2"} ${i === 2 ? "md:col-span-2" : ""}`}>
            <div className="mono text-cy text-xs mb-3">0{i + 1}</div><h3 className="text-white font-semibold text-lg">{t}</h3><p className="text-slate-400 text-sm mt-2 leading-relaxed">{b}</p></motion.div>))}</div>
      </section>

      <section id="architecture" className="relative z-[1] max-w-7xl mx-auto px-8 pb-24">
        <div className="label mb-2">architecture</div><h2 className="text-3xl font-bold text-white mb-8">One pipeline for real and simulated data.</h2>
        <div className="glass p-6 overflow-x-auto"><svg viewBox="0 0 1180 190" className="min-w-[900px] w-full">
          <defs><marker id="ar" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto"><path d="M0 0L8 4L0 8z" fill="#22D3EE" /></marker></defs>
          {FLOW.map((t, i) => { const x = 10 + i * 144; const hot = i === 4 || i === 5; return (<g key={t}><rect x={x} y={62} width={124} height={66} rx={10} fill={hot ? "#22D3EE18" : "#0a1730"} stroke={hot ? "#22D3EE" : "#1e3a5f"} />
            <foreignObject x={x + 4} y={66} width={116} height={58}><div style={{ color: "#cfe3f1", fontSize: 12, textAlign: "center", display: "grid", placeItems: "center", height: 58, fontFamily: "Space Grotesk" }}>{t}</div></foreignObject>
            {i < FLOW.length - 1 && <path d={`M${x + 124} 95H${x + 144}`} stroke="#22D3EE" strokeWidth="1.500" markerEnd="url(#ar)"><animate attributeName="stroke-dasharray" values="0 20;20 0" dur="1.500s" repeatCount="indefinite" /></path>}</g>); })}
          {["Windows 4624/4625", "File watcher", "Linux auth.log", "Simulator / CSV"].map((s, i) => <text key={s} x={14 + i * 100} y={30 + (i % 2) * 14} fill="#6b8cab" fontSize="10" fontFamily="JetBrains Mono">{s}</text>)}
          <text x="540" y="168" fill="#6b8cab" fontSize="10" fontFamily="JetBrains Mono">risk = 50·anomaly + min(35, 0.8·rules) + 10·peer·anomaly  ·  recency decay</text>
        </svg></div>
      </section>
      <footer className="relative z-[1] text-center text-xs text-slate-600 py-8 border-t border-cy/10">CampusShield AI · major project · collectors run only on systems you own or are authorised to monitor</footer>
    </div>
  );
}
