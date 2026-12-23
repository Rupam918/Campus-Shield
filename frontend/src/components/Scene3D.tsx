import { Component, ReactNode, Suspense, useMemo, useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Html, Line, OrbitControls } from "@react-three/drei";
import * as THREE from "three";
import { riskColor } from "../lib/api";
import { useStore, pseudonym } from "../lib/store";

export function webglOK(): boolean { try { const c = document.createElement("canvas"); return !!(c.getContext("webgl2") || c.getContext("webgl")); } catch { return false; } }

class Boundary extends Component<{ fallback: ReactNode; children: ReactNode }, { err: boolean }> {
  state = { err: false }; static getDerivedStateFromError() { return { err: true }; }
  render() { return this.state.err ? this.props.fallback : this.props.children; }
}
export const Fallback = ({ text = "3D view unavailable on this device" }: { text?: string }) => (
  <div className="w-full h-full grid place-items-center text-xs text-slate-500 mono border border-dashed border-cy/20 rounded-xl">{text}</div>
);
/** Canvas wrapper that degrades gracefully (no WebGL / GPU crash / reduced motion). */
export function Safe({ children, camera = [0, 2.2, 7] as [number, number, number], dpr = [1, 1.6] as [number, number] }: { children: ReactNode; camera?: [number, number, number]; dpr?: [number, number] }) {
  const [lost, setLost] = useState(false);
  if (!webglOK()) return <Fallback text="WebGL not available - 3D view disabled" />;
  if (lost) return <Fallback text="3D context lost - reload to retry" />;
  return (
    <Boundary fallback={<Fallback />}>
      <Canvas dpr={dpr} camera={{ position: camera, fov: 50 }} gl={{ antialias: true, powerPreference: "low-power" }} onCreated={({ gl }) => gl.domElement.addEventListener("webglcontextlost", (e) => { e.preventDefault(); setLost(true); })}><Suspense fallback={null}>{children}</Suspense></Canvas>
    </Boundary>
  );
}
const reduced = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

// ------------------------------------------------------------------ campus network
interface Dept { name: string; users: number; max_risk: number; avg_risk: number }
interface GUser { id: number; username: string; department: string; risk: number; alert: boolean }

function Node({ pos, color, size, pulse, onClick, label, hot }: { pos: [number, number, number]; color: string; size: number; pulse?: boolean; onClick?: () => void; label?: string; hot?: boolean }) {
  const m = useRef<THREE.Mesh>(null); const ring = useRef<THREE.Mesh>(null); const [h, setH] = useState(false);
  useFrame(({ clock }) => {
    const t = clock.getElapsedTime();
    if (m.current) m.current.scale.setScalar(1 + (pulse || hot ? 0.25 * Math.sin(t * 6) : 0) + (h ? 0.35 : 0));
    if (ring.current) { const k = (t * 1.2) % 1; ring.current.scale.setScalar(1 + k * 3); (ring.current.material as THREE.MeshBasicMaterial).opacity = (1 - k) * 0.6; }
  });
  return (
    <group position={pos}>
      <mesh ref={m} onClick={(e) => { e.stopPropagation(); onClick?.(); }} onPointerOver={() => { setH(true); document.body.style.cursor = "pointer"; }} onPointerOut={() => { setH(false); document.body.style.cursor = ""; }}>
        <sphereGeometry args={[size, 16, 16]} /><meshBasicMaterial color={color} />
      </mesh>
      {(pulse || hot) && <mesh ref={ring} rotation={[Math.PI / 2, 0, 0]}><ringGeometry args={[size * 1.1, size * 1.4, 32]} /><meshBasicMaterial color={color} transparent opacity={0.5} side={THREE.DoubleSide} /></mesh>}
      {(label || h) && <Html distanceFactor={13} center style={{ pointerEvents: "none" }} position={[0, size + 0.28, 0]}><div className="mono text-[10px] px-1.5 py-0.5 rounded bg-black/60 border border-cy/30 text-cy whitespace-nowrap">{label}</div></Html>}
    </group>
  );
}

function Network({ depts, users, onSelect }: { depts: Dept[]; users: GUser[]; onSelect: (u: GUser) => void }) {
  const grp = useRef<THREE.Group>(null); const flash = useStore((s) => s.flash); const pseudo = useStore((s) => s.pseudo);
  useFrame((_, d) => { if (grp.current && !reduced()) grp.current.rotation.y += d * 0.08; });
  const layout = useMemo(() => {
    const hubs = depts.map((d, i) => { const a = (i / Math.max(1, depts.length)) * Math.PI * 2; return { d, pos: [Math.cos(a) * 3.2, Math.sin(i * 1.7) * 0.7, Math.sin(a) * 3.2] as [number, number, number] }; });
    const byDept: Record<string, GUser[]> = {}; users.forEach((u) => (byDept[u.department] ||= []).push(u));
    const nodes: { u: GUser; pos: [number, number, number]; hub: [number, number, number] }[] = [];
    hubs.forEach((h) => (byDept[h.d.name] || []).forEach((u, k, arr) => {
      const a = (k / arr.length) * Math.PI * 2 + 0.7, r = 0.9 + (k % 3) * 0.28;
      nodes.push({ u, hub: h.pos, pos: [h.pos[0] + Math.cos(a) * r, h.pos[1] + Math.sin(a * 2) * 0.5, h.pos[2] + Math.sin(a) * r] });
    }));
    return { hubs, nodes };
  }, [depts, users]);
  return (
    <group ref={grp}>
      <Node pos={[0, 0, 0]} color="#22D3EE" size={0.34} label="SOC CORE" />
      {layout.hubs.map(({ d, pos }) => (
        <group key={d.name}>
          <Line points={[[0, 0, 0], pos]} color={riskColor(d.max_risk)} lineWidth={1} transparent opacity={0.35} />
          <Node pos={pos} color={d.max_risk >= 50 ? riskColor(d.max_risk) : "#3B82F6"} size={0.22} pulse={d.max_risk >= 85} label={`${d.name} · ${d.users}`} />
        </group>
      ))}
      {layout.nodes.map(({ u, pos, hub }) => (
        <group key={u.id}>
          <Line points={[hub, pos]} color={riskColor(u.risk)} lineWidth={0.6} transparent opacity={0.3} />
          <Node pos={pos} color={riskColor(u.risk)} size={0.09 + Math.min(u.risk, 100) / 900} pulse={u.alert || u.risk >= 85} hot={Date.now() - (flash[u.username] || 0) < 4000}
            onClick={() => onSelect(u)} label={u.risk >= 50 || u.alert ? `${pseudo ? pseudonym(u.username) : u.username} · ${Math.round(u.risk)}` : undefined} />
        </group>
      ))}
    </group>
  );
}

export function CampusNetwork({ data, onSelect }: { data?: { departments: Dept[]; users: GUser[] }; onSelect: (u: GUser) => void }) {
  if (!data) return <Fallback text="Loading network..." />;
  return (
    <Safe camera={[0, 2.4, 6.2]}>
      <Network depts={data.departments} users={data.users} onSelect={onSelect} />
      <OrbitControls enablePan={false} minDistance={3} maxDistance={11} autoRotate={false} />
    </Safe>
  );
}

// ------------------------------------------------------------------ landing globe
function Globe() {
  const g = useRef<THREE.Group>(null);
  const { pts, arcs } = useMemo(() => {
    const N = 1100, pts = new Float32Array(N * 3), ga = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < N; i++) { const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), t = ga * i; pts.set([Math.cos(t) * r * 2, y * 2, Math.sin(t) * r * 2], i * 3); }
    const rnd = (() => { let s = 7; return () => ((s = (s * 16807) % 2147483647) / 2147483647); })();
    const sph = () => { const u = rnd() * 2 - 1, t = rnd() * Math.PI * 2, r = Math.sqrt(1 - u * u); return new THREE.Vector3(Math.cos(t) * r, u, Math.sin(t) * r).multiplyScalar(2); };
    const arcs = Array.from({ length: 11 }, () => { const a = sph(), b = sph(), mid = a.clone().add(b).multiplyScalar(0.5).normalize().multiplyScalar(2 + a.distanceTo(b) * 0.45); return new THREE.QuadraticBezierCurve3(a, mid, b); });
    return { pts, arcs };
  }, []);
  const dots = useRef<THREE.Mesh[]>([]);
  useFrame(({ clock }, d) => {
    if (g.current && !reduced()) g.current.rotation.y += d * 0.12;
    dots.current.forEach((m, i) => { if (m) m.position.copy(arcs[i].getPoint(((clock.getElapsedTime() * 0.25 + i * 0.13) % 1))); });
  });
  return (
    <group ref={g} rotation={[0.3, 0, 0.1]}>
      <mesh><sphereGeometry args={[1.97, 48, 48]} /><meshBasicMaterial color="#06132b" transparent opacity={0.92} /></mesh>
      <mesh><sphereGeometry args={[2.0, 24, 24]} /><meshBasicMaterial color="#22D3EE" wireframe transparent opacity={0.06} /></mesh>
      <points><bufferGeometry><bufferAttribute attach="attributes-position" array={pts} count={pts.length / 3} itemSize={3} /></bufferGeometry><pointsMaterial color="#22D3EE" size={0.022} sizeAttenuation transparent opacity={0.8} /></points>
      {arcs.map((c, i) => (
        <group key={i}>
          <Line points={c.getPoints(40)} color={i % 3 === 0 ? "#F43F5E" : "#3B82F6"} lineWidth={1} transparent opacity={0.55} />
          <mesh ref={(m) => { if (m) dots.current[i] = m; }}><sphereGeometry args={[0.045, 10, 10]} /><meshBasicMaterial color={i % 3 === 0 ? "#F43F5E" : "#22D3EE"} /></mesh>
        </group>
      ))}
    </group>
  );
}
export function HeroGlobe() {
  return <Safe camera={[0, 0, 6.2]} dpr={[1, 1.4]}><ambientLight intensity={0.6} /><Globe /></Safe>;
}
