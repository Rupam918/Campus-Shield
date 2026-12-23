import { create } from "zustand";

export type Role = "admin" | "analyst" | "viewer";
export interface Toast { id: number; kind: "critical" | "high" | "medium" | "low" | "info"; title: string; body?: string; alertId?: number }
export interface LiveEvent { id: number; ts: string; user: string; device?: string; source: string; event_type: string; resource?: string; action?: string; ip?: string; bytes: number; success: boolean; severity: string; raw: Record<string, unknown> }

const saved = (() => { try { return JSON.parse(localStorage.getItem("cs_auth") || "null"); } catch { return null; } })();

interface State {
  auth: { access: string; refresh: string; role: Role; username: string } | null;
  setAuth: (a: State["auth"]) => void;
  pseudo: boolean; setPseudo: (v: boolean) => void;
  sound: boolean; setSound: (v: boolean) => void;
  toasts: Toast[]; toast: (t: Omit<Toast, "id">) => void; dismiss: (id: number) => void;
  events: LiveEvent[]; pushEvent: (e: LiveEvent) => void; setEvents: (e: LiveEvent[]) => void;
  flash: Record<string, number>; flashUser: (u: string) => void;
  wsUp: boolean; setWsUp: (v: boolean) => void;
}
let tid = 1;
export const useStore = create<State>((set) => ({
  auth: saved, setAuth: (a) => { if (a) localStorage.setItem("cs_auth", JSON.stringify(a)); else localStorage.removeItem("cs_auth"); set({ auth: a }); },
  pseudo: localStorage.getItem("cs_pseudo") === "1", setPseudo: (v) => { localStorage.setItem("cs_pseudo", v ? "1" : "0"); set({ pseudo: v }); },
  sound: localStorage.getItem("cs_sound") === "1", setSound: (v) => { localStorage.setItem("cs_sound", v ? "1" : "0"); set({ sound: v }); },
  toasts: [], toast: (t) => { const id = tid++; set((s) => ({ toasts: [...s.toasts, { ...t, id }].slice(-4) })); setTimeout(() => set((s) => ({ toasts: s.toasts.filter((x) => x.id !== id) })), 9000); },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((x) => x.id !== id) })),
  events: [], pushEvent: (e) => set((s) => ({ events: [e, ...s.events].slice(0, 600) })), setEvents: (events) => set({ events }),
  flash: {}, flashUser: (u) => { set((s) => ({ flash: { ...s.flash, [u]: Date.now() } })); },
  wsUp: false, setWsUp: (wsUp) => set({ wsUp }),
}));

/** Display name for a user: stable pseudonym when privacy mode is on. */
export function pseudonym(u: string): string {
  let h = 2166136261; for (let i = 0; i < u.length; i++) { h ^= u.charCodeAt(i); h = Math.imul(h, 16777619); }
  return "U-" + (h >>> 0).toString(16).slice(0, 6).toUpperCase();
}
export const useName = () => { const p = useStore((s) => s.pseudo); return (u: string) => (p ? pseudonym(u) : u); };
