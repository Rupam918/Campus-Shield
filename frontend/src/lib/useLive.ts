import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useStore, LiveEvent } from "./store";

function beep() { try { const c = new AudioContext(), o = c.createOscillator(), g = c.createGain(); o.connect(g); g.connect(c.destination); o.type = "square"; o.frequency.value = 880; g.gain.value = 0.04; o.start(); setTimeout(() => { o.frequency.value = 660; }, 140); setTimeout(() => { o.stop(); c.close(); }, 320); } catch { /* audio blocked */ } }

/** One authenticated WebSocket per channel with auto-reconnect. Mounted once in the console layout. */
export function useLive() {
  const qc = useQueryClient();
  const token = useStore((s) => s.auth?.access);
  useEffect(() => {
    if (!token) return;
    let stop = false; const socks: WebSocket[] = [];
    const open = (ch: "events" | "alerts", onMsg: (m: any) => void) => { // eslint-disable-line @typescript-eslint/no-explicit-any
      const connect = () => {
        if (stop) return;
        const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/${ch}?token=${useStore.getState().auth?.access}`);
        socks.push(ws);
        ws.onopen = () => ch === "events" && useStore.getState().setWsUp(true);
        ws.onmessage = (e) => onMsg(JSON.parse(e.data));
        ws.onclose = () => { if (ch === "events") useStore.getState().setWsUp(false); if (!stop) setTimeout(connect, 2000); };
      };
      connect();
    };
    let lastInv = 0;
    open("events", (m) => {
      const st = useStore.getState();
      if (m.type === "event") { st.pushEvent(m.event as LiveEvent); if (["high", "medium"].includes(m.event.severity)) st.flashUser(m.event.user); }
      else if (m.type === "risk" && Date.now() - lastInv > 1500) { lastInv = Date.now(); qc.invalidateQueries({ queryKey: ["stats"] }); qc.invalidateQueries({ queryKey: ["graph"] }); qc.invalidateQueries({ queryKey: ["user-profile"] }); }
    });
    open("alerts", (m) => {
      const st = useStore.getState(); const a = m.alert;
      qc.invalidateQueries({ queryKey: ["alerts"] }); qc.invalidateQueries({ queryKey: ["stats"] }); qc.invalidateQueries({ queryKey: ["graph"] });
      if (m.type === "alert_created" || m.type === "alert_escalated") {
        st.toast({ kind: a.severity, title: `${m.type === "alert_escalated" ? "ESCALATED to " : "New "}${a.severity.toUpperCase()} alert`, body: `${a.username} - ${a.title} (risk ${Math.round(a.risk_score)})`, alertId: a.id });
        st.flashUser(a.username);
        if (st.sound && a.severity === "critical") beep();
      }
    });
    return () => { stop = true; socks.forEach((s) => s.close()); };
  }, [token, qc]);
}
