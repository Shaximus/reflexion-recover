import { useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { storedToken } from "../api/client";
import { wsProtocols } from "../api/token";

export function TerminalPanel() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el === null) return;
    const term = new Terminal({ convertEol: true, rows: 24, cols: 80 });
    term.open(el);
    const session = crypto.randomUUID();
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws/terminal?session=${session}`;
    let ws: WebSocket | null = null;
    let closed = false;
    const connect = () => {
      // The token goes in the handshake (Sec-WebSocket-Protocol), never the URL.
      ws = new WebSocket(url, wsProtocols(storedToken()));
      ws.onopen = () => term.write("[connected]\r\n");
      ws.onmessage = (e) => {
        try {
          const m = JSON.parse(e.data as string) as { type?: string; data?: string; message?: string };
          if (m.type === "output") term.write(m.data ?? "");
          else if (m.type === "error") term.write(`\r\n[terminal error] ${m.message ?? ""}\r\n`);
        } catch { /* non-JSON frame */ }
      };
      ws.onclose = () => {
        if (!closed) term.write("\r\n[disconnected — reconnecting]\r\n");
        if (!closed) setTimeout(() => { if (!closed) connect(); }, 1500);
      };
    };
    connect();
    term.onData((d) => { if (ws !== null && ws.readyState === 1) ws.send(JSON.stringify({ type: "input", data: d })); });
    const onResize = () => {
      const cols = Math.max(20, Math.floor(el.clientWidth / 8));
      const rows = Math.max(5, Math.floor(el.clientHeight / 16));
      term.resize(cols, rows);
      if (ws !== null && ws.readyState === 1) ws.send(JSON.stringify({ type: "resize", cols, rows }));
    };
    const ro = new ResizeObserver(onResize);
    ro.observe(el);
    onResize();
    return () => { closed = true; ws?.close(); ro.disconnect(); term.dispose(); };
  }, []);
  return <div ref={ref} className="h-[70vh] w-full bg-black" />;
}