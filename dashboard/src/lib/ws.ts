"use client";
import type { WsMessage } from "./contracts";

type Handler = (msg: WsMessage) => void;
export type WsState = "connecting" | "open" | "closed";

const URL = process.env.NEXT_PUBLIC_WS_URL ?? "ws://localhost:8000/ws";
const handlers = new Set<Handler>();
const stateHandlers = new Set<(s: WsState) => void>();
let socket: WebSocket | null = null;
let state: WsState = "closed";
let delay = 1000;
let started = false;

function setState(s: WsState) {
  state = s;
  stateHandlers.forEach((h) => h(s));
}

function connect() {
  setState("connecting");
  socket = new WebSocket(URL);
  socket.onopen = () => {
    delay = 1000;
    setState("open");
  };
  socket.onmessage = (ev) => {
    if (typeof ev.data !== "string" || ev.data === "ping") return;
    try {
      const msg = JSON.parse(ev.data) as WsMessage;
      handlers.forEach((h) => h(msg));
    } catch { /* ignore malformed frames */ }
  };
  socket.onclose = () => {
    setState("closed");
    setTimeout(connect, delay);
    delay = Math.min(delay * 2, 10000);
  };
  socket.onerror = () => socket?.close();
}

function ensure() {
  if (!started && typeof window !== "undefined") {
    started = true;
    connect();
  }
}

export function subscribe(h: Handler): () => void {
  ensure();
  handlers.add(h);
  return () => { handlers.delete(h); };
}

export function onState(h: (s: WsState) => void): () => void {
  ensure();
  stateHandlers.add(h);
  h(state);
  return () => { stateHandlers.delete(h); };
}
