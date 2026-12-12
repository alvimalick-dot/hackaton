"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WsMessage } from "./contracts";
import { subscribe } from "./ws";

/** Fetch data, then refetch whenever a matching WebSocket message arrives (debounced). */
export function useLive<T>(
  fetcher: () => Promise<T>,
  deps: unknown[],
  matches: (msg: WsMessage) => boolean = () => true,
) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fetchRef = useRef(fetcher);
  const matchRef = useRef(matches);

  useEffect(() => {
    fetchRef.current = fetcher;
    matchRef.current = matches;
  });

  const reload = useCallback(() => {
    fetchRef.current()
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  useEffect(() => {
    fetchRef.current = fetcher;
    reload();
    let timer: ReturnType<typeof setTimeout> | null = null;
    const unsub = subscribe((msg) => {
      if (!matchRef.current(msg)) return;
      if (timer) clearTimeout(timer);
      timer = setTimeout(reload, 150);
    });
    return () => {
      unsub();
      if (timer) clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, reload };
}
