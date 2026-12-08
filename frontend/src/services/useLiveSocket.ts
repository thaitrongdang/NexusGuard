import { useEffect, useRef, useState } from 'react';
import type { LiveWsEvent } from '../types/contract';
import { resolveWsUrl } from './apiClient';

export type WsStatus = 'connected' | 'reconnecting' | 'offline';

export function useLiveSocket(onEvent: (event: LiveWsEvent) => void): WsStatus {
  const [status, setStatus] = useState<WsStatus>('reconnecting');
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    let closed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let attempt = 0;

    const connect = () => {
      if (closed) return;
      const url = resolveWsUrl();
      try {
        ws = new WebSocket(url);
      } catch {
        setStatus('offline');
        return;
      }

      ws.onopen = () => {
        attempt = 0;
        setStatus('connected');
      };

      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(String(msg.data)) as LiveWsEvent;
          if (parsed && typeof parsed.event_type === 'string') {
            onEventRef.current(parsed);
          }
        } catch {
          // Ignore non-JSON frames
        }
      };

      ws.onerror = () => {
        ws?.close();
      };

      ws.onclose = () => {
        if (closed) return;
        attempt += 1;
        setStatus(attempt >= 4 ? 'offline' : 'reconnecting');
        const delayMs = Math.min(8000, 800 * Math.pow(1.6, Math.min(attempt, 5)));
        reconnectTimer = window.setTimeout(connect, delayMs);
      };
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      ws?.close();
    };
  }, []);

  return status;
}
