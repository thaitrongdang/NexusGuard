import type {
  APIError,
  BenchmarksResponse,
  DemoConfig,
  HealthResponse,
  ResetDemoResponse,
  RunScenarioResponse,
  ScenarioId,
  SimoBroadcastResponse,
  SocTraceResponse,
  StepUpVerifyRequest,
  StepUpVerifyResponse,
  SystemStateResponse,
  TransferExecuteRequest,
  TransferExecuteResponse,
  TransferPreviewRequest,
  TransferPreviewResponse,
} from '../types/contract';

/**
 * Resolve API base URL:
 * - If VITE_API_BASE is explicitly set, use it (stripped of trailing slash).
 * - Otherwise use same-origin (''), which works both in Vite dev proxy and single-origin FastAPI production.
 */
export const API_BASE: string = (import.meta.env.VITE_API_BASE ?? '').replace(/\/+$/, '');

export function resolveWsUrl(): string {
  const configured = import.meta.env.VITE_WS_URL?.trim();
  if (configured) return configured;
  if (API_BASE) {
    return `${API_BASE.replace(/^http/i, 'ws')}/ws/live-events`;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/ws/live-events`;
}

export class NexusApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly details?: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'NexusApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    let errCode = `HTTP_${res.status}`;
    let errMsg = res.statusText || 'Request failed';
    let details: Record<string, unknown> | undefined;
    try {
      const parsed = (await res.json()) as Partial<APIError>;
      if (parsed.error) {
        errCode = parsed.error.code || errCode;
        errMsg = parsed.error.message || errMsg;
        details = parsed.error.details;
      }
    } catch {
      // Non-JSON error body
    }
    throw new NexusApiError(res.status, errCode, errMsg, details);
  }

  return (await res.json()) as T;
}

export const apiClient = {
  getHealth(): Promise<HealthResponse> {
    return requestJson<HealthResponse>('/api/v1/health');
  },

  getState(): Promise<SystemStateResponse> {
    return requestJson<SystemStateResponse>('/api/v1/state');
  },

  previewTransfer(body: TransferPreviewRequest): Promise<TransferPreviewResponse> {
    return requestJson<TransferPreviewResponse>('/api/v1/transfers/preview', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  executeTransfer(
    body: TransferExecuteRequest,
    idempotencyKey?: string,
  ): Promise<TransferExecuteResponse> {
    const headers: Record<string, string> = {};
    if (idempotencyKey) {
      headers['Idempotency-Key'] = idempotencyKey;
    }
    return requestJson<TransferExecuteResponse>('/api/v1/transfers/execute', {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  },

  verifyStepUp(body: StepUpVerifyRequest): Promise<StepUpVerifyResponse> {
    return requestJson<StepUpVerifyResponse>('/api/v1/step-up/verify', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getSocTrace(clusterId: string): Promise<SocTraceResponse> {
    return requestJson<SocTraceResponse>(
      `/api/v1/soc/trace/${encodeURIComponent(clusterId)}`,
    );
  },

  broadcastSimo(body: {
    cluster_id: string;
    pseudonyms: string[];
    reason: string;
  }): Promise<SimoBroadcastResponse> {
    return requestJson<SimoBroadcastResponse>('/api/v1/simo/broadcast', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateDemoConfig(body: Partial<DemoConfig>): Promise<DemoConfig> {
    return requestJson<DemoConfig>('/api/v1/demo/config', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  runScenario(scenario: ScenarioId): Promise<RunScenarioResponse> {
    return requestJson<RunScenarioResponse>('/api/v1/demo/run-scenario', {
      method: 'POST',
      body: JSON.stringify({ scenario }),
    });
  },

  resetDemo(): Promise<ResetDemoResponse> {
    return requestJson<ResetDemoResponse>('/api/v1/demo/reset', {
      method: 'POST',
    });
  },

  getBenchmarks(): Promise<BenchmarksResponse> {
    return requestJson<BenchmarksResponse>('/api/v1/benchmarks');
  },
};
