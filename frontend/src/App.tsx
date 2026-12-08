import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FileCheck2, Radio } from 'lucide-react';
import { BenchmarkDrawer } from './components/BenchmarkDrawer';
import { NfcTapModal } from './components/mobile/NfcTapModal';
import {
  PhoneRecipientBankC,
  type Phone2Mode,
} from './components/mobile/PhoneRecipientBankC';
import {
  PhoneSenderBankA,
  type Phone1Screen,
} from './components/mobile/PhoneSenderBankA';
import { LiveDagGraph } from './components/soc/LiveDagGraph';
import { ShapAttributionBar } from './components/soc/ShapAttributionBar';
import { SocKpiStrip } from './components/soc/SocKpiStrip';
import { Token64Inspector } from './components/soc/Token64Inspector';
import { TraceCertModal } from './components/soc/TraceCertModal';
import {
  StoryNarratorBar,
  type StoryStepMeta,
} from './components/StoryNarratorBar';
import { TopControlBar } from './components/TopControlBar';
import { apiClient, NexusApiError } from './services/apiClient';
import { useLiveSocket } from './services/useLiveSocket';
import type {
  BenchmarksResponse,
  HealthResponse,
  LatencyBreakdown,
  LiveWsEvent,
  ScenarioId,
  ShapFactor,
  SocTraceResponse,
  StepUpVerifyResponse,
  SystemStateResponse,
  Token64Decoded,
  TransferExecuteResponse,
  TransferPreviewResponse,
} from './types/contract';
import { shortCluster } from './utils/format';

interface FeedLogItem {
  id: string;
  ts: string;
  text: string;
  tag: string;
  tone: 'teal' | 'amber' | 'red' | 'slate';
}

const SCENARIO_META: Record<ScenarioId, StoryStepMeta[]> = {
  MULTI_HOP_SCAM: [
    {
      chip: '① Hop 0 SIMO 60s Preview',
      pill: 'SCENARIO 1 • STEP 1/3',
      tone: 'red',
      title: 'Kiểm tra SIMO 2.0 trước khi trừ tiền',
      desc: 'Gọi thật POST /api/v1/transfers/preview → bật cảnh báo đỏ + đồng hồ Cooling-Off 60s tại Bank A.',
      spotlight: 'phone1Frame',
    },
    {
      chip: '② 39.2M → 4×9.8M → NFC Gate',
      pill: 'SCENARIO 1 • STEP 2/3',
      tone: 'red',
      title: 'Phát hiện xé nhỏ 4×9.8M & chặn tại Hop 2',
      desc: 'Gọi thật POST /api/v1/demo/run-scenario (MULTI_HOP_SCAM) → INT8 ONNX chấm CRITICAL, khóa đúng khoản 9.8M (0 VND thoát sang #X-990E).',
      spotlight: 'dagCard',
    },
    {
      chip: '③ Timeout 15p + Báo 147 Bank',
      pill: 'SCENARIO 1 • DONE ✔',
      tone: 'red',
      title: 'Hết 15p không có CCCD vật lý → SOC & SIMO',
      desc: 'Gọi thật TIMEOUT_EXPIRED (giữ nguyên 500k sạch) và phát sóng Zero-Day Cluster tới 147 tổ chức SIMO.',
      spotlight: 'kpiGrid',
    },
  ],
  SME_FALSE_POSITIVE: [
    {
      chip: '① SME 100M sạch + 9.8M gắn cờ',
      pill: 'SCENARIO 2 • STEP 1/2',
      tone: 'teal',
      title: 'Chủ shop SME chi 50M sạch ngay & chạm 9.8M',
      desc: 'Gọi thật SME_FALSE_POSITIVE: 50M sạch đi ngay không cản trở (NĐ 52), lệnh 55M chạm vào 9.8M bật cửa NFC <15s.',
      spotlight: 'phone2Frame',
    },
    {
      chip: '② Chạm NFC CCCD → REVOKED=1',
      pill: 'SCENARIO 2 • DONE ✔',
      tone: 'teal',
      title: 'Xác thực ICAO 9303 3 bước & gỡ cờ <200ms',
      desc: 'Gọi thật POST /api/v1/step-up/verify (NFC_CCCD) → giải tỏa khoản 9.8M và phát sóng token REVOKED=1 toàn liên minh.',
      spotlight: 'kpiGrid',
    },
  ],
  WAN_FAIL_OPEN: [
    {
      chip: '① Tiêm nghẽn WAN 180ms > 120ms',
      pill: 'SCENARIO 3 • DONE ✔',
      tone: 'amber',
      title: 'Cầu chì asyncio.wait_for(0.12s) tự kích hoạt',
      desc: 'Gọi thật WAN_FAIL_OPEN (wan_delay_ms=180) → ngắt relay tại ~120ms, chuyển sang Local Bank FDS (0% giao dịch rớt).',
      spotlight: 'livePill',
    },
  ],
};

function nowTime(): string {
  return new Date().toTimeString().slice(0, 8);
}

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [sysState, setSysState] = useState<SystemStateResponse | null>(null);
  const [busy, setBusy] = useState(false);

  // Selected & latest live inspection data
  const [selectedToken, setSelectedToken] = useState<Token64Decoded | null>(null);
  const [latestLatency, setLatestLatency] = useState<LatencyBreakdown | null>(null);
  const [latestPattern, setLatestPattern] = useState('STANDBY — READY');
  const [shapFactors, setShapFactors] = useState<ShapFactor[]>([]);
  const [lastExecResult, setLastExecResult] = useState<TransferExecuteResponse | null>(null);
  const [lastVerifyResult, setLastVerifyResult] = useState<StepUpVerifyResponse | null>(null);

  // Mobile SDK local UI state
  const [p1Screen, setP1Screen] = useState<Phone1Screen>('form');
  const [p1Preview, setP1Preview] = useState<TransferPreviewResponse | null>(null);
  const [p2Mode, setP2Mode] = useState<Phone2Mode>('mule');
  const [p2CleanFeedback, setP2CleanFeedback] = useState<string | null>(null);

  // Modals
  const [nfcOpen, setNfcOpen] = useState(false);
  const [nfcMethod, setNfcMethod] = useState<'NFC_CCCD' | 'VNEID_L2'>('NFC_CCCD');
  const [nfcResult, setNfcResult] = useState<StepUpVerifyResponse | null>(null);
  const [nfcError, setNfcError] = useState<string | null>(null);

  const [traceData, setTraceData] = useState<SocTraceResponse | null>(null);
  const [traceLoading, setTraceLoading] = useState(false);

  const [benchOpen, setBenchOpen] = useState(false);
  const [benchmarks, setBenchmarks] = useState<BenchmarksResponse | null>(null);
  const [benchLoading, setBenchLoading] = useState(false);

  // Activity feed & toast
  const [feedLogs, setFeedLogs] = useState<FeedLogItem[]>([]);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Guided Story Narrator state
  const [activeScenario, setActiveScenario] = useState<ScenarioId | null>(null);
  const [storyIdx, setStoryIdx] = useState(-1);
  const [storyPaused, setStoryPaused] = useState(false);
  const [storySpeedMs, setStorySpeedMs] = useState(4500);
  const storyTimerRef = useRef<number | null>(null);

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToastMsg(null), 3200);
  }, []);

  const pushLog = useCallback((text: string, tag: string, tone: FeedLogItem['tone']) => {
    setFeedLogs((prev) =>
      [
        { id: `${Date.now()}-${Math.random()}`, ts: nowTime(), text, tag, tone },
        ...prev,
      ].slice(0, 30),
    );
  }, []);

  const refreshState = useCallback(async (): Promise<SystemStateResponse | null> => {
    try {
      const next = await apiClient.getState();
      setSysState(next);
      if (next.recent_tokens.length > 0) {
        const newest = next.recent_tokens[next.recent_tokens.length - 1];
        setSelectedToken(newest);
        const cluster = newest.fields.trace_cluster_id;
        if (cluster) {
          apiClient
            .getSocTrace(cluster)
            .then((tr) => {
              if (tr.shap_summary.length > 0) setShapFactors(tr.shap_summary);
            })
            .catch(() => {
              // Trace may not exist yet for non-cluster events
            });
        }
      } else {
        setSelectedToken(null);
        setShapFactors([]);
      }
      return next;
    } catch {
      return null;
    }
  }, []);

  // Boot initial health & state
  useEffect(() => {
    void (async () => {
      try {
        const [h, st] = await Promise.all([apiClient.getHealth(), apiClient.getState()]);
        setHealth(h);
        setSysState(st);
        pushLog(
          `Connected to FastAPI • ${h.onnx_loaded ? `INT8 ONNX (${h.model_version})` : 'Rule fallback'} • 147 SIMO ready`,
          'LIVE',
          'teal',
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Backend unreachable';
        pushLog(`Backend offline (${msg}). Start uvicorn on port 8000.`, 'OFFLINE', 'red');
      }
    })();
  }, [pushLog]);

  // Live WebSocket subscription
  const handleWsEvent = useCallback(
    (ev: LiveWsEvent) => {
      const p = ev.payload;
      switch (ev.event_type) {
        case 'TX_RELAYED':
          pushLog(
            `WS TX_RELAYED ${String(p.source ?? '')} → ${String(p.target ?? '')} (${Number(p.amount_vnd ?? 0).toLocaleString()} VND, risk=${Number(p.risk_score ?? 0).toFixed(2)})`,
            String(p.status ?? 'RELAY'),
            Number(p.risk_score ?? 0) >= 0.85 ? 'red' : 'teal',
          );
          break;
        case 'STEP_UP_TRIGGERED':
          pushLog(
            `WS STEP_UP_TRIGGERED on ${String(p.source ?? '')} → blocked ${Number(p.amount_vnd ?? 0).toLocaleString()} VND at 15m NFC Gate`,
            'GATED',
            'amber',
          );
          break;
        case 'TRANCHE_RELEASED_REVOKED':
          pushLog(
            `WS TRANCHE_RELEASED_REVOKED (${String(p.method ?? '')}) • REVOKED=1 in ${Number(p.revoked_broadcast_ms ?? 0).toFixed(1)}ms`,
            'REVOKED=1',
            'teal',
          );
          break;
        case 'SOC_ESCALATED':
          pushLog(
            `WS SOC_ESCALATED ${String(p.pseudonym_id ?? '')} → Circular 17 / AML Art. 44 Queue (clean balance active)`,
            'SOC',
            'red',
          );
          break;
        case 'SIMO_BROADCASTED':
          pushLog(
            `WS SIMO_BROADCASTED ${shortCluster(String(p.cluster_id ?? ''))} → ${String(p.institutions_notified ?? 147)} SBV institutions`,
            'SIMO 147',
            'teal',
          );
          break;
        case 'FAIL_OPEN_TRIGGERED':
          pushLog(
            `WS FAIL_OPEN_TRIGGERED (${Number(p.measured_ms ?? 120).toFixed(1)}ms > 120ms) → ${String(p.fallback_engine ?? 'LOCAL_BANK_FDS')}`,
            'FAIL-OPEN',
            'amber',
          );
          break;
        case 'DEMO_RESET':
          pushLog('WS DEMO_RESET — Ledger & DAG restored cleanly', 'RESET', 'slate');
          break;
      }
      void refreshState();
    },
    [pushLog, refreshState],
  );

  const wsStatus = useLiveSocket(handleWsEvent);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof NexusApiError) {
        showToast(`[${err.code}] ${err.message}`);
        pushLog(`API Error [${err.code}]: ${err.message}`, 'ERROR', 'red');
      } else {
        const msg = err instanceof Error ? err.message : 'Unexpected network error';
        showToast(msg);
        pushLog(msg, 'ERROR', 'red');
      }
    },
    [pushLog, showToast],
  );

  // Active cluster ID derived from latest token or DAG edge
  const activeClusterId = useMemo(() => {
    if (selectedToken?.fields.trace_cluster_id) return selectedToken.fields.trace_cluster_id;
    const edges = sysState?.dag.edges ?? [];
    return edges.length > 0 ? edges[edges.length - 1].cluster_id : null;
  }, [selectedToken, sysState]);

  const victimAccount = useMemo(
    () => sysState?.accounts.find((a) => a.account_id === 'ACC_VICTIM_A'),
    [sysState],
  );
  const phone2AccountId = p2Mode === 'sme' ? 'ACC_SME_C' : 'ACC_MULE_C';
  const phone2Account = useMemo(
    () => sysState?.accounts.find((a) => a.account_id === phone2AccountId),
    [sysState, phone2AccountId],
  );
  const phone2PendingStepUp = useMemo(
    () => sysState?.pending_step_ups.find((s) => s.from_account_id === phone2AccountId),
    [sysState, phone2AccountId],
  );

  // ---------------------------------------------------------------------------
  // Real Backend Actions
  // ---------------------------------------------------------------------------

  const clearStoryTimer = () => {
    if (storyTimerRef.current) {
      window.clearTimeout(storyTimerRef.current);
      storyTimerRef.current = null;
    }
  };

  const handleReset = useCallback(async () => {
    clearStoryTimer();
    setActiveScenario(null);
    setStoryIdx(-1);
    setStoryPaused(false);
    setBusy(true);
    try {
      const res = await apiClient.resetDemo();
      setP1Screen('form');
      setP1Preview(null);
      setP2Mode('mule');
      setLastExecResult(null);
      setLastVerifyResult(null);
      setLatestLatency(null);
      setLatestPattern('STANDBY — READY');
      setP2CleanFeedback(null);
      await refreshState();
      showToast(`Reset complete in ${res.reset_ms.toFixed(1)}ms (${res.accounts_initialized} accounts)`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  }, [handleApiError, refreshState, showToast]);

  const handleToggleShadow = async () => {
    if (!sysState) return;
    setBusy(true);
    try {
      const updated = await apiClient.updateDemoConfig({
        shadow_mode: !sysState.config.shadow_mode,
      });
      await refreshState();
      showToast(`Shadow Mode (90d Pilot): ${updated.shadow_mode ? 'ON' : 'OFF'}`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handlePhone1Preview = async (toAccountId: string, amountVnd: number) => {
    setBusy(true);
    try {
      const prev = await apiClient.previewTransfer({
        from_account_id: 'ACC_VICTIM_A',
        to_account_id: toAccountId,
        amount_vnd: amountVnd,
      });
      setP1Preview(prev);
      if (prev.cooling_off_required && !sysState?.config.shadow_mode) {
        setP1Screen('warning');
        showToast(`SIMO 2.0 Cooling-Off (${prev.cooling_off_sec}s) activated!`);
      } else {
        await handlePhone1Proceed(toAccountId, amountVnd);
      }
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handlePhone1Proceed = async (toAccountId: string, amountVnd: number) => {
    setBusy(true);
    try {
      const res = await apiClient.executeTransfer({
        from_account_id: 'ACC_VICTIM_A',
        to_account_id: toAccountId,
        amount_vnd: amountVnd,
        bypass_cooling_off: true,
      });
      setLastExecResult(res);
      setLatestLatency(res.latency_breakdown_ms);
      setLatestPattern(res.pattern_label);
      setSelectedToken(res.token_64b);
      setShapFactors(res.shap_attributions);
      setP1Screen('sent');
      await refreshState();
      showToast(`Transfer ${res.status} (${res.latency_breakdown_ms.total_ms.toFixed(1)}ms)`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handlePhone2CleanTransfer = async () => {
    const amount = p2Mode === 'sme' ? 50_000_000 : 400_000;
    const target = p2Mode === 'sme' ? 'ACC_VICTIM_A' : 'ACC_SME_C';
    setBusy(true);
    try {
      const res = await apiClient.executeTransfer({
        from_account_id: phone2AccountId,
        to_account_id: target,
        amount_vnd: amount,
        bypass_cooling_off: true,
      });
      setLatestLatency(res.latency_breakdown_ms);
      setLatestPattern(res.pattern_label);
      setSelectedToken(res.token_64b);
      setShapFactors(res.shap_attributions);
      setP2CleanFeedback(
        `✔ ${amount.toLocaleString()} VND Clean Transfer CLEARED (${res.latency_breakdown_ms.total_ms.toFixed(1)}ms, 0 friction)`,
      );
      await refreshState();
      showToast(`Clean transfer ${amount.toLocaleString()} VND cleared with 0 friction!`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handlePhone2TriggerFlagged = async () => {
    if (!phone2Account) return;
    const amount = phone2Account.clean_balance_available_vnd + 5_000_000;
    const capped = Math.min(amount, phone2Account.total_balance_vnd);
    setBusy(true);
    try {
      const res = await apiClient.executeTransfer({
        from_account_id: phone2AccountId,
        to_account_id: p2Mode === 'sme' ? 'ACC_VICTIM_A' : 'ACC_WALLET_E',
        amount_vnd: capped,
        bypass_cooling_off: true,
      });
      setLatestLatency(res.latency_breakdown_ms);
      setLatestPattern(res.pattern_label);
      setSelectedToken(res.token_64b);
      setShapFactors(res.shap_attributions);
      await refreshState();
      showToast(`Transfer status: ${res.status}`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleStartStepUp = async (stepUpId: string, method: 'NFC_CCCD' | 'VNEID_L2') => {
    setNfcMethod(method);
    setNfcResult(null);
    setNfcError(null);
    setNfcOpen(true);
    setBusy(true);
    try {
      const res = await apiClient.verifyStepUp({ step_up_id: stepUpId, method });
      setNfcResult(res);
      setLastVerifyResult(res);
      if (res.revocation_token_64b) {
        setSelectedToken(res.revocation_token_64b);
      }
      await refreshState();
      showToast(`Cleared via ${method} • REVOKED=1 (${res.revoked_broadcast_ms.toFixed(1)}ms)`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Verification failed';
      setNfcError(msg);
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateTimeout = async (stepUpId: string) => {
    setBusy(true);
    try {
      const res = await apiClient.verifyStepUp({
        step_up_id: stepUpId,
        method: 'TIMEOUT_EXPIRED',
      });
      setLastVerifyResult(res);
      await refreshState();
      showToast('15m TTL Expired → Escalated to SOC Compliance Queue (clean balance active)');
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleBroadcastSimo = async () => {
    if (!activeClusterId) {
      showToast('Run Scenario 1 first so a live 0x cluster ID exists to broadcast.');
      return;
    }
    const pseudonyms = (sysState?.dag.nodes ?? [])
      .filter((n) => n.role !== 'RETAIL_SENDER')
      .map((n) => n.pseudonym_id);
    setBusy(true);
    try {
      const res = await apiClient.broadcastSimo({
        cluster_id: activeClusterId,
        pseudonyms: pseudonyms.length > 0 ? pseudonyms : ['#M-39F2', '#M-77C9'],
        reason: 'Zero-day sub-10M peel-chain contagion cluster detected by Fed-TGN INT8',
      });
      await refreshState();
      showToast(`Broadcasted to ${res.institutions_notified} SBV SIMO institutions!`);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleOpenTrace = async () => {
    if (!activeClusterId) {
      showToast('Run a scenario or transfer first to generate a trace certificate.');
      return;
    }
    setTraceLoading(true);
    setTraceData(null);
    try {
      const tr = await apiClient.getSocTrace(activeClusterId);
      setTraceData(tr);
      if (tr.shap_summary.length > 0) setShapFactors(tr.shap_summary);
    } catch (err) {
      handleApiError(err);
    } finally {
      setTraceLoading(false);
    }
  };

  const handleOpenBenchmarks = async () => {
    setBenchOpen(true);
    setBenchLoading(true);
    try {
      const data = await apiClient.getBenchmarks();
      setBenchmarks(data);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBenchLoading(false);
    }
  };

  // ---------------------------------------------------------------------------
  // Guided Real-API Scenario Runner (Preserves Step-by-Step Story UX!)
  // ---------------------------------------------------------------------------

  const executeStoryStep = useCallback(
    async (scenario: ScenarioId, idx: number, autoAdvance: boolean) => {
      clearStoryTimer();
      const steps = SCENARIO_META[scenario];
      if (idx < 0 || idx >= steps.length) return;
      setStoryIdx(idx);
      setBusy(true);
      try {
        if (scenario === 'MULTI_HOP_SCAM') {
          if (idx === 0) {
            await apiClient.resetDemo();
            setP2Mode('mule');
            setP2CleanFeedback(null);
            setLastVerifyResult(null);
            const prev = await apiClient.previewTransfer({
              from_account_id: 'ACC_VICTIM_A',
              to_account_id: 'ACC_MULE_B',
              amount_vnd: 39_200_000,
            });
            setP1Preview(prev);
            setP1Screen('warning');
            await refreshState();
          } else if (idx === 1) {
            const res = await apiClient.runScenario('MULTI_HOP_SCAM');
            setP1Screen('sent');
            setP2Mode('mule');
            setLatestPattern('Sub-10M Smurfing (Peel-Chain + Star)');
            const st = await refreshState();
            if (res.active_cluster_id) {
              const tr = await apiClient.getSocTrace(res.active_cluster_id);
              setShapFactors(tr.shap_summary);
            }
            if (st && st.dag.edges.length > 0) {
              setSelectedToken(st.dag.edges[st.dag.edges.length - 1].token_64b);
            }
          } else if (idx === 2) {
            const st = await refreshState();
            const pending = st?.pending_step_ups.find((s) => s.from_account_id === 'ACC_MULE_C');
            if (pending) {
              const v = await apiClient.verifyStepUp({
                step_up_id: pending.step_up_id,
                method: 'TIMEOUT_EXPIRED',
              });
              setLastVerifyResult(v);
              await apiClient.broadcastSimo({
                cluster_id: pending.cluster_id,
                pseudonyms: ['#M-39F2', '#M-77C9', '#M-41B2'],
                reason: '15m NFC timeout expired — zero-day sub-10M peel-chain escalated',
              });
              await refreshState();
            }
          }
        } else if (scenario === 'SME_FALSE_POSITIVE') {
          if (idx === 0) {
            const res = await apiClient.runScenario('SME_FALSE_POSITIVE');
            setP1Screen('sent');
            setP2Mode('sme');
            setLastVerifyResult(null);
            setP2CleanFeedback('✔ 50,000,000 VND Clean Transfer CLEARED (0ms friction)!');
            setLatestPattern('SME Safe Harbor Watermark Gate');
            await refreshState();
            if (res.active_cluster_id) {
              const tr = await apiClient.getSocTrace(res.active_cluster_id);
              setShapFactors(tr.shap_summary);
            }
          } else if (idx === 1) {
            const st = await refreshState();
            const pending = st?.pending_step_ups.find((s) => s.from_account_id === 'ACC_SME_C');
            if (pending) {
              await handleStartStepUp(pending.step_up_id, 'NFC_CCCD');
            }
          }
        } else if (scenario === 'WAN_FAIL_OPEN') {
          setP2Mode('mule');
          setLastVerifyResult(null);
          setP2CleanFeedback(null);
          const res = await apiClient.runScenario('WAN_FAIL_OPEN');
          setP1Screen('sent');
          setLatestPattern('Fail-Open Circuit Breaker (>120ms)');
          const st = await refreshState();
          const lastFo = st?.fail_open_logs[st.fail_open_logs.length - 1];
          if (lastFo) {
            setLatestLatency({
              redis_voprf_ms: 0.5,
              hsm_hmac_ms: 0.4,
              onnx_int8_ms: 0.35,
              relay_rtt_ms: lastFo.measured_ms,
              tranche_hook_ms: 0.2,
              total_ms: lastFo.measured_ms + 1.5,
              fail_open_triggered: true,
            });
          }
          showToast(res.summary);
        }
      } catch (err) {
        handleApiError(err);
      } finally {
        setBusy(false);
      }

      if (autoAdvance && storySpeedMs > 0 && idx < steps.length - 1) {
        storyTimerRef.current = window.setTimeout(() => {
          void executeStoryStep(scenario, idx + 1, true);
        }, storySpeedMs);
      } else if (idx === steps.length - 1) {
        setStoryPaused(true);
      }
    },
    [handleApiError, refreshState, showToast, storySpeedMs],
  );

  const handleRunScenario = (scenario: ScenarioId) => {
    clearStoryTimer();
    setNfcOpen(false);
    setActiveScenario(scenario);
    const shouldAuto = storySpeedMs > 0;
    setStoryPaused(!shouldAuto);
    void executeStoryStep(scenario, 0, shouldAuto);
  };

  useEffect(() => () => clearStoryTimer(), []);

  const currentStorySteps = activeScenario ? SCENARIO_META[activeScenario] : [];
  const spotlightTarget =
    activeScenario && storyIdx >= 0 ? currentStorySteps[storyIdx]?.spotlight ?? null : null;
  const failOpenActive = Boolean(
    (sysState && sysState.config.wan_delay_ms > 120) || latestLatency?.fail_open_triggered,
  );

  return (
    <div className="flex min-h-screen flex-col bg-[#0A1520] text-[#F1F5F9]">
      <TopControlBar
        health={health}
        wsStatus={wsStatus}
        failOpenActive={failOpenActive}
        wanDelayMs={sysState?.config.wan_delay_ms ?? 15}
        latestTotalMs={latestLatency?.total_ms ?? null}
        shadowMode={sysState?.config.shadow_mode ?? false}
        activeScenario={activeScenario}
        busy={busy}
        spotlightTarget={spotlightTarget}
        onRunScenario={handleRunScenario}
        onToggleShadow={handleToggleShadow}
        onOpenBenchmarks={handleOpenBenchmarks}
        onReset={handleReset}
      />

      <StoryNarratorBar
        activeScenario={activeScenario}
        steps={currentStorySteps}
        stepIdx={storyIdx}
        paused={storyPaused}
        speedMs={storySpeedMs}
        onChangeSpeed={(ms) => {
          setStorySpeedMs(ms);
          if (ms === 0) {
            clearStoryTimer();
            setStoryPaused(true);
          }
        }}
        onPrev={() => {
          if (activeScenario && storyIdx > 0) {
            setStoryPaused(true);
            void executeStoryStep(activeScenario, storyIdx - 1, false);
          }
        }}
        onNext={() => {
          if (activeScenario && storyIdx < currentStorySteps.length - 1) {
            setStoryPaused(true);
            void executeStoryStep(activeScenario, storyIdx + 1, false);
          }
        }}
        onTogglePause={() => {
          if (!activeScenario) return;
          if (storyPaused || storySpeedMs === 0) {
            const nextSpeed = storySpeedMs === 0 ? 4500 : storySpeedMs;
            setStorySpeedMs(nextSpeed);
            setStoryPaused(false);
            const nextIdx =
              storyIdx >= currentStorySteps.length - 1 ? 0 : storyIdx + 1;
            void executeStoryStep(activeScenario, nextIdx, true);
          } else {
            clearStoryTimer();
            setStoryPaused(true);
          }
        }}
        onJump={(idx) => {
          if (!activeScenario) return;
          setStoryPaused(true);
          void executeStoryStep(activeScenario, idx, false);
        }}
      />

      {/* Main Split-Screen Stage (58% SOC : 42% Dual Mobile SDK) */}
      <main className="grid flex-1 grid-cols-1 xl:grid-cols-[58%_42%]">
        {/* LEFT 58%: B2B INTERBANK SOC & SIMO CONSOLE */}
        <section className="flex flex-col gap-3 border-b border-[#1E3A5F] bg-[radial-gradient(circle_at_15%_0%,rgba(20,184,166,0.06),transparent_45%)] p-4 xl:border-r xl:border-b-0">
          <div className="flex items-center justify-between gap-2">
            <h1 className="text-[11px] font-bold tracking-widest text-slate-400 uppercase">
              ● B2B Interbank SOC &amp; SBV SIMO 2.0 Command Console
            </h1>
            <span className="font-mono-tech rounded border border-slate-600/50 bg-slate-800/70 px-2 py-0.5 text-[10.5px] font-bold text-slate-200">
              CLUSTER: {shortCluster(activeClusterId)}
            </span>
          </div>

          {sysState?.config.shadow_mode && (
            <div className="flex items-center justify-between rounded-lg border border-dashed border-amber-400 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-300">
              <span>
                SHADOW AUDIT MODE ACTIVE (90-Day Pilot): WOULD HAVE GATED — 0% Customer Friction
              </span>
              <span className="font-mono-tech text-[11px]">
                AUDITED: {sysState.shadow_audit_logs.length}
              </span>
            </div>
          )}

          <SocKpiStrip
            state={sysState}
            latestToken={selectedToken}
            latestLatency={latestLatency}
            latestPatternLabel={latestPattern}
            spotlight={spotlightTarget === 'kpiGrid'}
          />

          <LiveDagGraph
            dag={sysState?.dag ?? { nodes: [], edges: [] }}
            spotlight={spotlightTarget === 'dagCard'}
            onSelectToken={(edge) => setSelectedToken(edge.token_64b)}
          />

          <Token64Inspector token={selectedToken} onToast={showToast} />

          <ShapAttributionBar factors={shapFactors} />

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <button
              type="button"
              disabled={busy || !activeClusterId}
              onClick={handleBroadcastSimo}
              className="inline-flex items-center justify-center gap-2 rounded-lg border border-teal-400 bg-gradient-to-br from-[#0F6E6E] to-[#0D9488] px-3 py-2 text-xs font-bold text-white transition hover:brightness-110 disabled:opacity-45"
            >
              <Radio className="h-4 w-4" aria-hidden="true" />
              <span>BROADCAST CLUSTER TO SBV SIMO (147)</span>
            </button>
            <button
              type="button"
              disabled={busy || !activeClusterId}
              onClick={handleOpenTrace}
              className="inline-flex items-center justify-center gap-2 rounded-lg border border-[#2B5382] bg-[#142E47] px-3 py-2 text-xs font-bold text-slate-100 transition hover:border-sky-400 hover:bg-[#1B3B5A] disabled:opacity-45"
            >
              <FileCheck2 className="h-4 w-4 text-sky-300" aria-hidden="true" />
              <span>EXPORT ISO 20022 TRACE CERT (&lt;3s)</span>
            </button>
          </div>

          <div
            aria-label="Live SIMO and WebSocket Event Feed"
            className="font-mono-tech flex max-h-24 flex-col gap-1 overflow-y-auto rounded-lg border border-[#1E3A5F] bg-[#08131E] px-2.5 py-2 text-[11px]"
          >
            {feedLogs.length === 0 ? (
              <span className="text-slate-500">Waiting for live backend telemetry…</span>
            ) : (
              feedLogs.map((item) => {
                const color =
                  item.tone === 'red'
                    ? 'text-red-400'
                    : item.tone === 'amber'
                      ? 'text-amber-300'
                      : item.tone === 'teal'
                        ? 'text-teal-300'
                        : 'text-slate-400';
                return (
                  <div key={item.id} className="flex items-center justify-between gap-2">
                    <span className="truncate text-slate-200">
                      <span className={color}>[{item.ts}]</span> {item.text}
                    </span>
                    <span className={`shrink-0 font-bold ${color}`}>{item.tag}</span>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* RIGHT 42%: DUAL ZERO-DOWNLOAD EMBEDDED MOBILE SDK */}
        <section className="flex flex-col gap-3 bg-gradient-to-b from-[#0D1C2B] to-[#09131D] p-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-[11px] font-bold tracking-widest text-slate-400 uppercase">
              Zero-Download Embedded Mobile SDK (Side-by-Side)
            </h2>
            <span className="rounded border border-teal-400/50 bg-teal-900/35 px-2 py-0.5 text-[10px] font-bold text-teal-300">
              LIVE DIGITAL TWIN
            </span>
          </div>

          <div className="grid flex-1 grid-cols-1 gap-3 md:grid-cols-2">
            <PhoneSenderBankA
              victimAccount={victimAccount}
              shadowMode={sysState?.config.shadow_mode ?? false}
              failOpenActive={failOpenActive}
              screen={p1Screen}
              preview={p1Preview}
              lastResult={lastExecResult}
              busy={busy}
              spotlight={spotlightTarget === 'phone1Frame'}
              onPreviewTransfer={handlePhone1Preview}
              onCancelProtect={() => {
                setP1Screen('protected');
                pushLog('Victim #V-88A1 cancelled 39.2M during 60s SIMO Cooling-Off', 'PROTECTED', 'teal');
                showToast('39,200,000 VND protected at Hop 0!');
              }}
              onProceedTransfer={handlePhone1Proceed}
              onResetScreen={() => setP1Screen('form')}
            />

            <PhoneRecipientBankC
              mode={p2Mode}
              account={phone2Account}
              pendingStepUp={phone2PendingStepUp}
              lastVerification={lastVerifyResult}
              cleanFeedback={p2CleanFeedback}
              busy={busy}
              spotlight={spotlightTarget === 'phone2Frame'}
              onChangeMode={(m) => {
                setP2Mode(m);
                setP2CleanFeedback(null);
              }}
              onCleanTransfer={handlePhone2CleanTransfer}
              onTriggerFlaggedOutbound={handlePhone2TriggerFlagged}
              onStartStepUp={handleStartStepUp}
              onSimulateTimeout={handleSimulateTimeout}
            />
          </div>
        </section>
      </main>

      <NfcTapModal
        open={nfcOpen}
        method={nfcMethod}
        result={nfcResult}
        error={nfcError}
        onClose={() => setNfcOpen(false)}
      />

      <TraceCertModal
        trace={traceData}
        loading={traceLoading}
        onClose={() => {
          setTraceData(null);
          setTraceLoading(false);
        }}
        onToast={showToast}
      />

      <BenchmarkDrawer
        open={benchOpen}
        benchmarks={benchmarks}
        loading={benchLoading}
        onClose={() => setBenchOpen(false)}
      />

      {toastMsg && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 left-1/2 z-50 -translate-x-1/2 rounded-xl border border-teal-400 bg-[#0F2438] px-4 py-2 text-xs font-semibold text-slate-100 shadow-2xl"
        >
          {toastMsg}
        </div>
      )}
    </div>
  );
}

export default App;
