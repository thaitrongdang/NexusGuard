import { useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Lock, X } from 'lucide-react';
import type { DagEdgeView, DagGraphView, DagNodeView } from '../../types/contract';
import { fmtCompactVnd, fmtVnd } from '../../utils/format';

interface LiveDagGraphProps {
  dag: DagGraphView;
  spotlight: boolean;
  onSelectToken?: (edge: DagEdgeView) => void;
}

const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  '#V-88A1': { x: 10, y: 78 },
  '#M-39F2': { x: 235, y: 78 },
  '#M-77C9': { x: 470, y: 12 },
  '#S-62E4': { x: 470, y: 12 },
  '#M-41B2': { x: 470, y: 142 },
  '#X-990E': { x: 700, y: 12 },
};

function nodeBorderColor(status: DagNodeView['status']): string {
  switch (status) {
    case 'SOC_QUEUE':
    case 'GATED_STEP_UP':
      return '#EF4444';
    case 'FLAGGED_15M':
      return '#F59E0B';
    case 'REVOKED_CLEARED':
      return '#14B8A6';
    default:
      return '#38BDF8';
  }
}

function edgeColor(status: DagEdgeView['status']): string {
  switch (status) {
    case 'BLOCKED_STEP_UP':
    case 'DECLINED_TIMEOUT':
      return '#EF4444';
    case 'CLEARED_REVOKED':
      return '#14B8A6';
    case 'FAIL_OPEN_CLEARED':
    case 'CLEARED_SHADOW':
      return '#F59E0B';
    default:
      return '#38BDF8';
  }
}

export function LiveDagGraph({ dag, spotlight, onSelectToken }: LiveDagGraphProps) {
  const [selectedEdge, setSelectedEdge] = useState<DagEdgeView | null>(null);
  const [selectedNode, setSelectedNode] = useState<DagNodeView | null>(null);

  const flowNodes: Node[] = useMemo(() => {
    const levelCounts: Record<number, number> = {};
    return dag.nodes.map((node) => {
      const preset = NODE_POSITIONS[node.pseudonym_id];
      const idxAtLevel = levelCounts[node.hop_level] ?? 0;
      levelCounts[node.hop_level] = idxAtLevel + 1;
      const position = preset ?? {
        x: 20 + node.hop_level * 195,
        y: 22 + idxAtLevel * 105,
      };
      const border = nodeBorderColor(node.status);
      return {
        id: node.id,
        position,
        draggable: false,
        data: {
          label: (
            <div className="flex flex-col gap-0.5 text-left">
              <div className="flex items-center justify-between gap-2 text-[9px] font-extrabold tracking-wide uppercase">
                <span style={{ color: border }}>
                  HOP {node.hop_level} • {node.bank_code}
                </span>
              </div>
              <div className="text-[11px] font-bold text-slate-100">{node.role.replace(/_/g, ' ')}</div>
              <div className="font-mono-tech text-[10px] text-slate-300">
                {node.pseudonym_id}
                {node.flagged_amount_vnd > 0 ? ` • ${fmtCompactVnd(node.flagged_amount_vnd)} Gated` : ' • 0% PII'}
              </div>
            </div>
          ),
        },
        style: {
          background:
            node.status === 'GATED_STEP_UP' || node.status === 'SOC_QUEUE'
              ? '#1F1218'
              : node.status === 'REVOKED_CLEARED'
                ? '#0B2B2C'
                : '#0F2438',
          border: `1.8px solid ${border}`,
          borderRadius: 10,
          padding: '8px 10px',
          width: 162,
          color: '#F1F5F9',
        },
      };
    });
  }, [dag.nodes]);

  const flowEdges: Edge[] = useMemo(() => {
    // Group parallel edges between same (source, target) to keep labels crisp
    const pairCounts = new Map<string, number>();
    return dag.edges.map((e) => {
      const key = `${e.source}->${e.target}`;
      const seen = (pairCounts.get(key) ?? 0) + 1;
      pairCounts.set(key, seen);
      const color = edgeColor(e.status);
      const isBlocked = e.status === 'BLOCKED_STEP_UP' || e.status === 'DECLINED_TIMEOUT';
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        animated: !isBlocked,
        label: `${isBlocked ? '🔒 ' : ''}${fmtCompactVnd(e.amount_vnd)} | Δt=${e.delta_t_sec}s${
          seen > 1 ? ` (#${seen})` : ''
        }`,
        labelStyle: {
          fill: '#F8FAFC',
          fontSize: 10,
          fontFamily: 'JetBrains Mono, monospace',
          fontWeight: 700,
        },
        labelBgStyle: {
          fill: '#08131E',
          fillOpacity: 0.92,
          stroke: color,
          strokeWidth: 0.8,
        },
        labelBgPadding: [5, 3],
        labelBgBorderRadius: 4,
        style: {
          stroke: color,
          strokeWidth: 2.2,
          strokeDasharray: isBlocked ? '5 4' : undefined,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color,
          width: 15,
          height: 15,
        },
      };
    });
  }, [dag.edges]);

  return (
    <div
      id="dagCard"
      className={`relative flex flex-col gap-2 rounded-xl border border-[#1E3A5F] bg-[#0F2438] p-2.5 ${
        spotlight
          ? 'ring-2 ring-red-400 shadow-[0_0_24px_rgba(239,68,68,0.45)]'
          : ''
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10.5px] font-bold tracking-wider text-slate-400 uppercase">
          Live Pseudonymous Multi-Hop DAG (0% PII • ReactFlow)
        </span>
        <span className="font-mono-tech text-[10.5px] text-teal-300">
          {dag.nodes.length} Nodes • {dag.edges.length} Relayed Hops
        </span>
      </div>

      <div className="relative h-[205px] w-full overflow-hidden rounded-lg border border-[#1E3A5F]/80 bg-[#08131E]">
        {dag.nodes.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-1.5 px-4 text-center">
            <Lock className="h-5 w-5 text-teal-400/70" aria-hidden="true" />
            <p className="text-xs font-semibold text-slate-300">
              Awaiting live interbank 64-Byte Risk Token relay
            </p>
            <p className="text-[11px] text-slate-400">
              Trigger Scenario 1, 2, or 3 above — or initiate a transfer on Phone 1.
            </p>
          </div>
        ) : (
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            fitView
            fitViewOptions={{ padding: 0.16 }}
            nodesDraggable={false}
            nodesConnectable={false}
            panOnDrag
            zoomOnScroll={false}
            onNodeClick={(_ev, n) => {
              const found = dag.nodes.find((item) => item.id === n.id) ?? null;
              setSelectedNode(found);
              setSelectedEdge(null);
            }}
            onEdgeClick={(_ev, edge) => {
              const found = dag.edges.find((item) => item.id === edge.id) ?? null;
              setSelectedEdge(found);
              setSelectedNode(null);
              if (found && onSelectToken) onSelectToken(found);
            }}
          >
            <Background color="#1E3A5F" gap={18} size={1} />
            <Controls showInteractive={false} />
          </ReactFlow>
        )}

        {(selectedNode || selectedEdge) && (
          <div className="font-mono-tech absolute right-2.5 bottom-2.5 z-20 w-72 rounded-lg border border-teal-400 bg-[#0A1520]/95 p-2.5 text-[10.5px] shadow-2xl">
            <div className="mb-1 flex items-center justify-between">
              <strong className="text-teal-300">
                {selectedNode
                  ? `${selectedNode.pseudonym_id} • ${selectedNode.bank_code}`
                  : `${selectedEdge?.source} → ${selectedEdge?.target}`}
              </strong>
              <button
                type="button"
                aria-label="Close inspector popover"
                onClick={() => {
                  setSelectedNode(null);
                  setSelectedEdge(null);
                }}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            {selectedNode ? (
              <div className="space-y-0.5 text-slate-300">
                <div>Role: {selectedNode.role}</div>
                <div>Hop Level: {selectedNode.hop_level} • Risk: {selectedNode.risk_score.toFixed(2)}</div>
                <div>Status: {selectedNode.status}</div>
                <div>Flagged: {fmtVnd(selectedNode.flagged_amount_vnd)}</div>
                <div className="text-teal-300">PII Contained: false (0% PII)</div>
              </div>
            ) : (
              selectedEdge && (
                <div className="space-y-0.5 text-slate-300">
                  <div>Tx: {selectedEdge.id} ({selectedEdge.status})</div>
                  <div>Amount: {fmtVnd(selectedEdge.amount_vnd)} • Δt={selectedEdge.delta_t_sec}s</div>
                  <div>Risk: {selectedEdge.risk_score.toFixed(2)} • Hop {selectedEdge.hop_count}</div>
                  <div className="truncate text-sky-300">
                    B64 (86ch): {selectedEdge.token_64b.base64url}
                  </div>
                </div>
              )
            )}
          </div>
        )}
      </div>
    </div>
  );
}
