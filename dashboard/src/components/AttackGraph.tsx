"use client";
import dagre from "@dagrejs/dagre";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { Cpu, FileText, Globe, KeyRound, Monitor, Network, User } from "lucide-react";
import { useMemo } from "react";
import type { GraphNode, IncidentGraph, NodeType } from "@/lib/contracts";
import { SEV_COLOR } from "./badges";
import { useEventDrawer } from "./EventDrawer";

const W = 220;
const H = 56;

const ICON: Record<NodeType, typeof Cpu> = {
  host: Monitor,
  process: Cpu,
  file: FileText,
  ip: Network,
  domain: Globe,
  registry: KeyRound,
  user: User,
};

type GNode = Node<{ g: GraphNode }, "g">;

function GraphNodeView({ data }: NodeProps<GNode>) {
  const g = data.g;
  const Icon = ICON[g.type];
  const color = g.severity ? SEV_COLOR[g.severity] : "#334155";
  return (
    <div
      className="flex items-center gap-2 rounded-lg bg-slate-900 px-3 py-2 text-xs text-slate-100 shadow-lg"
      style={{ width: W, border: `2px solid ${color}`, boxShadow: g.severity ? `0 0 14px ${color}55` : undefined }}
      title={g.label}
    >
      <Handle type="target" position={Position.Left} className="!bg-slate-500" />
      <Icon size={16} style={{ color: g.severity ? color : "#94a3b8" }} className="shrink-0" />
      <div className="min-w-0">
        <div className="truncate font-semibold">{g.label}</div>
        <div className="text-[10px] uppercase tracking-wide text-slate-500">{g.type}</div>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-slate-500" />
    </div>
  );
}

const nodeTypes = { g: GraphNodeView };

function layout(graph: IncidentGraph): { nodes: GNode[]; edges: Edge[] } {
  const d = new dagre.graphlib.Graph();
  d.setGraph({ rankdir: "LR", nodesep: 24, ranksep: 70 });
  d.setDefaultEdgeLabel(() => ({}));
  graph.nodes.forEach((n) => d.setNode(n.id, { width: W, height: H }));
  graph.edges.forEach((e) => d.setEdge(e.source, e.target));
  dagre.layout(d);
  const nodes: GNode[] = graph.nodes.map((n) => {
    const p = d.node(n.id);
    return { id: n.id, type: "g", position: { x: p.x - W / 2, y: p.y - H / 2 }, data: { g: n } };
  });
  const edges: Edge[] = graph.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.type,
    animated: e.type === "connected",
    style: { stroke: e.type === "connected" ? "#ef4444" : "#64748b" },
    labelStyle: { fill: "#94a3b8", fontSize: 10 },
    labelBgStyle: { fill: "#0f172a" },
    markerEnd: { type: MarkerType.ArrowClosed, color: "#64748b" },
  }));
  return { nodes, edges };
}

export default function AttackGraph({ graph }: { graph: IncidentGraph }) {
  const open = useEventDrawer();
  const { nodes, edges } = useMemo(() => layout(graph), [graph]);
  if (!graph.nodes.length) return <p className="text-slate-400">No graph data yet.</p>;
  return (
    <div className="h-[560px] rounded-lg border border-slate-800 bg-slate-950">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        nodesConnectable={false}
        onNodeClick={(_, n) => {
          const ev = (n as GNode).data.g.event_ids[0];
          if (ev) open(ev);
        }}
        onEdgeClick={(_, e) => {
          const ge = graph.edges.find((x) => x.id === e.id);
          if (ge) open(ge.event_id);
        }}
      >
        <Background color="#1e293b" gap={20} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
