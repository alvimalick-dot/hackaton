"""IncidentGraph (NetworkX) and timeline from the incident scope (section 9.7)."""

import ntpath
from datetime import datetime
from typing import Any

import networkx as nx
from sentinel_shared.enums import EdgeType, EventType, NodeType, Severity
from sentinel_shared.models import (
    Alert,
    GraphEdge,
    GraphNode,
    IncidentGraph,
    NormalizedEvent,
    Report,
    TimelineEntry,
)

MAX_NODES = 150

_FILE_EDGES = {
    EventType.file_access: EdgeType.accessed,
    EventType.file_create: EdgeType.created,
    EventType.file_delete: EdgeType.deleted,
}


def basename(path: str | None) -> str:
    return ntpath.basename(path) if path else "?"


def proc_id(guid: str) -> str:
    return f"proc:{guid}"


def _severity_by_event(alerts: list[Alert]) -> dict[str, Severity]:
    out: dict[str, Severity] = {}
    for alert in alerts:
        for eid in alert.trigger_event_ids:
            out[eid] = Severity.max(out.get(eid), alert.severity)  # type: ignore[assignment]
    return out


def _severity_by_process(alerts: list[Alert]) -> dict[str, Severity]:
    out: dict[str, Severity] = {}
    for alert in alerts:
        if alert.process_guid:
            out[alert.process_guid] = Severity.max(out.get(alert.process_guid), alert.severity)  # type: ignore[assignment]
    return out


class _Builder:
    def __init__(self, host_id: str, host_label: str, alerts: list[Alert]) -> None:
        self.g = nx.DiGraph()
        self.host_node = f"host:{host_id}"
        self.ev_sev = _severity_by_event(alerts)
        self.proc_sev = _severity_by_process(alerts)
        self.g.add_node(
            self.host_node,
            type=NodeType.host,
            label=host_label,
            severity=None,
            event_ids=[],
            data={"host_id": host_id},
        )

    def node(
        self, nid: str, type_: NodeType, label: str, data: dict[str, Any] | None = None
    ) -> None:
        if nid not in self.g:
            self.g.add_node(
                nid, type=type_, label=label, severity=None, event_ids=[], data=data or {}
            )
        elif data:
            for k, v in data.items():
                self.g.nodes[nid]["data"].setdefault(k, v)

    def process(
        self, guid: str, image: str | None, pid: int | None, extra: dict[str, Any] | None = None
    ) -> str:
        nid = proc_id(guid)
        label = f"{basename(image)} ({pid})" if pid is not None else basename(image)
        data = {"process_guid": guid, "pid": pid, "image": image, **(extra or {})}
        self.node(nid, NodeType.process, label, data)
        node = self.g.nodes[nid]
        if node["label"].startswith("?") and image:
            node["label"] = label
        node["severity"] = Severity.max(node["severity"], self.proc_sev.get(guid))
        return nid

    def tag(self, nid: str, event: NormalizedEvent) -> None:
        node = self.g.nodes[nid]
        if event.event_id not in node["event_ids"]:
            node["event_ids"].append(event.event_id)
        if node["type"] != NodeType.process:
            node["severity"] = Severity.max(node["severity"], self.ev_sev.get(event.event_id))

    def edge(self, src: str, dst: str, type_: EdgeType, ts: datetime, event_id: str) -> None:
        if self.g.has_edge(src, dst) and self.g.edges[src, dst]["type"] == type_:
            return  # keep first ts; event IDs are listed on the target node
        self.g.add_edge(src, dst, type=type_, ts=ts, event_id=event_id)

    def add(self, ev: NormalizedEvent) -> None:
        if not ev.process_guid:
            return
        if ev.event_type == EventType.process_start:
            child = self.process(
                ev.process_guid,
                ev.image,
                ev.pid,
                {"command_line": ev.command_line, "user": ev.user},
            )
            self.tag(child, ev)
            if ev.parent_process_guid:
                parent = self.process(ev.parent_process_guid, ev.parent_image, ev.parent_pid)
                self.edge(parent, child, EdgeType.spawned, ev.ts, ev.event_id)
            return
        src = self.process(ev.process_guid, ev.image, ev.pid)
        target: tuple[str, NodeType, str, EdgeType] | None = None
        if ev.event_type in _FILE_EDGES and ev.target_path:
            target = (
                f"file:{ev.target_path.lower()}",
                NodeType.file,
                basename(ev.target_path),
                _FILE_EDGES[ev.event_type],
            )
            self.node(target[0], target[1], target[2], {"path": ev.target_path})
        elif ev.event_type == EventType.network_connect and ev.dst_ip:
            target = (f"ip:{ev.dst_ip}", NodeType.ip, ev.dst_ip, EdgeType.connected)
            self.node(target[0], target[1], target[2], {"ip": ev.dst_ip, "ports": []})
            ports = self.g.nodes[target[0]]["data"]["ports"]
            if ev.dst_port is not None and ev.dst_port not in ports:
                ports.append(ev.dst_port)
        elif ev.event_type == EventType.dns_query and ev.dns_query:
            target = (
                f"dom:{ev.dns_query.lower()}",
                NodeType.domain,
                ev.dns_query,
                EdgeType.resolved,
            )
            self.node(target[0], target[1], target[2], {"name": ev.dns_query})
        elif ev.event_type == EventType.registry_set and ev.target_path:
            target = (
                f"reg:{ev.target_path.lower()}",
                NodeType.registry,
                basename(ev.target_path),
                EdgeType.modified,
            )
            self.node(
                target[0],
                target[1],
                target[2],
                {"registry_key": ev.target_path, "value": ev.registry_value},
            )
        if target is None:
            self.tag(src, ev)
            return
        self.tag(target[0], ev)
        self.edge(src, target[0], target[3], ev.ts, ev.event_id)

    def link_roots(self) -> None:
        """Processes without a parent in the graph hang off the host node."""
        for nid, attrs in list(self.g.nodes(data=True)):
            if attrs["type"] != NodeType.process:
                continue
            if not any(
                self.g.nodes[p]["type"] == NodeType.process for p in self.g.predecessors(nid)
            ):
                out = [d for _, _, d in self.g.out_edges(nid, data=True)]
                first = min(out, key=lambda d: d["ts"]) if out else None
                if first is not None:
                    self.edge(self.host_node, nid, EdgeType.spawned, first["ts"], first["event_id"])

    def prune(self, limit: int) -> None:
        """Drop lowest-severity leaf nodes until the node count fits."""
        while self.g.number_of_nodes() > limit:
            leaves = [n for n in self.g.nodes if n != self.host_node and self.g.degree(n) <= 1]
            if not leaves:
                break
            leaves.sort(
                key=lambda n: (
                    self.g.nodes[n]["severity"].rank if self.g.nodes[n]["severity"] else -1
                )
            )
            excess = self.g.number_of_nodes() - limit
            self.g.remove_nodes_from(leaves[:excess])

    def result(self) -> IncidentGraph:
        nodes = [
            GraphNode(
                id=n,
                type=a["type"],
                label=a["label"],
                severity=a["severity"],
                event_ids=a["event_ids"],
                data=a["data"],
            )
            for n, a in self.g.nodes(data=True)
        ]
        edges = [
            GraphEdge(
                id=f"{s}->{t}:{d['type'].value}",
                source=s,
                target=t,
                type=d["type"],
                ts=d["ts"],
                event_id=d["event_id"],
            )
            for s, t, d in sorted(self.g.edges(data=True), key=lambda e: e[2]["ts"])
        ]
        return IncidentGraph(nodes=nodes, edges=edges)


def build_graph(
    host_id: str,
    host_label: str,
    events: list[NormalizedEvent],
    alerts: list[Alert],
    limit: int = MAX_NODES,
) -> IncidentGraph:
    builder = _Builder(host_id, host_label, alerts)
    for ev in sorted(events, key=lambda e: e.ts):
        builder.add(ev)
    builder.link_roots()
    builder.prune(limit)
    return builder.result()


def summarize(ev: NormalizedEvent) -> str:
    proc = basename(ev.image)
    match ev.event_type:
        case EventType.process_start:
            return (
                f"{basename(ev.parent_image)} started {proc}"
                if ev.parent_image
                else f"{proc} started"
            )
        case EventType.process_end:
            return f"{proc} exited"
        case EventType.network_connect:
            port = f":{ev.dst_port}" if ev.dst_port is not None else ""
            return f"{proc} connected to {ev.dst_ip}{port}"
        case EventType.dns_query:
            return f"{proc} looked up {ev.dns_query}"
        case EventType.file_create:
            return f"{proc} created {basename(ev.target_path)}"
        case EventType.file_delete:
            return f"{proc} deleted {basename(ev.target_path)}"
        case EventType.file_access:
            return f"{proc} opened {basename(ev.target_path)}"
        case EventType.registry_set:
            return f"{proc} set registry value {basename(ev.target_path)}"
    return f"{proc} {ev.event_type.value}"


def build_timeline(
    events: list[NormalizedEvent], alerts: list[Alert], report: Report | None
) -> list[TimelineEntry]:
    ev_sev = _severity_by_event(alerts)
    cited = {item.event_id for item in report.timeline} if report else set()
    return [
        TimelineEntry(
            ts=ev.ts,
            event_id=ev.event_id,
            event_type=ev.event_type,
            summary=summarize(ev),
            severity=ev_sev.get(ev.event_id),
            rule_ids=list(ev.tags),
            in_report=ev.event_id in cited,
        )
        for ev in sorted(events, key=lambda e: (e.ts, e.record_id))
    ]
