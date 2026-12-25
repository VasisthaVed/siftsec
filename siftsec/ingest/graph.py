# SPDX-License-Identifier: Apache-2.0
"""Reachability graph scoring: Rust ``siftsec._core`` when available, pure-Python BFS otherwise.

The Python fallback replicates the Rust engine in
``rust/siftsec-core/src/graph/{mod,reach,score}.rs`` exactly:

* nodes are sorted by the Rust ``(provider, service, id)`` key and de-duplicated
  by id (first node after the stable sort wins);
* edges are sorted by ``(source, target, kind)`` (kind in Rust enum order) and
  edges mentioning unknown nodes are dropped;
* BFS runs from every ``boundary`` node (in sorted-node order), neighbours are
  visited in sorted-node-index order, and each sensitive ``data_store`` target
  (including a boundary that is itself a sensitive data store, at 0 hops)
  yields its shortest witness within ``max_hops``;
* witnesses are sorted by ``(hops, start_idx, end_idx)``;
* the write-permission test (including ``model_handoff`` credential
  inheritance) matches ``reach.rs::is_write_action``;
* the whole-graph score picks a minimum-hop witness and prefers a
  write-capable witness only among those tied at the minimum hop count,
  exactly like Rust ``score.rs`` -- so Rust and fallback outputs are identical
  on the same payload.

Per-finding prioritization lives in ``siftsec.ingest.prioritizer`` and uses
:func:`find_sensitive_witnesses`, which exposes the per-witness write flag that
the whole-graph result does not carry.
"""

import importlib
import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from siftsec.ingest.models import Edge, GraphPayload, Node, ReachabilityResult

try:
    try:
        _native: Any = importlib.import_module("siftsec._core")
    except ImportError:
        _native = importlib.import_module("_core")
except ImportError:
    _native = None

HAS_NATIVE_GRAPH: bool = _native is not None and hasattr(_native, "build_graph_and_score")

# Rust EdgeKind enum declaration order (mod.rs); serde Ord follows it.
_EDGE_KIND_ORDER: dict[str, int] = {
    kind: idx
    for idx, kind in enumerate(
        [
            "uses_role",
            "reads_bucket",
            "member_of_sg",
            "kb_uses_vectorstore",
            "agent_uses_guardrail",
            "skill_uses_agent",
            "model_handoff",
        ]
    )
}

_WRITE_ACTIONS: frozenset[str] = frozenset(
    {
        "s3:putobject",
        "s3:deleteobject",
        "s3:putbucketpolicy",
        "iam:passrole",
        "sts:assumerole",
    }
)


def _node_sort_key(node_id: str) -> tuple[str, str, str]:
    """Port of Rust ``node_sort_key`` (graph/mod.rs)."""
    if node_id.startswith("arn:"):
        parts = node_id[len("arn:") :].split(":", 3)
        provider = parts[0] if len(parts) > 0 else ""
        service = parts[1] if len(parts) > 1 else ""
        return (provider, service, node_id)
    if "://" in node_id:
        scheme = node_id.split("://", 1)[0]
        return (scheme, "", node_id)
    return ("", "", node_id)


def is_write_action(action: str) -> bool:
    """Port of Rust ``reach.rs::is_write_action``."""
    a = action.strip()
    if a == "*" or a.lower() == "s3:*":
        return True
    low = a.lower()
    return (
        low in _WRITE_ACTIONS
        or low.endswith(":*")
        or ":put" in low
        or ":delete" in low
        or ":write" in low
    )


def validate_graph_payload(payload: GraphPayload | dict[str, Any]) -> GraphPayload:
    """Validate a ``GraphPayload`` (or schema=1 dict) exactly as the old wrapper did."""
    if isinstance(payload, dict):
        if payload.get("schema", payload.get("schema_version")) != 1:
            raise ValueError(f"Unsupported input graph schema: {payload.get('schema')}")
        return GraphPayload.model_validate(payload)
    return payload


@dataclass(frozen=True)
class Witness:
    """One shortest boundary -> sensitive-data_store witness path."""

    path: list[str]
    via_write_permission: bool

    @property
    def hops(self) -> int:
        return max(0, len(self.path) - 1)


@dataclass(frozen=True)
class IndexedGraph:
    """GraphPayload prepared the way Rust ``SecurityGraph::build`` prepares it."""

    payload: GraphPayload
    nodes: list[Node]
    id_to_idx: dict[str, int]
    edges: list[Edge]
    edges_by_source: dict[str, list[Edge]] = field(default_factory=dict)
    edges_by_pair: dict[tuple[str, str], list[Edge]] = field(default_factory=dict)

    @property
    def max_hops(self) -> int:
        return self.payload.max_hops

    def neighbors(self, node_id: str) -> list[str]:
        """Unique neighbour ids of ``node_id`` in sorted-node-index order (Rust BFS)."""
        seen: set[str] = set()
        out: list[str] = []
        for edge in self.edges_by_source.get(node_id, []):
            if edge.target not in seen:
                seen.add(edge.target)
                out.append(edge.target)
        out.sort(key=lambda nid: self.id_to_idx[nid])
        return out


def build_indexed_graph(payload: GraphPayload | dict[str, Any]) -> IndexedGraph:
    """Sort/dedup nodes and edges and drop unknown-node edges, mirroring Rust build."""
    validated = validate_graph_payload(payload)

    # Stable sort by Rust key, then first node per id wins (Rust dedup_by).
    nodes_sorted = sorted(validated.nodes, key=lambda n: _node_sort_key(n.id))
    nodes: list[Node] = []
    seen_ids: set[str] = set()
    for node in nodes_sorted:
        if node.id not in seen_ids:
            seen_ids.add(node.id)
            nodes.append(node)
    id_to_idx = {node.id: idx for idx, node in enumerate(nodes)}

    edges_sorted = sorted(
        validated.edges,
        key=lambda e: (e.source, e.target, _EDGE_KIND_ORDER.get(str(e.kind), 99)),
    )
    edges: list[Edge] = []
    edges_by_source: dict[str, list[Edge]] = {}
    edges_by_pair: dict[tuple[str, str], list[Edge]] = {}
    for edge in edges_sorted:
        if edge.source not in id_to_idx or edge.target not in id_to_idx:
            continue
        edges.append(edge)
        edges_by_source.setdefault(edge.source, []).append(edge)
        edges_by_pair.setdefault((edge.source, edge.target), []).append(edge)

    return IndexedGraph(
        payload=validated,
        nodes=nodes,
        id_to_idx=id_to_idx,
        edges=edges,
        edges_by_source=edges_by_source,
        edges_by_pair=edges_by_pair,
    )


def _edge_grants_write(edge: Edge) -> bool:
    return any(is_write_action(action) for action in edge.actions)


def _node_has_write_creds(indexed: IndexedGraph, node_id: str) -> bool:
    """Port of Rust ``node_has_write_creds``: write edge from node, or via an identity hop."""
    nodes_by_id = {n.id: n for n in indexed.nodes}
    for e1 in indexed.edges_by_source.get(node_id, []):
        if _edge_grants_write(e1):
            return True
        mid = nodes_by_id.get(e1.target)
        if mid is not None and mid.kind == "identity":
            for e2 in indexed.edges_by_source.get(e1.target, []):
                if _edge_grants_write(e2):
                    return True
    return False


def _path_via_write(indexed: IndexedGraph, path: list[str]) -> bool:
    for src, dst in zip(path, path[1:], strict=False):
        for edge in indexed.edges_by_pair.get((src, dst), []):
            if _edge_grants_write(edge):
                return True
            if edge.kind == "model_handoff" and _node_has_write_creds(indexed, src):
                return True
    return False


def find_sensitive_witnesses(payload: GraphPayload | dict[str, Any]) -> list[Witness]:
    """Shortest witness per (boundary, sensitive data_store) within ``max_hops``.

    Returned in the Rust witness order ``(hops, start_idx, end_idx)`` with the
    Rust ``via_write_permission`` flag computed per witness. Pure Python; used
    by the fallback scorer and by the per-finding prioritizer.
    """
    indexed = build_indexed_graph(payload)
    return _find_sensitive_witnesses(indexed)


def _find_sensitive_witnesses(indexed: IndexedGraph) -> list[Witness]:
    nodes_by_id = {n.id: n for n in indexed.nodes}
    boundary_ids = [n.id for n in indexed.nodes if n.boundary]
    raw: list[tuple[list[str], bool, int, int]] = []

    for start_id in boundary_ids:
        start_idx = indexed.id_to_idx[start_id]
        dist: dict[str, int] = {start_id: 0}
        pred: dict[str, str] = {}
        queue: deque[str] = deque([start_id])
        targets_found: list[str] = []
        # A boundary node that IS itself a sensitive data_store is reachable
        # in 0 hops; BFS only discovers targets as neighbours, so seed it.
        start_node = nodes_by_id[start_id]
        if start_node.kind == "data_store" and start_node.sensitive:
            targets_found.append(start_id)

        while queue:
            u = queue.popleft()
            d = dist[u]
            if d >= indexed.max_hops:
                continue
            for v in indexed.neighbors(u):
                if v in dist:
                    continue
                dist[v] = d + 1
                pred[v] = u
                target_node = nodes_by_id[v]
                if target_node.kind == "data_store" and target_node.sensitive:
                    targets_found.append(v)
                queue.append(v)

        for target_id in targets_found:
            path = [target_id]
            cur = target_id
            while cur in pred:
                cur = pred[cur]
                path.append(cur)
                if cur == start_id:
                    break
            path.reverse()
            raw.append(
                (path, _path_via_write(indexed, path), start_idx, indexed.id_to_idx[target_id])
            )

    # Stable sort by (hops, start_idx, end_idx), as in Rust reach.rs.
    raw.sort(key=lambda item: (max(0, len(item[0]) - 1), item[2], item[3]))
    return [Witness(path=path, via_write_permission=via) for path, via, _, _ in raw]


def shortest_boundary_paths(payload: GraphPayload | dict[str, Any]) -> dict[str, list[str]]:
    """Shortest path from any boundary node to each reachable node (within ``max_hops``).

    Ties break by ``(hops, start_idx)`` -- the same per-start BFS order Rust
    uses. Boundary nodes map to ``[self]``. Nodes unreachable from every
    boundary within ``max_hops`` are absent from the result.
    """
    indexed = build_indexed_graph(payload)
    best: dict[str, tuple[int, int, list[str]]] = {}
    for start_node in indexed.nodes:
        if not start_node.boundary:
            continue
        start_id = start_node.id
        start_idx = indexed.id_to_idx[start_id]
        dist: dict[str, int] = {start_id: 0}
        pred: dict[str, str] = {}
        queue: deque[str] = deque([start_id])
        order: list[str] = [start_id]
        while queue:
            u = queue.popleft()
            d = dist[u]
            if d >= indexed.max_hops:
                continue
            for v in indexed.neighbors(u):
                if v in dist:
                    continue
                dist[v] = d + 1
                pred[v] = u
                queue.append(v)
                order.append(v)
        for node_id in order:
            path = [node_id]
            cur = node_id
            while cur in pred:
                cur = pred[cur]
                path.append(cur)
                if cur == start_id:
                    break
            path.reverse()
            candidate = (dist[node_id], start_idx, path)
            current = best.get(node_id)
            if current is None or candidate[:2] < current[:2]:
                best[node_id] = candidate
    return {node_id: path for node_id, (_, _, path) in best.items()}


def _score_witnesses(witnesses: list[Witness]) -> ReachabilityResult:
    """Port of Rust ``score.rs::score_witnesses``.

    The shortest witness wins; write-vs-read is only used to break ties among
    witnesses at the minimum hop count (``witnesses`` is already in Rust's
    ``(hops, start_idx, end_idx)`` order).
    """
    if not witnesses:
        return ReachabilityResult(
            schema=1,
            reachable=False,
            witness_path=[],
            hops=0,
            reaches_sensitive=False,
            via_write_permission=False,
            severity="INFO",
            explanation=(
                "No reachable path from an internet-exposed boundary to a sensitive data store."
            ),
            witnesses=[],
        )

    min_hops = min(w.hops for w in witnesses)
    shortest = [w for w in witnesses if w.hops == min_hops]
    chosen = next((w for w in shortest if w.via_write_permission), shortest[0])
    witness_path = list(chosen.path)
    hops = max(0, len(witness_path) - 1)
    via_write = chosen.via_write_permission
    severity = "CRITICAL" if via_write else "LOW"
    start_id = witness_path[0] if witness_path else ""
    end_id = witness_path[-1] if witness_path else ""
    perm_desc = "write permission" if via_write else "read-only permission"
    explanation = (
        f"Reachable in {hops} hops from boundary '{start_id}' "
        f"to sensitive data_store '{end_id}' via {perm_desc}."
    )
    return ReachabilityResult(
        schema=1,
        reachable=True,
        witness_path=witness_path,
        hops=hops,
        reaches_sensitive=True,
        via_write_permission=via_write,
        severity=severity,
        explanation=explanation,
        witnesses=[list(w.path) for w in witnesses],
    )


def build_graph_and_score_fallback(
    payload: GraphPayload | dict[str, Any],
) -> ReachabilityResult:
    """Pure-Python ``build_graph_and_score`` with output identical to the Rust engine."""
    return _score_witnesses(find_sensitive_witnesses(payload))


def build_graph_and_score(payload: GraphPayload | dict[str, Any]) -> ReachabilityResult:
    """Validate schema=1 input, invoke the Rust BFS when available, else the Python BFS."""
    if HAS_NATIVE_GRAPH:
        validated = validate_graph_payload(payload)
        raw_json = validated.model_dump_json(by_alias=True)
        out_json: str = _native.build_graph_and_score(raw_json)
        out_data = json.loads(out_json)
        if not isinstance(out_data, dict) or out_data.get("schema") != 1:
            raise ValueError(
                f"Unsupported output graph schema: "
                f"{out_data.get('schema') if isinstance(out_data, dict) else type(out_data)}"
            )
        return ReachabilityResult.model_validate(out_data)
    return build_graph_and_score_fallback(payload)


__all__ = [
    "HAS_NATIVE_GRAPH",
    "IndexedGraph",
    "Witness",
    "build_graph_and_score",
    "build_graph_and_score_fallback",
    "build_indexed_graph",
    "find_sensitive_witnesses",
    "is_write_action",
    "shortest_boundary_paths",
    "validate_graph_payload",
]
