# SPDX-License-Identifier: Apache-2.0
"""Per-finding P0-P4 prioritization (Phase 10.4) plus multi-file SARIF merge.

Pure Python. The whole-graph Rust scorer only emits one CRITICAL/LOW/INFO
verdict; this module maps each :class:`NormalizedFinding` (via its
``asset_id``) onto witness paths and assigns the rubric priority from
``docs/prioritization-rubric.md``:

* **P0** -- asset lies on a witness path reaching a sensitive ``data_store``
  via a **write** permission.
* **P1** -- asset lies on such a witness path via **read-only** permission.
* **P2** -- asset is reachable from a boundary within ``max_hops`` but no
  witness path through it reaches a sensitive ``data_store``. (Only decidable
  when the ``GraphPayload`` is supplied.)
* **P3** -- asset is itself exposed at a boundary with no sensitive witness.
  (Only decidable when the ``GraphPayload`` is supplied.)
* **P4** -- off-graph / no witness: reachability unknown. Never inflated.

Explicit mitigations downgrade by exactly one level (floored at P4) and every
applied downgrade is recorded in ``evidence.downgrades`` -- never silent.

``prioritize_finding``/``prioritize_findings`` accept a ``ReachabilityResult``
and/or the ``GraphPayload``. Passing the payload is recommended: it gives
per-witness write flags and the P2/P3 distinctions. With only a result, a
finding on the chosen witness inherits its flags, a finding on another listed
witness is treated as read-only (conservative: never P0 without evidence), and
anything not on any witness is P4.
"""

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from siftsec.ingest.dedup import compute_merge_key, index_findings
from siftsec.ingest.graph import (
    Witness,
    build_indexed_graph,
    find_sensitive_witnesses,
    shortest_boundary_paths,
    validate_graph_payload,
)
from siftsec.ingest.models import GraphPayload, NormalizedFinding, ReachabilityResult
from siftsec.ingest.sarif_adapter import ingest_sarif_bytes

Priority = Literal["P0", "P1", "P2", "P3", "P4"]

_PRIORITIES: tuple[Priority, ...] = ("P0", "P1", "P2", "P3", "P4")

# Evidence keys on a finding that name an explicit mitigation (see rubric).
_MITIGATION_REASON_KEYS: tuple[str, ...] = (
    "mitigation",
    "mitigating_control",
    "guardrail",
    "permissions_boundary",
    "permission_boundary",
    "vex_not_affected",
)
_MITIGATION_FLAG_KEYS: tuple[str, ...] = (
    "non_internet_exposed",
    "not_internet_exposed",
    "guardrail_enabled",
)


class PrioritizedFinding(BaseModel):
    """One finding with its rubric priority and witness evidence (schema=1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal[1] = Field(default=1, alias="schema")
    finding_fingerprint: str
    priority: Priority
    base_priority: Priority
    witness_path: list[str]
    witness_hops: int
    reaches_sensitive: bool
    via_write_permission: bool
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


def finding_fingerprint(finding: NormalizedFinding) -> str:
    """Stable per-finding fingerprint: the dedup merge key (see dedup.compute_merge_key)."""
    return compute_merge_key(finding)


def _coerce_result(
    result: ReachabilityResult | dict[str, Any] | None,
) -> ReachabilityResult | None:
    if result is None or isinstance(result, ReachabilityResult):
        return result
    return ReachabilityResult.model_validate(result)


def _coerce_payload(
    payload: GraphPayload | dict[str, Any] | None,
) -> GraphPayload | None:
    if payload is None:
        return None
    return validate_graph_payload(payload)


def _mitigation_reasons(
    finding: NormalizedFinding,
    mitigations: Iterable[str] | Mapping[str, str] | None,
) -> list[str]:
    reasons: list[str] = []

    def _add(reason: str) -> None:
        if reason and reason not in reasons:
            reasons.append(reason)

    for key in _MITIGATION_REASON_KEYS:
        value = finding.evidence.get(key, "").strip()
        if value:
            _add(value if value.lower() not in ("true", "1", "yes") else key)
    for key in _MITIGATION_FLAG_KEYS:
        if finding.evidence.get(key, "").strip().lower() in ("true", "1", "yes"):
            _add(key)

    if isinstance(mitigations, Mapping):
        for name in (finding_fingerprint(finding), finding.asset_id):
            reason = mitigations.get(name, "").strip()
            if reason:
                _add(reason)
                break
    elif mitigations is not None:
        for reason in mitigations:
            _add(str(reason).strip())
    return reasons


def _downgrade(base: Priority, reasons: list[str]) -> tuple[Priority, list[dict[str, Any]]]:
    """Drop one level (floored at P4); record the downgrade, never silent."""
    if not reasons or base == "P4":
        return base, []
    lowered = _PRIORITIES[_PRIORITIES.index(base) + 1]
    return lowered, [
        {
            "from_priority": base,
            "to_priority": lowered,
            "reason": "; ".join(reasons),
            "reasons": list(reasons),
        }
    ]


class _Context:
    """Precomputed graph facts shared across a batch of findings."""

    def __init__(
        self,
        result: ReachabilityResult | dict[str, Any] | None,
        payload: GraphPayload | dict[str, Any] | None,
    ) -> None:
        self.result = _coerce_result(result)
        self.payload = _coerce_payload(payload)
        self.detailed_witnesses: list[Witness] = []
        self.nodes_by_id: dict[str, Any] = {}
        self.boundary_paths: dict[str, list[str]] = {}
        if self.payload is not None:
            self.detailed_witnesses = find_sensitive_witnesses(self.payload)
            indexed = build_indexed_graph(self.payload)
            self.nodes_by_id = {n.id: n for n in indexed.nodes}
            self.boundary_paths = shortest_boundary_paths(self.payload)

    def witnesses_for(self, asset_id: str) -> list[tuple[list[str], bool]]:
        """(path, via_write) witnesses containing ``asset_id``, best first.

        Ordered by (via_write DESC, hops ASC) when derived from the payload;
        with only a result, the chosen witness carries the result's write
        flag and any other listed witness is treated as read-only.
        """
        if self.payload is not None:
            found = [
                (list(w.path), w.via_write_permission)
                for w in self.detailed_witnesses
                if asset_id in w.path
            ]
            found.sort(key=lambda item: (not item[1], max(0, len(item[0]) - 1)))
            return found
        if self.result is None:
            return []
        found = []
        if asset_id in self.result.witness_path:
            found.append((list(self.result.witness_path), bool(self.result.via_write_permission)))
        for path in self.result.witnesses:
            if path == self.result.witness_path:
                continue
            if asset_id in path:
                found.append((list(path), False))
        found.sort(key=lambda item: (not item[1], max(0, len(item[0]) - 1)))
        return found


def _classify(
    finding: NormalizedFinding, ctx: _Context
) -> tuple[Priority, list[str], bool, bool, str, bool | None]:
    """Return (base_priority, witness_path, reaches_sensitive, via_write, why, present)."""
    asset_id = finding.asset_id
    present: bool | None = None
    if ctx.payload is not None:
        present = asset_id in ctx.nodes_by_id

    witnesses = ctx.witnesses_for(asset_id)
    if witnesses:
        path, via_write = witnesses[0]
        hops = max(0, len(path) - 1)
        if via_write:
            return (
                "P0",
                path,
                True,
                True,
                (
                    f"Resource '{asset_id}' lies on a witness path reaching sensitive "
                    f"data_store '{path[-1]}' via write permission in {hops} hops "
                    f"from boundary '{path[0]}'."
                ),
                present,
            )
        return (
            "P1",
            path,
            True,
            False,
            (
                f"Resource '{asset_id}' lies on a witness path reaching sensitive "
                f"data_store '{path[-1]}' via read-only permission in {hops} hops "
                f"from boundary '{path[0]}'."
            ),
            present,
        )

    if present is False:
        return (
            "P4",
            [],
            False,
            False,
            f"Resource '{asset_id}' is absent from the graph; reachability unknown.",
            present,
        )
    if ctx.payload is not None and present:
        node = ctx.nodes_by_id[asset_id]
        if node.boundary:
            return (
                "P3",
                [asset_id],
                False,
                False,
                (
                    f"Resource '{asset_id}' is exposed at a boundary with no witness "
                    f"path reaching a sensitive data_store."
                ),
                present,
            )
        partial = ctx.boundary_paths.get(asset_id)
        if partial is not None:
            return (
                "P2",
                list(partial),
                False,
                False,
                (
                    f"Resource '{asset_id}' is reachable from a boundary within "
                    f"{ctx.payload.max_hops} hops but does not reach a sensitive "
                    f"data_store."
                ),
                present,
            )
        return (
            "P4",
            [],
            False,
            False,
            (
                f"Resource '{asset_id}' is present in the graph but has no boundary "
                f"witness path; reachability unknown."
            ),
            present,
        )
    return (
        "P4",
        [],
        False,
        False,
        f"Resource '{asset_id}' has no witness path; reachability unknown.",
        present,
    )


def _prioritize_one(
    finding: NormalizedFinding,
    ctx: _Context,
    mitigations: Iterable[str] | Mapping[str, str] | None,
) -> PrioritizedFinding:
    base, witness_path, reaches, via_write, explanation, present = _classify(finding, ctx)
    reasons = _mitigation_reasons(finding, mitigations)
    priority, downgrades = _downgrade(base, reasons)
    if downgrades:
        explanation = (
            f"{explanation} Downgraded from {base} to {priority} due to "
            f"mitigation: {'; '.join(reasons)}."
        )

    if ctx.result is not None:
        graph_severity = ctx.result.severity
        graph_reachable = ctx.result.reachable
    elif ctx.detailed_witnesses:
        graph_severity = (
            "CRITICAL" if any(w.via_write_permission for w in ctx.detailed_witnesses) else "LOW"
        )
        graph_reachable = True
    else:
        graph_severity = "INFO"
        graph_reachable = False

    on_witness = any(finding.asset_id in w.path for w in ctx.detailed_witnesses) or (
        ctx.result is not None
        and (
            finding.asset_id in ctx.result.witness_path
            or any(finding.asset_id in p for p in ctx.result.witnesses)
        )
    )

    return PrioritizedFinding(
        schema=1,
        finding_fingerprint=finding_fingerprint(finding),
        priority=priority,
        base_priority=base,
        witness_path=witness_path,
        witness_hops=max(0, len(witness_path) - 1) if witness_path else 0,
        reaches_sensitive=reaches,
        via_write_permission=via_write,
        explanation=explanation,
        evidence={
            "finding": finding.model_dump(mode="json", by_alias=True),
            "graph": {
                "reachable": graph_reachable,
                "severity": graph_severity,
                "witness_path": list(witness_path),
                "hops": max(0, len(witness_path) - 1) if witness_path else 0,
                "reaches_sensitive": reaches,
                "via_write_permission": via_write,
                "present_in_graph": present,
                "on_witness_path": on_witness,
                "max_hops": ctx.payload.max_hops if ctx.payload is not None else None,
            },
            "downgrades": downgrades,
        },
    )


def prioritize_finding(
    finding: NormalizedFinding,
    graph_result: ReachabilityResult | dict[str, Any] | None = None,
    graph_payload: GraphPayload | dict[str, Any] | None = None,
    *,
    mitigations: Iterable[str] | Mapping[str, str] | None = None,
) -> PrioritizedFinding:
    """Assign one finding its P0-P4 record (see module docstring for the rubric)."""
    ctx = _Context(graph_result, graph_payload)
    return _prioritize_one(finding, ctx, mitigations)


def prioritize_findings(
    findings: Iterable[NormalizedFinding],
    graph_result: ReachabilityResult | dict[str, Any] | None = None,
    graph_payload: GraphPayload | dict[str, Any] | None = None,
    *,
    mitigations: Iterable[str] | Mapping[str, str] | None = None,
) -> list[PrioritizedFinding]:
    """Assign every finding its P0-P4 record, preserving input order.

    ``mitigations`` is either an iterable of global mitigation reasons or a
    mapping keyed by finding fingerprint / ``asset_id``. Mitigations may also
    be carried on the finding itself via ``evidence`` (see
    ``_MITIGATION_REASON_KEYS``/``_MITIGATION_FLAG_KEYS``); either way the
    downgrade is applied once and recorded.
    """
    ctx = _Context(graph_result, graph_payload)
    return [_prioritize_one(f, ctx, mitigations) for f in findings]


def merge_sarif_files(
    paths: Iterable[str | Path],
    *,
    source_override: str | None = None,
) -> list[NormalizedFinding]:
    """Ingest every SARIF file in ``paths`` and return the deduplicated findings."""
    merged_input: list[NormalizedFinding] = []
    for path in paths:
        merged_input.extend(
            ingest_sarif_bytes(Path(path).read_bytes(), source_override=source_override)
        )
    return index_findings(merged_input)


__all__ = [
    "PrioritizedFinding",
    "Priority",
    "finding_fingerprint",
    "merge_sarif_files",
    "prioritize_finding",
    "prioritize_findings",
]
