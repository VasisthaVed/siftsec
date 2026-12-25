# SPDX-License-Identifier: Apache-2.0
"""Phase 10.4 per-finding P0-P4 prioritization tests (docs/prioritization-rubric.md)."""

from typing import Any

from siftsec.engine.models import Severity
from siftsec.ingest import NormalizedFinding, prioritize_finding, prioritize_findings
from siftsec.ingest.models import ReachabilityResult
from siftsec.ingest.prioritizer import finding_fingerprint


def _finding(asset_id: str, **evidence: str) -> NormalizedFinding:
    return NormalizedFinding(
        source_tool="test-scanner",
        rule_id="TEST-001",
        severity=Severity.HIGH,
        asset_id=asset_id,
        asset_kind="cloud_resource",
        location="test.json",
        message="test finding",
        evidence=evidence,
    )


def _payload() -> dict[str, Any]:
    return {
        "schema": 1,
        "max_hops": 8,
        "nodes": [
            {"id": "nb", "kind": "boundary", "boundary": True},
            {"id": "role-write", "kind": "identity"},
            {"id": "bucket-write", "kind": "data_store", "sensitive": True},
            {"id": "role-read", "kind": "identity"},
            {"id": "bucket-read", "kind": "data_store", "sensitive": True},
            {"id": "mid", "kind": "identity"},
            {"id": "sink", "kind": "ai_asset"},
            {"id": "edge-only", "kind": "ai_asset", "boundary": True},
            {"id": "island", "kind": "ai_asset"},
        ],
        "edges": [
            {"source": "nb", "target": "role-write", "kind": "uses_role"},
            {
                "source": "role-write",
                "target": "bucket-write",
                "kind": "reads_bucket",
                "actions": ["s3:PutObject"],
            },
            {"source": "nb", "target": "role-read", "kind": "uses_role"},
            {
                "source": "role-read",
                "target": "bucket-read",
                "kind": "reads_bucket",
                "actions": ["s3:GetObject"],
            },
            {"source": "nb", "target": "mid", "kind": "uses_role"},
            {"source": "mid", "target": "sink", "kind": "uses_role"},
        ],
    }


def _result() -> ReachabilityResult:
    return ReachabilityResult(
        schema=1,
        reachable=True,
        witness_path=["nb", "role-write", "bucket-write"],
        hops=2,
        reaches_sensitive=True,
        via_write_permission=True,
        severity="CRITICAL",
        explanation="test result",
        witnesses=[
            ["nb", "role-write", "bucket-write"],
            ["nb", "role-read", "bucket-read"],
        ],
    )


def test_p0_write_witness_and_p1_read_witness() -> None:
    payload = _payload()

    p0 = prioritize_finding(_finding("role-write"), graph_payload=payload)
    assert p0.priority == "P0"
    assert p0.base_priority == "P0"
    assert p0.reaches_sensitive is True
    assert p0.via_write_permission is True
    assert p0.witness_path == ["nb", "role-write", "bucket-write"]
    assert p0.witness_hops == 2
    graph = p0.evidence["graph"]
    assert graph["present_in_graph"] is True
    assert graph["on_witness_path"] is True
    assert graph["max_hops"] == 8

    p1 = prioritize_finding(_finding("role-read"), graph_payload=payload)
    assert p1.priority == "P1"
    assert p1.reaches_sensitive is True
    assert p1.via_write_permission is False
    assert p1.witness_path == ["nb", "role-read", "bucket-read"]
    assert "read-only" in p1.explanation


def test_p2_reachable_without_sensitive_target() -> None:
    rec = prioritize_finding(_finding("mid"), graph_payload=_payload())
    assert rec.priority == "P2"
    assert rec.reaches_sensitive is False
    assert rec.via_write_permission is False
    assert rec.witness_path == ["nb", "mid"]
    assert rec.evidence["graph"]["on_witness_path"] is False


def test_p3_boundary_without_sensitive_witness() -> None:
    rec = prioritize_finding(_finding("edge-only"), graph_payload=_payload())
    assert rec.priority == "P3"
    assert rec.reaches_sensitive is False
    assert rec.witness_path == ["edge-only"]


def test_p4_off_graph_or_unreachable_never_inflated() -> None:
    payload = _payload()

    off_graph = prioritize_finding(_finding("ghost"), graph_payload=payload)
    assert off_graph.priority == "P4"
    assert off_graph.reaches_sensitive is False
    assert off_graph.witness_path == []
    assert off_graph.evidence["graph"]["present_in_graph"] is False

    island = prioritize_finding(_finding("island"), graph_payload=payload)
    assert island.priority == "P4"
    assert island.evidence["graph"]["present_in_graph"] is True

    # No graph at all: reachability is unknown, never P0.
    unknown = prioritize_finding(_finding("role-write"))
    assert unknown.priority == "P4"
    assert unknown.base_priority == "P4"


def test_mitigation_downgrades_one_level_and_is_recorded() -> None:
    payload = _payload()
    mitigated = prioritize_finding(
        _finding("role-write", guardrail="true"),
        graph_payload=payload,
    )
    assert mitigated.base_priority == "P0"
    assert mitigated.priority == "P1"
    assert "Downgraded from P0 to P1" in mitigated.explanation
    downgrades = mitigated.evidence["downgrades"]
    assert isinstance(downgrades, list)
    assert len(downgrades) == 1
    assert downgrades[0]["from_priority"] == "P0"
    assert downgrades[0]["to_priority"] == "P1"
    assert "guardrail" in downgrades[0]["reasons"]

    # Multiple reasons still downgrade by exactly one level.
    multi = prioritize_finding(
        _finding("role-write", guardrail="true", mitigation="vex_not_affected"),
        graph_payload=payload,
    )
    assert multi.priority == "P1"


def test_mapping_keyed_mitigation_uses_fingerprint() -> None:
    finding = _finding("role-read")
    rec = prioritize_finding(
        finding,
        graph_payload=_payload(),
        mitigations={finding_fingerprint(finding): "vex_not_affected"},
    )
    assert rec.base_priority == "P1"
    assert rec.priority == "P2"
    assert rec.evidence["downgrades"][0]["reason"] == "vex_not_affected"


def test_result_only_prioritization_conservative_other_witnesses() -> None:
    result = _result()
    on_write = prioritize_finding(_finding("role-write"), graph_result=result)
    assert on_write.priority == "P0"
    assert on_write.via_write_permission is True

    # Another listed witness without per-witness flags is never treated as P0.
    on_read = prioritize_finding(_finding("role-read"), graph_result=result)
    assert on_read.priority == "P1"
    assert on_read.via_write_permission is False

    missing = prioritize_finding(_finding("ghost"), graph_result=result)
    assert missing.priority == "P4"


def test_batch_preserves_input_order() -> None:
    records = prioritize_findings(
        [_finding("role-write"), _finding("ghost"), _finding("mid")],
        graph_payload=_payload(),
    )
    assert [r.priority for r in records] == ["P0", "P4", "P2"]
