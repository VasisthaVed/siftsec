# SPDX-License-Identifier: Apache-2.0
"""Differential property tests: Rust native vs pure-Python fallback must agree.

Randomized payloads are generated with Hypothesis and fed to both engines on
every example (graph scoring + dedup), so parity drift fails CI on arbitrary
inputs, not just the hand-written fixtures.
"""

from typing import Any

from hypothesis import given
from hypothesis import settings as hyp_settings
from hypothesis import strategies as st

from siftsec.engine.models import Severity
from siftsec.ingest import NormalizedFinding, index_findings
from siftsec.ingest.dedup import _py_index_findings
from siftsec.ingest.graph import build_graph_and_score, build_graph_and_score_fallback

_NODE_IDS = [
    "nb",
    "arn:aws:s3:::bucket",
    "arn:aws:iam::123:role/role-a",
    "role",
    "model://m",
    "s3://data",
    "k8s://pod/1",
    "x",
]
_NODE_KINDS = st.sampled_from(["boundary", "ai_asset", "identity", "data_store", "skill", "model"])
_EDGE_KINDS = st.sampled_from(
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
_ACTIONS = st.sampled_from(
    ["", "s3:GetObject", "s3:PutObject", "s3:*", "*", "iam:PassRole", "ec2:DescribeInstances"]
)


@st.composite
def _graph_payloads(draw: Any) -> dict[str, Any]:
    ids = draw(st.lists(st.sampled_from(_NODE_IDS), min_size=1, max_size=7, unique=True))
    nodes = [
        {
            "id": node_id,
            "kind": draw(_NODE_KINDS),
            "sensitive": draw(st.booleans()),
            "boundary": draw(st.booleans()),
        }
        for node_id in ids
    ]
    edges = [
        {
            "source": draw(st.sampled_from([*ids, "ghost"])),
            "target": draw(st.sampled_from([*ids, "ghost"])),
            "kind": draw(_EDGE_KINDS),
            "actions": draw(st.lists(_ACTIONS, max_size=2)),
        }
        for _ in range(draw(st.integers(min_value=0, max_value=10)))
    ]
    return {
        "schema": 1,
        "nodes": nodes,
        "edges": edges,
        "max_hops": draw(st.integers(min_value=1, max_value=6)),
    }


@hyp_settings(max_examples=150, deadline=None)
@given(payload=_graph_payloads())
def test_native_and_fallback_graph_agree_with_invariants(payload: dict[str, Any]) -> None:
    native = build_graph_and_score(payload)
    fallback = build_graph_and_score_fallback(payload)
    assert native.model_dump(by_alias=True) == fallback.model_dump(by_alias=True)
    assert native.model_dump(by_alias=True) == build_graph_and_score(payload).model_dump(
        by_alias=True
    )

    boundary_ids = {n["id"] for n in payload["nodes"] if n["boundary"]}
    sensitive_stores = {
        n["id"] for n in payload["nodes"] if n["kind"] == "data_store" and n["sensitive"]
    }
    all_ids = {n["id"] for n in payload["nodes"]}

    if not native.reachable:
        assert native.witness_path == []
        assert native.hops == 0
        assert native.severity == "INFO"
        return

    assert native.reaches_sensitive is True
    assert native.hops == len(native.witness_path) - 1
    assert 0 <= native.hops <= payload["max_hops"]
    assert native.witnesses
    for path in [native.witness_path, *native.witnesses]:
        assert len(path) >= 1
        assert set(path) <= all_ids
        assert path[0] in boundary_ids
        assert path[-1] in sensitive_stores
        assert len(path) - 1 <= payload["max_hops"]


_RULES = st.sampled_from(["RULE-1", "RULE-2", "CWE-79"])
_ASSETS = st.sampled_from(["asset-a", "asset-b"])
_SEVERITIES = st.sampled_from(list(Severity))
_HASHES = st.sampled_from([None, "hash-1", "hash-2"])
_LOCATIONS = st.sampled_from(["x.py", "y.py", ""])
_TOOLS = st.sampled_from(["scanner-a", "scanner-b"])
_CWES = st.sampled_from([None, "CWE-79", "CWE-89"])
_MESSAGES = st.sampled_from(["msg-1", "msg-2"])


@st.composite
def _finding_lists(draw: Any) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for _ in range(draw(st.integers(min_value=0, max_value=12))):
        cwe = draw(_CWES)
        findings.append(
            NormalizedFinding(
                source_tool=draw(_TOOLS),
                rule_id=draw(_RULES),
                severity=draw(_SEVERITIES),
                asset_id=draw(_ASSETS),
                component_hash=draw(_HASHES),
                location=draw(_LOCATIONS),
                message=draw(_MESSAGES),
                evidence={"cwe": cwe} if cwe is not None else {},
            )
        )
    return findings


@hyp_settings(max_examples=120, deadline=None)
@given(findings=_finding_lists())
def test_native_and_fallback_dedup_agree(findings: list[NormalizedFinding]) -> None:
    native = [f.model_dump(by_alias=True) for f in index_findings(findings)]
    fallback = [f.model_dump(by_alias=True) for f in _py_index_findings(findings)]
    assert native == fallback
    assert len(native) <= len(findings)
    assert [f.model_dump(by_alias=True) for f in index_findings(findings)] == native
