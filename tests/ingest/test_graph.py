# SPDX-License-Identifier: Apache-2.0
"""Phase 10.3 reachability graph exit-gate tests (Scenarios #1-#5)."""

import json
from pathlib import Path
from typing import Any

import pytest

from siftsec.ingest.graph import build_graph_and_score, build_graph_and_score_fallback

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "graph"


def _load(name: str) -> dict[str, Any]:
    return dict(json.loads((_FIXTURES / name).read_text(encoding="utf-8")))


def _assert_fallback_parity(payload: dict[str, Any]) -> None:
    """The pure-Python fallback must be byte-identical to the native scorer."""
    native = build_graph_and_score(payload).model_dump(by_alias=True)
    fallback = build_graph_and_score_fallback(payload).model_dump(by_alias=True)
    assert fallback == native


def test_notebook_to_model_bucket_critical() -> None:
    """Exit Gate #1: internet-exposed notebook -> s3:* role -> sensitive bucket => CRITICAL."""
    res = build_graph_and_score(_load("scenario_1_notebook_to_s3.json"))
    assert res.schema_version == 1
    assert res.reachable is True
    assert res.reaches_sensitive is True
    assert res.via_write_permission is True
    assert len(res.witness_path) == 3
    assert res.hops == 2
    assert res.severity == "CRITICAL"


def test_readonly_role_is_low_not_critical() -> None:
    """Exit Gate #2: read-only role (s3:GetObject only) => reachable=True, via_write=False, LOW."""
    res = build_graph_and_score(_load("scenario_2_readonly_role.json"))
    assert res.reachable is True
    assert res.reaches_sensitive is True
    assert res.via_write_permission is False
    assert res.severity == "LOW"


def test_compromised_skill_to_credential_critical() -> None:
    """Exit Gate #3 (ADR-043): untrusted registry -> skill -> agent -> PassRole -> bucket."""
    res = build_graph_and_score(_load("scenario_3_compromised_skill.json"))
    assert res.reachable is True
    assert res.via_write_permission is True
    assert any("skill://" in node_id for node_id in res.witness_path)
    assert res.severity == "CRITICAL"


def test_model_handoff_inherits_credentials() -> None:
    """Exit Gate #4 (ADR-043): model_A (write creds) -> model_handoff -> model_B -> bucket."""
    res = build_graph_and_score(_load("scenario_4_model_handoff.json"))
    assert res.reachable is True
    assert res.via_write_permission is True
    assert "model://router/model-a" in res.witness_path
    assert "model://worker/model-b" in res.witness_path
    assert res.severity == "CRITICAL"


def test_no_path_returns_empty() -> None:
    """Exit Gate #5: no path from boundary to sensitive bucket => reachable=False, empty witness."""
    res = build_graph_and_score(_load("scenario_5_no_path.json"))
    assert res.reachable is False
    assert res.witness_path == []
    assert res.hops == 0
    assert res.severity == "INFO"


@pytest.mark.parametrize(
    "name",
    [
        "scenario_1_notebook_to_s3.json",
        "scenario_2_readonly_role.json",
        "scenario_3_compromised_skill.json",
        "scenario_4_model_handoff.json",
        "scenario_5_no_path.json",
    ],
)
def test_fallback_matches_native_on_all_fixtures(name: str) -> None:
    _assert_fallback_parity(_load(name))


def test_shortest_readonly_witness_beats_longer_write_witness() -> None:
    """The whole-graph verdict describes the shortest path; write only breaks ties."""
    payload: dict[str, Any] = {
        "schema": 1,
        "max_hops": 8,
        "nodes": [
            {"id": "nb-1", "kind": "boundary", "boundary": True},
            {"id": "role-read", "kind": "identity"},
            {"id": "s3-short", "kind": "data_store", "sensitive": True},
            {"id": "mid-1", "kind": "identity"},
            {"id": "role-write", "kind": "identity"},
            {"id": "s3-long", "kind": "data_store", "sensitive": True},
        ],
        "edges": [
            {"source": "nb-1", "target": "role-read", "kind": "uses_role"},
            {
                "source": "role-read",
                "target": "s3-short",
                "kind": "reads_bucket",
                "actions": ["s3:GetObject"],
            },
            {"source": "nb-1", "target": "mid-1", "kind": "uses_role"},
            {"source": "mid-1", "target": "role-write", "kind": "uses_role"},
            {
                "source": "role-write",
                "target": "s3-long",
                "kind": "reads_bucket",
                "actions": ["s3:*"],
            },
        ],
    }
    res = build_graph_and_score(payload)
    assert res.reachable is True
    assert res.hops == 2
    assert res.via_write_permission is False
    assert res.severity == "LOW"
    assert res.witness_path == ["nb-1", "role-read", "s3-short"]
    assert "read-only" in res.explanation
    _assert_fallback_parity(payload)


def test_equal_length_write_witness_preferred_among_shortest() -> None:
    payload: dict[str, Any] = {
        "schema": 1,
        "max_hops": 8,
        "nodes": [
            {"id": "nb-1", "kind": "boundary", "boundary": True},
            {"id": "role-read", "kind": "identity"},
            {"id": "s3-read", "kind": "data_store", "sensitive": True},
            {"id": "role-write", "kind": "identity"},
            {"id": "s3-write", "kind": "data_store", "sensitive": True},
        ],
        "edges": [
            {"source": "nb-1", "target": "role-read", "kind": "uses_role"},
            {
                "source": "role-read",
                "target": "s3-read",
                "kind": "reads_bucket",
                "actions": ["s3:GetObject"],
            },
            {"source": "nb-1", "target": "role-write", "kind": "uses_role"},
            {
                "source": "role-write",
                "target": "s3-write",
                "kind": "reads_bucket",
                "actions": ["s3:PutObject"],
            },
        ],
    }
    res = build_graph_and_score(payload)
    assert res.hops == 2
    assert res.via_write_permission is True
    assert res.severity == "CRITICAL"
    assert res.witness_path == ["nb-1", "role-write", "s3-write"]
    _assert_fallback_parity(payload)


def test_boundary_that_is_a_sensitive_data_store_is_zero_hops() -> None:
    payload: dict[str, Any] = {
        "schema": 1,
        "max_hops": 8,
        "nodes": [
            {
                "id": "s3-public",
                "kind": "data_store",
                "sensitive": True,
                "boundary": True,
            }
        ],
        "edges": [],
    }
    res = build_graph_and_score(payload)
    assert res.reachable is True
    assert res.reaches_sensitive is True
    assert res.hops == 0
    assert res.witness_path == ["s3-public"]
    assert res.via_write_permission is False
    assert res.severity == "LOW"
    _assert_fallback_parity(payload)
