# SPDX-License-Identifier: Apache-2.0
"""End-to-end ingest -> dedup -> prioritize on the recorded real SARIF fixtures.

Uses the redacted real outputs checked in under tests/fixtures/ingest
(ModelAudit v0.2.58 and Trivy v0.76.2), not synthetic payloads.
"""

from collections import Counter
from pathlib import Path

from siftsec.ingest import merge_sarif_files, prioritize_findings

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "ingest"


def test_real_modelaudit_and_trivy_sarif_end_to_end() -> None:
    findings = merge_sarif_files([_FIXTURE_DIR / "modelaudit.sarif", _FIXTURE_DIR / "trivy.sarif"])
    assert len(findings) == 20
    assert Counter(f.source_tool for f in findings) == {"Trivy": 18, "ModelAudit": 2}
    assert Counter(f.severity.value for f in findings) == {"HIGH": 10, "MEDIUM": 10}

    trivy = [f for f in findings if f.source_tool == "Trivy"]
    assert all(f.asset_kind == "container" for f in trivy)
    assert all(f.asset_id == "requirements.txt" for f in trivy)
    assert all("security_severity" in f.evidence for f in trivy)

    modelaudit = [f for f in findings if f.source_tool == "ModelAudit"]
    assert {f.rule_id for f in modelaudit} == {"S201"}
    assert {f.asset_id for f in modelaudit} == {
        "redacted/evil_test.pkl%20%28pos%2026%29",
        "redacted/evil_test.pkl",
    }
    assert all("partial_fingerprint" in f.evidence for f in modelaudit)

    # Model the CI runner -> pickle model -> sensitive bucket path as a write-capable
    # witness. The two real ModelAudit hits sit on that path (P0); the 18 Trivy
    # dependency findings name an asset absent from the graph (P4, never inflated).
    graph = {
        "schema": 1,
        "max_hops": 8,
        "nodes": [
            {"id": "ci://pull-request", "kind": "boundary", "boundary": True},
            {
                "id": "redacted/evil_test.pkl%20%28pos%2026%29",
                "kind": "model",
            },
            {"id": "redacted/evil_test.pkl", "kind": "model"},
            {
                "id": "s3://prod-model-weights",
                "kind": "data_store",
                "sensitive": True,
            },
        ],
        "edges": [
            {
                "source": "ci://pull-request",
                "target": "redacted/evil_test.pkl%20%28pos%2026%29",
                "kind": "model_handoff",
            },
            {
                "source": "redacted/evil_test.pkl%20%28pos%2026%29",
                "target": "redacted/evil_test.pkl",
                "kind": "model_handoff",
            },
            {
                "source": "redacted/evil_test.pkl",
                "target": "s3://prod-model-weights",
                "kind": "reads_bucket",
                "actions": ["s3:PutObject"],
            },
        ],
    }

    records = prioritize_findings(findings, graph_payload=graph)
    assert Counter(r.priority for r in records) == {"P0": 2, "P4": 18}

    p0 = [r for r in records if r.priority == "P0"]
    assert len(p0) == 2
    for record in p0:
        assert record.base_priority == "P0"
        assert record.reaches_sensitive is True
        assert record.via_write_permission is True
        assert record.witness_path[0] == "ci://pull-request"
        assert record.witness_path[-1] == "s3://prod-model-weights"
        assert record.witness_hops == len(record.witness_path) - 1

    for record in records:
        if record.priority != "P4":
            continue
        assert record.reaches_sensitive is False
        assert record.witness_path == []
        assert record.evidence["graph"]["present_in_graph"] is False
