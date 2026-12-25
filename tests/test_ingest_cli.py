# SPDX-License-Identifier: Apache-2.0
"""CLI tests for ``siftsec ingest`` using the recorded real SARIF fixtures."""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from siftsec.cli import app

runner = CliRunner()
_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ingest"
_MODELAUDIT = _FIXTURES / "modelaudit.sarif"
_TRIVY = _FIXTURES / "trivy.sarif"


def _graph() -> dict[str, Any]:
    return {
        "schema": 1,
        "max_hops": 8,
        "nodes": [
            {"id": "ci://pull-request", "kind": "boundary", "boundary": True},
            {"id": "redacted/evil_test.pkl%20%28pos%2026%29", "kind": "model"},
            {"id": "redacted/evil_test.pkl", "kind": "model"},
            {"id": "s3://prod-model-weights", "kind": "data_store", "sensitive": True},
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


def test_ingest_merges_dedups_and_writes_sarif(tmp_path: Path) -> None:
    merged = tmp_path / "merged.sarif"
    res = runner.invoke(
        app,
        ["ingest", "--sarif", str(_MODELAUDIT), "--sarif", str(_TRIVY), "--out", str(merged)],
    )
    assert res.exit_code == 0, res.output
    doc = json.loads(merged.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert len(run["results"]) == 20
    assert "properties" not in run
    for result in run["results"]:
        assert "siftsecFingerprint/v1" in result["partialFingerprints"]
        assert result["properties"]["source_tool"] in ("ModelAudit", "Trivy")
        assert "priority" not in result["properties"]

    # The same file passed twice must merge to the same deduplicated count.
    deduped = tmp_path / "deduped.sarif"
    res = runner.invoke(
        app,
        [
            "ingest",
            "--sarif",
            str(_MODELAUDIT),
            "--sarif",
            str(_MODELAUDIT),
            "--out",
            str(deduped),
        ],
    )
    assert res.exit_code == 0, res.output
    assert len(json.loads(deduped.read_text(encoding="utf-8"))["runs"][0]["results"]) == 2


def test_ingest_prioritized_json_and_fail_on_gate(tmp_path: Path) -> None:
    graph_file = tmp_path / "graph.json"
    graph_file.write_text(json.dumps(_graph()), encoding="utf-8")
    base_args = [
        "ingest",
        "--sarif",
        str(_MODELAUDIT),
        "--sarif",
        str(_TRIVY),
        "--graph",
        str(graph_file),
        "--format",
        "json",
    ]

    res = runner.invoke(app, base_args)
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["schema"] == 1
    assert data["input_files"] == 2
    assert data["finding_count"] == 20
    assert data["priorities"] == {"P0": 2, "P1": 0, "P2": 0, "P3": 0, "P4": 18}
    p0 = [f for f in data["findings"] if f["priority"] == "P0"]
    assert len(p0) == 2
    for record in p0:
        assert record["via_write_permission"] is True
        assert record["witness_path"][0] == "ci://pull-request"
        assert record["witness_path"][-1] == "s3://prod-model-weights"
        assert record["evidence"]["finding"]["source_tool"] == "ModelAudit"

    assert runner.invoke(app, [*base_args, "--fail-on", "P0"]).exit_code == 1
    assert runner.invoke(app, [*base_args, "--fail-on", "p1"]).exit_code == 1

    trivy_args = [
        "ingest",
        "--sarif",
        str(_TRIVY),
        "--graph",
        str(graph_file),
        "--format",
        "json",
    ]
    assert runner.invoke(app, [*trivy_args, "--fail-on", "P0"]).exit_code == 0
    assert runner.invoke(app, [*trivy_args, "--fail-on", "P4"]).exit_code == 1


def test_ingest_prioritized_sarif_properties(tmp_path: Path) -> None:
    graph_file = tmp_path / "graph.json"
    graph_file.write_text(json.dumps(_graph()), encoding="utf-8")
    out = tmp_path / "prioritized.sarif"
    res = runner.invoke(
        app,
        [
            "ingest",
            "--sarif",
            str(_MODELAUDIT),
            "--sarif",
            str(_TRIVY),
            "--graph",
            str(graph_file),
            "--out",
            str(out),
        ],
    )
    assert res.exit_code == 0, res.output
    doc = json.loads(out.read_text(encoding="utf-8"))
    run = doc["runs"][0]
    assert run["properties"]["prioritized"] is True
    priorities = Counter(r["properties"]["priority"] for r in run["results"])
    assert priorities == {"P0": 2, "P4": 18}


def test_ingest_native_json_inputs(tmp_path: Path) -> None:
    prowler = tmp_path / "prowler.json"
    prowler.write_text(
        json.dumps(
            [
                {
                    "CheckID": "s3_pass",
                    "Status": "PASS",
                    "Severity": "low",
                    "ResourceArn": "arn:ok",
                },
                {
                    "CheckID": "s3_public",
                    "Status": "FAIL",
                    "Severity": "critical",
                    "ResourceArn": "arn:aws:s3:::ai-weights",
                    "StatusExtended": "Bucket is public",
                },
            ]
        ),
        encoding="utf-8",
    )
    res = runner.invoke(app, ["ingest", "--json", str(prowler), "--format", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["finding_count"] == 1
    record = data["findings"][0]
    assert record["priority"] == "P4"
    assert record["evidence"]["finding"]["source_tool"] == "prowler"
    assert record["evidence"]["finding"]["rule_id"] == "s3_public"

    other = tmp_path / "findings.json"
    other.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "id": "MCPV-1",
                        "severity": "high",
                        "server": "github-mcp",
                        "description": "Token leak",
                        "sha256": "deadbeef",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    res = runner.invoke(app, ["ingest", "--json", f"mcpvuln={other}", "--format", "json"])
    assert res.exit_code == 0, res.output
    record = json.loads(res.stdout)["findings"][0]
    assert record["evidence"]["finding"]["source_tool"] == "mcpvuln"
    assert record["evidence"]["finding"]["asset_kind"] == "mcp_server"

    missing = runner.invoke(app, ["ingest", "--json", str(tmp_path / "missing.json")])
    assert missing.exit_code == 2


def test_ingest_error_paths(tmp_path: Path) -> None:
    assert runner.invoke(app, ["ingest"]).exit_code == 2
    assert runner.invoke(app, ["ingest", "--sarif", str(tmp_path / "missing.sarif")]).exit_code == 2

    bad_gate = runner.invoke(app, ["ingest", "--sarif", str(_TRIVY), "--fail-on", "P9"])
    assert bad_gate.exit_code == 2

    missing_graph = runner.invoke(
        app,
        ["ingest", "--sarif", str(_TRIVY), "--graph", str(tmp_path / "nope.json")],
    )
    assert missing_graph.exit_code == 2

    malformed_graph = tmp_path / "malformed.json"
    malformed_graph.write_text("{not json", encoding="utf-8")
    res = runner.invoke(app, ["ingest", "--sarif", str(_TRIVY), "--graph", str(malformed_graph)])
    assert res.exit_code == 2

    wrong_schema_graph = tmp_path / "wrong-schema.json"
    wrong_schema_graph.write_text(
        json.dumps({"schema": 2, "nodes": [], "edges": []}), encoding="utf-8"
    )
    res = runner.invoke(app, ["ingest", "--sarif", str(_TRIVY), "--graph", str(wrong_schema_graph)])
    assert res.exit_code == 2

    out = tmp_path / "existing.sarif"
    out.write_text("keep me", encoding="utf-8")
    res = runner.invoke(app, ["ingest", "--sarif", str(_TRIVY), "--out", str(out)])
    assert res.exit_code == 2
    assert out.read_text(encoding="utf-8") == "keep me"
    res = runner.invoke(app, ["ingest", "--sarif", str(_TRIVY), "--out", str(out), "--force"])
    assert res.exit_code == 0, res.output
