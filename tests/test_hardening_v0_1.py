# SPDX-License-Identifier: Apache-2.0
"""Hardening tests for v0.1: severity ordering, suppressions, demo gates, escaping."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from siftsec.cli import app
from siftsec.config import settings
from siftsec.engine.models import Finding, ScanSummary, Severity, Status
from siftsec.engine.scoring import exit_code, posture_score
from siftsec.engine.suppressions import load_baseline_fingerprints, load_suppressions
from siftsec.errors import AISPMError
from siftsec.reporters.markdown import MarkdownReporter

runner = CliRunner()


def _finding(
    severity: Severity = Severity.HIGH,
    *,
    status: Status = Status.FAILED,
    rule_id: str = "SIFTSEC-TEST-001",
    scope: str = "",
    remediation: str = "Fix it",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_title="Test finding",
        service="s3",
        resource_arn="arn:aws:s3:::test-bucket",
        resource_id="test-bucket",
        status=status,
        severity=severity,
        message="test message",
        remediation=remediation,
        scope=scope,
    )


def test_severity_ordering_all_operators_use_rank() -> None:
    ordered = [
        Severity.INFORMATIONAL,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]
    for i, a in enumerate(ordered):
        for j, b in enumerate(ordered):
            assert (a < b) is (i < j)
            assert (a <= b) is (i <= j)
            assert (a > b) is (i > j)
            assert (a >= b) is (i >= j)


def test_exit_code_threshold_uses_severity_rank() -> None:
    blocking = {Severity.CRITICAL, Severity.HIGH}
    for severity in Severity:
        expected = 1 if severity in blocking else 0
        assert exit_code([_finding(severity)], Severity.HIGH) == expected


def test_posture_score_none_without_weighted_evidence() -> None:
    assert posture_score([], settings.severity_weights) is None
    zero_weights = dict.fromkeys(Severity, 0)
    informational = _finding(Severity.INFORMATIONAL)
    assert posture_score([informational], zero_weights) is None


def test_fingerprint_includes_scope_but_scope_is_not_serialized() -> None:
    a = _finding(scope="module.call_a")
    b = _finding(scope="module.call_b")
    assert a.fingerprint != b.fingerprint
    assert _finding(scope="module.call_a").fingerprint == a.fingerprint
    assert "scope" not in a.model_dump()


def test_load_baseline_fingerprints_valid_and_error_paths(tmp_path: Path) -> None:
    assert load_baseline_fingerprints(None) == set()

    dict_file = tmp_path / "baseline-dict.json"
    dict_file.write_text(json.dumps({"fingerprints": ["fp-1", "fp-2"]}), encoding="utf-8")
    assert load_baseline_fingerprints(dict_file) == {"fp-1", "fp-2"}

    list_file = tmp_path / "baseline-list.json"
    list_file.write_text(json.dumps(["fp-3"]), encoding="utf-8")
    assert load_baseline_fingerprints(list_file) == {"fp-3"}

    with pytest.raises(AISPMError, match="not found"):
        load_baseline_fingerprints(tmp_path / "missing.json")

    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not json", encoding="utf-8")
    with pytest.raises(AISPMError, match="Malformed baseline JSON"):
        load_baseline_fingerprints(malformed)

    wrong_shape = tmp_path / "wrong-shape.json"
    wrong_shape.write_text(json.dumps({"fingerprints": "fp-1"}), encoding="utf-8")
    with pytest.raises(AISPMError, match="Malformed baseline"):
        load_baseline_fingerprints(wrong_shape)

    non_strings = tmp_path / "non-strings.json"
    non_strings.write_text(json.dumps({"fingerprints": ["fp-1", 2]}), encoding="utf-8")
    with pytest.raises(AISPMError, match="must be strings"):
        load_baseline_fingerprints(non_strings)


def test_load_suppressions_valid_and_error_paths(tmp_path: Path) -> None:
    assert load_suppressions(None) == []

    rule = {
        "rule_id": "SIFTSEC-S3-001",
        "resource": "*",
        "reason": "accepted risk",
        "expires": "2999-12-31",
        "owner": "secops",
    }
    list_file = tmp_path / "suppressions-list.json"
    list_file.write_text(json.dumps([rule]), encoding="utf-8")
    loaded = load_suppressions(list_file)
    assert len(loaded) == 1
    assert loaded[0].owner == "secops"

    dict_file = tmp_path / "suppressions-dict.json"
    dict_file.write_text(json.dumps({"suppressions": [rule]}), encoding="utf-8")
    assert len(load_suppressions(dict_file)) == 1

    with pytest.raises(AISPMError, match="not found"):
        load_suppressions(tmp_path / "missing.json")

    malformed = tmp_path / "malformed.json"
    malformed.write_text("[", encoding="utf-8")
    with pytest.raises(AISPMError, match="Malformed suppressions JSON"):
        load_suppressions(malformed)

    wrong_shape = tmp_path / "wrong-shape.json"
    wrong_shape.write_text(json.dumps({"suppressions": {}}), encoding="utf-8")
    with pytest.raises(AISPMError, match="Malformed suppressions"):
        load_suppressions(wrong_shape)

    missing_expiry = tmp_path / "missing-expiry.json"
    missing_expiry.write_text(
        json.dumps([{k: v for k, v in rule.items() if k != "expires"}]),
        encoding="utf-8",
    )
    with pytest.raises(AISPMError, match="Invalid suppression rule #0"):
        load_suppressions(missing_expiry)


def test_scan_requires_target_or_explicit_demo(tmp_path: Path) -> None:
    assert runner.invoke(app, ["scan"]).exit_code == 2
    assert runner.invoke(app, ["scan", "--demo", "--services", "no-such-service"]).exit_code == 2
    assert (
        runner.invoke(
            app, ["scan", "--demo", "--baseline", str(tmp_path / "missing.json")]
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app, ["scan", "--demo", "--suppressions", str(tmp_path / "missing.json")]
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app, ["scan", "--demo", "--local", "--path", str(tmp_path), "--format", "json"]
        ).exit_code
        == 2
    )


def test_scan_applies_suppressions_file(tmp_path: Path) -> None:
    suppressions = tmp_path / "suppressions.json"
    suppressions.write_text(
        json.dumps(
            [
                {
                    "rule_id": "SIFTSEC-S3-001",
                    "resource": "*",
                    "reason": "accepted risk",
                    "expires": "2999-12-31",
                    "owner": "secops",
                }
            ]
        ),
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        ["scan", "--demo", "--format", "json", "--suppressions", str(suppressions)],
    )
    assert res.exit_code in (0, 1), res.output
    findings = json.loads(res.stdout)["findings"]
    suppressed = [f for f in findings if f["rule_id"] == "SIFTSEC-S3-001"]
    assert suppressed
    assert all(f["suppressed"] is True for f in suppressed)
    assert "owner=secops" in suppressed[0]["suppression_reason"]


def test_registry_disables_entry_point_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib

    from siftsec.rules.base import BaseRule
    from siftsec.rules.registry import registry

    registry_module = importlib.import_module("siftsec.rules.registry")

    class _PluginRule(BaseRule):
        rule_id = "SIFTSEC-TEST-PLUGIN-001"
        title = "Test plugin"
        description = "Plugin used by the registry gating test"
        severity = Severity.LOW
        service = "test-plugin"

        def evaluate(self, resource: object) -> Finding:
            raise NotImplementedError

    class _BrokenEntryPoint:
        name = "broken-plugin"

        def load(self) -> BaseRule:
            raise RuntimeError("broken plugin must not wedge discovery")

    class _FakeEntryPoint:
        name = "test-plugin"

        def load(self) -> BaseRule:
            return _PluginRule()

    monkeypatch.setattr(
        registry_module,
        "entry_points",
        lambda group="siftsec.rules": [_BrokenEntryPoint(), _FakeEntryPoint()],
    )
    monkeypatch.delenv("SIFTSEC_NO_PLUGINS", raising=False)

    try:
        registry.disable_plugins()
        registry.ensure_entry_points_discovered()
        assert registry.get_rule("SIFTSEC-TEST-PLUGIN-001") is None

        registry.enable_plugins()
        assert registry.get_rule("SIFTSEC-TEST-PLUGIN-001") is not None

        monkeypatch.setenv("SIFTSEC_NO_PLUGINS", "1")
        registry.disable_plugins()
        registry.enable_plugins()
        registry.ensure_entry_points_discovered()
        assert registry.get_rule("SIFTSEC-TEST-PLUGIN-001") is None
    finally:
        registry.disable_plugins()
        registry.enable_plugins()


def test_markdown_fence_outgrows_embedded_backticks() -> None:
    hostile = _finding(
        remediation="Run this:\n```bash\nrm -rf /\n```\nthen ```` more",
    )
    summary = ScanSummary(
        total_resources=1,
        ai_resources=1,
        findings=[hostile],
        posture_score=0,
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        tool_version="0.1.0",
    )
    md = MarkdownReporter().export(summary)
    assert "`````text" in md


def test_demo_outputs_are_self_identifying(tmp_path: Path) -> None:
    out_json = tmp_path / "demo.json"
    res = runner.invoke(app, ["scan", "--demo", "--format", "json", "--output", str(out_json)])
    assert res.exit_code in (0, 1), res.output
    assert json.loads(out_json.read_text(encoding="utf-8"))["demo"] is True

    out_sarif = tmp_path / "demo.sarif"
    res = runner.invoke(app, ["scan", "--demo", "--format", "sarif", "--output", str(out_sarif)])
    assert res.exit_code in (0, 1), res.output
    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["properties"]["demo"] is True

    out_md = tmp_path / "demo.md"
    res = runner.invoke(app, ["scan", "--demo", "--format", "markdown", "--output", str(out_md)])
    assert res.exit_code in (0, 1), res.output
    assert "DEMO DATA ONLY" in out_md.read_text(encoding="utf-8")

    baseline = tmp_path / "baseline.json"
    res = runner.invoke(app, ["baseline-create", "--demo", "--output", str(baseline)])
    assert res.exit_code == 0, res.output
    assert json.loads(baseline.read_text(encoding="utf-8"))["demo"] is True

    cdx = tmp_path / "demo.cdx.json"
    res = runner.invoke(app, ["scan", "--demo", "--sbom", "cyclonedx", "--output", str(cdx)])
    assert res.exit_code in (0, 1), res.output
    cdx_props = json.loads(cdx.read_text(encoding="utf-8"))["metadata"]["properties"]
    assert {"name": "siftsec:demo", "value": "true"} in cdx_props

    spdx = tmp_path / "demo.spdx.json"
    res = runner.invoke(app, ["scan", "--demo", "--sbom", "spdx", "--output", str(spdx)])
    assert res.exit_code in (0, 1), res.output
    assert "DEMO/MOCK DATA ONLY" in json.loads(spdx.read_text(encoding="utf-8"))["comment"]


def test_real_local_scan_is_not_marked_demo(tmp_path: Path) -> None:
    res = runner.invoke(app, ["scan", "--local", "--path", str(tmp_path), "--format", "json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["demo"] is False

    res_sarif = runner.invoke(
        app, ["scan", "--local", "--path", str(tmp_path), "--format", "sarif"]
    )
    assert res_sarif.exit_code == 0, res_sarif.output
    sarif = json.loads(res_sarif.stdout)
    assert "properties" not in sarif["runs"][0]


def test_mcp_lock_roundtrip_detects_drift(tmp_path: Path) -> None:
    from siftsec.collectors.local.mcp import LocalMcpCollector

    cfg = tmp_path / ".mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"srv": {"command": "npx", "args": ["-y", "pkg@1.2.3"]}}}),
        encoding="utf-8",
    )
    lock_file = tmp_path / ".siftsec-lock.json"
    res = runner.invoke(app, ["mcp-lock", "--path", str(tmp_path), "--output", str(lock_file)])
    assert res.exit_code == 0, res.output
    lock_data = json.loads(lock_file.read_text(encoding="utf-8"))
    assert ".mcp.json" in lock_data["configs"]
    assert len(lock_data["servers"]) == 1
    assert len(lock_data["servers"][0]["sha256"]) == 64

    resources = LocalMcpCollector(paths=[tmp_path]).collect()
    assert len(resources) == 1
    assert resources[0].metadata["lock_state"] == "match"

    scan_ok = runner.invoke(app, ["scan", "--local", "--path", str(tmp_path), "--format", "json"])
    findings_ok = json.loads(scan_ok.stdout)["findings"]
    drift_ok = [f for f in findings_ok if f["rule_id"] == "SIFTSEC-MCP-005"]
    assert drift_ok and all(f["status"] == "PASSED" for f in drift_ok)

    # Tampering with the server definition must be detected as drift end-to-end.
    cfg.write_text(
        json.dumps({"mcpServers": {"srv": {"command": "npx", "args": ["-y", "pkg@9.9.9"]}}}),
        encoding="utf-8",
    )
    scan_drifted = runner.invoke(
        app, ["scan", "--local", "--path", str(tmp_path), "--format", "json"]
    )
    findings_drifted = json.loads(scan_drifted.stdout)["findings"]
    drift_failed = [
        f for f in findings_drifted if f["rule_id"] == "SIFTSEC-MCP-005" and f["status"] == "FAILED"
    ]
    assert len(drift_failed) == 1


def test_iam_policy_doc_decoding_is_defensive() -> None:
    from urllib.parse import quote

    from siftsec.collectors.aws.iam import _decode_policy_doc, _parse_statements

    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}],
    }
    encoded = quote(json.dumps(doc))
    assert _decode_policy_doc(encoded) == doc
    assert _decode_policy_doc(json.dumps(doc)) == doc
    assert _decode_policy_doc(doc) == doc
    statements = _parse_statements(_decode_policy_doc(encoded))
    assert statements[0].actions == ["s3:*"]
    assert _decode_policy_doc(None) == {}
    assert _decode_policy_doc("not json") == {}
    assert _decode_policy_doc("[1, 2]") == {}


def test_machine_output_is_not_parsed_as_rich_markup() -> None:
    from siftsec.cli import _print_machine_output, out_console

    payload = json.dumps({"message": "[/] [bold] <tag> [red]untrusted"})
    with out_console.capture() as capture:
        _print_machine_output(payload)
    assert "[/] [bold] <tag> [red]untrusted" in capture.get()


def test_cli_doctor_handles_missing_aws_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    from botocore.exceptions import ProfileNotFound

    def _missing_profile(*_args: object, **_kwargs: object) -> None:
        raise ProfileNotFound(profile="does-not-exist")

    monkeypatch.setattr("siftsec.cli.boto3.Session", _missing_profile)
    res = runner.invoke(app, ["doctor", "--profile", "does-not-exist"])
    assert res.exit_code == 1
    assert "--skip-aws" in res.output
