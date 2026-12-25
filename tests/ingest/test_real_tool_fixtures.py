# SPDX-License-Identifier: Apache-2.0
"""Fidelity tests for newly recorded real scanner outputs (Semgrep, agent-bom)."""

from collections import Counter
from pathlib import Path

from siftsec.engine.models import Severity
from siftsec.ingest import index_findings, ingest_sarif_bytes

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "ingest"


def test_real_semgrep_fixture_fidelity() -> None:
    findings = ingest_sarif_bytes((_FIXTURE_DIR / "semgrep.sarif").read_bytes())
    assert len(findings) == 3
    assert all(f.source_tool == "Semgrep OSS" for f in findings)
    assert all(f.asset_kind == "code" for f in findings)
    assert all(f.asset_id == "model_loader.py" for f in findings)
    assert all(f.location == "model_loader.py" for f in findings)
    assert Counter(f.severity for f in findings) == {
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
    }

    by_rule = {f.rule_id.rsplit(".", maxsplit=1)[-1]: f for f in findings}
    assert set(by_rule) == {
        "subprocess-shell-true",
        "insecure-hash-algorithm-md5",
        "md5-used-as-password",
    }
    # Semgrep omits result.level; severity comes from defaultConfiguration.level.
    assert by_rule["subprocess-shell-true"].severity is Severity.HIGH
    assert by_rule["insecure-hash-algorithm-md5"].severity is Severity.MEDIUM
    assert by_rule["md5-used-as-password"].severity is Severity.MEDIUM
    assert by_rule["subprocess-shell-true"].evidence["cwe"] == "CWE-78"
    assert by_rule["insecure-hash-algorithm-md5"].evidence["cwe"] == "CWE-327"
    assert by_rule["md5-used-as-password"].evidence["cwe"] == "CWE-327"


def test_real_agent_bom_fixture_fidelity() -> None:
    findings = ingest_sarif_bytes((_FIXTURE_DIR / "agent-bom.sarif").read_bytes())
    assert len(findings) == 9
    assert all(f.source_tool == "agent-bom" for f in findings)
    # Dependency-manifest findings are code, not MCP servers, despite the tool name.
    assert all(f.asset_kind == "code" for f in findings)
    assert all(f.asset_id == "requirements.txt" for f in findings)
    assert Counter(f.severity for f in findings) == {
        Severity.HIGH: 4,
        Severity.MEDIUM: 5,
    }
    assert {f.rule_id for f in findings} == {
        "CVE-2018-1000656",
        "CVE-2018-18074",
        "CVE-2019-1010083",
        "CVE-2023-30861",
        "CVE-2023-32681",
        "CVE-2024-35195",
        "CVE-2024-47081",
        "CVE-2026-25645",
        "CVE-2026-27205",
    }
    for finding in findings:
        assert "security_severity" in finding.evidence
        assert "cwe" in finding.evidence
        assert len(finding.evidence.get("fingerprint", "")) == 64


def test_trivy_and_agent_bom_real_cves_dedupe_across_tools() -> None:
    trivy = ingest_sarif_bytes((_FIXTURE_DIR / "trivy.sarif").read_bytes())
    agent_bom = ingest_sarif_bytes((_FIXTURE_DIR / "agent-bom.sarif").read_bytes())
    merged = index_findings(trivy + agent_bom)
    assert len(merged) == 22

    multi_source = {f.rule_id: f for f in merged if len(f.sources) > 1}
    assert set(multi_source) == {
        "CVE-2018-18074",
        "CVE-2023-32681",
        "CVE-2024-35195",
        "CVE-2024-47081",
        "CVE-2026-25645",
    }
    assert all(f.sources == ["Trivy", "agent-bom"] for f in multi_source.values())


def test_semgrep_trivy_and_agent_bom_combined() -> None:
    semgrep = ingest_sarif_bytes((_FIXTURE_DIR / "semgrep.sarif").read_bytes())
    trivy = ingest_sarif_bytes((_FIXTURE_DIR / "trivy.sarif").read_bytes())
    agent_bom = ingest_sarif_bytes((_FIXTURE_DIR / "agent-bom.sarif").read_bytes())
    merged = index_findings(semgrep + trivy + agent_bom)
    # The two Semgrep MD5 rules share CWE-327 and the same location, so the
    # CWE-based merge key collapses them; Trivy/agent-bom overlap on 5 CVEs.
    assert len(merged) == 24
    assert Counter(f.source_tool for f in merged) == {
        "Trivy": 18,
        "Semgrep OSS": 2,
        "agent-bom": 4,
    }
    assert all(f.sources == ["Trivy", "agent-bom"] for f in merged if len(f.sources) > 1)
