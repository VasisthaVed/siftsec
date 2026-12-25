# SPDX-License-Identifier: Apache-2.0
"""Cross-tool finding deduplication wrapper (Phase 10.2)."""

import hashlib
import importlib
from typing import Any

from siftsec.engine.models import Severity
from siftsec.ingest.models import NormalizedFinding

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFORMATIONAL": 0,
}

try:
    try:
        _native: Any = importlib.import_module("siftsec._core")
    except ImportError:
        _native = importlib.import_module("_core")
    _HAS_NATIVE_DEDUP = hasattr(_native, "index_findings")
except ImportError:
    _native = None
    _HAS_NATIVE_DEDUP = False


_ADVISORY_ID_PREFIXES: tuple[str, ...] = (
    "CVE-",
    "GHSA-",
    "PYSEC-",
    "OSV-",
    "RUSTSEC-",
    "DSA-",
    "USN-",
    "GO-",
    "SNYK-",
    "BIT-",
)


def _rule_or_cwe(finding: NormalizedFinding) -> str:
    """Advisory ids win over CWE so tools that attach CWE still merge on the CVE."""
    if finding.rule_id.upper().startswith(_ADVISORY_ID_PREFIXES):
        return finding.rule_id
    return finding.evidence.get("cwe") or finding.rule_id


def compute_merge_key(finding: NormalizedFinding) -> str:
    """Deterministic merge key ``sha256(component_hash|rule_or_cwe|location)``.

    Matches Rust ``dedup.rs::compute_merge_key`` and is reused as the
    per-finding fingerprint by the prioritizer.
    """
    comp = finding.component_hash or finding.asset_id
    raw = f"{comp}|{_rule_or_cwe(finding)}|{finding.location}".encode()
    return hashlib.sha256(raw).hexdigest()


def _py_index_findings(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    buckets: dict[str, list[NormalizedFinding]] = {}
    for f in findings:
        buckets.setdefault(compute_merge_key(f), []).append(f)

    merged: list[NormalizedFinding] = []
    for group in buckets.values():
        acc = group[0].model_copy(deep=True)
        sources = list(acc.sources or [acc.source_tool])
        reqs = list(acc.framework_requirements)
        ev = dict(acc.evidence)
        sev = acc.severity
        for item in group[1:]:
            if _SEVERITY_RANK.get(item.severity.value, 0) > _SEVERITY_RANK.get(sev.value, 0):
                sev = item.severity
            for s in item.sources or [item.source_tool]:
                if s not in sources:
                    sources.append(s)
            for req in item.framework_requirements:
                if req not in reqs:
                    reqs.append(req)
            for k, v in item.evidence.items():
                ev.setdefault(k, v)
        merged.append(
            acc.model_copy(
                update={
                    "severity": sev,
                    "sources": sources,
                    "framework_requirements": reqs,
                    "evidence": ev,
                }
            )
        )

    # Exact port of Rust ``FindingIndex::into_merged``: (severity DESC,
    # rule_id, asset_id, merge_key, location, component_hash, asset_kind,
    # source_tool, message). The merge key is unique per bucket, so ties are
    # fully broken without relying on dict iteration order.
    merged.sort(
        key=lambda f: (
            -_SEVERITY_RANK.get(f.severity.value, 0),
            f.rule_id,
            f.asset_id,
            compute_merge_key(f),
            f.location,
            f.component_hash is not None,
            f.component_hash or "",
            f.asset_kind,
            f.source_tool,
            f.message,
        )
    )
    return merged


def index_findings(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Deduplicate normalized findings across tools using Rust _core.index_findings."""
    if not findings:
        return []
    if _HAS_NATIVE_DEDUP:
        payload = [f.model_dump(mode="json", by_alias=True) for f in findings]
        raw_merged: list[dict[str, Any]] = _native.index_findings(payload)
        return [
            NormalizedFinding.model_validate({**item, "severity": Severity(item["severity"])})
            for item in raw_merged
        ]
    return _py_index_findings(findings)
