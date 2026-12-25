# SPDX-License-Identifier: Apache-2.0
"""Bounded SARIF 2.1.0 ingest adapter for ModelAudit, Trivy, Semgrep, agent-bom, MCPiranha."""

import re
from typing import Any

from siftsec._core_loader import parse_json_bounded
from siftsec.engine.models import Severity
from siftsec.ingest.models import AssetKind, NormalizedFinding

_SARIF_LEVEL_MAP: dict[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFORMATIONAL,
}

_DEP_MANIFEST_SUFFIXES: tuple[str, ...] = (
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "cargo.lock",
    "gemfile.lock",
    "pom.xml",
)


_CWE_RE = re.compile(r"cwe[-_:\s]*(\d+)", re.IGNORECASE)


def _cwe_from_value(value: Any) -> str | None:
    """Extract a canonical ``CWE-<n>`` id from a SARIF property/tag value, if any."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if value > 0 else None
    if isinstance(value, float):
        return f"CWE-{int(value)}" if value > 0 and value.is_integer() else None
    if isinstance(value, str):
        match = _CWE_RE.search(value)
        return f"CWE-{int(match.group(1))}" if match else None
    if isinstance(value, (list, tuple)):
        for item in value:
            found = _cwe_from_value(item)
            if found is not None:
                return found
        return None
    if isinstance(value, dict):
        for item in value.values():
            found = _cwe_from_value(item)
            if found is not None:
                return found
        return None
    return None


def _extract_cwe(*candidates: Any) -> str | None:
    for candidate in candidates:
        found = _cwe_from_value(candidate)
        if found is not None:
            return found
    return None


def _security_severity(*prop_bags: Any) -> str | None:
    """First valid ``security-severity`` score (0-10) across property bags, as a string."""
    for bag in prop_bags:
        if not isinstance(bag, dict):
            continue
        for key in ("security-severity", "security_severity"):
            raw = bag.get(key)
            if isinstance(raw, bool) or raw is None:
                continue
            try:
                score = float(raw)
            except (TypeError, ValueError):
                continue
            if 0.0 <= score <= 10.0:
                return str(raw).strip() if isinstance(raw, str) else str(raw)
    return None


def _infer_asset_kind(tool_name: str, uri: str) -> AssetKind:
    low_tool = tool_name.lower()
    low_uri = uri.lower()
    if "modelaudit" in low_tool or low_uri.endswith(
        (".pkl", ".pt", ".pth", ".safetensors", ".gguf", ".onnx")
    ):
        return "model"
    if "skill" in low_uri or "clawhub" in low_tool:
        return "skill"
    if "prowler" in low_tool:
        return "cloud_resource"
    if "trivy" in low_tool:
        return "container"
    if low_uri.endswith(_DEP_MANIFEST_SUFFIXES):
        return "code"
    if any(t in low_tool for t in ("mcp", "mcpiranha", "agent-bom", "agent-audit")):
        return "mcp_server"
    return "code"


def ingest_sarif_bytes(
    data: bytes,
    *,
    source_override: str | None = None,
    max_depth: int = 64,
    max_bytes: int = 64 * 1024 * 1024,
) -> list[NormalizedFinding]:
    """Parse SARIF 2.1.0 bytes safely and normalize every result without silent drops."""
    doc = parse_json_bounded(data, max_depth=max_depth, max_bytes=max_bytes)
    if not isinstance(doc, dict):
        raise ValueError("SARIF root must be a JSON object")

    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise ValueError("SARIF document missing 'runs' list")

    normalized: list[NormalizedFinding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        tool_value = run.get("tool")
        tool_obj: dict[str, Any] = tool_value if isinstance(tool_value, dict) else {}
        driver_value = tool_obj.get("driver")
        driver: dict[str, Any] = driver_value if isinstance(driver_value, dict) else {}
        tool_name = source_override or str(driver.get("name") or "unknown")

        rules_value = driver.get("rules")
        rules_raw: list[Any] = rules_value if isinstance(rules_value, list) else []
        rules_list = [r for r in rules_raw if isinstance(r, dict)]
        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule_entry in rules_list:
            rid = rule_entry.get("id")
            if isinstance(rid, str) and rid not in rules_by_id:
                rules_by_id[rid] = rule_entry

        results_raw = run.get("results")
        if results_raw is None:
            continue
        if not isinstance(results_raw, list):
            raise ValueError("SARIF run 'results' must be a list")

        for result in results_raw:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "UNKNOWN")

            msg_obj = result.get("message")
            message = (
                str(msg_obj.get("text", "")) if isinstance(msg_obj, dict) else str(msg_obj or "")
            )

            locs = result.get("locations") or []
            uri = ""
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation", {})
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation", {})
                    if isinstance(art, dict):
                        uri = str(art.get("uri") or "")

            props: dict[str, Any] = (
                result.get("properties", {}) if isinstance(result.get("properties"), dict) else {}
            )
            comp_hash = props.get("component_hash") or props.get("sha256")
            asset_id = str(props.get("asset_id") or uri or rule_id)
            kind = _infer_asset_kind(tool_name, uri)

            # Resolve the reportingDescriptor for this result (ruleIndex wins, then ruleId).
            rule: dict[str, Any] = {}
            rule_index = result.get("ruleIndex")
            if (
                isinstance(rule_index, int)
                and not isinstance(rule_index, bool)
                and 0 <= rule_index < len(rules_list)
            ):
                rule = rules_list[rule_index]
            elif rule_id in rules_by_id:
                rule = rules_by_id[rule_id]
            rule_props: dict[str, Any] = (
                rule.get("properties", {}) if isinstance(rule.get("properties"), dict) else {}
            )

            # SARIF allows omitting result.level; fall back to the rule's
            # defaultConfiguration.level (Semgrep emits levels only there).
            default_cfg = rule.get("defaultConfiguration")
            rule_level = (
                str(default_cfg.get("level")).lower()
                if isinstance(default_cfg, dict) and default_cfg.get("level")
                else ""
            )
            level = str(result.get("level") or rule_level or "warning").lower()
            sev = _SARIF_LEVEL_MAP.get(level, Severity.MEDIUM)

            evidence: dict[str, str] = {}
            cwe = _extract_cwe(
                props.get("cwe"),
                props.get("CWE"),
                props.get("cwe_ids"),
                props.get("cwe_id"),
                props.get("cwes"),
                props.get("tags"),
                rule_props.get("cwe"),
                rule_props.get("CWE"),
                rule_props.get("cwe_ids"),
                rule_props.get("cwe_id"),
                rule_props.get("cwes"),
                rule_props.get("tags"),
                rule.get("tags"),
            )
            if cwe is not None:
                evidence["cwe"] = cwe
            security_severity = _security_severity(props, rule_props)
            if security_severity is not None:
                evidence["security_severity"] = security_severity
            for fp_key, evidence_key in (
                ("partialFingerprints", "partial_fingerprint"),
                ("fingerprints", "fingerprint"),
            ):
                fingerprints = result.get(fp_key)
                if isinstance(fingerprints, dict) and fingerprints:
                    chosen_key = (
                        "primaryLocationLineHash"
                        if "primaryLocationLineHash" in fingerprints
                        else sorted(fingerprints)[0]
                    )
                    fp_value = fingerprints.get(chosen_key)
                    if fp_value is not None:
                        evidence[evidence_key] = str(fp_value)

            normalized.append(
                NormalizedFinding(
                    source_tool=tool_name,
                    rule_id=rule_id,
                    severity=sev,
                    asset_id=asset_id,
                    asset_kind=kind,
                    component_hash=str(comp_hash) if comp_hash else None,
                    location=uri,
                    message=message,
                    evidence=evidence,
                    sources=[tool_name],
                )
            )

    return normalized
