# SPDX-License-Identifier: Apache-2.0
"""Render deduplicated (and optionally prioritized) findings as merged SARIF 2.1.0."""

import json
from typing import Any

from siftsec import __version__
from siftsec.engine.models import Severity
from siftsec.ingest.models import NormalizedFinding
from siftsec.ingest.prioritizer import PrioritizedFinding, finding_fingerprint

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "note",
}


def build_merged_sarif(
    findings: list[NormalizedFinding],
    prioritized: list[PrioritizedFinding] | None = None,
) -> str:
    """Serialize merged findings to one valid SARIF 2.1.0 log.

    ``prioritized`` (if supplied) must be index-aligned with ``findings``; its
    priority and witness fields are attached to each result's ``properties``.
    """
    if prioritized is not None and len(prioritized) != len(findings):
        raise ValueError("prioritized records must align with findings")

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for index, finding in enumerate(findings):
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.rule_id},
            },
        )
        props: dict[str, Any] = {
            "source_tool": finding.source_tool,
            "sources": list(finding.sources or [finding.source_tool]),
            "asset_id": finding.asset_id,
            "asset_kind": finding.asset_kind,
            "severity": finding.severity.value,
        }
        for key, value in finding.evidence.items():
            props.setdefault(key, value)
        if prioritized is not None:
            record = prioritized[index]
            props.update(
                {
                    "priority": record.priority,
                    "base_priority": record.base_priority,
                    "reaches_sensitive": record.reaches_sensitive,
                    "via_write_permission": record.via_write_permission,
                    "witness_hops": record.witness_hops,
                    "witness_path": list(record.witness_path),
                    "explanation": record.explanation,
                }
            )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.location or finding.asset_id}
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": finding.asset_id,
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "siftsecFingerprint/v1": finding_fingerprint(finding),
                },
                "properties": props,
            }
        )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "siftsec",
                "version": __version__,
                "informationUri": "https://github.com/VasisthaVed/siftsec",
                "rules": list(rules.values()),
            }
        },
        "results": results,
    }
    if prioritized is not None:
        run["properties"] = {"prioritized": True}
    return json.dumps(
        {
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata05/os/schemas/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        },
        indent=2,
    )


__all__ = ["build_merged_sarif"]
