# SPDX-License-Identifier: Apache-2.0
"""Finding suppressions (with mandatory expiry) and fingerprint baselines (Phase 0.6 / 4.6)."""

import json
from datetime import date
from fnmatch import fnmatch
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from siftsec.engine.models import Finding
from siftsec.errors import AISPMError


class SuppressionRule(BaseModel):
    """Config-driven suppression rule requiring owner and expiration date."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    resource: str
    reason: str
    expires: date
    owner: str


def load_baseline_fingerprints(path: Path | None) -> set[str]:
    """Load accepted finding fingerprints from a baseline JSON file.

    ``path=None`` means no baseline was requested and yields an empty set. An
    explicitly supplied path that is missing, unreadable, or malformed raises
    ``AISPMError`` instead of being silently ignored.
    """
    if path is None:
        return set()
    if not path.is_file():
        raise AISPMError(f"Baseline file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AISPMError(f"Cannot read baseline file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AISPMError(f"Malformed baseline JSON in {path}: {exc}") from exc
    raw: list[object]
    if isinstance(data, dict):
        listed = data.get("fingerprints")
        if not isinstance(listed, list):
            raise AISPMError(
                f"Malformed baseline in {path}: expected an object with a 'fingerprints' list"
            )
        raw = listed
    elif isinstance(data, list):
        raw = data
    else:
        raise AISPMError(
            f"Malformed baseline in {path}: expected an object with a 'fingerprints' list"
        )
    fingerprints: set[str] = set()
    for fp in raw:
        if not isinstance(fp, str):
            raise AISPMError(f"Malformed baseline in {path}: fingerprints must be strings")
        fingerprints.add(fp)
    return fingerprints


def load_suppressions(path: Path | None) -> list[SuppressionRule]:
    """Load suppression rules from a JSON file of ``SuppressionRule`` objects.

    ``path=None`` means no suppressions were requested and yields an empty
    list. An explicitly supplied path that is missing, unreadable, malformed,
    or fails ``SuppressionRule`` validation (including a missing ``expires``
    date) raises ``AISPMError``. Expired rules are returned as-is; expiry is
    enforced when suppressions are applied (expired rules re-surface).
    """
    if path is None:
        return []
    if not path.is_file():
        raise AISPMError(f"Suppressions file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AISPMError(f"Cannot read suppressions file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AISPMError(f"Malformed suppressions JSON in {path}: {exc}") from exc
    raw: list[object]
    if isinstance(data, list):
        raw = data
    elif isinstance(data, dict):
        listed = data.get("suppressions")
        if not isinstance(listed, list):
            raise AISPMError(
                f"Malformed suppressions in {path}: expected a JSON list of suppression rules"
            )
        raw = listed
    else:
        raise AISPMError(
            f"Malformed suppressions in {path}: expected a JSON list of suppression rules"
        )
    rules: list[SuppressionRule] = []
    for index, item in enumerate(raw):
        try:
            rules.append(SuppressionRule.model_validate(item))
        except ValidationError as exc:
            raise AISPMError(f"Invalid suppression rule #{index} in {path}: {exc}") from exc
    return rules


def apply_suppressions(
    findings: list[Finding],
    suppressions: list[SuppressionRule],
    *,
    baseline_fingerprints: set[str] | None = None,
    today: date | None = None,
) -> list[Finding]:
    """Mark matching non-expired or baselined findings as suppressed without deleting them."""
    ref_date = today or date.today()
    baseline = baseline_fingerprints or set()
    updated: list[Finding] = []

    for f in findings:
        if f.fingerprint in baseline:
            updated.append(
                f.model_copy(
                    update={"suppressed": True, "suppression_reason": "Accepted in baseline"}
                )
            )
            continue

        matched_reason: str | None = None
        for sup in suppressions:
            if sup.rule_id != f.rule_id:
                continue
            if not fnmatch(f.resource_arn, sup.resource):
                continue
            if sup.expires < ref_date:
                # Expired suppressions must re-surface automatically.
                continue
            matched_reason = f"{sup.reason} (owner={sup.owner}, expires={sup.expires.isoformat()})"
            break

        if matched_reason:
            updated.append(
                f.model_copy(update={"suppressed": True, "suppression_reason": matched_reason})
            )
        else:
            updated.append(f)

    return updated
