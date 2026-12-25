# SPDX-License-Identifier: Apache-2.0
"""External scanner ingest adapters and deduplication (Phase 10.1-10.4)."""

from siftsec.ingest.dedup import index_findings
from siftsec.ingest.graph import build_graph_and_score
from siftsec.ingest.json_adapter import ingest_json_bytes
from siftsec.ingest.models import NormalizedFinding
from siftsec.ingest.prioritizer import (
    PrioritizedFinding,
    finding_fingerprint,
    merge_sarif_files,
    prioritize_finding,
    prioritize_findings,
)
from siftsec.ingest.sarif_adapter import ingest_sarif_bytes

__all__ = [
    "NormalizedFinding",
    "PrioritizedFinding",
    "build_graph_and_score",
    "finding_fingerprint",
    "index_findings",
    "ingest_json_bytes",
    "ingest_sarif_bytes",
    "merge_sarif_files",
    "prioritize_finding",
    "prioritize_findings",
]
