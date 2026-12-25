# SPDX-License-Identifier: Apache-2.0
"""Type stubs for the native ``siftsec._core`` extension (rust/siftsec-core/src/lib.rs).

The Rust functions return serialized JSON strings / dicts, not parsed objects:

* ``parse_json_bounded`` returns ``PyResult<String>`` -- a JSON string that the
  caller must ``json.loads`` (see ``siftsec._core_loader``). Its PyO3 signature
  names the first parameter ``bytes``.
* ``index_findings`` takes a list of finding dicts (NormalizedFinding shape,
  ``schema`` alias) and returns a list of merged finding dicts.
* ``build_graph_and_score`` takes a GraphPayload JSON string (schema=1) and
  returns a ReachabilityResult JSON string (schema=1).
"""

from typing import Any

def parse_json_bounded(
    bytes: bytes,  # noqa: A002 - parameter name matches the PyO3 signature in lib.rs
    max_depth: int = 64,
    max_bytes: int = 64 * 1024 * 1024,
) -> str: ...
def index_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]: ...
def build_graph_and_score(payload_json: str) -> str: ...

__all__ = ["build_graph_and_score", "index_findings", "parse_json_bounded"]
