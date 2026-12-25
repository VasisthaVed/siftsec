# Ingest Fixtures & Live-Tool Verification Status (Phase 10.1)

Recorded real outputs (redacted: local paths and project names scrubbed) are checked in for the tools below. Remaining synthetic fixtures are still reported honestly as TODO.

| Tool | Adapter Path | Real Output Fixture Status |
| :--- | :--- | :--- |
| `ModelAudit` | `sarif_adapter.py`, `json_adapter.py` | Recorded (`modelaudit.sarif`, v0.2.58, redacted) |
| `mcpvuln` | `json_adapter.py` | TODO (synthetic fixture only) |
| `Trivy` | `sarif_adapter.py` | Recorded (`trivy.sarif`, v0.76.2, redacted) |
| `Prowler` | `json_adapter.py`, `sarif_adapter.py` | TODO (synthetic fixture only; live output needs AWS credentials) |
| `Semgrep` | `sarif_adapter.py` | Recorded (`semgrep.sarif`, Semgrep OSS v1.190.0, `p/python`, redacted) |
| `agent-bom` | `sarif_adapter.py`, `json_adapter.py` | Recorded (`agent-bom.sarif`, v0.116.0, redacted). MCP graph scenario remains synthetic (`test_graph.py::test_compromised_skill_to_credential_critical`). |
| `mcp-tool-auditor` | `sarif_adapter.py` | TODO (synthetic fixture only) |
| `MCPiranha` | `sarif_adapter.py` | TODO (synthetic fixture only) |
| `agent-audit-kit` | `sarif_adapter.py`, `json_adapter.py` | TODO (synthetic fixture only) |
| `Cisco MCP Scanner` | `sarif_adapter.py` | TODO (synthetic fixture only) |

## Recording notes

- `semgrep.sarif`: `semgrep scan --metrics off --config p/python --sarif --output semgrep.sarif model_loader.py` on a small vulnerable Python sample. The sample had three findings: `subprocess-shell-true` (CWE-78, rule default level `error`) and two MD5 rules (CWE-327, default level `warning`). Semgrep omits `result.level`, so the adapter reads `defaultConfiguration.level`.
- `agent-bom.sarif`: `agent-bom scan --no-discover -p <sample> -f sarif -o agent-bom.sarif` on a sample project with `requirements.txt` (requests==2.19.0, flask==0.12.2) and `.mcp.json`. Nine dependency findings with CWE, security-severity and `agent-bom/v1` fingerprints. Five CVEs overlap with `trivy.sarif` and merge across tools.
- Local absolute paths and the sample project name were replaced with relative paths / `sample-app`; no credentials or secrets are present.
