# siftsec

**Turn scanner noise into the findings an attacker can actually reach.**

[![CI](https://github.com/VasisthaVed/siftsec/actions/workflows/ci.yml/badge.svg)](https://github.com/VasisthaVed/siftsec/actions/workflows/ci.yml)
[![Rust Gates](https://github.com/VasisthaVed/siftsec/actions/workflows/rust-gates.yml/badge.svg)](https://github.com/VasisthaVed/siftsec/actions/workflows/rust-gates.yml)
[![Wheels](https://github.com/VasisthaVed/siftsec/actions/workflows/wheels.yml/badge.svg)](https://github.com/VasisthaVed/siftsec/actions/workflows/wheels.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blueviolet.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Status: v0.1 alpha](https://img.shields.io/badge/status-v0.1%20alpha-orange.svg)](#project-status)

> **v0.1 alpha — formerly `tensorguard`** (see [MIGRATION.md](MIGRATION.md)).
> `siftsec` is a decision layer, not another scanner: it ingests SARIF/JSON
> findings from tools you already run, deduplicates them across tools, and ranks
> each finding **P0–P4** using a reachability graph.
>
> **Shipped and tested today:** `siftsec ingest` (SARIF/JSON merge, dedup,
> optional P0–P4 ranking, CI gate), `scan` (local workloads, optional cloud
> collectors), baselines, expiring suppressions, MCP lockfiles, SARIF/Markdown/
> JSON reporters, a Rust core with a byte-identical Python fallback, and a
> composite GitHub Action.
>
> **Not shipped yet:** PyPI release, automatic cloud graph builder, CLI
> `siftsec reach`, remaining real-tool fixtures. See [Limitations](#limitations).

---

## Contents

- [The problem](#the-problem)
- [Quick start](#quick-start)
- [Verified evidence](#verified-evidence)
- [What the output looks like](#what-the-output-looks-like)
- [How it works](#how-it-works)
- [The P0–P4 rubric](#the-p0p4-rubric)
- [CLI reference](#cli-reference)
- [GitHub Action](#github-action)
- [Quality gates & benchmarks](#quality-gates--benchmarks)
- [Compatibility](#compatibility)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Contributing & security](#contributing--security)
- [License](#license)

---

## The problem

Your pipeline runs overlapping scanners on every PR. ModelAudit flags a pickle
file; Trivy flags the same dependency tree; Semgrep flags the loader; agent-bom
flags the MCP server that exposes it. You get a pile of findings and no way to
tell which ones are actually reachable.

The 2026 Safeguard developer survey (540 respondents, as summarised in
[docs/research.md](docs/research.md)) reported that **61%** say more than half
of security alerts are false positives or non-exploitable, **68%** run three or
more overlapping scanners, and **54%** have disabled a security gate because it
blocked a release without justification.

siftsec answers the question those tools don't: **is there a path from an
exposed boundary to a sensitive data store through this finding's resource?**

---

## Quick start

Install from source until the PyPI alpha is published:

```bash
pip install git+https://github.com/VasisthaVed/siftsec.git

# 1. Merge findings from several scanners into one deduplicated SARIF 2.1.0 file
siftsec ingest \
  --sarif modelaudit.sarif \
  --sarif trivy.sarif \
  --sarif agent-bom.sarif \
  --out merged.sarif

# 2. Add a reachability graph to rank P0–P4 and gate CI on P0/P1 findings
siftsec ingest \
  --sarif modelaudit.sarif \
  --sarif trivy.sarif \
  --graph graph.json \
  --format json \
  --fail-on P1 \
  --out prioritized.json
```

- `--graph` accepts a `GraphPayload` JSON (`schema=1`); see
  [`examples/graph.json`](examples/graph.json).
- `--format json` writes a prioritized JSON envelope; the default output is
  merged SARIF 2.1.0 suitable for GitHub Code Scanning.
- `--fail-on P0..P4` exits `1` when any finding is at or above that priority.
- Requires Python 3.12+. No Rust toolchain is needed when using a built wheel;
  source installs fall back to the pure-Python implementation with identical
  output.

> **PyPI release:** `pip install siftsec` lands with `v0.1.0a1` — track
> [#1](https://github.com/VasisthaVed/siftsec/issues/1).

---

## Verified evidence

These results are reproducible from the checked-in recorded fixtures in
[`tests/fixtures/ingest/`](tests/fixtures/ingest/README.md) and the example
graph in [`examples/graph.json`](examples/graph.json).

### Recorded real scanner outputs

| Tool | Version | Results | What the fixture contains |
|---|---|---:|---|
| ModelAudit | 0.2.58 | 2 | Pickle model opcode findings (`S201`) |
| Trivy | 0.76.2 | 18 | Container / requirements CVE findings |
| Semgrep OSS | 1.190.0 | 3 | Python rules (`p/python`) with CWE evidence |
| agent-bom | 0.116.0 | 9 | Dependency CVEs (`requirements.txt`) |
| **Total** | | **32 raw → 26 merged** | 5 CVEs merged across Trivy + agent-bom |

### End-to-end results

| Check | Measured result |
|---|---|
| `siftsec ingest` on all four recorded fixtures | 32 raw results → **26 merged findings** |
| Trivy + agent-bom CVE dedup | 18 + 9 → **22 findings**, **5 CVEs merged across tools** |
| `ingest` + graph on ModelAudit + Trivy | 20 findings → **2 P0, 18 P4** (absent resources never inflated) |
| Real-fixture pipeline timing (median of 15 runs) | ingest **11.7 ms**, dedup **0.54 ms**, P0–P4 **0.89 ms** |
| Python test suite | **124 passed**, **87%** line coverage |
| Rust test suite | **23 passed** |
| Type / lint gates | `mypy --strict` 0 errors (73 files); `ruff check` + `format` clean; `clippy -D warnings` clean |
| Differential testing (Hypothesis) | **150** random graph payloads and **120** random finding sets: Rust native == Python fallback |
| SARIF output | validated against the official **SARIF 2.1.0** schema |
| GitHub Action smoke (CI) | ingest: **24 results, 5 cross-tool merges**; scan: `demo=false`, 0 resources on clean sample |

Timings measured on Windows 11 x64 (Ryzen 7 5800XT), Python 3.12.16. Your
numbers will vary by machine.

### Reproduce locally

```bash
siftsec ingest \
  --sarif tests/fixtures/ingest/modelaudit.sarif \
  --sarif tests/fixtures/ingest/trivy.sarif \
  --sarif tests/fixtures/ingest/semgrep.sarif \
  --sarif tests/fixtures/ingest/agent-bom.sarif \
  --format json

siftsec ingest \
  --sarif tests/fixtures/ingest/modelaudit.sarif \
  --sarif tests/fixtures/ingest/trivy.sarif \
  --graph examples/graph.json \
  --format json
```

---

## What the output looks like

Actual record produced by the second command above (ModelAudit finding on the
example graph):

```json
{
  "schema": 1,
  "finding_fingerprint": "e53dc26efe06fac13826ca8af777be9116bfe0bf05a89f4787d2a5ed53df3ba7",
  "priority": "P0",
  "base_priority": "P0",
  "witness_path": [
    "ci://pull-request",
    "redacted/evil_test.pkl%20%28pos%2026%29",
    "redacted/evil_test.pkl",
    "s3://prod-model-weights"
  ],
  "witness_hops": 3,
  "reaches_sensitive": true,
  "via_write_permission": true,
  "explanation": "Resource 'redacted/evil_test.pkl' lies on a witness path reaching sensitive data_store 's3://prod-model-weights' via write permission in 3 hops from boundary 'ci://pull-request'.",
  "evidence": {
    "finding": {
      "schema": 1,
      "source_tool": "ModelAudit",
      "rule_id": "S201",
      "severity": "HIGH",
      "asset_id": "redacted/evil_test.pkl",
      "asset_kind": "model",
      "component_hash": null,
      "location": "redacted/evil_test.pkl",
      "message": "Raw pickle content references dangerous helper: os.system",
      "evidence": { "partial_fingerprint": "454371aeaeb79364" },
      "framework_requirements": [],
      "sources": ["ModelAudit"]
    },
    "graph": {
      "reachable": true,
      "severity": "CRITICAL",
      "witness_path": [
        "ci://pull-request",
        "redacted/evil_test.pkl%20%28pos%2026%29",
        "redacted/evil_test.pkl",
        "s3://prod-model-weights"
      ],
      "hops": 3,
      "reaches_sensitive": true,
      "via_write_permission": true,
      "present_in_graph": true,
      "on_witness_path": true,
      "max_hops": 8
    },
    "downgrades": []
  }
}
```

The same finding reachable only through a **read-only** edge is **P1**, not P0.
A finding whose resource is not in the graph is **P4 — reachability unknown**;
it is never inflated to P0. Explicit mitigations (guardrails, permissions
boundaries, non-exposed notebooks) downgrade one level and every downgrade is
recorded in `evidence.downgrades`.

---

## How it works

```mermaid
flowchart LR
    S["Scanners<br/>ModelAudit · Trivy · Semgrep · agent-bom"] --> I["ingest<br/>bounded SARIF/JSON parsing"]
    I --> D["dedup<br/>advisory / CWE / component / location keys"]
    D --> P["prioritize<br/>P0–P4 over reachability graph"]
    G["GraphPayload<br/>boundary → identity → data_store"] --> P
    P --> O["merged SARIF 2.1.0<br/>or prioritized JSON"]
    P --> F["--fail-on P0..P4<br/>CI gate"]
```

- **Rust core** (`siftsec_core`, module `_core`): bounded JSON parsing, dedup,
  and BFS reachability (shortest witness, max hops, read vs write permission,
  `model_handoff` credential inheritance).
- **Pure-Python fallback**: byte-identical output when no wheel is available;
  parity is enforced by fixture, golden and Hypothesis differential tests.
- **Safety defaults:** untrusted SARIF is parsed with depth and byte caps;
  secrets are redacted at finding construction; machine output is printed
  without Rich markup; demo/mock runs are explicitly marked and never uploaded
  as real findings.

---

## The P0–P4 rubric

| Priority | Condition |
|---|---|
| **P0** | Finding's resource lies on a witness path reaching a sensitive `data_store` via **write** permission |
| **P1** | Same, via **read-only** permission |
| **P2** | Reachable from a boundary within `max_hops`, but no witness path reaches a sensitive `data_store` |
| **P3** | Resource itself is exposed at a boundary with no sensitive witness path |
| **P4** | Resource is absent from the graph — **reachability unknown** |

Full specification: [`docs/prioritization-rubric.md`](docs/prioritization-rubric.md).

---

## CLI reference

| Command | Purpose |
|---|---|
| `siftsec ingest` | Merge SARIF/JSON findings, dedup, optional P0–P4 graph ranking, `--fail-on` gate |
| `siftsec scan` | Local model/MCP scan (`--local`), or cloud collectors (`--aws`, `--gcp`, `--k8s`); explicit `--demo` for mock data |
| `siftsec baseline-create` | Snapshot current FAILED finding fingerprints into a baseline file |
| `siftsec diff` | Compare two JSON reports by fingerprint (`--fail-on-new` gate) |
| `siftsec doctor` | Check Python environment, AWS credentials and collector readiness (`--skip-aws`) |
| `siftsec mcp-lock` | Generate `.siftsec-lock.json` SHA-256 lockfile for MCP server definitions |
| `siftsec report-compliance` | Aggregate findings by OWASP LLM / MITRE ATLAS / NIST AI RMF controls |
| `siftsec list-rules` | List registered detection rules |
| `siftsec plugins` | List external entry-point rule plugins (`--no-plugins` disables loading) |
| `siftsec version` | Print installed version |

Run `siftsec <command> --help` for flags. `ingest` flags:
`--sarif FILE` (repeatable), `--json [TOOL=]FILE` (repeatable), `--graph PATH`,
`--format sarif|json`, `--out PATH`, `--fail-on P0..P4`, `--force`.

---

## GitHub Action

Use the composite action directly from this repository (override
`siftsec-spec` to pin a version or install a local checkout with `.`):

```yaml
- uses: actions/checkout@v7

# Merge, deduplicate and gate third-party scanner SARIF
- uses: VasisthaVed/siftsec@main
  with:
    command: ingest
    sarif: modelaudit.sarif trivy.sarif agent-bom.sarif
    format: sarif
    output: siftsec-results.sarif
    fail-on: P1

# Or run a local AI-workload scan (no cloud credentials)
- uses: VasisthaVed/siftsec@main
  with:
    command: scan
    path: .
    format: sarif
    output: siftsec-scan.sarif
    fail-on: HIGH
```

Upload `output` with `github/codeql-action/upload-sarif` to surface results in
GitHub Code Scanning. The `action-smoke` CI job runs both modes on every PR.

---

## Quality gates & benchmarks

Every PR to `main` must pass `quality-and-tests` and `rust-gate-aggregate`, which cover:

- `ruff check .` and `ruff format --check siftsec tests`
- `mypy siftsec` (strict, 0 issues across 73 source files)
- `pytest --cov=siftsec`: **124 tests**, **87%** line coverage
- Rust: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --release` (**23 tests**), `cargo-deny`
- Determinism: 10-run byte-identical output across `RAYON_NUM_THREADS ∈ {1, 2, 4, 8}`
- Real fixtures + Hypothesis differential tests (Rust vs Python parity)
- Composite action smoke test (ingest + scan modes)

Benchmarks (`cargo bench --quick`, Windows 11 x64, Ryzen 7 5800XT, rustc 1.100.1 release build):

| Benchmark | Result | Budget |
|---|---|---|
| Dedup, 200 findings | **0.58 ms** | <= 5 ms |
| Reachability BFS, 1k nodes / 5k edges | **3.27 ms** | <= 40 ms |

Notes:

- `cargo-deny` runs in the Rust Gates workflow; `miri.yml` is intentionally
  disabled (`if: false`) until the Miri suite is wired; fuzz targets are present
  under `rust/siftsec-fuzz` but not yet run in CI.
- SARIF outputs were validated against the official SARIF 2.1.0 schema during
  release verification (not yet vendored as a CI step).
- Recorded real fixtures: **4 of 10 adapters** (ModelAudit, Trivy, Semgrep,
  agent-bom). The rest remain synthetic and are labelled as such in
  [`tests/fixtures/ingest/README.md`](tests/fixtures/ingest/README.md).

---

## Compatibility

- **Python:** 3.12+
- **Platforms:** linux-x86_64, macos-universal2 (x86_64 + arm64), windows-x64
- **Wheels:** `siftsec_core` `abi3-py312` extension wheel — one wheel per
  platform covers Python 3.12+
- **Rust:** 1.88+ (only needed for source builds; wheels need no toolchain)
- **Fallback:** pure-Python implementation when no wheel is available
  (byte-identical output)

---

## Limitations

- **Reachability is graph-based, not runtime.** siftsec reports paths that
  exist in the supplied graph; it cannot prove whether a process is running or
  whether an attacker has used a path.
- **You bring the graph.** `ingest --graph` consumes a `GraphPayload`; automatic
  graph construction from AWS IAM / security groups / VPC is not shipped yet
  ([`examples/graph.json`](examples/graph.json) shows the schema).
- **Not a scanner.** If you do not run ModelAudit, Trivy, Semgrep, agent-bom or
  similar tools, `ingest` has nothing to consume.
- **P4 is not "no risk".** It means the resource was not in the graph or had no
  witness path, so reachability is unknown.
- **Static analysis cannot detect semantic prompt-injection payloads** written
  in natural-language instructions (e.g. `SKILL.md` content); siftsec does not
  claim to.
- **Fixture coverage is partial.** 4 of 10 tool adapters have recorded real
  outputs; the rest are synthetic. Prowler's real fixture requires live AWS
  credentials.
- **Dedup is key-based.** Advisory IDs (CVE/GHSA/…) take precedence over CWE;
  two distinct rules sharing a CWE at the same location can still collapse
  (e.g. two Semgrep MD5 rules). A multi-key clustering pass is future work.
- **Suppressions/baselines apply to `scan`**, not yet to `ingest --fail-on`.
- **No PyPI, Docker image or signed release yet.** PyPI Trusted Publishing is
  the next release milestone.
- **Miri and fuzzing are not active in CI yet**; the workflows/targets are
  tracked but disabled or not wired.

---

## Documentation

| Document | What it covers |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Components, data flow, Rust/Python boundary |
| [docs/prioritization-rubric.md](docs/prioritization-rubric.md) | P0–P4 rubric and mitigations |
| [docs/threat-model.md](docs/threat-model.md) | Threat model and security invariants |
| [docs/research.md](docs/research.md) | Sources and citations behind design choices |
| [docs/detailed-roadmap.md](docs/detailed-roadmap.md) | Phase-by-phase roadmap and gaps |
| [docs/phases.md](docs/phases.md) | Phase history and shipped scope |
| [docs/prd.md](docs/prd.md) | Product requirements |
| [docs/siftsec-rules-catalog.md](docs/siftsec-rules-catalog.md) | Built-in detection rules |
| [docs/aws-iam-permissions.md](docs/aws-iam-permissions.md) | Required read-only AWS permissions |
| [docs/git-workflow.md](docs/git-workflow.md) | Branching, required checks, ruleset |
| [docs/dev-notes.md](docs/dev-notes.md) | Development notes |
| [tests/fixtures/ingest/README.md](tests/fixtures/ingest/README.md) | Fixture provenance and recording notes |

---

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md) — how to add a detection rule and run the
  full verification gate
- [SECURITY.md](SECURITY.md) — private disclosure via GitHub Security
  Advisories (48-hour acknowledgement target)
- [MIGRATION.md](MIGRATION.md) — `tensorguard` → `siftsec` rename breaking
  changes
- [action.yml](action.yml) — composite GitHub Action definition

Contributions are accepted under Apache-2.0 with DCO sign-off
(`git commit -s`).

---

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
