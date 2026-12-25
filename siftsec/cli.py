# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import os
import sys
import time
from datetime import UTC, datetime
from enum import StrEnum
from importlib.metadata import entry_points
from pathlib import Path

import boto3
import typer
from botocore.exceptions import BotoCoreError
from rich.console import Console

# Trigger built-in rule auto-discovery (entry-point plugins stay deferred
# until after CLI parsing so --no-plugins can disable them)
import siftsec.rules  # noqa: F401
from siftsec import __version__
from siftsec._core_loader import parse_json_bounded
from siftsec.collectors.aws.client import AwsClientFactory, resolve_identity
from siftsec.collectors.aws.orchestrator import AwsOrchestrator
from siftsec.collectors.base import BaseCollector
from siftsec.collectors.gcp import GcpCollector
from siftsec.collectors.k8s import K8sCollector
from siftsec.collectors.local.mcp import LocalMcpCollector
from siftsec.collectors.local.models import LocalModelCollector
from siftsec.collectors.mock import MockCollector
from siftsec.config import settings
from siftsec.engine.context import ScanContext
from siftsec.engine.diff import diff_scans
from siftsec.engine.graph import evaluate_attack_paths
from siftsec.engine.models import CloudResource, CoverageGap, ScanSummary, Severity, Status
from siftsec.engine.runner import ScanRunner
from siftsec.engine.scoring import exit_code, posture_score
from siftsec.engine.suppressions import (
    apply_suppressions,
    load_baseline_fingerprints,
    load_suppressions,
)
from siftsec.errors import AISPMError
from siftsec.ingest import (
    index_findings,
    ingest_json_bytes,
    ingest_sarif_bytes,
    prioritize_findings,
)
from siftsec.ingest.models import GraphPayload, NormalizedFinding
from siftsec.ingest.sarif_output import build_merged_sarif
from siftsec.reporters.aibom import AIBOMReporter
from siftsec.reporters.console import ConsoleReporter
from siftsec.reporters.json_rep import JSONReporter
from siftsec.reporters.markdown import MarkdownReporter
from siftsec.reporters.sarif import SARIFReporter
from siftsec.rules.registry import registry
from siftsec.utils.debug_bundle import write_debug_bundle
from siftsec.utils.fs import atomic_write_secure
from siftsec.utils.logger import configure_logging

app = typer.Typer(
    name="siftsec",
    help="Siftsec (SIFTSEC): AI Security Posture Management Scanner CLI",
    no_args_is_help=True,
    add_completion=False,
)
err_console = Console(stderr=True)
out_console = Console()


def _print_machine_output(payload: str) -> None:
    """Print JSON/SARIF payloads without Rich markup or highlighting.

    Report payloads contain untrusted strings; Rich markup parsing could strip
    text or raise on sequences such as ``[/]``, corrupting machine output.
    """
    out_console.print(payload, soft_wrap=True, markup=False, highlight=False)


@app.callback()
def _main_callback(
    no_plugins: bool = typer.Option(
        False,
        "--no-plugins",
        help="Disable external entry-point rule/collector plugins (also SIFTSEC_NO_PLUGINS=1)",
    ),
) -> None:
    """Global CLI options, applied after parsing and before any command runs.

    Entry-point plugin discovery is deferred in ``siftsec.rules`` until first
    use, so setting the gate here (post-parse) reliably honours ``--no-plugins``
    even though ``siftsec.rules`` was imported at module load.
    """
    registry.set_plugins_enabled(not no_plugins)


class OutputFormat(StrEnum):
    console = "console"
    json = "json"
    sarif = "sarif"
    markdown = "markdown"


class SbomFormat(StrEnum):
    cyclonedx = "cyclonedx"
    spdx = "spdx"


class IngestFormat(StrEnum):
    sarif = "sarif"
    json = "json"


class _CompositeCollector(BaseCollector):
    def __init__(self, collectors: list[BaseCollector]) -> None:
        self._collectors = collectors

    def collect(self) -> list[CloudResource]:
        resources: list[CloudResource] = []
        for col in self._collectors:
            resources.extend(col.collect())
        return resources


class _PreCollectedCollector(BaseCollector):
    def __init__(self, items: list[CloudResource]) -> None:
        self._items = items

    def collect(self) -> list[CloudResource]:
        return self._items


def _known_services() -> set[str]:
    """Services with at least one registered rule (incl. lazy plugin rules)."""
    return {r.service.lower() for r in registry.get_rules()}


def _parse_and_validate_services(services: str | None) -> list[str] | None:
    """Parse ``--services`` and fail fast on unknown service names.

    Returns the normalised (lowercase) service list, or ``None`` when the flag
    was not supplied. Unknown names raise ``AISPMError`` (CLI exit 2) instead
    of silently producing an empty successful scan.
    """
    if services is None:
        return None
    selected = [s.strip().lower() for s in services.split(",") if s.strip()]
    if not selected:
        raise AISPMError("--services was supplied but contained no service names")
    known = _known_services()
    unknown = sorted(set(selected) - known)
    if unknown:
        raise AISPMError(
            f"Unknown --services value(s): {', '.join(unknown)}. "
            f"Known services: {', '.join(sorted(known))}"
        )
    return selected


def _warn_demo_mode() -> None:
    """Watermark demo/mock runs on stderr (report schemas have no demo field)."""
    err_console.print(
        "[yellow]DEMO MODE: scanning mock/demo resources only — output is "
        "watermarked demo data, NOT a real scan or compliance evidence.[/]"
    )


def _collect_target_resources(
    *,
    demo: bool,
    local: bool,
    aws: bool,
    gcp: bool,
    k8s: bool,
    path: list[Path],
    include_hf_cache: bool,
    gcp_project: str | None,
    kube_context: str | None,
    profile: str | None,
    ctx: ScanContext,
) -> tuple[list[CloudResource], list[CoverageGap]]:
    """Collect cloud, local, Kubernetes, or demo resources into a unified list."""
    has_real_target = local or aws or gcp or k8s
    if demo and has_real_target:
        raise AISPMError(
            "--demo cannot be combined with a real target (--local/--aws/--gcp/--k8s); "
            "refusing to silently ignore --demo"
        )
    if not has_real_target and not demo:
        raise AISPMError(
            "No target specified: pass --local, --aws, --gcp, or --k8s to scan real "
            "resources, or --demo explicitly for mock/demo data"
        )
    resources: list[CloudResource] = []
    coverage_gaps: list[CoverageGap] = []

    if local:
        for p in path:
            if not p.exists():
                raise AISPMError(f"Target path does not exist: {p}")
        collector: BaseCollector = _CompositeCollector(
            [
                LocalModelCollector(paths=path, include_hf_cache=include_hf_cache),
                LocalMcpCollector(paths=path),
            ]
        )
        resources.extend(collector.collect())

    if aws:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        factory = AwsClientFactory(session, settings)
        col_result = AwsOrchestrator(factory, settings).run(ctx)
        resources.extend(col_result.resources)
        coverage_gaps.extend(col_result.coverage_gaps)

    if gcp:
        gcp_res = GcpCollector(
            project_id=gcp_project, regions=ctx.regions, cfg=settings
        ).collect_with_gaps(ctx)
        resources.extend(gcp_res.resources)
        coverage_gaps.extend(gcp_res.coverage_gaps)

    if k8s:
        resources.extend(K8sCollector(kube_context=kube_context, cfg=settings).collect())

    if not (local or aws or gcp or k8s):
        # Only reachable with --demo: the no-target/no-demo case raises above.
        _warn_demo_mode()
        resources.extend(MockCollector().collect())

    return resources, coverage_gaps


@app.command()
def scan(
    demo: bool = typer.Option(False, "--demo", "-d", help="Run zero-credential demo simulation"),
    local: bool = typer.Option(
        False, "--local", "-l", help="Scan local model files and MCP configurations"
    ),
    aws: bool = typer.Option(False, "--aws", help="Scan live AWS environment via Boto3"),
    gcp: bool = typer.Option(False, "--gcp", help="Scan Google Cloud (Vertex AI & GCS)"),
    gcp_project: str | None = typer.Option(None, "--gcp-project", help="GCP project ID for --gcp"),
    k8s: bool = typer.Option(False, "--k8s", help="Scan Kubernetes GPU cluster (read-only)"),
    kube_context: str | None = typer.Option(
        None, "--kube-context", help="Kubernetes context name for --k8s"
    ),
    path: list[Path] = typer.Option(
        [Path(".")], "--path", "-p", help="Local path(s) to scan when --local is enabled"
    ),
    include_hf_cache: bool = typer.Option(
        False, "--include-hf-cache", help="Also scan ~/.cache/huggingface/hub in --local mode"
    ),
    regions: str = typer.Option(
        "us-east-1", "--regions", "-r", help="Comma-separated AWS regions or 'all'"
    ),
    profile: str | None = typer.Option(None, "--profile", help="AWS CLI named profile"),
    services: str | None = typer.Option(
        None, "--services", "-s", help="Comma-separated services to scan (e.g. s3,bedrock,mcp)"
    ),
    ai_only: bool = typer.Option(
        True, "--ai-only/--all-resources", help="Filter non-AI cloud resources"
    ),
    baseline: Path | None = typer.Option(
        None, "--baseline", "-b", help="Baseline JSON file of accepted finding fingerprints"
    ),
    suppressions: Path | None = typer.Option(
        None,
        "--suppressions",
        help="JSON list of suppression rules (rule_id, resource, reason, expires, owner)",
    ),
    fmt: OutputFormat = typer.Option(OutputFormat.console, "--format", "-f", help="Output format"),
    sbom: SbomFormat | None = typer.Option(
        None, "--sbom", help="Emit AI Bill of Materials (cyclonedx or spdx)"
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Output file path"),
    sarif: bool = typer.Option(False, "--sarif", help="Shortcut for --format sarif"),
    force: bool = typer.Option(False, "--force", help="Overwrite existing output file"),
    strict_coverage: bool = typer.Option(
        False, "--strict-coverage", help="Exit 3 if any collector permission gaps occur"
    ),
    fail_on: Severity = typer.Option(
        settings.default_fail_on,
        "--fail-on",
        help="Fail with exit code 1 if findings meet or exceed severity",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose debug logging"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Show only errors in logs"),
    log_json: bool = typer.Option(False, "--log-json", help="Emit structured JSON logs to stderr"),
    timings: bool = typer.Option(False, "--timings", help="Print per-phase timings to stderr"),
    debug_bundle: Path | None = typer.Option(
        None, "--debug-bundle", help="Write redacted diagnostics zip to PATH"
    ),
    no_plugins: bool = typer.Option(
        False, "--no-plugins", help="Disable external entry-point rule/collector plugins"
    ),
    correlate: bool = typer.Option(
        True, "--correlate/--no-correlate", help="Run multi-hop attack-path correlation"
    ),
) -> None:
    """Scan AI/ML workloads for security posture and threat misconfigurations."""
    configure_logging(verbose=verbose, quiet=quiet, json_logs=log_json)
    started_at = datetime.now(UTC)
    if no_plugins:
        # Scan-level --no-plugins (the global callback handles the pre-command form).
        registry.set_plugins_enabled(False)

    try:
        selected_services = _parse_and_validate_services(services)
        # Fail fast on missing/malformed explicit baseline/suppressions files,
        # before any collection work is done. Loader errors are AISPMError.
        baseline_fps = load_baseline_fingerprints(baseline)
        suppression_rules = load_suppressions(suppressions)
        region_list = [r.strip() for r in regions.split(",") if r.strip()]
        ctx = ScanContext(
            regions=region_list,
            services=selected_services,
            fail_on=fail_on,
            ai_only=ai_only,
            profile=profile,
            gcp_project=gcp_project,
        )

        t0 = time.perf_counter()
        resources, coverage_gaps = _collect_target_resources(
            demo=demo,
            local=local,
            aws=aws,
            gcp=gcp,
            k8s=k8s,
            path=path,
            include_hf_cache=include_hf_cache,
            gcp_project=gcp_project,
            kube_context=kube_context,
            profile=profile,
            ctx=ctx,
        )
        t_collect = time.perf_counter() - t0

        t1 = time.perf_counter()
        raw_findings = ScanRunner(collector=_PreCollectedCollector(resources), context=ctx).run()
        if correlate:
            raw_findings.extend(evaluate_attack_paths(resources))
        t_eval = time.perf_counter() - t1
        findings = apply_suppressions(
            raw_findings, suppression_rules, baseline_fingerprints=baseline_fps
        )
        phase_timings = {
            "collect_seconds": round(t_collect, 4),
            "evaluate_seconds": round(t_eval, 4),
        }
        if timings:
            err_console.print(
                f"[dim]Timings: collect={phase_timings['collect_seconds']}s "
                f"evaluate={phase_timings['evaluate_seconds']}s[/]"
            )
        if debug_bundle is not None:
            write_debug_bundle(
                debug_bundle,
                cfg=settings,
                coverage_gaps=coverage_gaps,
                timings=phase_timings,
            )
            err_console.print(f"[green]Debug bundle saved to {debug_bundle}[/]")
        finished_at = datetime.now(UTC)
        summary = ScanSummary(
            total_resources=len(resources),
            ai_resources=sum(1 for r in resources if r.is_ai_workload),
            findings=findings,
            posture_score=posture_score(findings, settings.severity_weights),
            coverage_gaps=coverage_gaps,
            started_at=started_at,
            finished_at=finished_at,
            tool_version=__version__,
            demo=demo,
        )

        active_fmt = OutputFormat.sarif if sarif else fmt
        if sbom is SbomFormat.cyclonedx:
            payload = AIBOMReporter().export_cyclonedx(resources, demo=demo)
        elif sbom is SbomFormat.spdx:
            payload = AIBOMReporter().export_spdx(resources, demo=demo)
        elif active_fmt is OutputFormat.json:
            payload = JSONReporter().export(summary)
        elif active_fmt is OutputFormat.sarif:
            payload = SARIFReporter().export(findings, demo=demo)
        elif active_fmt is OutputFormat.markdown:
            payload = MarkdownReporter().export(summary)
        else:
            payload = ""
            ConsoleReporter().render(findings)

        if output:
            out_text = payload or JSONReporter().export(summary)
            atomic_write_secure(output, out_text, force=force)
            err_console.print(f"[green]Report saved to {output}[/]")
        elif payload:
            _print_machine_output(payload)

        code = exit_code(
            findings,
            fail_on,
            strict_coverage=strict_coverage,
            coverage_gaps_count=len(coverage_gaps),
        )
        if code != 0:
            raise typer.Exit(code=code)
    except AISPMError as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc


@app.command("doctor")
def doctor(
    profile: str | None = typer.Option(None, "--profile", help="AWS CLI named profile"),
    region: str = typer.Option("us-east-1", "--region", help="AWS region to probe"),
    skip_aws: bool = typer.Option(
        False, "--skip-aws", help="Skip the AWS credential probe and exit 0 without AWS"
    ),
) -> None:
    """Check Python environment, AWS credentials, and read-only collector readiness."""
    configure_logging()
    out_console.print(f"[bold cyan]Siftsec Doctor[/] (v{__version__})")
    out_console.print(f" • Python: {sys.version.split()[0]}")
    out_console.print(f" • Registered rules: {len(registry.get_rules())}")

    k8s_ready = importlib.util.find_spec("kubernetes") is not None
    gcp_ready = (
        importlib.util.find_spec("google") is not None
        and importlib.util.find_spec("google.cloud.storage") is not None
    )
    out_console.print(
        f" • Optional K8s extra: {'[green]installed[/]' if k8s_ready else '[yellow]not installed (siftsec[k8s])[/]'}"
    )
    out_console.print(
        f" • Optional GCP extra: {'[green]installed[/]' if gcp_ready else '[yellow]not installed (siftsec[gcp])[/]'}"
    )

    if skip_aws:
        out_console.print(" • AWS Identity: [dim]skipped (--skip-aws)[/]")
        return

    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        factory = AwsClientFactory(session, settings)
        identity = resolve_identity(factory)
        out_console.print(
            f" • AWS Identity: [green]{identity.arn}[/] (partition={identity.partition})"
        )
    except (AISPMError, BotoCoreError) as exc:
        out_console.print(f" • AWS Identity: [yellow]Not configured ({exc})[/]")
        err_console.print(
            "[red]error:[/] AWS is not configured; doctor exits nonzero "
            "(pass --skip-aws to skip the AWS probe)"
        )
        raise typer.Exit(code=1) from exc

    probes = [
        ("s3", "list_buckets", {}),
        ("sagemaker", "list_notebook_instances", {}),
        ("bedrock", "list_guardrails", {}),
        ("ecr", "describe_repositories", {}),
        ("opensearch", "list_domain_names", {}),
        ("ec2", "describe_security_groups", {"MaxResults": 5}),
    ]
    for svc, method, kw in probes:
        try:
            client = factory.client(svc, region=region)
            getattr(client, method)(**kw)
            out_console.print(f" • [green]OK[/] {svc}.{method}")
        except Exception as exc:  # noqa: BLE001
            out_console.print(f" • [yellow]GAP[/] {svc}.{method}: {type(exc).__name__}")


@app.command("list-rules")
def list_rules() -> None:
    """List all registered SIFTSEC detection rules."""
    rules = registry.get_rules()
    out_console.print(f"[bold cyan]Registered SIFTSEC Rules ({len(rules)} total):[/]\n")
    for r in rules:
        out_console.print(f" • [bold yellow]{r.rule_id}[/]: [white]{r.title}[/] [{r.severity}]")


@app.command("baseline-create")
def baseline_create(
    demo: bool = typer.Option(False, "--demo", "-d", help="Create baseline from demo scan"),
    local: bool = typer.Option(False, "--local", "-l", help="Create baseline from local scan"),
    aws: bool = typer.Option(False, "--aws", help="Create baseline from AWS scan"),
    gcp: bool = typer.Option(False, "--gcp", help="Create baseline from GCP scan"),
    gcp_project: str | None = typer.Option(None, "--gcp-project", help="GCP project ID"),
    k8s: bool = typer.Option(False, "--k8s", help="Create baseline from Kubernetes GPU scan"),
    kube_context: str | None = typer.Option(None, "--kube-context", help="Kubernetes context"),
    path: list[Path] = typer.Option([Path(".")], "--path", "-p", help="Local path(s) to scan"),
    regions: str = typer.Option("us-east-1", "--regions", "-r", help="AWS regions"),
    profile: str | None = typer.Option(None, "--profile", help="AWS CLI named profile"),
    output: Path = typer.Option(
        Path(".siftsec-baseline.json"),
        "--output",
        "-o",
        help="Destination baseline file path",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite existing baseline file"),
) -> None:
    """Snapshot current FAILED finding fingerprints into an accepted baseline file."""
    configure_logging()
    try:
        ctx = ScanContext(
            regions=[r.strip() for r in regions.split(",") if r.strip()],
            profile=profile,
            gcp_project=gcp_project,
        )
        resources, _ = _collect_target_resources(
            demo=demo,
            local=local,
            aws=aws,
            gcp=gcp,
            k8s=k8s,
            path=path,
            include_hf_cache=False,
            gcp_project=gcp_project,
            kube_context=kube_context,
            profile=profile,
            ctx=ctx,
        )
        findings = ScanRunner(collector=_PreCollectedCollector(resources), context=ctx).run()
        fingerprints = sorted({f.fingerprint for f in findings if f.status == Status.FAILED})
        payload = json.dumps(
            {
                "version": 1,
                "demo": demo,
                "generated_at": datetime.now(UTC).isoformat(),
                "fingerprints": fingerprints,
            },
            indent=2,
        )
        atomic_write_secure(output, payload, force=force)
        out_console.print(
            f"[green]Baseline saved to {output}[/] ({len(fingerprints)} fingerprints)"
        )
    except AISPMError as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc


@app.command("mcp-lock")
def mcp_lock(
    path: list[Path] = typer.Option(
        [Path(".")], "--path", "-p", help="Local path(s) to inspect for MCP configs"
    ),
    output: Path = typer.Option(
        Path(".siftsec-lock.json"),
        "--output",
        "-o",
        help="Destination MCP lockfile path",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite existing lockfile"),
) -> None:
    """Generate a SHA-256 integrity lockfile for discovered MCP server definitions."""
    configure_logging()
    try:
        for p in path:
            if not p.exists():
                raise AISPMError(f"Target path does not exist: {p}")
        resources = LocalMcpCollector(paths=path).collect()
        lock_dir = output.parent.resolve()
        configs: dict[str, dict[str, str]] = {}
        locked_servers: list[dict[str, str]] = []
        for res in sorted(resources, key=lambda r: r.arn):
            digest = res.metadata.get("definition_sha256")
            config_path = res.metadata.get("config_path")
            if not isinstance(digest, str) or not isinstance(config_path, str):
                continue
            try:
                key = Path(os.path.relpath(Path(config_path), lock_dir)).as_posix()
            except ValueError:
                key = Path(config_path).as_posix()
            configs.setdefault(key, {})[res.name] = digest
            locked_servers.append(
                {
                    "resource_id": res.arn,
                    "server_name": res.name,
                    "config": key,
                    "sha256": digest,
                }
            )
        payload = json.dumps(
            {
                "version": 1,
                "generated_at": datetime.now(UTC).isoformat(),
                "configs": {k: dict(sorted(v.items())) for k, v in sorted(configs.items())},
                "servers": locked_servers,
            },
            indent=2,
        )
        atomic_write_secure(output, payload, force=force)
        out_console.print(
            f"[green]MCP lockfile saved to {output}[/] ({len(locked_servers)} servers)"
        )
    except AISPMError as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc


@app.command("diff")
def diff_cmd(
    old_report: Path = typer.Argument(..., help="Baseline JSON report path"),
    new_report: Path = typer.Argument(..., help="Latest JSON report path"),
    fail_on_new: bool = typer.Option(
        False, "--fail-on-new", help="Exit 1 if any new failed findings were introduced"
    ),
) -> None:
    """Compare two Siftsec JSON reports by fingerprint (added, fixed, severity drift)."""
    configure_logging()
    try:
        if not old_report.exists():
            raise AISPMError(f"Old report not found: {old_report}")
        if not new_report.exists():
            raise AISPMError(f"New report not found: {new_report}")
        res = diff_scans(old_report, new_report)
        payload = {
            "added_count": len(res.added),
            "fixed_count": len(res.fixed),
            "unchanged_count": res.unchanged_count,
            "changed_severity_count": len(res.changed_severity),
            "added": res.added,
            "fixed": res.fixed,
            "changed_severity": res.changed_severity,
        }
        _print_machine_output(json.dumps(payload, indent=2))
        if fail_on_new and res.added:
            raise typer.Exit(code=1)
    except AISPMError as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc


@app.command("report-compliance")
def report_compliance(
    framework: str = typer.Option(
        "owasp-llm",
        "--framework",
        "-f",
        help="Framework mapping: owasp-llm, mitre-atlas, or nist-ai-rmf",
    ),
    demo: bool = typer.Option(
        False,
        "--demo/--no-demo",
        help="Evaluate against explicit demo/mock resources (watermarked, not real evidence)",
    ),
    local: bool = typer.Option(False, "--local", "-l", help="Evaluate against local scan"),
    aws: bool = typer.Option(False, "--aws", help="Evaluate against live AWS environment"),
    gcp: bool = typer.Option(False, "--gcp", help="Evaluate against Google Cloud"),
    gcp_project: str | None = typer.Option(None, "--gcp-project", help="GCP project ID for --gcp"),
    k8s: bool = typer.Option(False, "--k8s", help="Evaluate against Kubernetes GPU cluster"),
    kube_context: str | None = typer.Option(
        None, "--kube-context", help="Kubernetes context name for --k8s"
    ),
    path: list[Path] = typer.Option(
        [Path(".")], "--path", "-p", help="Local path(s) to scan when --local is enabled"
    ),
    regions: str = typer.Option("us-east-1", "--regions", "-r", help="AWS regions or 'all'"),
    profile: str | None = typer.Option(None, "--profile", help="AWS CLI named profile"),
) -> None:
    """Export compliance control evidence summary (evidence support, not certification).

    Requires a real target (``--local``/``--aws``/``--gcp``/``--k8s``) or an
    explicit ``--demo``; mock data is never silently presented as compliance.
    """
    configure_logging()
    # Validate the framework BEFORE any scanning/collection work.
    attr_map = {
        "owasp-llm": "owasp_llm",
        "mitre-atlas": "mitre_atlas",
        "nist-ai-rmf": "nist_ai_rmf",
    }
    attr_name = attr_map.get(framework.lower())
    if not attr_name:
        err_console.print(f"[red]Unsupported framework:[/] {framework}")
        raise typer.Exit(code=2)

    has_real_target = local or aws or gcp or k8s
    try:
        if demo and has_real_target:
            raise AISPMError(
                "--demo cannot be combined with a real target "
                "(--local/--aws/--gcp/--k8s); refusing to silently ignore --demo"
            )
        if has_real_target:
            ctx = ScanContext(
                regions=[r.strip() for r in regions.split(",") if r.strip()],
                profile=profile,
                gcp_project=gcp_project,
            )
            resources, _gaps = _collect_target_resources(
                demo=False,
                local=local,
                aws=aws,
                gcp=gcp,
                k8s=k8s,
                path=path,
                include_hf_cache=False,
                gcp_project=gcp_project,
                kube_context=kube_context,
                profile=profile,
                ctx=ctx,
            )
            findings = ScanRunner(collector=_PreCollectedCollector(resources), context=ctx).run()
        elif demo:
            _warn_demo_mode()
            resources = MockCollector().collect()
            findings = ScanRunner(
                collector=_PreCollectedCollector(resources), context=ScanContext()
            ).run()
        else:
            raise AISPMError(
                "report-compliance requires a real target "
                "(--local/--aws/--gcp/--k8s) or an explicit --demo; refusing to "
                "scan mock data silently as compliance evidence"
            )
    except AISPMError as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    controls: dict[str, dict[str, int]] = {}
    for f in findings:
        tags: list[str] = getattr(f, attr_name, [])
        for ctrl in tags:
            bucket = controls.setdefault(ctrl, {"passed": 0, "failed": 0, "other": 0})
            if f.status == Status.PASSED:
                bucket["passed"] += 1
            elif f.status == Status.FAILED:
                bucket["failed"] += 1
            else:
                bucket["other"] += 1

    payload: dict[str, object] = {
        "framework": framework.lower(),
        "demo": demo and not has_real_target,
        "disclaimer": "Automated posture evidence support; not formal certification.",
        "controls": dict(sorted(controls.items())),
    }
    if demo and not has_real_target:
        payload["warning"] = (
            "DEMO/MOCK DATA ONLY: controls below were evaluated against mock "
            "resources and are not real compliance evidence."
        )
    _print_machine_output(json.dumps(payload, indent=2))


def _infer_json_tool(path: Path) -> str:
    """Best-effort scanner name from a native JSON findings filename."""
    stem = path.stem.lower()
    for key in ("prowler", "modelaudit", "mcpvuln", "agent-bom", "agent_bom", "agent-audit"):
        if key in stem:
            return "agent-bom" if key == "agent_bom" else key
    return "generic"


def _parse_json_source(spec: str) -> tuple[str, Path]:
    """Parse ``TOOL=PATH`` or ``PATH`` (tool inferred from filename) for --json."""
    if "=" in spec:
        tool, _, raw_path = spec.partition("=")
        path = Path(raw_path.strip())
        source_tool = tool.strip() or _infer_json_tool(path)
    else:
        path = Path(spec)
        source_tool = _infer_json_tool(path)
    if not path.is_file():
        raise AISPMError(f"JSON file not found: {path}")
    return source_tool, path


@app.command("ingest")
def ingest(
    sarif_files: list[Path] = typer.Option(
        [],
        "--sarif",
        help="SARIF 2.1.0 file to ingest (repeatable)",
    ),
    json_files: list[str] = typer.Option(
        [],
        "--json",
        help="Native JSON findings file, optionally TOOL=PATH (repeatable)",
    ),
    graph: Path | None = typer.Option(
        None,
        "--graph",
        help="GraphPayload JSON (schema=1) for reachability and P0-P4 prioritization",
    ),
    fmt: IngestFormat = typer.Option(
        IngestFormat.sarif,
        "--format",
        "-f",
        help="Output format: merged sarif or prioritized json",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Write the merged output to this file instead of stdout",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit 1 if any finding is at or above this priority (P0-P4)",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing --out file"),
) -> None:
    """Merge SARIF files, deduplicate findings, and optionally rank them P0-P4."""
    configure_logging()
    try:
        if not sarif_files and not json_files:
            raise AISPMError("At least one --sarif or --json file is required")
        for path in sarif_files:
            if not path.is_file():
                raise AISPMError(f"SARIF file not found: {path}")

        threshold: str | None = None
        if fail_on is not None:
            threshold = fail_on.strip().upper()
            if threshold not in ("P0", "P1", "P2", "P3", "P4"):
                raise AISPMError("--fail-on must be one of P0, P1, P2, P3, P4")

        graph_payload: GraphPayload | None = None
        if graph is not None:
            if not graph.is_file():
                raise AISPMError(f"Graph file not found: {graph}")
            parsed = parse_json_bounded(graph.read_bytes())
            if not isinstance(parsed, dict):
                raise AISPMError("Graph file must contain a JSON object (GraphPayload schema=1)")
            graph_payload = GraphPayload.model_validate(parsed)

        normalized: list[NormalizedFinding] = []
        for path in sarif_files:
            normalized.extend(ingest_sarif_bytes(path.read_bytes()))
        for spec in json_files:
            source_tool, json_path = _parse_json_source(spec)
            normalized.extend(ingest_json_bytes(json_path.read_bytes(), source_tool=source_tool))
        findings = index_findings(normalized)
        records = prioritize_findings(findings, graph_payload=graph_payload)

        if fmt is IngestFormat.json:
            priority_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0}
            for record in records:
                priority_counts[record.priority] += 1
            envelope: dict[str, object] = {
                "schema": 1,
                "input_files": len(sarif_files) + len(json_files),
                "finding_count": len(records),
                "priorities": priority_counts,
                "findings": [r.model_dump(mode="json", by_alias=True) for r in records],
            }
            payload = json.dumps(envelope, indent=2)
        else:
            # Only annotate SARIF with priorities when a graph was actually given;
            # otherwise every finding would be labelled P4 (reachability unknown).
            payload = build_merged_sarif(findings, records if graph_payload is not None else None)

        if out is not None:
            atomic_write_secure(out, payload, force=force)
            err_console.print(f"[green]Wrote {len(records)} findings to {out}[/]")
        else:
            _print_machine_output(payload)

        if threshold is not None:
            rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
            if any(rank[r.priority] <= rank[threshold] for r in records):
                raise typer.Exit(code=1)
    except AISPMError as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc
    except (ValueError, OSError) as exc:
        err_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=2) from exc


@app.command("plugins")
def list_plugins() -> None:
    """List external entry-point rule and collector plugins."""
    found = False
    for group in ("siftsec.rules", "siftsec.collectors"):
        for ep in entry_points(group=group):
            found = True
            out_console.print(f" • [{group}] {ep.name} -> {ep.value}")
    if not found:
        out_console.print("No external Siftsec plugins installed.")


@app.command("version")
def version() -> None:
    """Show installed Siftsec version."""
    out_console.print(f"siftsec {__version__}")


if __name__ == "__main__":
    app()
