# SPDX-License-Identifier: Apache-2.0
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from siftsec.config import settings
from siftsec.engine.models import Finding, Severity, Status
from siftsec.engine.scoring import posture_score


class ConsoleReporter:
    """Renders responsive Rich terminal audit tables and remediation panels."""

    def __init__(self) -> None:
        self.console = Console()

    def calculate_score(self, findings: list[Finding]) -> int | None:
        return posture_score(findings, settings.severity_weights)

    def render(self, findings: list[Finding]) -> None:
        score = self.calculate_score(findings)
        if score is None:
            score_display = Text("N/A", style="yellow bold")
            color = "yellow"
        else:
            color = "green" if score >= 80 else "yellow" if score >= 50 else "red"
            score_display = Text(f"{score}/100", style=f"{color} bold")

        passed_count = sum(1 for f in findings if f.status is Status.PASSED)
        failed_count = sum(1 for f in findings if f.status is Status.FAILED)
        error_count = sum(1 for f in findings if f.status is Status.ERROR)

        # Text objects are never parsed as Rich markup, so untrusted values
        # (app name, rule/resource text) cannot inject styling or crash on '['.
        header = Text()
        header.append("AI Security Posture Score:", style="bold white")
        header.append(" ")
        header.append_text(score_display)
        header.append("  |  ")
        header.append("Passed:", style="green")
        header.append(f" {passed_count}  |  ")
        header.append("Failed:", style="red")
        header.append(f" {failed_count}  |  ")
        header.append("Errors:", style="yellow")
        header.append(f" {error_count}  |  ")
        header.append("Total:", style="cyan")
        header.append(f" {len(findings)}")

        self.console.print()
        self.console.print(
            Panel(
                header,
                title=Text(f"🛡️  {settings.app_name} Security Audit Report", style="bold magenta"),
                border_style=color,
            )
        )

        table = Table(
            title="Security Findings Summary",
            show_header=True,
            header_style="bold cyan",
            expand=True,
        )
        table.add_column("Status", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Rule ID", no_wrap=True)
        table.add_column("Resource", ratio=2, overflow="ellipsis")
        table.add_column("Framework / Threat", ratio=2, overflow="ellipsis")

        for f in findings:
            st_color = (
                "red bold"
                if f.status is Status.FAILED
                else "yellow bold"
                if f.status is Status.ERROR
                else "green"
            )
            sev_color = (
                "red bold"
                if f.severity is Severity.CRITICAL
                else "yellow bold"
                if f.severity is Severity.HIGH
                else "blue"
            )

            threats = ", ".join(f.mitre_atlas + f.owasp_llm) or "—"
            table.add_row(
                Text(str(f.status), style=st_color),
                Text(str(f.severity), style=sev_color),
                Text(f.rule_id),
                Text(f.resource_id),
                Text(threats),
            )

        self.console.print(table)
        self.console.print()

        failed_findings = [f for f in findings if f.status is Status.FAILED]
        if failed_findings:
            self.console.print("[bold red]Actionable Remediation Guidance:[/]")
            for f in failed_findings:
                body = Text()
                body.append(f.message, style="bold white")
                body.append("\n\n")
                body.append("Remediation:", style="bold green")
                body.append(" ")
                body.append(f.remediation, style="yellow")
                body.append("\n")
                body.append("Threat Mapping:", style="cyan")
                body.append(f" MITRE: {f.mitre_atlas} | OWASP: {f.owasp_llm}")
                self.console.print(
                    Panel(
                        body,
                        title=Text(f"[{f.severity}] {f.rule_id}: {f.rule_title}"),
                        border_style="red" if f.severity is Severity.CRITICAL else "yellow",
                    )
                )
