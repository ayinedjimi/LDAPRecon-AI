"""
LDAPRecon-AI - Command Line Interface
=======================================

CLI for performing Active Directory LDAP security audits.

Commands:
- audit    : Full security audit (users, groups, computers, delegation, trusts, GPOs)
- users    : Enumerate and assess user accounts
- groups   : Enumerate groups and privileged membership
- computers: Enumerate computer accounts
- delegation: Discover Kerberos delegation configurations
- score    : Compute security posture score
- report   : Generate audit reports

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr

DISCLAIMER: For authorized security auditing only.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Optional

from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ldaprecon_ai import __version__
from ldaprecon_ai.enumerator import LDAPEnumerator
from ldaprecon_ai.reporter import AuditReporter
from ldaprecon_ai.scorer import SecurityScorer

console = Console()
logger = logging.getLogger("ldaprecon_ai")

BANNER = r"""
  _     ____    _    ____  ____                          _    ___
 | |   |  _ \  / \  |  _ \|  _ \ ___  ___ ___  _ __    / \  |_ _|
 | |   | | | |/ _ \ | |_) | |_) / _ \/ __/ _ \| '_ \  / _ \  | |
 | |___| |_| / ___ \|  __/|  _ <  __/ (_| (_) | | | |/ ___ \ | |
 |_____|____/_/   \_\_|   |_| \_\___|\___\___/|_| |_/_/   \_\___|

          Active Directory LDAP Security Auditor v{version}
                By Ayi NEDJIMI - ayinedjimi-consultants.fr
    -------------------------------------------------------
    DISCLAIMER: For authorized security auditing only.
""".format(version=__version__)


def setup_logging(verbose: bool = False) -> None:
    """Configure logging with Rich handler."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True)],
    )


def create_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="ldaprecon-ai",
        description="LDAPRecon-AI - Active Directory LDAP Security Auditor",
        epilog="By Ayi NEDJIMI - https://ayinedjimi-consultants.fr",
    )
    parser.add_argument("--version", action="version", version=f"LDAPRecon-AI {__version__}")

    # Global connection args
    conn_group = parser.add_argument_group("Connection")
    conn_group.add_argument("-s", "--server", required=True, help="LDAP server hostname or IP")
    conn_group.add_argument("-d", "--domain", required=True, help="AD domain FQDN (e.g. corp.example.com)")
    conn_group.add_argument("-u", "--username", required=True, help="Username (DOMAIN\\\\user or user@domain)")
    conn_group.add_argument("-p", "--password", required=True, help="Password")
    conn_group.add_argument("--no-ssl", action="store_true", help="Use LDAP instead of LDAPS")
    conn_group.add_argument("--port", type=int, default=None, help="Override LDAP port")
    conn_group.add_argument("--base-dn", default=None, help="Override search base DN")

    # Options
    opts_group = parser.add_argument_group("Options")
    opts_group.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    opts_group.add_argument("--stale-days", type=int, default=90, help="Days before account is stale (default: 90)")
    opts_group.add_argument("--openai-key", default=None, help="OpenAI API key for LLM analysis")

    # Subcommands
    subparsers = parser.add_subparsers(dest="command", help="Audit command")

    # audit (full)
    audit_parser = subparsers.add_parser("audit", help="Full security audit")
    audit_parser.add_argument("-o", "--output", default="./reports", help="Output directory")
    audit_parser.add_argument("--format", choices=["all", "html", "json", "markdown"], default="all")

    # users
    users_parser = subparsers.add_parser("users", help="Enumerate user accounts")
    users_parser.add_argument("--risk-only", action="store_true", help="Show only accounts with risk flags")
    users_parser.add_argument("--min-score", type=float, default=0, help="Minimum risk score to display")

    # groups
    subparsers.add_parser("groups", help="Enumerate groups")

    # computers
    subparsers.add_parser("computers", help="Enumerate computers")

    # delegation
    subparsers.add_parser("delegation", help="Discover Kerberos delegations")

    # score
    score_parser = subparsers.add_parser("score", help="Compute security score")
    score_parser.add_argument("--json", action="store_true", dest="json_output", help="Output as JSON")

    # report
    report_parser = subparsers.add_parser("report", help="Generate reports from a previous audit")
    report_parser.add_argument("-o", "--output", default="./reports", help="Output directory")
    report_parser.add_argument("--format", choices=["all", "html", "json", "markdown"], default="all")

    return parser


def _connect(args: argparse.Namespace) -> LDAPEnumerator:
    """Create and connect an LDAPEnumerator from CLI args."""
    enumerator = LDAPEnumerator(
        server=args.server,
        domain=args.domain,
        username=args.username,
        password=args.password,
        use_ssl=not args.no_ssl,
        port=args.port,
        base_dn=args.base_dn,
        stale_days=args.stale_days,
    )
    console.print("[bold cyan]Connecting to LDAP server...[/]")
    if not enumerator.connect():
        console.print("[bold red]Connection failed. Check credentials and server.[/]")
        sys.exit(1)
    console.print("[bold green]Connected successfully.[/]")
    return enumerator


def cmd_audit(args: argparse.Namespace) -> None:
    """Execute a full security audit."""
    enumerator = _connect(args)
    try:
        result = enumerator.run_full_audit()

        scorer = SecurityScorer(openai_api_key=args.openai_key)
        score = scorer.score_audit(result)
        result.security_score = score

        # Display score
        _display_score(score)

        # Generate reports
        reporter = AuditReporter(result, score)
        paths = reporter.generate_all(args.output)

        console.print(Panel(
            "\n".join(f"[cyan]{fmt}[/]: {path}" for fmt, path in paths.items()),
            title="Reports Generated",
            border_style="green",
        ))

        # LLM analysis if available
        if args.openai_key:
            console.print("\n[bold cyan]Generating AI analysis...[/]")
            analysis = scorer.generate_llm_analysis(score, result)
            console.print(Panel(analysis, title="AI Analysis", border_style="cyan"))

    finally:
        enumerator.disconnect()


def cmd_users(args: argparse.Namespace) -> None:
    """Enumerate and display user accounts."""
    enumerator = _connect(args)
    try:
        groups = enumerator.enumerate_groups()
        users = enumerator.enumerate_users()

        if args.risk_only:
            users = [u for u in users if u.risk_flags]
        if args.min_score > 0:
            users = [u for u in users if u.risk_score >= args.min_score]

        users.sort(key=lambda u: u.risk_score, reverse=True)

        table = Table(title=f"User Accounts ({len(users)} results)", show_lines=True)
        table.add_column("Account", style="cyan")
        table.add_column("Enabled", justify="center")
        table.add_column("Admin", justify="center")
        table.add_column("Score", justify="right")
        table.add_column("Risk Flags")
        table.add_column("Pwd Last Set")

        for user in users[:100]:
            flags = ", ".join(user.risk_flags) if user.risk_flags else "-"
            score_style = "red" if user.risk_score >= 50 else ("yellow" if user.risk_score >= 20 else "green")
            table.add_row(
                user.sam_account_name,
                "[green]Yes[/]" if user.enabled else "[red]No[/]",
                "[red]Yes[/]" if user.is_admin else "No",
                f"[{score_style}]{user.risk_score:.0f}[/]",
                flags,
                user.pwd_last_set.strftime("%Y-%m-%d") if user.pwd_last_set else "N/A",
            )

        console.print(table)
    finally:
        enumerator.disconnect()


def cmd_groups(args: argparse.Namespace) -> None:
    """Enumerate and display groups."""
    enumerator = _connect(args)
    try:
        groups = enumerator.enumerate_groups()
        groups = enumerator.resolve_nested_groups(groups)

        table = Table(title=f"Groups ({len(groups)} total)", show_lines=True)
        table.add_column("Group", style="cyan")
        table.add_column("Members", justify="right")
        table.add_column("Nested", justify="right")
        table.add_column("Privileged", justify="center")
        table.add_column("Risk Flags")

        priv_groups = [g for g in groups if g.is_privileged]
        other_groups = [g for g in groups if not g.is_privileged and g.risk_flags]

        for group in priv_groups + other_groups:
            flags = ", ".join(group.risk_flags) if group.risk_flags else "-"
            table.add_row(
                group.sam_account_name,
                str(group.member_count),
                str(len(group.nested_members)),
                "[red]Yes[/]" if group.is_privileged else "No",
                flags,
            )

        console.print(table)
    finally:
        enumerator.disconnect()


def cmd_computers(args: argparse.Namespace) -> None:
    """Enumerate and display computer accounts."""
    enumerator = _connect(args)
    try:
        computers = enumerator.enumerate_computers()
        risk_computers = [c for c in computers if c.risk_flags]

        table = Table(title=f"Computers ({len(computers)} total, {len(risk_computers)} at risk)", show_lines=True)
        table.add_column("Computer", style="cyan")
        table.add_column("OS")
        table.add_column("DC", justify="center")
        table.add_column("Inactive Days", justify="right")
        table.add_column("Risk Flags")

        for comp in sorted(risk_computers, key=lambda c: len(c.risk_flags), reverse=True):
            flags = ", ".join(comp.risk_flags)
            table.add_row(
                comp.sam_account_name,
                comp.operating_system or "N/A",
                "[cyan]Yes[/]" if comp.is_dc else "No",
                str(comp.stale_days),
                flags,
            )

        console.print(table)
    finally:
        enumerator.disconnect()


def cmd_delegation(args: argparse.Namespace) -> None:
    """Discover and display Kerberos delegations."""
    enumerator = _connect(args)
    try:
        delegations = enumerator.enumerate_delegations()

        table = Table(title=f"Kerberos Delegations ({len(delegations)} found)", show_lines=True)
        table.add_column("Account", style="cyan")
        table.add_column("Type")
        table.add_column("Delegation")
        table.add_column("Protocol Trans.", justify="center")
        table.add_column("Risk Level")
        table.add_column("Targets")

        for deleg in delegations:
            risk_style = "red" if deleg.risk_level == "critical" else (
                "yellow" if deleg.risk_level == "high" else "cyan"
            )
            table.add_row(
                deleg.sam_account_name,
                deleg.object_type,
                deleg.delegation_type,
                "[red]Yes[/]" if deleg.protocol_transition else "No",
                f"[{risk_style}]{deleg.risk_level.upper()}[/]",
                ", ".join(deleg.targets[:3]),
            )

        console.print(table)
    finally:
        enumerator.disconnect()


def cmd_score(args: argparse.Namespace) -> None:
    """Compute and display security score."""
    enumerator = _connect(args)
    try:
        result = enumerator.run_full_audit()
        scorer = SecurityScorer(openai_api_key=args.openai_key)
        score = scorer.score_audit(result)

        if args.json_output:
            console.print_json(json.dumps(score.model_dump(), default=str, indent=2))
        else:
            _display_score(score)
    finally:
        enumerator.disconnect()


def _display_score(score) -> None:
    """Display the security score in a Rich panel."""
    color = "green" if score.overall_score >= 75 else ("yellow" if score.overall_score >= 50 else "red")

    score_text = Text()
    score_text.append(f"\n  Score: {score.overall_score}/100", style=f"bold {color}")
    score_text.append(f"  Grade: {score.grade}\n", style=f"bold {color}")
    score_text.append(f"\n  Findings: {score.total_findings} total\n")
    score_text.append(f"  Critical: {score.critical_findings}", style="red")
    score_text.append(f" | High: {score.high_findings}", style="yellow")
    score_text.append(f" | Medium: {score.medium_findings}", style="cyan")
    score_text.append(f" | Low: {score.low_findings}\n", style="blue")

    console.print(Panel(score_text, title=f"Security Score - {score.domain}", border_style=color))

    # Category breakdown
    table = Table(title="Category Scores", show_lines=True)
    table.add_column("Category", style="cyan")
    table.add_column("Score", justify="right")
    table.add_column("Findings", justify="right")

    for cat_name, cat_score in score.category_scores.items():
        cat_color = "green" if cat_score.score >= 75 else ("yellow" if cat_score.score >= 50 else "red")
        table.add_row(
            cat_name.title(),
            f"[{cat_color}]{cat_score.score}/100[/]",
            str(cat_score.findings_count),
        )

    console.print(table)


def main() -> None:
    """Main CLI entry point."""
    console.print(BANNER, style="bold cyan")

    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    setup_logging(verbose=args.verbose)

    command_map = {
        "audit": cmd_audit,
        "users": cmd_users,
        "groups": cmd_groups,
        "computers": cmd_computers,
        "delegation": cmd_delegation,
        "score": cmd_score,
        "report": cmd_audit,  # report reuses audit flow
    }

    handler = command_map.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
