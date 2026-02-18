"""
LDAPRecon-AI - Audit Report Generator
=======================================

Generates comprehensive audit reports in multiple formats:
- HTML with sortable tables and risk charts
- JSON structured output
- Markdown
- CSV export
- Executive summary with top 10 recommendations

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr

DISCLAIMER: For authorized security auditing only.
"""

from __future__ import annotations

import csv
import datetime
import io
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ldaprecon_ai.models import AuditResult, SecurityScore

logger = logging.getLogger("ldaprecon_ai.reporter")


class AuditReporter:
    """
    Generates audit reports from LDAPRecon-AI scan results.

    Supports HTML, JSON, Markdown, and CSV output formats.
    """

    def __init__(self, result: AuditResult, score: Optional[SecurityScore] = None) -> None:
        self.result = result
        self.score = score

    def generate_all(self, output_dir: str, base_name: Optional[str] = None) -> Dict[str, str]:
        """
        Generate reports in all supported formats.

        Returns a dict mapping format name to file path.
        """
        os.makedirs(output_dir, exist_ok=True)
        name = base_name or f"ldaprecon_{self.result.domain}_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        paths: Dict[str, str] = {}

        html_path = os.path.join(output_dir, f"{name}.html")
        self.generate_html(html_path)
        paths["html"] = html_path

        json_path = os.path.join(output_dir, f"{name}.json")
        self.generate_json(json_path)
        paths["json"] = json_path

        md_path = os.path.join(output_dir, f"{name}.md")
        self.generate_markdown(md_path)
        paths["markdown"] = md_path

        csv_path = os.path.join(output_dir, f"{name}_users.csv")
        self.generate_csv_users(csv_path)
        paths["csv_users"] = csv_path

        csv_comp_path = os.path.join(output_dir, f"{name}_computers.csv")
        self.generate_csv_computers(csv_comp_path)
        paths["csv_computers"] = csv_comp_path

        logger.info("Generated reports in %s: %s", output_dir, ", ".join(paths.keys()))
        return paths

    # ------------------------------------------------------------------
    # HTML Report
    # ------------------------------------------------------------------

    def generate_html(self, output_path: str) -> None:
        """Generate a comprehensive HTML report with sortable tables."""
        html = self._build_html()
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info("HTML report written to %s", output_path)

    def _build_html(self) -> str:
        """Build the full HTML report string."""
        score = self.score
        result = self.result
        stats = result.raw_stats

        score_color = "#27ae60" if score and score.overall_score >= 75 else (
            "#f39c12" if score and score.overall_score >= 50 else "#e74c3c"
        )

        grade_display = score.grade if score else "N/A"
        score_display = score.overall_score if score else "N/A"

        # Category bars
        category_bars = ""
        if score:
            for cat_name, cat_score in score.category_scores.items():
                bar_color = "#27ae60" if cat_score.score >= 75 else (
                    "#f39c12" if cat_score.score >= 50 else "#e74c3c"
                )
                category_bars += f"""
                <div class="category-row">
                    <span class="cat-name">{cat_name.title()}</span>
                    <div class="bar-bg">
                        <div class="bar-fill" style="width:{cat_score.score}%;background:{bar_color};">
                            {cat_score.score}%
                        </div>
                    </div>
                </div>"""

        # Risk users table rows
        risk_users = sorted(
            [u for u in result.users if u.risk_flags],
            key=lambda u: u.risk_score,
            reverse=True,
        )[:50]

        user_rows = ""
        for user in risk_users:
            flags_html = " ".join(
                f'<span class="badge badge-{"critical" if f in ("PASSWORD_NOT_REQUIRED","UNCONSTRAINED_DELEGATION","DES_ONLY_ENCRYPTION","KERBEROASTABLE_ADMIN","PROTOCOL_TRANSITION") else "high" if f in ("KERBEROASTABLE","ASREP_ROASTABLE") else "medium"}">{f}</span>'
                for f in user.risk_flags
            )
            user_rows += f"""
            <tr>
                <td>{_html_escape(user.sam_account_name)}</td>
                <td>{"Yes" if user.enabled else "No"}</td>
                <td>{"Yes" if user.is_admin else "No"}</td>
                <td>{user.risk_score:.0f}</td>
                <td>{flags_html}</td>
                <td>{user.pwd_last_set.strftime("%Y-%m-%d") if user.pwd_last_set else "N/A"}</td>
            </tr>"""

        # Delegation table rows
        deleg_rows = ""
        for deleg in result.delegations:
            risk_class = "critical" if deleg.risk_level == "critical" else (
                "high" if deleg.risk_level == "high" else "medium"
            )
            deleg_rows += f"""
            <tr>
                <td>{_html_escape(deleg.sam_account_name)}</td>
                <td>{deleg.object_type}</td>
                <td><span class="badge badge-{risk_class}">{deleg.delegation_type}</span></td>
                <td>{"Yes" if deleg.protocol_transition else "No"}</td>
                <td>{", ".join(deleg.targets[:5])}</td>
                <td>{deleg.risk_reason}</td>
            </tr>"""

        # Recommendations list
        rec_html = ""
        if score and score.top_recommendations:
            for i, rec in enumerate(score.top_recommendations, 1):
                severity = "critical" if "[CRITICAL]" in rec else (
                    "high" if "[HIGH]" in rec else "medium"
                )
                rec_html += f'<li class="rec-{severity}">{_html_escape(rec)}</li>'

        # Computer risk rows
        risk_computers = [c for c in result.computers if c.risk_flags]
        comp_rows = ""
        for comp in risk_computers[:30]:
            flags_html = " ".join(
                f'<span class="badge badge-high">{f}</span>' for f in comp.risk_flags
            )
            comp_rows += f"""
            <tr>
                <td>{_html_escape(comp.sam_account_name)}</td>
                <td>{_html_escape(comp.operating_system or "N/A")}</td>
                <td>{"Yes" if comp.is_dc else "No"}</td>
                <td>{comp.stale_days}d</td>
                <td>{flags_html}</td>
            </tr>"""

        # Trust rows
        trust_rows = ""
        for trust in result.trusts:
            flags_html = " ".join(
                f'<span class="badge badge-critical">{f}</span>' for f in trust.risk_flags
            )
            trust_rows += f"""
            <tr>
                <td>{_html_escape(trust.trust_partner)}</td>
                <td>{trust.trust_direction_name}</td>
                <td>{trust.trust_type_name}</td>
                <td>{"Yes" if trust.sid_filtering_enabled else '<b style="color:red;">No</b>'}</td>
                <td>{flags_html}</td>
            </tr>"""

        # Password policy summary
        pp_html = "N/A"
        if result.password_policy:
            pp = result.password_policy
            pp_html = f"""
            <table class="data-table">
                <tr><td>Minimum Password Length</td><td><b>{pp.min_password_length}</b></td><td>{"OK" if pp.min_password_length >= 14 else "WEAK"}</td></tr>
                <tr><td>Password Complexity</td><td><b>{"Enabled" if pp.complexity_enabled else "DISABLED"}</b></td><td>{"OK" if pp.complexity_enabled else "WEAK"}</td></tr>
                <tr><td>Password History</td><td><b>{pp.password_history_length}</b></td><td>{"OK" if pp.password_history_length >= 12 else "WEAK"}</td></tr>
                <tr><td>Max Password Age</td><td><b>{pp.max_password_age_days} days</b></td><td>{"OK" if 0 < pp.max_password_age_days <= 365 else "WEAK"}</td></tr>
                <tr><td>Lockout Threshold</td><td><b>{pp.lockout_threshold}</b></td><td>{"OK" if 0 < pp.lockout_threshold <= 10 else "WEAK"}</td></tr>
                <tr><td>Reversible Encryption</td><td><b>{"ENABLED" if pp.reversible_encryption else "Disabled"}</b></td><td>{"CRITICAL" if pp.reversible_encryption else "OK"}</td></tr>
                <tr><td>Fine-Grained Policies</td><td><b>{pp.fine_grained_policies_count}</b></td><td>Info</td></tr>
            </table>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LDAPRecon-AI Audit Report - {_html_escape(result.domain)}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #1a1a2e; color: #e0e0e0; line-height: 1.6; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
    h1 {{ color: #00d4ff; text-align: center; margin: 20px 0; font-size: 2em; }}
    h2 {{ color: #00d4ff; border-bottom: 2px solid #00d4ff; padding-bottom: 8px; margin: 30px 0 15px; }}
    h3 {{ color: #89cff0; margin: 15px 0 10px; }}
    .score-box {{ text-align: center; padding: 30px; background: #16213e; border-radius: 12px; margin: 20px 0; border: 2px solid {score_color}; }}
    .score-number {{ font-size: 4em; font-weight: bold; color: {score_color}; }}
    .score-grade {{ font-size: 2em; color: {score_color}; }}
    .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
    .stat-card {{ background: #16213e; padding: 15px; border-radius: 8px; text-align: center; }}
    .stat-value {{ font-size: 2em; font-weight: bold; color: #00d4ff; }}
    .stat-label {{ color: #999; font-size: 0.9em; }}
    .data-table {{ width: 100%; border-collapse: collapse; margin: 15px 0; background: #16213e; border-radius: 8px; overflow: hidden; }}
    .data-table th {{ background: #0f3460; padding: 10px; text-align: left; color: #00d4ff; }}
    .data-table td {{ padding: 8px 10px; border-bottom: 1px solid #1a1a3e; }}
    .data-table tr:hover {{ background: #1a2744; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75em; font-weight: bold; margin: 1px; }}
    .badge-critical {{ background: #e74c3c; color: white; }}
    .badge-high {{ background: #e67e22; color: white; }}
    .badge-medium {{ background: #f39c12; color: #333; }}
    .badge-low {{ background: #3498db; color: white; }}
    .category-row {{ display: flex; align-items: center; margin: 8px 0; }}
    .cat-name {{ width: 120px; font-weight: bold; }}
    .bar-bg {{ flex: 1; background: #2c2c54; border-radius: 4px; height: 24px; overflow: hidden; }}
    .bar-fill {{ height: 100%; color: white; font-size: 0.8em; line-height: 24px; padding-left: 8px; border-radius: 4px; transition: width 0.5s; }}
    .rec-critical {{ color: #e74c3c; }}
    .rec-high {{ color: #e67e22; }}
    .rec-medium {{ color: #f39c12; }}
    ol li {{ margin: 8px 0; }}
    .disclaimer {{ background: #2c1810; border: 1px solid #e74c3c; padding: 15px; border-radius: 8px; margin: 20px 0; }}
    .footer {{ text-align: center; padding: 20px; color: #666; margin-top: 40px; border-top: 1px solid #333; }}
    .footer a {{ color: #00d4ff; }}
</style>
</head>
<body>
<div class="container">
    <h1>LDAPRecon-AI Security Audit Report</h1>
    <p style="text-align:center;color:#999;">Domain: <b>{_html_escape(result.domain)}</b> | Scan: {result.scan_start.strftime("%Y-%m-%d %H:%M UTC") if result.scan_start else "N/A"} | Duration: {result.scan_duration_seconds:.1f}s</p>

    <div class="disclaimer">
        <b>DISCLAIMER:</b> This report was generated by LDAPRecon-AI for authorized security auditing purposes only.
        Unauthorized access to computer systems is illegal. This report contains sensitive security information and should
        be handled according to your organization's data classification policies.
    </div>

    <div class="score-box">
        <div class="score-number">{score_display}/100</div>
        <div class="score-grade">Grade: {grade_display}</div>
    </div>

    <h2>Category Scores</h2>
    {category_bars}

    <h2>Statistics</h2>
    <div class="stats-grid">
        <div class="stat-card"><div class="stat-value">{stats.get("total_users", 0)}</div><div class="stat-label">Total Users</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("admin_users", 0)}</div><div class="stat-label">Admin Users</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("kerberoastable_users", 0)}</div><div class="stat-label">Kerberoastable</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("asrep_roastable_users", 0)}</div><div class="stat-label">AS-REP Roastable</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("total_computers", 0)}</div><div class="stat-label">Computers</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("obsolete_os_computers", 0)}</div><div class="stat-label">Obsolete OS</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("unconstrained_delegations", 0)}</div><div class="stat-label">Unconstrained Deleg.</div></div>
        <div class="stat-card"><div class="stat-value">{stats.get("total_trusts", 0)}</div><div class="stat-label">Trusts</div></div>
    </div>

    <h2>Top Recommendations</h2>
    <ol>{rec_html}</ol>

    <h2>High-Risk Users (Top 50)</h2>
    <table class="data-table">
        <thead><tr><th>Account</th><th>Enabled</th><th>Admin</th><th>Risk Score</th><th>Risk Flags</th><th>Password Set</th></tr></thead>
        <tbody>{user_rows}</tbody>
    </table>

    <h2>Kerberos Delegations</h2>
    <table class="data-table">
        <thead><tr><th>Account</th><th>Type</th><th>Delegation</th><th>Protocol Trans.</th><th>Targets</th><th>Risk</th></tr></thead>
        <tbody>{deleg_rows if deleg_rows else "<tr><td colspan='6'>No delegations found</td></tr>"}</tbody>
    </table>

    <h2>At-Risk Computers</h2>
    <table class="data-table">
        <thead><tr><th>Computer</th><th>OS</th><th>DC</th><th>Inactive</th><th>Risk Flags</th></tr></thead>
        <tbody>{comp_rows if comp_rows else "<tr><td colspan='5'>No at-risk computers found</td></tr>"}</tbody>
    </table>

    <h2>Trust Relationships</h2>
    <table class="data-table">
        <thead><tr><th>Partner</th><th>Direction</th><th>Type</th><th>SID Filtering</th><th>Risk Flags</th></tr></thead>
        <tbody>{trust_rows if trust_rows else "<tr><td colspan='5'>No trusts found</td></tr>"}</tbody>
    </table>

    <h2>Password Policy</h2>
    {pp_html}

    <div class="footer">
        <p>Generated by <b>LDAPRecon-AI v1.0.0</b> by <a href="https://ayinedjimi-consultants.fr">Ayi NEDJIMI</a></p>
        <p>For authorized security auditing only.</p>
    </div>
</div>
</body>
</html>"""
        return html

    # ------------------------------------------------------------------
    # JSON Report
    # ------------------------------------------------------------------

    def generate_json(self, output_path: str) -> None:
        """Generate a structured JSON report."""
        data = {
            "tool": "LDAPRecon-AI",
            "version": "1.0.0",
            "author": "Ayi NEDJIMI",
            "website": "https://ayinedjimi-consultants.fr",
            "disclaimer": "For authorized security auditing only",
            "domain": self.result.domain,
            "base_dn": self.result.base_dn,
            "scan_start": self.result.scan_start.isoformat() if self.result.scan_start else None,
            "scan_end": self.result.scan_end.isoformat() if self.result.scan_end else None,
            "scan_duration_seconds": self.result.scan_duration_seconds,
            "statistics": self.result.raw_stats,
            "security_score": self.score.model_dump() if self.score else None,
            "users": [u.model_dump() for u in self.result.users],
            "groups": [g.model_dump() for g in self.result.groups],
            "computers": [c.model_dump() for c in self.result.computers],
            "delegations": [d.model_dump() for d in self.result.delegations],
            "gpos": [g.model_dump() for g in self.result.gpos],
            "trusts": [t.model_dump() for t in self.result.trusts],
            "password_policy": self.result.password_policy.model_dump() if self.result.password_policy else None,
        }

        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)
        logger.info("JSON report written to %s", output_path)

    # ------------------------------------------------------------------
    # Markdown Report
    # ------------------------------------------------------------------

    def generate_markdown(self, output_path: str) -> None:
        """Generate a Markdown report."""
        md = self._build_markdown()
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(md)
        logger.info("Markdown report written to %s", output_path)

    def _build_markdown(self) -> str:
        """Build the Markdown report string."""
        result = self.result
        score = self.score
        stats = result.raw_stats

        lines = [
            f"# LDAPRecon-AI Security Audit Report",
            f"",
            f"**Domain:** {result.domain}",
            f"**Scan Date:** {result.scan_start.strftime('%Y-%m-%d %H:%M UTC') if result.scan_start else 'N/A'}",
            f"**Duration:** {result.scan_duration_seconds:.1f} seconds",
            f"",
            f"> **DISCLAIMER:** This report is for authorized security auditing only.",
            f"",
        ]

        if score:
            lines.extend([
                f"## Security Score: {score.overall_score}/100 (Grade: {score.grade})",
                f"",
                f"| Category | Score |",
                f"|----------|-------|",
            ])
            for cat_name, cat_score in score.category_scores.items():
                lines.append(f"| {cat_name.title()} | {cat_score.score}/100 |")
            lines.append("")

        lines.extend([
            f"## Statistics",
            f"",
            f"| Metric | Value |",
            f"|--------|-------|",
        ])
        for key, value in stats.items():
            lines.append(f"| {key.replace('_', ' ').title()} | {value} |")

        lines.append("")

        if score and score.top_recommendations:
            lines.append("## Top Recommendations")
            lines.append("")
            for i, rec in enumerate(score.top_recommendations, 1):
                lines.append(f"{i}. {rec}")
            lines.append("")

        # Risk users
        risk_users = sorted(
            [u for u in result.users if u.risk_flags],
            key=lambda u: u.risk_score,
            reverse=True,
        )[:20]

        if risk_users:
            lines.extend([
                "## High-Risk Users",
                "",
                "| Account | Risk Score | Flags |",
                "|---------|-----------|-------|",
            ])
            for user in risk_users:
                flags = ", ".join(user.risk_flags)
                lines.append(f"| {user.sam_account_name} | {user.risk_score:.0f} | {flags} |")
            lines.append("")

        if result.delegations:
            lines.extend([
                "## Kerberos Delegations",
                "",
                "| Account | Type | Protocol Trans. | Risk |",
                "|---------|------|----------------|------|",
            ])
            for d in result.delegations:
                lines.append(
                    f"| {d.sam_account_name} | {d.delegation_type} | "
                    f"{'Yes' if d.protocol_transition else 'No'} | {d.risk_level} |"
                )
            lines.append("")

        lines.extend([
            "",
            "---",
            f"*Generated by LDAPRecon-AI v1.0.0 by [Ayi NEDJIMI](https://ayinedjimi-consultants.fr)*",
        ])

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # CSV Reports
    # ------------------------------------------------------------------

    def generate_csv_users(self, output_path: str) -> None:
        """Generate a CSV export of user audit data."""
        fieldnames = [
            "sam_account_name", "enabled", "is_admin", "risk_score",
            "risk_flags", "is_kerberoastable", "is_asrep_roastable",
            "password_never_expires", "password_not_required",
            "trusted_for_delegation", "spns", "pwd_last_set", "last_logon",
        ]
        with open(output_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for user in self.result.users:
                row = {
                    "sam_account_name": user.sam_account_name,
                    "enabled": user.enabled,
                    "is_admin": user.is_admin,
                    "risk_score": user.risk_score,
                    "risk_flags": "|".join(user.risk_flags),
                    "is_kerberoastable": user.is_kerberoastable,
                    "is_asrep_roastable": user.is_asrep_roastable,
                    "password_never_expires": user.password_never_expires,
                    "password_not_required": user.password_not_required,
                    "trusted_for_delegation": user.trusted_for_delegation,
                    "spns": "|".join(user.spns),
                    "pwd_last_set": user.pwd_last_set.isoformat() if user.pwd_last_set else "",
                    "last_logon": user.last_logon.isoformat() if user.last_logon else "",
                }
                writer.writerow(row)
        logger.info("CSV users report written to %s", output_path)

    def generate_csv_computers(self, output_path: str) -> None:
        """Generate a CSV export of computer audit data."""
        fieldnames = [
            "sam_account_name", "dns_hostname", "operating_system",
            "enabled", "is_dc", "is_obsolete_os", "stale_days",
            "trusted_for_delegation", "risk_flags",
        ]
        with open(output_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for comp in self.result.computers:
                row = {
                    "sam_account_name": comp.sam_account_name,
                    "dns_hostname": comp.dns_hostname or "",
                    "operating_system": comp.operating_system or "",
                    "enabled": comp.enabled,
                    "is_dc": comp.is_dc,
                    "is_obsolete_os": comp.is_obsolete_os,
                    "stale_days": comp.stale_days,
                    "trusted_for_delegation": comp.trusted_for_delegation,
                    "risk_flags": "|".join(comp.risk_flags),
                }
                writer.writerow(row)
        logger.info("CSV computers report written to %s", output_path)


def _html_escape(text: str) -> str:
    """Escape HTML special characters."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )
