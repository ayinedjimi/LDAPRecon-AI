"""
LDAPRecon-AI - Security Posture Scorer
========================================

Computes a security score (0-100) for an Active Directory domain
based on audit findings, similar to Pingcastle scoring.

Categories scored:
- Accounts (passwords, stale accounts, privileged access)
- Groups (privileged group membership, nesting)
- Delegation (Kerberos delegation configuration)
- Password Policy (domain password policy strength)
- Trusts (trust relationship security)

Includes mapping to CIS Benchmark, ANSSI AD recommendations,
and MITRE ATT&CK techniques.

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr

DISCLAIMER: For authorized security auditing only.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from ldaprecon_ai.models import (
    AuditResult,
    CategoryScore,
    SecurityScore,
)

logger = logging.getLogger("ldaprecon_ai.scorer")

# ---------------------------------------------------------------------------
# MITRE ATT&CK Mapping for AD Security Risks
# ---------------------------------------------------------------------------

MITRE_MAPPINGS = {
    "KERBEROASTABLE": ["T1558.003 - Kerberoasting"],
    "KERBEROASTABLE_ADMIN": ["T1558.003 - Kerberoasting", "T1078.002 - Valid Accounts: Domain Accounts"],
    "ASREP_ROASTABLE": ["T1558.004 - AS-REP Roasting"],
    "PASSWORD_NEVER_EXPIRES": ["T1110 - Brute Force"],
    "PASSWORD_NOT_REQUIRED": ["T1078 - Valid Accounts"],
    "UNCONSTRAINED_DELEGATION": ["T1550.003 - Use Alternate Authentication Material: Pass the Ticket"],
    "CONSTRAINED_DELEGATION": ["T1550.003 - Use Alternate Authentication Material: Pass the Ticket"],
    "PROTOCOL_TRANSITION": ["T1550.003 - Use Alternate Authentication Material: Pass the Ticket"],
    "DES_ONLY_ENCRYPTION": ["T1558 - Steal or Forge Kerberos Tickets"],
    "OBSOLETE_OS": ["T1210 - Exploitation of Remote Services"],
    "SID_FILTERING_DISABLED": ["T1134.005 - Access Token Manipulation: SID-History Injection"],
    "STALE_ACCOUNT": ["T1078 - Valid Accounts"],
    "STALE_PASSWORD": ["T1110 - Brute Force"],
    "ORPHANED_ADMIN_COUNT": ["T1078.002 - Valid Accounts: Domain Accounts"],
    "LARGE_PRIVILEGED_GROUP": ["T1078.002 - Valid Accounts: Domain Accounts"],
    "WEAK_PASSWORD_POLICY": ["T1110.001 - Brute Force: Password Guessing"],
    "NO_LOCKOUT_POLICY": ["T1110.001 - Brute Force: Password Guessing"],
    "REVERSIBLE_ENCRYPTION": ["T1003.006 - OS Credential Dumping: DCSync"],
    "KRBTGT_OLD_PASSWORD": ["T1558.001 - Steal or Forge Kerberos Tickets: Golden Ticket"],
}

# ---------------------------------------------------------------------------
# CIS Benchmark Mapping
# ---------------------------------------------------------------------------

CIS_MAPPINGS = {
    "WEAK_PASSWORD_POLICY": ["CIS 1.1.1 - Minimum password length >= 14"],
    "NO_LOCKOUT_POLICY": ["CIS 1.2.1 - Account lockout threshold <= 5"],
    "PASSWORD_NEVER_EXPIRES": ["CIS 1.1.5 - Maximum password age <= 365 days"],
    "PASSWORD_NOT_REQUIRED": ["CIS 1.1.3 - Password must be required"],
    "KERBEROASTABLE": ["CIS 1.1.4 - SPN accounts should use strong passwords"],
    "STALE_ACCOUNT": ["CIS 1.1.6 - Disable inactive accounts after 90 days"],
    "OBSOLETE_OS": ["CIS 18.10.43.1 - Ensure obsolete OS systems are decommissioned"],
    "UNCONSTRAINED_DELEGATION": ["CIS 2.3.10.7 - Limit delegation"],
    "DES_ONLY_ENCRYPTION": ["CIS 2.3.6.1 - Do not allow DES encryption"],
    "REVERSIBLE_ENCRYPTION": ["CIS 1.1.2 - Store passwords using reversible encryption: Disabled"],
}

# ---------------------------------------------------------------------------
# ANSSI AD Recommendations Mapping
# ---------------------------------------------------------------------------

ANSSI_MAPPINGS = {
    "KERBEROASTABLE": ["ANSSI-AD-R29 - Proteger les comptes avec SPN"],
    "ASREP_ROASTABLE": ["ANSSI-AD-R29 - Pre-authentification Kerberos obligatoire"],
    "UNCONSTRAINED_DELEGATION": ["ANSSI-AD-R26 - Limiter la delegation Kerberos"],
    "CONSTRAINED_DELEGATION": ["ANSSI-AD-R26 - Controler la delegation contrainte"],
    "PROTOCOL_TRANSITION": ["ANSSI-AD-R26 - Eviter la transition de protocole"],
    "PASSWORD_NEVER_EXPIRES": ["ANSSI-AD-R36 - Politique de renouvellement de mots de passe"],
    "STALE_ACCOUNT": ["ANSSI-AD-R49 - Nettoyer les comptes inactifs"],
    "DES_ONLY_ENCRYPTION": ["ANSSI-AD-R30 - Desactiver DES dans Kerberos"],
    "ORPHANED_ADMIN_COUNT": ["ANSSI-AD-R14 - Controler AdminSDHolder"],
    "WEAK_PASSWORD_POLICY": ["ANSSI-AD-R36 - Renforcer la politique de mots de passe"],
    "SID_FILTERING_DISABLED": ["ANSSI-AD-R15 - Activer le filtrage SID sur les approbations"],
    "LARGE_PRIVILEGED_GROUP": ["ANSSI-AD-R07 - Limiter les membres des groupes privilegies"],
}


# ---------------------------------------------------------------------------
# Scoring weights and thresholds
# ---------------------------------------------------------------------------

# Each finding type has (deduction_per_occurrence, max_deduction, category)
FINDING_WEIGHTS = {
    # Account findings
    "KERBEROASTABLE": (3, 20, "accounts"),
    "KERBEROASTABLE_ADMIN": (15, 30, "accounts"),
    "ASREP_ROASTABLE": (5, 20, "accounts"),
    "PASSWORD_NEVER_EXPIRES": (1, 15, "accounts"),
    "PASSWORD_NOT_REQUIRED": (10, 30, "accounts"),
    "DES_ONLY_ENCRYPTION": (10, 20, "accounts"),
    "STALE_ACCOUNT": (0.5, 10, "accounts"),
    "STALE_PASSWORD": (1, 10, "accounts"),
    "ORPHANED_ADMIN_COUNT": (2, 10, "accounts"),
    "DISABLED_ACCOUNT": (0, 0, "accounts"),  # informational

    # Group findings
    "LARGE_PRIVILEGED_GROUP": (5, 20, "groups"),
    "EMPTY_GROUP": (0, 0, "groups"),  # informational

    # Delegation findings
    "UNCONSTRAINED_DELEGATION": (15, 30, "delegation"),
    "CONSTRAINED_DELEGATION": (3, 15, "delegation"),
    "PROTOCOL_TRANSITION": (10, 25, "delegation"),

    # Computer findings
    "OBSOLETE_OS": (5, 25, "computers"),
    "STALE_COMPUTER": (0.5, 10, "computers"),

    # Trust findings
    "SID_FILTERING_DISABLED": (15, 30, "trusts"),
    "BIDIRECTIONAL_NO_SELECTIVE_AUTH": (10, 20, "trusts"),
    "DOWNLEVEL_TRUST": (5, 10, "trusts"),
    "TRANSITIVE_NO_SID_FILTERING": (20, 30, "trusts"),
}


def _compute_grade(score: int) -> str:
    """Convert a numeric score (0-100) to a letter grade."""
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 85:
        return "A-"
    if score >= 80:
        return "B+"
    if score >= 75:
        return "B"
    if score >= 70:
        return "B-"
    if score >= 65:
        return "C+"
    if score >= 60:
        return "C"
    if score >= 55:
        return "C-"
    if score >= 50:
        return "D+"
    if score >= 45:
        return "D"
    if score >= 40:
        return "D-"
    return "F"


class SecurityScorer:
    """
    Computes a comprehensive security score for an Active Directory domain
    based on the findings from an LDAP audit.

    The scoring methodology follows principles similar to Pingcastle:
    - Start at 100 (perfect)
    - Deduct points for each risk finding
    - Cap deductions per category to avoid a single category dominating
    - Provide a letter grade (A+ to F)
    """

    def __init__(self, openai_api_key: Optional[str] = None) -> None:
        self.openai_api_key = openai_api_key

    def score_audit(self, result: AuditResult) -> SecurityScore:
        """
        Score the audit results across all categories.

        Parameters
        ----------
        result : AuditResult
            The complete audit result from the enumerator.

        Returns
        -------
        SecurityScore
            Detailed scoring with per-category breakdown.
        """
        logger.info("Computing security score for %s", result.domain)

        # Collect all risk flags from all object types
        all_flags: Dict[str, int] = {}
        category_flags: Dict[str, Dict[str, int]] = {
            "accounts": {},
            "groups": {},
            "delegation": {},
            "passwords": {},
            "trusts": {},
            "computers": {},
        }

        # User flags
        for user in result.users:
            for flag in user.risk_flags:
                all_flags[flag] = all_flags.get(flag, 0) + 1
                if flag in FINDING_WEIGHTS:
                    cat = FINDING_WEIGHTS[flag][2]
                    category_flags[cat][flag] = category_flags[cat].get(flag, 0) + 1

        # Group flags
        for group in result.groups:
            for flag in group.risk_flags:
                all_flags[flag] = all_flags.get(flag, 0) + 1
                if flag in FINDING_WEIGHTS:
                    cat = FINDING_WEIGHTS[flag][2]
                    category_flags[cat][flag] = category_flags[cat].get(flag, 0) + 1

        # Computer flags
        for computer in result.computers:
            for flag in computer.risk_flags:
                all_flags[flag] = all_flags.get(flag, 0) + 1
                if flag in FINDING_WEIGHTS:
                    cat = FINDING_WEIGHTS[flag][2]
                    category_flags[cat][flag] = category_flags[cat].get(flag, 0) + 1

        # Trust flags
        for trust in result.trusts:
            for flag in trust.risk_flags:
                all_flags[flag] = all_flags.get(flag, 0) + 1
                if flag in FINDING_WEIGHTS:
                    cat = FINDING_WEIGHTS[flag][2]
                    category_flags[cat][flag] = category_flags[cat].get(flag, 0) + 1

        # Delegation flags (mapped to delegation category)
        for deleg in result.delegations:
            flag = deleg.delegation_type.upper().replace("-", "_") + "_DELEGATION"
            if deleg.delegation_type == "unconstrained":
                flag = "UNCONSTRAINED_DELEGATION"
            elif deleg.delegation_type == "constrained":
                flag = "CONSTRAINED_DELEGATION"
                if deleg.protocol_transition:
                    pt_flag = "PROTOCOL_TRANSITION"
                    all_flags[pt_flag] = all_flags.get(pt_flag, 0) + 1
                    category_flags["delegation"][pt_flag] = category_flags["delegation"].get(pt_flag, 0) + 1

            all_flags[flag] = all_flags.get(flag, 0) + 1
            if flag in FINDING_WEIGHTS:
                cat = FINDING_WEIGHTS[flag][2]
                category_flags[cat][flag] = category_flags[cat].get(flag, 0) + 1

        # Password policy scoring
        password_deductions = self._score_password_policy(result.password_policy, category_flags["passwords"])

        # Score each category
        category_scores: Dict[str, CategoryScore] = {}
        total_deductions = 0.0

        for cat_name, cat_flags in category_flags.items():
            cat_score = self._score_category(cat_name, cat_flags)
            category_scores[cat_name] = cat_score
            total_deductions += (100 - cat_score.score)

        # Add password policy deductions
        if "passwords" in category_scores:
            pwd_score = category_scores["passwords"]
            pwd_score.score = max(0, pwd_score.score - password_deductions)
            total_deductions += password_deductions

        # Compute overall score (weighted average of categories)
        weights = {
            "accounts": 0.30,
            "groups": 0.15,
            "delegation": 0.20,
            "passwords": 0.15,
            "trusts": 0.10,
            "computers": 0.10,
        }

        overall = 0.0
        for cat_name, weight in weights.items():
            if cat_name in category_scores:
                overall += category_scores[cat_name].score * weight
            else:
                overall += 100 * weight

        overall_score = max(0, min(100, int(round(overall))))
        grade = _compute_grade(overall_score)

        # Count findings by severity
        critical_count = sum(
            count for flag, count in all_flags.items()
            if flag in FINDING_WEIGHTS and FINDING_WEIGHTS[flag][0] >= 10
        )
        high_count = sum(
            count for flag, count in all_flags.items()
            if flag in FINDING_WEIGHTS and 5 <= FINDING_WEIGHTS[flag][0] < 10
        )
        medium_count = sum(
            count for flag, count in all_flags.items()
            if flag in FINDING_WEIGHTS and 1 <= FINDING_WEIGHTS[flag][0] < 5
        )
        low_count = sum(
            count for flag, count in all_flags.items()
            if flag in FINDING_WEIGHTS and 0 < FINDING_WEIGHTS[flag][0] < 1
        )

        # Generate recommendations
        recommendations = self._generate_recommendations(all_flags, result)

        # Build MITRE mappings
        mitre = {}
        for flag in all_flags:
            if flag in MITRE_MAPPINGS:
                mitre[flag] = MITRE_MAPPINGS[flag]

        cis = {}
        for flag in all_flags:
            if flag in CIS_MAPPINGS:
                cis[flag] = CIS_MAPPINGS[flag]

        anssi = {}
        for flag in all_flags:
            if flag in ANSSI_MAPPINGS:
                anssi[flag] = ANSSI_MAPPINGS[flag]

        security_score = SecurityScore(
            domain=result.domain,
            scan_date=result.scan_start,
            overall_score=overall_score,
            grade=grade,
            category_scores=category_scores,
            total_findings=sum(all_flags.values()),
            critical_findings=critical_count,
            high_findings=high_count,
            medium_findings=medium_count,
            low_findings=low_count,
            top_recommendations=recommendations[:10],
            mitre_mappings=mitre,
            cis_mappings=cis,
            anssi_mappings=anssi,
        )

        logger.info("Security score: %d/100 (Grade: %s)", overall_score, grade)
        return security_score

    def _score_category(self, category: str, flags: Dict[str, int]) -> CategoryScore:
        """Score a single category based on its findings."""
        score = 100
        critical = 0
        high = 0
        medium = 0
        low = 0
        details: List[str] = []

        for flag, count in flags.items():
            if flag not in FINDING_WEIGHTS:
                continue
            per_occurrence, max_deduction, _ = FINDING_WEIGHTS[flag]
            deduction = min(per_occurrence * count, max_deduction)
            score -= deduction

            # Classify severity
            if per_occurrence >= 10:
                critical += count
                details.append(f"[CRITICAL] {flag}: {count} occurrence(s) (-{deduction:.0f} pts)")
            elif per_occurrence >= 5:
                high += count
                details.append(f"[HIGH] {flag}: {count} occurrence(s) (-{deduction:.0f} pts)")
            elif per_occurrence >= 1:
                medium += count
                details.append(f"[MEDIUM] {flag}: {count} occurrence(s) (-{deduction:.0f} pts)")
            elif per_occurrence > 0:
                low += count
                details.append(f"[LOW] {flag}: {count} occurrence(s) (-{deduction:.0f} pts)")

        score = max(0, min(100, score))

        return CategoryScore(
            category=category,
            score=score,
            max_score=100,
            findings_count=sum(flags.values()),
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            details=details,
        )

    def _score_password_policy(
        self,
        policy: Optional[Any],
        password_flags: Dict[str, int],
    ) -> int:
        """
        Score the domain password policy.
        Returns additional deductions to apply.
        """
        if policy is None:
            return 20  # No policy found = significant deduction

        deductions = 0

        # Minimum password length
        if policy.min_password_length < 8:
            deductions += 15
            password_flags["WEAK_PASSWORD_POLICY"] = password_flags.get("WEAK_PASSWORD_POLICY", 0) + 1
        elif policy.min_password_length < 12:
            deductions += 8
            password_flags["WEAK_PASSWORD_POLICY"] = password_flags.get("WEAK_PASSWORD_POLICY", 0) + 1
        elif policy.min_password_length < 14:
            deductions += 3

        # Password history
        if policy.password_history_length < 12:
            deductions += 5
        if policy.password_history_length == 0:
            deductions += 10

        # Complexity
        if not policy.complexity_enabled:
            deductions += 10
            password_flags["WEAK_PASSWORD_POLICY"] = password_flags.get("WEAK_PASSWORD_POLICY", 0) + 1

        # Reversible encryption
        if policy.reversible_encryption:
            deductions += 15
            password_flags["REVERSIBLE_ENCRYPTION"] = 1

        # Lockout threshold
        if policy.lockout_threshold == 0:
            deductions += 10
            password_flags["NO_LOCKOUT_POLICY"] = 1
        elif policy.lockout_threshold > 10:
            deductions += 5

        # Max password age
        if policy.max_password_age_days == 0:
            deductions += 10
        elif policy.max_password_age_days > 365:
            deductions += 5

        return min(deductions, 50)  # Cap password policy deductions

    def _generate_recommendations(
        self,
        all_flags: Dict[str, int],
        result: AuditResult,
    ) -> List[str]:
        """Generate prioritized remediation recommendations."""
        recommendations: List[str] = []

        # Priority 1: Critical findings
        if all_flags.get("PASSWORD_NOT_REQUIRED", 0) > 0:
            count = all_flags["PASSWORD_NOT_REQUIRED"]
            recommendations.append(
                f"[CRITICAL] Remove PASSWD_NOTREQD flag from {count} account(s). "
                "These accounts can authenticate with an empty password."
            )

        if all_flags.get("UNCONSTRAINED_DELEGATION", 0) > 0:
            count = all_flags["UNCONSTRAINED_DELEGATION"]
            recommendations.append(
                f"[CRITICAL] Review {count} unconstrained delegation(s). "
                "Convert to constrained delegation or remove entirely. "
                "Unconstrained delegation allows impersonation of any user."
            )

        if all_flags.get("DES_ONLY_ENCRYPTION", 0) > 0:
            count = all_flags["DES_ONLY_ENCRYPTION"]
            recommendations.append(
                f"[CRITICAL] Disable DES encryption for {count} account(s). "
                "DES is cryptographically broken and trivially crackable."
            )

        if all_flags.get("PROTOCOL_TRANSITION", 0) > 0:
            count = all_flags["PROTOCOL_TRANSITION"]
            recommendations.append(
                f"[CRITICAL] Review {count} account(s) with protocol transition (T2A4D). "
                "These can request tickets on behalf of any user without authentication."
            )

        if all_flags.get("SID_FILTERING_DISABLED", 0) > 0:
            count = all_flags["SID_FILTERING_DISABLED"]
            recommendations.append(
                f"[CRITICAL] Enable SID filtering on {count} trust(s). "
                "Without SID filtering, SID History injection attacks are possible."
            )

        # Priority 2: High findings
        if all_flags.get("KERBEROASTABLE_ADMIN", 0) > 0:
            count = all_flags["KERBEROASTABLE_ADMIN"]
            recommendations.append(
                f"[HIGH] {count} privileged account(s) are Kerberoastable. "
                "Remove SPNs from admin accounts or use Group Managed Service Accounts (gMSA)."
            )

        if all_flags.get("KERBEROASTABLE", 0) > 0:
            count = all_flags["KERBEROASTABLE"]
            recommendations.append(
                f"[HIGH] {count} account(s) are Kerberoastable. Ensure strong passwords "
                "(25+ characters) or migrate to gMSA. Rotate passwords regularly."
            )

        if all_flags.get("ASREP_ROASTABLE", 0) > 0:
            count = all_flags["ASREP_ROASTABLE"]
            recommendations.append(
                f"[HIGH] Enable Kerberos pre-authentication for {count} account(s). "
                "DONT_REQUIRE_PREAUTH allows offline password cracking."
            )

        if all_flags.get("OBSOLETE_OS", 0) > 0:
            count = all_flags["OBSOLETE_OS"]
            recommendations.append(
                f"[HIGH] Decommission or isolate {count} system(s) running end-of-life OS. "
                "These systems no longer receive security patches."
            )

        # Priority 3: Medium findings
        if all_flags.get("PASSWORD_NEVER_EXPIRES", 0) > 0:
            count = all_flags["PASSWORD_NEVER_EXPIRES"]
            recommendations.append(
                f"[MEDIUM] Enforce password rotation for {count} account(s) with "
                "non-expiring passwords. Remove the DONT_EXPIRE_PASSWORD flag."
            )

        if all_flags.get("ORPHANED_ADMIN_COUNT", 0) > 0:
            count = all_flags["ORPHANED_ADMIN_COUNT"]
            recommendations.append(
                f"[MEDIUM] Clean up {count} orphaned adminCount attribute(s). "
                "These accounts may retain inherited AdminSDHolder permissions."
            )

        if all_flags.get("STALE_ACCOUNT", 0) > 0:
            count = all_flags["STALE_ACCOUNT"]
            recommendations.append(
                f"[MEDIUM] Disable or remove {count} stale user account(s) "
                f"(inactive > {result.raw_stats.get('stale_days', 90)} days)."
            )

        if all_flags.get("LARGE_PRIVILEGED_GROUP", 0) > 0:
            count = all_flags["LARGE_PRIVILEGED_GROUP"]
            recommendations.append(
                f"[MEDIUM] Reduce membership in {count} large privileged group(s). "
                "Apply the principle of least privilege."
            )

        # Password policy recommendations
        if result.password_policy:
            pp = result.password_policy
            if pp.min_password_length < 14:
                recommendations.append(
                    f"[MEDIUM] Increase minimum password length from {pp.min_password_length} "
                    "to at least 14 characters (CIS Benchmark recommendation)."
                )
            if not pp.complexity_enabled:
                recommendations.append(
                    "[MEDIUM] Enable password complexity requirements in the default domain policy."
                )
            if pp.lockout_threshold == 0:
                recommendations.append(
                    "[MEDIUM] Configure account lockout policy (recommended: 5 attempts, 30min lockout)."
                )
            if pp.reversible_encryption:
                recommendations.append(
                    "[HIGH] Disable reversible encryption in the domain password policy."
                )

        return recommendations

    def generate_llm_analysis(self, score: SecurityScore, result: AuditResult) -> str:
        """
        Use OpenAI to generate a natural-language analysis of the security findings.

        Falls back to a template-based analysis if no API key is configured.
        """
        if not self.openai_api_key:
            return self._template_analysis(score, result)

        try:
            import openai

            client = openai.OpenAI(api_key=self.openai_api_key)

            prompt = self._build_llm_prompt(score, result)

            response = client.chat.completions.create(
                model="gpt-4o",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a senior Active Directory security consultant. "
                            "Analyze the following AD security audit findings and provide "
                            "a concise executive summary with prioritized recommendations. "
                            "Use professional language suitable for a CISO audience. "
                            "Reference CIS Benchmark, ANSSI AD recommendations, and "
                            "MITRE ATT&CK techniques where relevant."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                max_tokens=2000,
                temperature=0.3,
            )

            return response.choices[0].message.content or self._template_analysis(score, result)

        except Exception as exc:
            logger.warning("LLM analysis failed, using template: %s", exc)
            return self._template_analysis(score, result)

    def _build_llm_prompt(self, score: SecurityScore, result: AuditResult) -> str:
        """Build the prompt for LLM analysis."""
        lines = [
            f"Domain: {score.domain}",
            f"Overall Score: {score.overall_score}/100 (Grade: {score.grade})",
            f"Total Findings: {score.total_findings}",
            f"Critical: {score.critical_findings}, High: {score.high_findings}, "
            f"Medium: {score.medium_findings}, Low: {score.low_findings}",
            "",
            "Category Scores:",
        ]

        for cat_name, cat_score in score.category_scores.items():
            lines.append(f"  {cat_name}: {cat_score.score}/100")
            for detail in cat_score.details:
                lines.append(f"    {detail}")

        lines.append("")
        lines.append("Key Statistics:")
        for key, value in result.raw_stats.items():
            lines.append(f"  {key}: {value}")

        if result.password_policy:
            pp = result.password_policy
            lines.extend([
                "",
                "Password Policy:",
                f"  Min Length: {pp.min_password_length}",
                f"  Complexity: {pp.complexity_enabled}",
                f"  History: {pp.password_history_length}",
                f"  Max Age: {pp.max_password_age_days} days",
                f"  Lockout Threshold: {pp.lockout_threshold}",
                f"  Reversible Encryption: {pp.reversible_encryption}",
            ])

        return "\n".join(lines)

    def _template_analysis(self, score: SecurityScore, result: AuditResult) -> str:
        """Generate a template-based analysis when LLM is not available."""
        lines = [
            f"# Security Audit Report - {score.domain}",
            f"## Overall Score: {score.overall_score}/100 (Grade: {score.grade})",
            "",
            "## Executive Summary",
            "",
        ]

        if score.overall_score >= 80:
            lines.append(
                "The Active Directory environment shows a **good** security posture "
                "with minor areas for improvement."
            )
        elif score.overall_score >= 60:
            lines.append(
                "The Active Directory environment has a **moderate** security posture "
                "with several areas requiring attention."
            )
        elif score.overall_score >= 40:
            lines.append(
                "The Active Directory environment has a **concerning** security posture "
                "with significant risks that should be addressed urgently."
            )
        else:
            lines.append(
                "The Active Directory environment has a **critical** security posture "
                "requiring immediate remediation of multiple high-risk findings."
            )

        lines.extend([
            "",
            f"**Total Findings:** {score.total_findings}",
            f"- Critical: {score.critical_findings}",
            f"- High: {score.high_findings}",
            f"- Medium: {score.medium_findings}",
            f"- Low: {score.low_findings}",
            "",
            "## Category Breakdown",
            "",
        ])

        for cat_name, cat_score in score.category_scores.items():
            lines.append(f"### {cat_name.title()} ({cat_score.score}/100)")
            for detail in cat_score.details:
                lines.append(f"- {detail}")
            lines.append("")

        if score.top_recommendations:
            lines.append("## Top Recommendations")
            lines.append("")
            for i, rec in enumerate(score.top_recommendations, 1):
                lines.append(f"{i}. {rec}")
            lines.append("")

        if score.mitre_mappings:
            lines.append("## MITRE ATT&CK Mapping")
            lines.append("")
            for finding, techniques in score.mitre_mappings.items():
                for technique in techniques:
                    lines.append(f"- **{finding}**: {technique}")
            lines.append("")

        return "\n".join(lines)
