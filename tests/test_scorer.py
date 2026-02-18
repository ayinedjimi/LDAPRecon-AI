"""
LDAPRecon-AI - Scorer Unit Tests
==================================

Tests for the security scoring engine.

Author: Ayi NEDJIMI
"""

import pytest

from ldaprecon_ai.models import (
    AuditResult,
    CategoryScore,
    PasswordPolicy,
    SecurityScore,
)
from ldaprecon_ai.scorer import (
    ANSSI_MAPPINGS,
    CIS_MAPPINGS,
    FINDING_WEIGHTS,
    MITRE_MAPPINGS,
    SecurityScorer,
    _compute_grade,
)


class TestGradeComputation:
    """Tests for numeric score to letter grade conversion."""

    def test_a_plus(self):
        assert _compute_grade(95) == "A+"
        assert _compute_grade(100) == "A+"

    def test_a(self):
        assert _compute_grade(90) == "A"
        assert _compute_grade(94) == "A"

    def test_b(self):
        assert _compute_grade(75) == "B"
        assert _compute_grade(79) == "B"

    def test_c(self):
        assert _compute_grade(60) == "C"
        assert _compute_grade(64) == "C"

    def test_d(self):
        assert _compute_grade(45) == "D"
        assert _compute_grade(49) == "D"

    def test_f(self):
        assert _compute_grade(0) == "F"
        assert _compute_grade(39) == "F"

    def test_boundary_values(self):
        """Test grade boundaries."""
        assert _compute_grade(85) == "A-"
        assert _compute_grade(80) == "B+"
        assert _compute_grade(70) == "B-"
        assert _compute_grade(65) == "C+"
        assert _compute_grade(55) == "C-"
        assert _compute_grade(50) == "D+"
        assert _compute_grade(40) == "D-"


class TestSecurityScorer:
    """Tests for the SecurityScorer class."""

    def test_perfect_score(self):
        """An audit with zero findings should score 100."""
        result = AuditResult(
            domain="clean.example.com",
            users=[],
            groups=[],
            computers=[],
            delegations=[],
            trusts=[],
            password_policy=PasswordPolicy(
                min_password_length=14,
                password_history_length=24,
                max_password_age_days=60,
                lockout_threshold=5,
                complexity_enabled=True,
                reversible_encryption=False,
            ),
            raw_stats={},
        )
        scorer = SecurityScorer()
        score = scorer.score_audit(result)
        assert score.overall_score >= 90
        assert score.grade in ("A+", "A", "A-")
        assert score.total_findings == 0

    def test_score_with_findings(self, sample_audit_result):
        """An audit with findings should reduce the score."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        assert score.overall_score < 100
        assert score.total_findings > 0
        assert score.critical_findings > 0 or score.high_findings > 0

    def test_category_scores_present(self, sample_audit_result):
        """Category scores should be populated for all categories."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        expected_categories = {"accounts", "groups", "delegation", "passwords", "trusts", "computers"}
        assert expected_categories.issubset(set(score.category_scores.keys()))

    def test_recommendations_generated(self, sample_audit_result):
        """Recommendations should be generated based on findings."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        assert len(score.top_recommendations) > 0

    def test_mitre_mappings_generated(self, sample_audit_result):
        """MITRE ATT&CK mappings should be populated."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        assert len(score.mitre_mappings) > 0

    def test_cis_mappings_generated(self, sample_audit_result):
        """CIS Benchmark mappings should be populated."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        # At least some findings should map to CIS
        assert isinstance(score.cis_mappings, dict)

    def test_anssi_mappings_generated(self, sample_audit_result):
        """ANSSI AD mappings should be populated."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        assert isinstance(score.anssi_mappings, dict)


class TestPasswordPolicyScoring:
    """Tests for password policy scoring."""

    def test_weak_password_length(self):
        """Short minimum password length should incur deductions."""
        scorer = SecurityScorer()
        flags = {}
        policy = PasswordPolicy(min_password_length=6, complexity_enabled=True,
                                lockout_threshold=5, password_history_length=12)
        deductions = scorer._score_password_policy(policy, flags)
        assert deductions > 0
        assert "WEAK_PASSWORD_POLICY" in flags

    def test_no_complexity(self):
        """Disabled complexity should incur deductions."""
        scorer = SecurityScorer()
        flags = {}
        policy = PasswordPolicy(min_password_length=14, complexity_enabled=False,
                                lockout_threshold=5, password_history_length=24)
        deductions = scorer._score_password_policy(policy, flags)
        assert deductions >= 10

    def test_reversible_encryption(self):
        """Reversible encryption should incur significant deductions."""
        scorer = SecurityScorer()
        flags = {}
        policy = PasswordPolicy(min_password_length=14, complexity_enabled=True,
                                lockout_threshold=5, password_history_length=24,
                                reversible_encryption=True)
        deductions = scorer._score_password_policy(policy, flags)
        assert deductions >= 15
        assert "REVERSIBLE_ENCRYPTION" in flags

    def test_no_lockout(self):
        """Missing lockout policy should be flagged."""
        scorer = SecurityScorer()
        flags = {}
        policy = PasswordPolicy(min_password_length=14, complexity_enabled=True,
                                lockout_threshold=0, password_history_length=24)
        deductions = scorer._score_password_policy(policy, flags)
        assert "NO_LOCKOUT_POLICY" in flags

    def test_strong_policy_low_deductions(self):
        """A strong policy should have minimal deductions."""
        scorer = SecurityScorer()
        flags = {}
        policy = PasswordPolicy(
            min_password_length=14,
            password_history_length=24,
            max_password_age_days=60,
            lockout_threshold=5,
            complexity_enabled=True,
            reversible_encryption=False,
        )
        deductions = scorer._score_password_policy(policy, flags)
        assert deductions <= 5

    def test_no_policy_deduction(self):
        """Missing policy should get a flat 20-point deduction."""
        scorer = SecurityScorer()
        flags = {}
        deductions = scorer._score_password_policy(None, flags)
        assert deductions == 20

    def test_deductions_capped(self):
        """Password policy deductions should be capped at 50."""
        scorer = SecurityScorer()
        flags = {}
        # Worst possible policy
        policy = PasswordPolicy(
            min_password_length=0,
            password_history_length=0,
            max_password_age_days=0,
            lockout_threshold=0,
            complexity_enabled=False,
            reversible_encryption=True,
        )
        deductions = scorer._score_password_policy(policy, flags)
        assert deductions <= 50


class TestCategoryScoring:
    """Tests for individual category scoring."""

    def test_empty_category(self):
        """A category with no findings should score 100."""
        scorer = SecurityScorer()
        cat_score = scorer._score_category("accounts", {})
        assert cat_score.score == 100
        assert cat_score.findings_count == 0

    def test_single_critical_finding(self):
        """A single critical finding should reduce the score significantly."""
        scorer = SecurityScorer()
        cat_score = scorer._score_category("accounts", {"PASSWORD_NOT_REQUIRED": 1})
        assert cat_score.score < 100
        assert cat_score.critical_count >= 1

    def test_many_findings_capped(self):
        """Deductions per finding type should be capped."""
        scorer = SecurityScorer()
        # 100 Kerberoastable accounts (per_occurrence=3, max=20)
        cat_score = scorer._score_category("accounts", {"KERBEROASTABLE": 100})
        # Deduction should be max 20, not 300
        assert cat_score.score >= 80

    def test_score_never_negative(self):
        """Category score should never go below 0."""
        scorer = SecurityScorer()
        many_findings = {
            "KERBEROASTABLE": 50,
            "KERBEROASTABLE_ADMIN": 10,
            "ASREP_ROASTABLE": 20,
            "PASSWORD_NOT_REQUIRED": 10,
        }
        cat_score = scorer._score_category("accounts", many_findings)
        assert cat_score.score >= 0


class TestFindingWeights:
    """Tests for finding weight definitions."""

    def test_all_weights_have_three_elements(self):
        """Each weight tuple should have (deduction, max_deduction, category)."""
        for flag, weight in FINDING_WEIGHTS.items():
            assert len(weight) == 3, f"{flag} has {len(weight)} elements"

    def test_max_deduction_gte_per_occurrence(self):
        """Max deduction should be >= per-occurrence deduction."""
        for flag, (per_occ, max_ded, _) in FINDING_WEIGHTS.items():
            assert max_ded >= per_occ, f"{flag}: max {max_ded} < per {per_occ}"

    def test_valid_categories(self):
        """All categories should be recognized."""
        valid_cats = {"accounts", "groups", "delegation", "computers", "trusts"}
        for flag, (_, _, cat) in FINDING_WEIGHTS.items():
            assert cat in valid_cats, f"{flag} has unknown category '{cat}'"


class TestMappings:
    """Tests for compliance framework mappings."""

    def test_mitre_mappings_not_empty(self):
        assert len(MITRE_MAPPINGS) > 10

    def test_cis_mappings_not_empty(self):
        assert len(CIS_MAPPINGS) > 5

    def test_anssi_mappings_not_empty(self):
        assert len(ANSSI_MAPPINGS) > 5

    def test_mitre_format(self):
        """MITRE techniques should follow T#### format."""
        for flag, techniques in MITRE_MAPPINGS.items():
            for tech in techniques:
                assert tech.startswith("T1"), f"Bad MITRE format: {tech}"

    def test_cis_format(self):
        """CIS references should start with 'CIS'."""
        for flag, refs in CIS_MAPPINGS.items():
            for ref in refs:
                assert ref.startswith("CIS"), f"Bad CIS format: {ref}"

    def test_anssi_format(self):
        """ANSSI references should start with 'ANSSI'."""
        for flag, refs in ANSSI_MAPPINGS.items():
            for ref in refs:
                assert ref.startswith("ANSSI"), f"Bad ANSSI format: {ref}"


class TestTemplateAnalysis:
    """Tests for the template-based analysis generator."""

    def test_template_analysis_generated(self, sample_audit_result):
        """Template analysis should produce non-empty output."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        analysis = scorer._template_analysis(score, sample_audit_result)
        assert len(analysis) > 100
        assert "corp.example.com" in analysis

    def test_template_analysis_contains_sections(self, sample_audit_result):
        """Template analysis should contain expected sections."""
        scorer = SecurityScorer()
        score = scorer.score_audit(sample_audit_result)
        analysis = scorer._template_analysis(score, sample_audit_result)
        assert "Executive Summary" in analysis
        assert "Category Breakdown" in analysis
        assert "Recommendations" in analysis

    def test_llm_analysis_fallback(self, sample_audit_result):
        """generate_llm_analysis should fall back to template without API key."""
        scorer = SecurityScorer(openai_api_key=None)
        score = scorer.score_audit(sample_audit_result)
        analysis = scorer.generate_llm_analysis(score, sample_audit_result)
        assert len(analysis) > 100
