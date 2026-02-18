"""
LDAPRecon-AI - Filter Unit Tests
==================================

Tests for LDAP security filter construction and validation.

Author: Ayi NEDJIMI
"""

import pytest

from ldaprecon_ai.filters import (
    LDAPFilter,
    SecurityFilterBuilder,
    PRIVILEGED_GROUP_NAMES,
    PRIVILEGED_GROUP_RIDS,
    OBSOLETE_OS_PATTERNS,
    UAC_ACCOUNTDISABLE,
    UAC_DONT_EXPIRE_PASSWORD,
    UAC_DONT_REQ_PREAUTH,
    UAC_PASSWD_NOTREQD,
    UAC_TRUSTED_FOR_DELEGATION,
    UAC_USE_DES_KEY_ONLY,
)


class TestLDAPFilterModel:
    """Tests for the LDAPFilter dataclass."""

    def test_filter_str(self):
        """__str__ should return the raw filter string."""
        f = LDAPFilter(
            name="test",
            description="A test filter",
            filter_string="(objectClass=user)",
        )
        assert str(f) == "(objectClass=user)"

    def test_default_values(self):
        """Default values should be sensible."""
        f = LDAPFilter(name="t", description="d", filter_string="(x=y)")
        assert f.category == "general"
        assert f.risk_level == "medium"
        assert f.cis_reference == ""
        assert f.anssi_reference == ""
        assert f.mitre_technique == ""
        assert f.attributes == []


class TestUserFilters:
    """Tests for user-related LDAP filters."""

    def test_all_enabled_users(self):
        f = SecurityFilterBuilder.all_enabled_users()
        assert "objectCategory=person" in f.filter_string
        assert "objectClass=user" in f.filter_string
        # Should exclude disabled accounts
        assert "1.2.840.113556.1.4.803:=2" in f.filter_string
        assert f.category == "users"
        assert "sAMAccountName" in f.attributes

    def test_all_disabled_users(self):
        f = SecurityFilterBuilder.all_disabled_users()
        # Should match disabled accounts
        assert "1.2.840.113556.1.4.803:=2" in f.filter_string
        assert f.risk_level == "low"

    def test_kerberoastable_users(self):
        f = SecurityFilterBuilder.kerberoastable_users()
        assert "servicePrincipalName=*" in f.filter_string
        # Must exclude disabled accounts
        assert "!(userAccountControl:1.2.840.113556.1.4.803:=2)" in f.filter_string
        assert f.risk_level == "high"
        assert f.mitre_technique == "T1558.003"
        assert "servicePrincipalName" in f.attributes

    def test_asrep_roastable_users(self):
        f = SecurityFilterBuilder.asrep_roastable_users()
        assert str(UAC_DONT_REQ_PREAUTH) in f.filter_string
        assert f.risk_level == "high"
        assert f.mitre_technique == "T1558.004"

    def test_password_never_expires(self):
        f = SecurityFilterBuilder.password_never_expires()
        assert str(UAC_DONT_EXPIRE_PASSWORD) in f.filter_string
        assert f.category == "passwords"

    def test_password_not_required(self):
        f = SecurityFilterBuilder.password_not_required()
        assert str(UAC_PASSWD_NOTREQD) in f.filter_string
        assert f.risk_level == "critical"

    def test_admin_count_set(self):
        f = SecurityFilterBuilder.admin_count_set()
        assert "adminCount=1" in f.filter_string
        assert f.category == "privileged_access"

    def test_des_only_encryption(self):
        f = SecurityFilterBuilder.des_only_encryption()
        assert str(UAC_USE_DES_KEY_ONLY) in f.filter_string
        assert f.risk_level == "critical"


class TestDelegationFilters:
    """Tests for delegation-related LDAP filters."""

    def test_unconstrained_delegation(self):
        f = SecurityFilterBuilder.unconstrained_delegation()
        assert str(UAC_TRUSTED_FOR_DELEGATION) in f.filter_string
        # Should exclude domain controllers
        assert f"!(userAccountControl:1.2.840.113556.1.4.803:=8192)" in f.filter_string
        assert f.risk_level == "critical"
        assert f.mitre_technique == "T1550.003"

    def test_constrained_delegation(self):
        f = SecurityFilterBuilder.constrained_delegation()
        assert "msDS-AllowedToDelegateTo=*" in f.filter_string
        assert f.risk_level == "high"

    def test_constrained_delegation_protocol_transition(self):
        f = SecurityFilterBuilder.constrained_delegation_with_protocol_transition()
        assert "msDS-AllowedToDelegateTo=*" in f.filter_string
        assert "1000000" in f.filter_string  # T2A4D value
        assert f.risk_level == "critical"

    def test_rbcd_configured(self):
        f = SecurityFilterBuilder.rbcd_configured()
        assert "msDS-AllowedToActOnBehalfOfOtherIdentity=*" in f.filter_string
        assert f.risk_level == "high"


class TestGroupFilters:
    """Tests for group-related LDAP filters."""

    def test_all_groups(self):
        f = SecurityFilterBuilder.all_groups()
        assert "objectClass=group" in f.filter_string
        assert "member" in f.attributes

    def test_privileged_groups(self):
        domain_sid = "S-1-5-21-1234567890-1234567890-1234567890"
        f = SecurityFilterBuilder.privileged_groups(domain_sid)
        assert "objectClass=group" in f.filter_string
        # Should contain SID-based filters for all privileged RIDs
        for rid in ["512", "519"]:  # Domain Admins, Enterprise Admins
            assert f"{domain_sid}-{rid}" in f.filter_string

    def test_empty_groups(self):
        f = SecurityFilterBuilder.empty_groups()
        assert "!(member=*)" in f.filter_string


class TestComputerFilters:
    """Tests for computer-related LDAP filters."""

    def test_all_computers(self):
        f = SecurityFilterBuilder.all_computers()
        assert "objectClass=computer" in f.filter_string

    def test_domain_controllers(self):
        f = SecurityFilterBuilder.domain_controllers()
        assert "objectClass=computer" in f.filter_string
        assert "8192" in f.filter_string  # SERVER_TRUST_ACCOUNT

    def test_obsolete_operating_systems(self):
        f = SecurityFilterBuilder.obsolete_operating_systems()
        assert "objectClass=computer" in f.filter_string
        for pattern in ["Windows 2000", "Windows XP", "Windows Server 2003"]:
            assert pattern in f.filter_string
        assert f.risk_level == "high"

    def test_laps_not_deployed(self):
        f = SecurityFilterBuilder.laps_not_deployed()
        assert "ms-Mcs-AdmPwd" in f.filter_string
        assert "msLAPS-Password" in f.filter_string


class TestOtherFilters:
    """Tests for GPO, trust, password policy, and other filters."""

    def test_all_gpos(self):
        f = SecurityFilterBuilder.all_gpos()
        assert "groupPolicyContainer" in f.filter_string

    def test_all_trusts(self):
        f = SecurityFilterBuilder.all_trusts()
        assert "trustedDomain" in f.filter_string

    def test_domain_password_policy(self):
        f = SecurityFilterBuilder.domain_password_policy()
        assert "domainDNS" in f.filter_string
        assert "minPwdLength" in f.attributes

    def test_fine_grained_password_policies(self):
        f = SecurityFilterBuilder.fine_grained_password_policies()
        assert "msDS-PasswordSettings" in f.filter_string

    def test_stale_users(self):
        f = SecurityFilterBuilder.stale_users(days=90)
        assert "lastLogonTimestamp" in f.filter_string
        assert f.risk_level == "medium"

    def test_stale_users_custom_days(self):
        f30 = SecurityFilterBuilder.stale_users(days=30)
        f180 = SecurityFilterBuilder.stale_users(days=180)
        # 30-day filter should have a more recent cutoff timestamp
        assert f30.filter_string != f180.filter_string

    def test_stale_computers(self):
        f = SecurityFilterBuilder.stale_computers(days=90)
        assert "objectClass=computer" in f.filter_string
        assert "lastLogonTimestamp" in f.filter_string

    def test_all_ous(self):
        f = SecurityFilterBuilder.all_ous()
        assert "organizationalUnit" in f.filter_string

    def test_protected_users_group(self):
        f = SecurityFilterBuilder.protected_users_group()
        assert "Protected Users" in f.filter_string

    def test_krbtgt_account(self):
        f = SecurityFilterBuilder.krbtgt_account()
        assert "krbtgt" in f.filter_string
        assert f.mitre_technique == "T1558.001"


class TestFilterCollections:
    """Tests for filter collection methods."""

    def test_all_security_filters_without_sid(self):
        filters = SecurityFilterBuilder.all_security_filters()
        assert len(filters) >= 20
        names = [f.name for f in filters]
        assert "kerberoastable_users" in names
        assert "unconstrained_delegation" in names

    def test_all_security_filters_with_sid(self):
        filters = SecurityFilterBuilder.all_security_filters(
            domain_sid="S-1-5-21-123-456-789"
        )
        names = [f.name for f in filters]
        assert "privileged_groups" in names

    def test_filters_by_category(self):
        kerberos_filters = SecurityFilterBuilder.filters_by_category("kerberos")
        for f in kerberos_filters:
            assert f.category == "kerberos"

    def test_filters_by_risk_level(self):
        critical = SecurityFilterBuilder.filters_by_risk_level("critical")
        for f in critical:
            assert f.risk_level == "critical"

    def test_critical_filters(self):
        critical = SecurityFilterBuilder.critical_filters()
        assert len(critical) > 0
        for f in critical:
            assert f.risk_level == "critical"

    def test_high_and_critical_filters(self):
        hc = SecurityFilterBuilder.high_and_critical_filters()
        for f in hc:
            assert f.risk_level in ("high", "critical")


class TestConstants:
    """Tests for module constants."""

    def test_privileged_group_names_not_empty(self):
        assert len(PRIVILEGED_GROUP_NAMES) > 10
        assert "Domain Admins" in PRIVILEGED_GROUP_NAMES
        assert "Enterprise Admins" in PRIVILEGED_GROUP_NAMES

    def test_privileged_group_rids(self):
        assert "512" in PRIVILEGED_GROUP_RIDS  # Domain Admins
        assert "519" in PRIVILEGED_GROUP_RIDS  # Enterprise Admins

    def test_obsolete_os_patterns(self):
        assert "Windows Server 2003" in OBSOLETE_OS_PATTERNS
        assert "Windows XP" in OBSOLETE_OS_PATTERNS

    def test_uac_flag_values(self):
        assert UAC_ACCOUNTDISABLE == 0x0002
        assert UAC_DONT_REQ_PREAUTH == 0x400000
        assert UAC_TRUSTED_FOR_DELEGATION == 0x80000
