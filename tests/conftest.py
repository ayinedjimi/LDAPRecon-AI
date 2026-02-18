"""
Shared pytest fixtures for LDAPRecon-AI tests.
"""

import datetime
import pytest

from ldaprecon_ai.models import (
    ADComputer,
    ADDelegation,
    ADGPO,
    ADGroup,
    ADTrust,
    ADUser,
    AuditResult,
    PasswordPolicy,
)


@pytest.fixture
def sample_admin_user():
    """A privileged user account with multiple risk flags."""
    return ADUser(
        dn="CN=svc_backup,OU=Service Accounts,DC=corp,DC=example,DC=com",
        sam_account_name="svc_backup",
        display_name="Backup Service",
        sid="S-1-5-21-1234567890-1234567890-1234567890-1234",
        uac_value=0x10200,  # NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD
        enabled=True,
        is_admin=True,
        admin_count=1,
        spns=["MSSQLSvc/sql01.corp.example.com:1433"],
        member_of=["CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com"],
        pwd_last_set=datetime.datetime(2023, 1, 15, 10, 0, 0),
        last_logon=datetime.datetime(2025, 12, 1, 8, 0, 0),
        password_never_expires=True,
        is_kerberoastable=True,
        risk_score=70.0,
        risk_flags=["KERBEROASTABLE", "KERBEROASTABLE_ADMIN", "PASSWORD_NEVER_EXPIRES"],
    )


@pytest.fixture
def sample_normal_user():
    """A standard user with no risk flags."""
    return ADUser(
        dn="CN=John Doe,OU=Users,DC=corp,DC=example,DC=com",
        sam_account_name="jdoe",
        display_name="John Doe",
        sid="S-1-5-21-1234567890-1234567890-1234567890-5678",
        uac_value=0x200,  # NORMAL_ACCOUNT
        enabled=True,
        is_admin=False,
        pwd_last_set=datetime.datetime(2025, 11, 1, 10, 0, 0),
        last_logon=datetime.datetime(2025, 12, 15, 8, 0, 0),
        risk_score=0.0,
        risk_flags=[],
    )


@pytest.fixture
def sample_asrep_user():
    """A user vulnerable to AS-REP roasting."""
    return ADUser(
        dn="CN=legacy_app,OU=Service Accounts,DC=corp,DC=example,DC=com",
        sam_account_name="legacy_app",
        sid="S-1-5-21-1234567890-1234567890-1234567890-9012",
        uac_value=0x400200,  # NORMAL_ACCOUNT | DONT_REQ_PREAUTH
        enabled=True,
        is_admin=False,
        dont_require_preauth=True,
        is_asrep_roastable=True,
        pwd_last_set=datetime.datetime(2022, 6, 1, 10, 0, 0),
        risk_score=35.0,
        risk_flags=["ASREP_ROASTABLE", "STALE_PASSWORD"],
    )


@pytest.fixture
def sample_privileged_group():
    """Domain Admins group."""
    return ADGroup(
        dn="CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
        sam_account_name="Domain Admins",
        sid="S-1-5-21-1234567890-1234567890-1234567890-512",
        member_count=5,
        members=[
            "CN=Administrator,CN=Users,DC=corp,DC=example,DC=com",
            "CN=svc_backup,OU=Service Accounts,DC=corp,DC=example,DC=com",
            "CN=admin1,OU=Admins,DC=corp,DC=example,DC=com",
            "CN=admin2,OU=Admins,DC=corp,DC=example,DC=com",
            "CN=admin3,OU=Admins,DC=corp,DC=example,DC=com",
        ],
        is_privileged=True,
        admin_count=1,
    )


@pytest.fixture
def sample_computer():
    """A domain controller."""
    return ADComputer(
        dn="CN=DC01,OU=Domain Controllers,DC=corp,DC=example,DC=com",
        sam_account_name="DC01$",
        dns_hostname="dc01.corp.example.com",
        sid="S-1-5-21-1234567890-1234567890-1234567890-1000",
        operating_system="Windows Server 2022",
        os_version="10.0 (20348)",
        enabled=True,
        uac_value=0x82000,
        is_dc=True,
        trusted_for_delegation=True,
        stale_days=0,
    )


@pytest.fixture
def sample_obsolete_computer():
    """A computer running an obsolete OS."""
    return ADComputer(
        dn="CN=LEGACY01,OU=Servers,DC=corp,DC=example,DC=com",
        sam_account_name="LEGACY01$",
        dns_hostname="legacy01.corp.example.com",
        sid="S-1-5-21-1234567890-1234567890-1234567890-2000",
        operating_system="Windows Server 2008 R2",
        os_version="6.1 (7601)",
        enabled=True,
        is_obsolete_os=True,
        stale_days=45,
        risk_flags=["OBSOLETE_OS"],
    )


@pytest.fixture
def sample_delegation():
    """An unconstrained delegation finding."""
    return ADDelegation(
        dn="CN=WEB01,OU=Servers,DC=corp,DC=example,DC=com",
        sam_account_name="WEB01$",
        object_type="computer",
        delegation_type="unconstrained",
        targets=["ANY SERVICE"],
        protocol_transition=False,
        enabled=True,
        is_dc=False,
        risk_level="critical",
        risk_reason="Unconstrained delegation allows impersonation of any user to any service",
    )


@pytest.fixture
def sample_trust():
    """A trust relationship with SID filtering disabled."""
    return ADTrust(
        dn="CN=partner.com,CN=System,DC=corp,DC=example,DC=com",
        trust_partner="partner.com",
        trust_direction=3,
        trust_direction_name="bidirectional",
        trust_type=2,
        trust_type_name="uplevel",
        trust_attributes=0x8,
        sid_filtering_enabled=False,
        is_transitive=True,
        risk_flags=["SID_FILTERING_DISABLED", "TRANSITIVE_NO_SID_FILTERING"],
    )


@pytest.fixture
def sample_password_policy():
    """A weak password policy."""
    return PasswordPolicy(
        min_password_length=7,
        password_history_length=5,
        max_password_age_days=90,
        min_password_age_days=1,
        lockout_threshold=0,
        lockout_duration_minutes=30,
        lockout_observation_window_minutes=30,
        complexity_enabled=True,
        reversible_encryption=False,
        fine_grained_policies_count=0,
    )


@pytest.fixture
def sample_strong_password_policy():
    """A strong password policy meeting CIS benchmarks."""
    return PasswordPolicy(
        min_password_length=14,
        password_history_length=24,
        max_password_age_days=60,
        min_password_age_days=1,
        lockout_threshold=5,
        lockout_duration_minutes=30,
        lockout_observation_window_minutes=30,
        complexity_enabled=True,
        reversible_encryption=False,
        fine_grained_policies_count=2,
    )


@pytest.fixture
def sample_audit_result(
    sample_admin_user,
    sample_normal_user,
    sample_asrep_user,
    sample_privileged_group,
    sample_computer,
    sample_obsolete_computer,
    sample_delegation,
    sample_trust,
    sample_password_policy,
):
    """A complete audit result for testing."""
    return AuditResult(
        domain="corp.example.com",
        base_dn="DC=corp,DC=example,DC=com",
        scan_start=datetime.datetime(2025, 12, 20, 10, 0, 0),
        scan_end=datetime.datetime(2025, 12, 20, 10, 5, 0),
        scan_duration_seconds=300.0,
        users=[sample_admin_user, sample_normal_user, sample_asrep_user],
        groups=[sample_privileged_group],
        computers=[sample_computer, sample_obsolete_computer],
        delegations=[sample_delegation],
        trusts=[sample_trust],
        password_policy=sample_password_policy,
        raw_stats={
            "total_users": 3,
            "enabled_users": 3,
            "disabled_users": 0,
            "admin_users": 1,
            "kerberoastable_users": 1,
            "asrep_roastable_users": 1,
            "pwd_never_expires_users": 1,
            "pwd_not_required_users": 0,
            "total_groups": 1,
            "privileged_groups": 1,
            "total_computers": 2,
            "domain_controllers": 1,
            "obsolete_os_computers": 1,
            "unconstrained_delegations": 1,
            "constrained_delegations": 0,
            "rbcd_delegations": 0,
            "total_trusts": 1,
            "trusts_without_sid_filtering": 1,
        },
    )
