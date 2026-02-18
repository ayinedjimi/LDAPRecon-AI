"""
LDAPRecon-AI - Enumerator Unit Tests
======================================

Tests for the LDAP enumeration engine. Uses mocking to simulate LDAP
responses without requiring an actual Active Directory environment.

Author: Ayi NEDJIMI
"""

import datetime
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

from ldaprecon_ai.enumerator import (
    LDAPEnumerator,
    _filetime_to_datetime,
    _get_attr,
    _get_attr_list,
    _parse_datetime,
)
from ldaprecon_ai.models import ADUser, ADGroup, ADComputer, ADDelegation


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------

class TestFileTimeConversion:
    """Tests for Windows FILETIME to datetime conversion."""

    def test_valid_filetime(self):
        """Convert a known FILETIME value to the expected datetime."""
        # 2024-01-15 12:00:00 UTC in FILETIME
        ft = 133499904000000000
        result = _filetime_to_datetime(ft)
        assert result is not None
        assert result.year == 2024
        assert result.month == 1
        assert result.day == 15

    def test_none_input(self):
        """None input should return None."""
        assert _filetime_to_datetime(None) is None

    def test_zero_input(self):
        """Zero FILETIME should return None (represents 'never')."""
        assert _filetime_to_datetime(0) is None

    def test_never_expires_value(self):
        """The 'never expires' sentinel value should return None."""
        assert _filetime_to_datetime(9223372036854775807) is None

    def test_negative_value(self):
        """Negative values should return None."""
        assert _filetime_to_datetime(-1) is None

    def test_string_filetime(self):
        """String representations should be converted correctly."""
        ft = "133499904000000000"
        result = _filetime_to_datetime(ft)
        assert result is not None
        assert result.year == 2024

    def test_invalid_string(self):
        """Non-numeric strings should return None."""
        assert _filetime_to_datetime("not-a-number") is None


class TestParseDatetime:
    """Tests for the flexible datetime parser."""

    def test_datetime_passthrough(self):
        """Already a datetime -> return as-is."""
        dt = datetime.datetime(2024, 6, 15, 10, 30)
        assert _parse_datetime(dt) == dt

    def test_generalized_time_format(self):
        """LDAP generalized time with .0Z suffix."""
        result = _parse_datetime("20240615103000.0Z")
        assert result is not None
        assert result.year == 2024
        assert result.month == 6

    def test_generalized_time_z_format(self):
        """LDAP generalized time with Z suffix only."""
        result = _parse_datetime("20240615103000Z")
        assert result is not None

    def test_none_input(self):
        assert _parse_datetime(None) is None

    def test_filetime_fallback(self):
        """Should fall back to FILETIME conversion for integers."""
        result = _parse_datetime(133499904000000000)
        assert result is not None


class TestGetAttr:
    """Tests for attribute extraction helpers."""

    def test_simple_value(self):
        entry = {"name": "test_value"}
        assert _get_attr(entry, "name") == "test_value"

    def test_single_element_list(self):
        entry = {"name": ["test_value"]}
        assert _get_attr(entry, "name") == "test_value"

    def test_multi_element_list(self):
        entry = {"name": ["val1", "val2"]}
        result = _get_attr(entry, "name")
        assert isinstance(result, list)
        assert len(result) == 2

    def test_missing_attr(self):
        entry = {"other": "value"}
        assert _get_attr(entry, "name") is None

    def test_missing_with_default(self):
        entry = {"other": "value"}
        assert _get_attr(entry, "name", "default") == "default"

    def test_none_value(self):
        entry = {"name": None}
        assert _get_attr(entry, "name", "default") == "default"

    def test_empty_list(self):
        entry = {"name": []}
        assert _get_attr(entry, "name", "default") == "default"


class TestGetAttrList:
    """Tests for multi-valued attribute extraction."""

    def test_list_value(self):
        entry = {"memberOf": ["CN=Group1,DC=test", "CN=Group2,DC=test"]}
        result = _get_attr_list(entry, "memberOf")
        assert len(result) == 2

    def test_string_value(self):
        entry = {"memberOf": "CN=Group1,DC=test"}
        result = _get_attr_list(entry, "memberOf")
        assert result == ["CN=Group1,DC=test"]

    def test_missing_attr(self):
        entry = {}
        assert _get_attr_list(entry, "memberOf") == []

    def test_none_value(self):
        entry = {"memberOf": None}
        assert _get_attr_list(entry, "memberOf") == []


# ---------------------------------------------------------------------------
# Enumerator class tests
# ---------------------------------------------------------------------------

class TestLDAPEnumeratorInit:
    """Tests for LDAPEnumerator initialization."""

    def test_domain_to_base_dn(self):
        """Verify domain-to-DN conversion."""
        assert LDAPEnumerator._domain_to_base_dn("corp.example.com") == "DC=corp,DC=example,DC=com"
        assert LDAPEnumerator._domain_to_base_dn("ad.test.local") == "DC=ad,DC=test,DC=local"
        assert LDAPEnumerator._domain_to_base_dn("single") == "DC=single"

    def test_default_ssl_port(self):
        """SSL should default to port 636."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass", use_ssl=True)
        assert enum.port == 636

    def test_default_ldap_port(self):
        """Non-SSL should default to port 389."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass", use_ssl=False)
        assert enum.port == 389

    def test_custom_port(self):
        """Custom port should override default."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass", port=3269)
        assert enum.port == 3269

    def test_custom_base_dn(self):
        """Custom base DN should override derived one."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass",
                              base_dn="OU=Test,DC=corp,DC=example,DC=com")
        assert enum.base_dn == "OU=Test,DC=corp,DC=example,DC=com"

    def test_stale_days_default(self):
        """Default stale days should be 90."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass")
        assert enum.stale_days == 90

    def test_stale_days_custom(self):
        """Custom stale days should be respected."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass", stale_days=180)
        assert enum.stale_days == 180


class TestUserParsing:
    """Tests for user entry parsing and risk assessment."""

    def _make_enumerator(self):
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass")
        enum._privileged_group_dns = [
            "CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
        ]
        return enum

    def test_parse_normal_user(self):
        """A standard user with no risk flags."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=John,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "john",
            "userAccountControl": 512,  # NORMAL_ACCOUNT
            "servicePrincipalName": [],
            "memberOf": [],
            "adminCount": None,
            "pwdLastSet": datetime.datetime(2025, 11, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.sam_account_name == "john"
        assert user.enabled is True
        assert user.is_admin is False
        assert user.is_kerberoastable is False
        assert user.is_asrep_roastable is False
        assert user.risk_score == 0.0
        assert len(user.risk_flags) == 0

    def test_parse_kerberoastable_user(self):
        """A user with SPN set should be flagged as Kerberoastable."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=svc_sql,OU=Services,DC=corp,DC=example,DC=com",
            "sAMAccountName": "svc_sql",
            "userAccountControl": 512,
            "servicePrincipalName": ["MSSQLSvc/sql01:1433"],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.is_kerberoastable is True
        assert "KERBEROASTABLE" in user.risk_flags
        assert user.risk_score >= 25.0

    def test_parse_kerberoastable_admin(self):
        """A privileged user with SPN gets extra risk points."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=svc_admin,OU=Services,DC=corp,DC=example,DC=com",
            "sAMAccountName": "svc_admin",
            "userAccountControl": 512,
            "servicePrincipalName": ["HTTP/web01"],
            "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com"],
            "adminCount": 1,
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.is_kerberoastable is True
        assert user.is_admin is True
        assert "KERBEROASTABLE_ADMIN" in user.risk_flags
        assert user.risk_score >= 55.0

    def test_parse_asrep_roastable(self):
        """A user with DONT_REQ_PREAUTH should be flagged."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=legacy,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "legacy",
            "userAccountControl": 0x400200,  # NORMAL | DONT_REQ_PREAUTH
            "servicePrincipalName": [],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.dont_require_preauth is True
        assert user.is_asrep_roastable is True
        assert "ASREP_ROASTABLE" in user.risk_flags

    def test_parse_password_never_expires(self):
        """DONT_EXPIRE_PASSWORD flag detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=svc,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "svc_noexpire",
            "userAccountControl": 0x10200,  # NORMAL | DONT_EXPIRE_PASSWORD
            "servicePrincipalName": [],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.password_never_expires is True
        assert "PASSWORD_NEVER_EXPIRES" in user.risk_flags

    def test_parse_password_not_required(self):
        """PASSWD_NOTREQD flag detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=weak,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "weak_user",
            "userAccountControl": 0x220,  # NORMAL | PASSWD_NOTREQD
            "servicePrincipalName": [],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.password_not_required is True
        assert "PASSWORD_NOT_REQUIRED" in user.risk_flags
        assert user.risk_score >= 30.0

    def test_parse_disabled_user(self):
        """Disabled user detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=disabled,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "disabled_user",
            "userAccountControl": 0x202,  # NORMAL | ACCOUNTDISABLE
            "servicePrincipalName": [],
            "memberOf": [],
        }
        user = enum._parse_user_entry(entry, is_disabled_query=True)
        assert user.enabled is False
        assert "DISABLED_ACCOUNT" in user.risk_flags

    def test_parse_unconstrained_delegation_user(self):
        """TRUSTED_FOR_DELEGATION flag detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=deleg,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "deleg_user",
            "userAccountControl": 0x80200,  # NORMAL | TRUSTED_FOR_DELEGATION
            "servicePrincipalName": [],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.trusted_for_delegation is True
        assert "UNCONSTRAINED_DELEGATION" in user.risk_flags
        assert user.risk_score >= 35.0

    def test_parse_des_only_user(self):
        """USE_DES_KEY_ONLY flag detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=des_user,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "des_user",
            "userAccountControl": 0x200200,  # NORMAL | USE_DES_KEY_ONLY
            "servicePrincipalName": [],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.use_des_only is True
        assert "DES_ONLY_ENCRYPTION" in user.risk_flags

    def test_parse_orphaned_admin_count(self):
        """adminCount=1 without privileged group membership."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=orphan,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "orphan_user",
            "userAccountControl": 512,
            "servicePrincipalName": [],
            "memberOf": ["CN=Regular Group,OU=Groups,DC=corp,DC=example,DC=com"],
            "adminCount": 1,
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert user.admin_count == 1
        assert user.is_admin is False
        assert "ORPHANED_ADMIN_COUNT" in user.risk_flags

    def test_parse_stale_password(self):
        """Password older than 365 days should flag STALE_PASSWORD."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=old_pwd,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "old_pwd_user",
            "userAccountControl": 512,
            "servicePrincipalName": [],
            "memberOf": [],
            "pwdLastSet": datetime.datetime(2023, 1, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert "STALE_PASSWORD" in user.risk_flags

    def test_risk_score_capped_at_100(self):
        """Risk score should never exceed 100."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=worst,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "worst_user",
            "userAccountControl": 0x4A0220,  # Multiple bad flags
            "servicePrincipalName": ["HTTP/bad"],
            "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com"],
            "adminCount": 1,
            "pwdLastSet": datetime.datetime(2020, 1, 1),
            "lastLogonTimestamp": datetime.datetime(2020, 1, 1),
            "msDS-AllowedToDelegateTo": ["cifs/target"],
        }
        user = enum._parse_user_entry(entry)
        assert user.risk_score <= 100.0

    def test_constrained_delegation_detection(self):
        """msDS-AllowedToDelegateTo should flag CONSTRAINED_DELEGATION."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=cd_user,OU=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "cd_user",
            "userAccountControl": 512,
            "servicePrincipalName": [],
            "memberOf": [],
            "msDS-AllowedToDelegateTo": ["cifs/fileserver.corp.example.com"],
            "pwdLastSet": datetime.datetime(2025, 6, 1),
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
        }
        user = enum._parse_user_entry(entry)
        assert "CONSTRAINED_DELEGATION" in user.risk_flags
        assert len(user.allowed_to_delegate_to) == 1


class TestGroupParsing:
    """Tests for group entry parsing."""

    def _make_enumerator(self):
        return LDAPEnumerator("dc01", "corp.example.com", "user", "pass")

    def test_parse_privileged_group(self):
        """Domain Admins should be flagged as privileged."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "Domain Admins",
            "objectSid": "S-1-5-21-123-456-789-512",
            "member": ["CN=Admin1,DC=test", "CN=Admin2,DC=test"],
            "memberOf": [],
            "groupType": -2147483646,
            "adminCount": 1,
            "whenCreated": datetime.datetime(2020, 1, 1),
        }
        group = enum._parse_group_entry(entry)
        assert group.is_privileged is True
        assert group.member_count == 2
        assert group.is_empty is False

    def test_parse_empty_group(self):
        """Empty group detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=Empty Group,OU=Groups,DC=corp,DC=example,DC=com",
            "sAMAccountName": "Empty Group",
            "member": [],
            "memberOf": [],
        }
        group = enum._parse_group_entry(entry)
        assert group.is_empty is True
        assert group.member_count == 0
        assert "EMPTY_GROUP" in group.risk_flags

    def test_large_privileged_group(self):
        """Privileged group with many members should be flagged."""
        enum = self._make_enumerator()
        members = [f"CN=User{i},DC=test" for i in range(25)]
        entry = {
            "dn": "CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com",
            "sAMAccountName": "Domain Admins",
            "member": members,
            "memberOf": [],
            "adminCount": 1,
        }
        group = enum._parse_group_entry(entry)
        assert group.is_privileged is True
        assert "LARGE_PRIVILEGED_GROUP" in group.risk_flags


class TestComputerParsing:
    """Tests for computer entry parsing."""

    def _make_enumerator(self):
        return LDAPEnumerator("dc01", "corp.example.com", "user", "pass")

    def test_parse_domain_controller(self):
        """Domain controller detection via UAC flag."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=DC01,OU=DCs,DC=corp,DC=example,DC=com",
            "sAMAccountName": "DC01$",
            "dNSHostName": "dc01.corp.example.com",
            "operatingSystem": "Windows Server 2022",
            "userAccountControl": 0x82000,  # SERVER_TRUST + TRUSTED_FOR_DELEGATION
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
            "pwdLastSet": datetime.datetime(2025, 11, 1),
            "servicePrincipalName": [],
        }
        computer = enum._parse_computer_entry(entry)
        assert computer.is_dc is True
        assert computer.enabled is True
        # DCs with unconstrained delegation are expected, so no risk flag
        assert "UNCONSTRAINED_DELEGATION" not in computer.risk_flags

    def test_parse_obsolete_os(self):
        """Obsolete OS detection."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=LEGACY,OU=Servers,DC=corp,DC=example,DC=com",
            "sAMAccountName": "LEGACY$",
            "operatingSystem": "Windows Server 2008 R2",
            "userAccountControl": 0x1000,  # WORKSTATION_TRUST
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
            "servicePrincipalName": [],
        }
        computer = enum._parse_computer_entry(entry)
        assert computer.is_obsolete_os is True
        assert "OBSOLETE_OS" in computer.risk_flags

    def test_parse_stale_computer(self):
        """Stale computer detection."""
        enum = self._make_enumerator()
        enum.stale_days = 90
        entry = {
            "dn": "CN=OLD01,OU=Workstations,DC=corp,DC=example,DC=com",
            "sAMAccountName": "OLD01$",
            "operatingSystem": "Windows 10 Enterprise",
            "userAccountControl": 0x1000,
            "lastLogonTimestamp": datetime.datetime(2024, 1, 1),
            "servicePrincipalName": [],
        }
        computer = enum._parse_computer_entry(entry)
        assert computer.stale_days > 90
        assert "STALE_COMPUTER" in computer.risk_flags

    def test_non_dc_unconstrained_delegation(self):
        """Non-DC with unconstrained delegation should be flagged."""
        enum = self._make_enumerator()
        entry = {
            "dn": "CN=WEB01,OU=Servers,DC=corp,DC=example,DC=com",
            "sAMAccountName": "WEB01$",
            "operatingSystem": "Windows Server 2022",
            "userAccountControl": 0x81000,  # WORKSTATION + TRUSTED_FOR_DELEGATION
            "lastLogonTimestamp": datetime.datetime(2025, 12, 1),
            "servicePrincipalName": [],
        }
        computer = enum._parse_computer_entry(entry)
        assert computer.trusted_for_delegation is True
        assert computer.is_dc is False
        assert "UNCONSTRAINED_DELEGATION" in computer.risk_flags


class TestPrivilegedMembership:
    """Tests for privileged group membership checking."""

    def test_direct_privileged_membership(self):
        """User directly in a privileged group by CN name."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass")
        member_of = ["CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com"]
        assert enum._is_member_of_privileged(member_of) is True

    def test_cached_privileged_dn(self):
        """User in a privileged group by cached DN."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass")
        enum._privileged_group_dns = ["CN=Custom Admins,OU=Groups,DC=corp,DC=example,DC=com"]
        member_of = ["CN=Custom Admins,OU=Groups,DC=corp,DC=example,DC=com"]
        assert enum._is_member_of_privileged(member_of) is True

    def test_non_privileged_membership(self):
        """User not in any privileged group."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass")
        member_of = ["CN=Regular Users,OU=Groups,DC=corp,DC=example,DC=com"]
        assert enum._is_member_of_privileged(member_of) is False

    def test_empty_membership(self):
        """User with no group memberships."""
        enum = LDAPEnumerator("dc01", "corp.example.com", "user", "pass")
        assert enum._is_member_of_privileged([]) is False
