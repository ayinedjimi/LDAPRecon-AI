"""
LDAPRecon-AI - LDAP Security Filters
======================================

Comprehensive library of LDAP filters for detecting security risks
in Active Directory environments. Covers UAC flags, delegation,
Kerberos weaknesses, stale accounts, privileged groups, and more.

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr

DISCLAIMER: For authorized security auditing only.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import List, Optional


# ---------------------------------------------------------------------------
# UAC bit-mask constants
# ---------------------------------------------------------------------------

UAC_ACCOUNTDISABLE = 0x0002
UAC_PASSWD_NOTREQD = 0x0020
UAC_NORMAL_ACCOUNT = 0x0200
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_NOT_DELEGATED = 0x100000
UAC_USE_DES_KEY_ONLY = 0x200000
UAC_DONT_REQ_PREAUTH = 0x400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
UAC_SERVER_TRUST_ACCOUNT = 0x2000
UAC_WORKSTATION_TRUST_ACCOUNT = 0x1000
UAC_PASSWORD_EXPIRED = 0x800000


# ---------------------------------------------------------------------------
# Well-known SIDs / RIDs for privileged groups
# ---------------------------------------------------------------------------

PRIVILEGED_GROUP_RIDS = {
    "512": "Domain Admins",
    "516": "Domain Controllers",
    "518": "Schema Admins",
    "519": "Enterprise Admins",
    "520": "Group Policy Creator Owners",
    "526": "Key Admins",
    "527": "Enterprise Key Admins",
    "544": "Administrators",
    "548": "Account Operators",
    "549": "Server Operators",
    "550": "Print Operators",
    "551": "Backup Operators",
    "552": "Replicators",
    "553": "RAS and IAS Servers",
    "498": "Enterprise Read-Only Domain Controllers",
    "521": "Read-Only Domain Controllers",
}

PRIVILEGED_GROUP_NAMES = [
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Server Operators",
    "Backup Operators",
    "Print Operators",
    "DnsAdmins",
    "Group Policy Creator Owners",
    "Key Admins",
    "Enterprise Key Admins",
    "Cert Publishers",
    "Domain Controllers",
    "Read-Only Domain Controllers",
    "Replicators",
    "Protected Users",
]

# Obsolete Windows operating systems (end-of-life)
OBSOLETE_OS_PATTERNS = [
    "Windows 2000",
    "Windows XP",
    "Windows Vista",
    "Windows 7",
    "Windows 8",
    "Windows 8.1",
    "Windows Server 2003",
    "Windows Server 2008",
    "Windows Server 2012",
]


@dataclass
class LDAPFilter:
    """Represents a named LDAP filter with metadata for audit reporting."""

    name: str
    description: str
    filter_string: str
    category: str = "general"
    risk_level: str = "medium"
    cis_reference: str = ""
    anssi_reference: str = ""
    mitre_technique: str = ""
    attributes: List[str] = field(default_factory=list)

    def __str__(self) -> str:
        return self.filter_string


class SecurityFilterBuilder:
    """
    Builds LDAP search filters for Active Directory security auditing.

    Each method returns an ``LDAPFilter`` instance containing the raw LDAP
    filter string together with metadata describing the security risk being
    searched for.
    """

    # ------------------------------------------------------------------
    # User enumeration filters
    # ------------------------------------------------------------------

    @staticmethod
    def all_enabled_users() -> LDAPFilter:
        """Return all enabled user accounts (excludes computer accounts)."""
        return LDAPFilter(
            name="all_enabled_users",
            description="All enabled user accounts in the domain",
            filter_string=(
                "(&(objectCategory=person)(objectClass=user)"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="users",
            risk_level="info",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "pwdLastSet", "lastLogonTimestamp", "memberOf", "adminCount",
                "servicePrincipalName", "description", "mail", "displayName",
                "objectSid", "whenCreated", "accountExpires",
                "msDS-AllowedToDelegateTo",
            ],
        )

    @staticmethod
    def all_disabled_users() -> LDAPFilter:
        """Return all disabled user accounts."""
        return LDAPFilter(
            name="all_disabled_users",
            description="Disabled user accounts (review for cleanup)",
            filter_string=(
                "(&(objectCategory=person)(objectClass=user)"
                "(userAccountControl:1.2.840.113556.1.4.803:=2))"
            ),
            category="users",
            risk_level="low",
            cis_reference="CIS 1.1.6",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "whenCreated", "description", "pwdLastSet", "objectSid",
            ],
        )

    @staticmethod
    def kerberoastable_users() -> LDAPFilter:
        """
        Users with a Service Principal Name (SPN) set and account enabled.
        These accounts are vulnerable to Kerberoasting attacks where an
        attacker requests TGS tickets and cracks them offline.
        """
        return LDAPFilter(
            name="kerberoastable_users",
            description="Enabled user accounts with SPNs set (Kerberoastable)",
            filter_string=(
                "(&(objectCategory=person)(objectClass=user)"
                "(servicePrincipalName=*)"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="kerberos",
            risk_level="high",
            cis_reference="CIS 1.1.4",
            anssi_reference="ANSSI-AD-R29",
            mitre_technique="T1558.003",
            attributes=[
                "sAMAccountName", "distinguishedName", "servicePrincipalName",
                "userAccountControl", "pwdLastSet", "memberOf", "adminCount",
                "objectSid", "description",
            ],
        )

    @staticmethod
    def asrep_roastable_users() -> LDAPFilter:
        """
        Users with DONT_REQUIRE_PREAUTH flag set.
        An attacker can request an AS-REP for these accounts without
        knowing the password, then crack the response offline.
        """
        return LDAPFilter(
            name="asrep_roastable_users",
            description="Users with Kerberos pre-authentication disabled (AS-REP Roastable)",
            filter_string=(
                "(&(objectCategory=person)(objectClass=user)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_DONT_REQ_PREAUTH})"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="kerberos",
            risk_level="high",
            anssi_reference="ANSSI-AD-R29",
            mitre_technique="T1558.004",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "pwdLastSet", "memberOf", "adminCount", "objectSid",
            ],
        )

    @staticmethod
    def password_never_expires() -> LDAPFilter:
        """Users with the DONT_EXPIRE_PASSWORD flag set."""
        return LDAPFilter(
            name="password_never_expires",
            description="Users whose passwords are configured to never expire",
            filter_string=(
                "(&(objectCategory=person)(objectClass=user)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_DONT_EXPIRE_PASSWORD})"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="passwords",
            risk_level="medium",
            cis_reference="CIS 1.1.5",
            anssi_reference="ANSSI-AD-R36",
            mitre_technique="T1110",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "pwdLastSet", "memberOf", "adminCount", "objectSid",
            ],
        )

    @staticmethod
    def password_not_required() -> LDAPFilter:
        """Users with the PASSWD_NOTREQD flag, allowing blank passwords."""
        return LDAPFilter(
            name="password_not_required",
            description="Users where a password is not required (PASSWD_NOTREQD)",
            filter_string=(
                "(&(objectCategory=person)(objectClass=user)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_PASSWD_NOTREQD})"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="passwords",
            risk_level="critical",
            cis_reference="CIS 1.1.3",
            anssi_reference="ANSSI-AD-R36",
            mitre_technique="T1078",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "pwdLastSet", "objectSid",
            ],
        )

    @staticmethod
    def admin_count_set() -> LDAPFilter:
        """
        Objects with adminCount=1. These objects are (or were) protected
        by AdminSDHolder. Orphaned adminCount entries indicate former
        privileged accounts that may still retain excessive permissions.
        """
        return LDAPFilter(
            name="admin_count_set",
            description="Objects with adminCount=1 (protected by AdminSDHolder or orphaned)",
            filter_string="(&(objectClass=user)(adminCount=1))",
            category="privileged_access",
            risk_level="medium",
            anssi_reference="ANSSI-AD-R14",
            mitre_technique="T1078.002",
            attributes=[
                "sAMAccountName", "distinguishedName", "adminCount",
                "memberOf", "userAccountControl", "objectSid", "objectClass",
            ],
        )

    @staticmethod
    def des_only_encryption() -> LDAPFilter:
        """Users configured to use only DES encryption for Kerberos."""
        return LDAPFilter(
            name="des_only_encryption",
            description="Accounts using weak DES-only Kerberos encryption",
            filter_string=(
                "(&(objectClass=user)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_USE_DES_KEY_ONLY}))"
            ),
            category="kerberos",
            risk_level="critical",
            cis_reference="CIS 2.3.6.1",
            anssi_reference="ANSSI-AD-R30",
            mitre_technique="T1558",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # Delegation filters
    # ------------------------------------------------------------------

    @staticmethod
    def unconstrained_delegation() -> LDAPFilter:
        """
        Accounts trusted for unconstrained Kerberos delegation.
        These can impersonate ANY user to ANY service, making them
        extremely high-value targets.
        """
        return LDAPFilter(
            name="unconstrained_delegation",
            description="Accounts with unconstrained Kerberos delegation (critical risk)",
            filter_string=(
                "(&(objectClass=user)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_TRUSTED_FOR_DELEGATION})"
                f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_SERVER_TRUST_ACCOUNT})))"
            ),
            category="delegation",
            risk_level="critical",
            cis_reference="CIS 2.3.10.7",
            anssi_reference="ANSSI-AD-R26",
            mitre_technique="T1550.003",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "objectSid", "objectClass", "dNSHostName",
                "servicePrincipalName",
            ],
        )

    @staticmethod
    def constrained_delegation() -> LDAPFilter:
        """Accounts with constrained Kerberos delegation configured."""
        return LDAPFilter(
            name="constrained_delegation",
            description="Accounts with constrained Kerberos delegation",
            filter_string=(
                "(&(objectClass=user)"
                "(msDS-AllowedToDelegateTo=*))"
            ),
            category="delegation",
            risk_level="high",
            anssi_reference="ANSSI-AD-R26",
            mitre_technique="T1550.003",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "msDS-AllowedToDelegateTo", "objectSid", "objectClass",
            ],
        )

    @staticmethod
    def constrained_delegation_with_protocol_transition() -> LDAPFilter:
        """
        Accounts with constrained delegation AND protocol transition
        (T2A4D). These can request tickets on behalf of any user without
        requiring the user to authenticate first.
        """
        return LDAPFilter(
            name="constrained_delegation_protocol_transition",
            description="Constrained delegation with protocol transition (T2A4D)",
            filter_string=(
                "(&(objectClass=user)"
                "(msDS-AllowedToDelegateTo=*)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_TRUSTED_TO_AUTH_FOR_DELEGATION}))"
            ),
            category="delegation",
            risk_level="critical",
            anssi_reference="ANSSI-AD-R26",
            mitre_technique="T1550.003",
            attributes=[
                "sAMAccountName", "distinguishedName", "userAccountControl",
                "msDS-AllowedToDelegateTo", "objectSid",
            ],
        )

    @staticmethod
    def rbcd_configured() -> LDAPFilter:
        """Objects with Resource-Based Constrained Delegation configured."""
        return LDAPFilter(
            name="rbcd_configured",
            description="Objects with Resource-Based Constrained Delegation (RBCD)",
            filter_string=(
                "(&(objectClass=user)"
                "(msDS-AllowedToActOnBehalfOfOtherIdentity=*))"
            ),
            category="delegation",
            risk_level="high",
            anssi_reference="ANSSI-AD-R26",
            mitre_technique="T1550.003",
            attributes=[
                "sAMAccountName", "distinguishedName",
                "msDS-AllowedToActOnBehalfOfOtherIdentity", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # Group filters
    # ------------------------------------------------------------------

    @staticmethod
    def all_groups() -> LDAPFilter:
        """Return all security groups."""
        return LDAPFilter(
            name="all_groups",
            description="All groups in the domain",
            filter_string="(objectClass=group)",
            category="groups",
            risk_level="info",
            attributes=[
                "sAMAccountName", "distinguishedName", "member", "memberOf",
                "groupType", "description", "objectSid", "adminCount",
                "whenCreated", "managedBy",
            ],
        )

    @staticmethod
    def privileged_groups(domain_sid: str) -> LDAPFilter:
        """Return well-known privileged groups by SID."""
        sid_filters = "".join(
            f"(objectSid={domain_sid}-{rid})" for rid in PRIVILEGED_GROUP_RIDS
        )
        return LDAPFilter(
            name="privileged_groups",
            description="Well-known privileged groups in the domain",
            filter_string=f"(&(objectClass=group)(|{sid_filters}))",
            category="privileged_access",
            risk_level="info",
            attributes=[
                "sAMAccountName", "distinguishedName", "member", "memberOf",
                "groupType", "objectSid", "adminCount", "description",
            ],
        )

    @staticmethod
    def empty_groups() -> LDAPFilter:
        """Groups with no members."""
        return LDAPFilter(
            name="empty_groups",
            description="Groups with no members (review for cleanup)",
            filter_string="(&(objectClass=group)(!(member=*)))",
            category="groups",
            risk_level="info",
            attributes=[
                "sAMAccountName", "distinguishedName", "description",
                "whenCreated", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # Computer filters
    # ------------------------------------------------------------------

    @staticmethod
    def all_computers() -> LDAPFilter:
        """Return all computer accounts."""
        return LDAPFilter(
            name="all_computers",
            description="All computer accounts in the domain",
            filter_string="(objectClass=computer)",
            category="computers",
            risk_level="info",
            attributes=[
                "sAMAccountName", "distinguishedName", "dNSHostName",
                "operatingSystem", "operatingSystemVersion",
                "userAccountControl", "lastLogonTimestamp", "pwdLastSet",
                "whenCreated", "servicePrincipalName", "objectSid",
                "msDS-AllowedToDelegateTo",
                "msDS-AllowedToActOnBehalfOfOtherIdentity",
            ],
        )

    @staticmethod
    def domain_controllers() -> LDAPFilter:
        """Return domain controller computer accounts."""
        return LDAPFilter(
            name="domain_controllers",
            description="Domain Controller computer accounts",
            filter_string=(
                "(&(objectClass=computer)"
                f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_SERVER_TRUST_ACCOUNT}))"
            ),
            category="computers",
            risk_level="info",
            attributes=[
                "sAMAccountName", "distinguishedName", "dNSHostName",
                "operatingSystem", "operatingSystemVersion",
                "userAccountControl", "objectSid",
            ],
        )

    @staticmethod
    def obsolete_operating_systems() -> LDAPFilter:
        """Computers running end-of-life operating systems."""
        os_filters = "".join(
            f"(operatingSystem=*{os}*)" for os in OBSOLETE_OS_PATTERNS
        )
        return LDAPFilter(
            name="obsolete_os",
            description="Computers running end-of-life operating systems",
            filter_string=(
                f"(&(objectClass=computer)(|{os_filters})"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="computers",
            risk_level="high",
            cis_reference="CIS 18.10.43.1",
            mitre_technique="T1210",
            attributes=[
                "sAMAccountName", "distinguishedName", "dNSHostName",
                "operatingSystem", "operatingSystemVersion",
                "lastLogonTimestamp", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # GPO filters
    # ------------------------------------------------------------------

    @staticmethod
    def all_gpos() -> LDAPFilter:
        """Return all Group Policy Objects."""
        return LDAPFilter(
            name="all_gpos",
            description="All Group Policy Objects in the domain",
            filter_string="(objectClass=groupPolicyContainer)",
            category="gpos",
            risk_level="info",
            attributes=[
                "displayName", "distinguishedName", "name",
                "gPCFileSysPath", "flags", "whenCreated", "whenChanged",
                "versionNumber",
            ],
        )

    # ------------------------------------------------------------------
    # Trust filters
    # ------------------------------------------------------------------

    @staticmethod
    def all_trusts() -> LDAPFilter:
        """Return all trust relationships."""
        return LDAPFilter(
            name="all_trusts",
            description="All trust relationships for the domain",
            filter_string="(objectClass=trustedDomain)",
            category="trusts",
            risk_level="info",
            attributes=[
                "distinguishedName", "trustPartner", "trustDirection",
                "trustType", "trustAttributes", "whenCreated", "objectSid",
                "securityIdentifier",
            ],
        )

    # ------------------------------------------------------------------
    # Password policy filter
    # ------------------------------------------------------------------

    @staticmethod
    def domain_password_policy() -> LDAPFilter:
        """Retrieve the default domain password policy."""
        return LDAPFilter(
            name="domain_password_policy",
            description="Default domain password policy",
            filter_string="(objectClass=domainDNS)",
            category="passwords",
            risk_level="info",
            attributes=[
                "minPwdLength", "pwdHistoryLength", "maxPwdAge",
                "minPwdAge", "lockoutThreshold", "lockoutDuration",
                "lockOutObservationWindow", "pwdProperties",
            ],
        )

    @staticmethod
    def fine_grained_password_policies() -> LDAPFilter:
        """Retrieve fine-grained password policies (PSOs)."""
        return LDAPFilter(
            name="fine_grained_password_policies",
            description="Fine-grained password policies (Password Settings Objects)",
            filter_string="(objectClass=msDS-PasswordSettings)",
            category="passwords",
            risk_level="info",
            attributes=[
                "cn", "distinguishedName", "msDS-MinimumPasswordLength",
                "msDS-PasswordHistoryLength", "msDS-MaximumPasswordAge",
                "msDS-MinimumPasswordAge", "msDS-LockoutThreshold",
                "msDS-LockoutDuration", "msDS-LockoutObservationWindow",
                "msDS-PasswordComplexityEnabled",
                "msDS-PasswordReversibleEncryptionEnabled",
                "msDS-PSOAppliesTo", "msDS-PasswordSettingsPrecedence",
            ],
        )

    # ------------------------------------------------------------------
    # Stale / inactive account filters
    # ------------------------------------------------------------------

    @staticmethod
    def stale_users(days: int = 90) -> LDAPFilter:
        """Users who have not logged in for the specified number of days."""
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=days)
        # Windows FILETIME: 100-nanosecond intervals since 1601-01-01
        filetime = int((cutoff - datetime.datetime(1601, 1, 1)).total_seconds() * 10_000_000)
        return LDAPFilter(
            name="stale_users",
            description=f"User accounts inactive for more than {days} days",
            filter_string=(
                f"(&(objectCategory=person)(objectClass=user)"
                f"(lastLogonTimestamp<={filetime})"
                f"(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="users",
            risk_level="medium",
            cis_reference="CIS 1.1.6",
            anssi_reference="ANSSI-AD-R49",
            mitre_technique="T1078",
            attributes=[
                "sAMAccountName", "distinguishedName", "lastLogonTimestamp",
                "pwdLastSet", "whenCreated", "userAccountControl", "objectSid",
            ],
        )

    @staticmethod
    def stale_computers(days: int = 90) -> LDAPFilter:
        """Computers that have not logged in for the specified number of days."""
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=days)
        filetime = int((cutoff - datetime.datetime(1601, 1, 1)).total_seconds() * 10_000_000)
        return LDAPFilter(
            name="stale_computers",
            description=f"Computer accounts inactive for more than {days} days",
            filter_string=(
                f"(&(objectClass=computer)"
                f"(lastLogonTimestamp<={filetime})"
                f"(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="computers",
            risk_level="medium",
            cis_reference="CIS 1.1.6",
            attributes=[
                "sAMAccountName", "distinguishedName", "dNSHostName",
                "lastLogonTimestamp", "operatingSystem", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # Organizational Unit filters
    # ------------------------------------------------------------------

    @staticmethod
    def all_ous() -> LDAPFilter:
        """Return all Organizational Units."""
        return LDAPFilter(
            name="all_ous",
            description="All Organizational Units in the domain",
            filter_string="(objectClass=organizationalUnit)",
            category="structure",
            risk_level="info",
            attributes=[
                "distinguishedName", "name", "description", "whenCreated",
                "gPLink", "gPOptions",
            ],
        )

    # ------------------------------------------------------------------
    # LAPS (Local Administrator Password Solution) filter
    # ------------------------------------------------------------------

    @staticmethod
    def laps_not_deployed() -> LDAPFilter:
        """Computers where LAPS is NOT deployed (no ms-Mcs-AdmPwd attribute)."""
        return LDAPFilter(
            name="laps_not_deployed",
            description="Computers without LAPS deployed",
            filter_string=(
                "(&(objectClass=computer)"
                "(!(ms-Mcs-AdmPwd=*))"
                "(!(msLAPS-Password=*))"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
            ),
            category="computers",
            risk_level="medium",
            cis_reference="CIS 18.2.1",
            anssi_reference="ANSSI-AD-R42",
            mitre_technique="T1078.003",
            attributes=[
                "sAMAccountName", "distinguishedName", "dNSHostName",
                "operatingSystem", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # Protected Users membership filter
    # ------------------------------------------------------------------

    @staticmethod
    def protected_users_group() -> LDAPFilter:
        """Return the Protected Users group and its members."""
        return LDAPFilter(
            name="protected_users",
            description="Protected Users group membership",
            filter_string="(&(objectClass=group)(sAMAccountName=Protected Users))",
            category="privileged_access",
            risk_level="info",
            anssi_reference="ANSSI-AD-R31",
            attributes=[
                "sAMAccountName", "distinguishedName", "member", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # KRBTGT account filter
    # ------------------------------------------------------------------

    @staticmethod
    def krbtgt_account() -> LDAPFilter:
        """Return the krbtgt account to check password age."""
        return LDAPFilter(
            name="krbtgt_account",
            description="KRBTGT account (check password age for Golden Ticket risk)",
            filter_string="(&(objectClass=user)(sAMAccountName=krbtgt))",
            category="kerberos",
            risk_level="info",
            mitre_technique="T1558.001",
            attributes=[
                "sAMAccountName", "distinguishedName", "pwdLastSet",
                "whenCreated", "objectSid",
            ],
        )

    # ------------------------------------------------------------------
    # Convenience: all security-relevant filters
    # ------------------------------------------------------------------

    @classmethod
    def all_security_filters(cls, domain_sid: Optional[str] = None) -> List[LDAPFilter]:
        """
        Return a list of all security-relevant filters.
        If ``domain_sid`` is provided, privileged-group SID-based filters
        are included as well.
        """
        filters: List[LDAPFilter] = [
            cls.all_enabled_users(),
            cls.all_disabled_users(),
            cls.kerberoastable_users(),
            cls.asrep_roastable_users(),
            cls.password_never_expires(),
            cls.password_not_required(),
            cls.admin_count_set(),
            cls.des_only_encryption(),
            cls.unconstrained_delegation(),
            cls.constrained_delegation(),
            cls.constrained_delegation_with_protocol_transition(),
            cls.rbcd_configured(),
            cls.all_groups(),
            cls.empty_groups(),
            cls.all_computers(),
            cls.domain_controllers(),
            cls.obsolete_operating_systems(),
            cls.all_gpos(),
            cls.all_trusts(),
            cls.domain_password_policy(),
            cls.fine_grained_password_policies(),
            cls.stale_users(),
            cls.stale_computers(),
            cls.all_ous(),
            cls.laps_not_deployed(),
            cls.protected_users_group(),
            cls.krbtgt_account(),
        ]
        if domain_sid:
            filters.append(cls.privileged_groups(domain_sid))
        return filters

    @classmethod
    def filters_by_category(cls, category: str, domain_sid: Optional[str] = None) -> List[LDAPFilter]:
        """Return filters for a specific category."""
        return [
            f for f in cls.all_security_filters(domain_sid)
            if f.category == category
        ]

    @classmethod
    def filters_by_risk_level(cls, level: str, domain_sid: Optional[str] = None) -> List[LDAPFilter]:
        """Return filters matching a specific risk level."""
        return [
            f for f in cls.all_security_filters(domain_sid)
            if f.risk_level == level
        ]

    @classmethod
    def critical_filters(cls, domain_sid: Optional[str] = None) -> List[LDAPFilter]:
        """Return only critical-risk filters."""
        return cls.filters_by_risk_level("critical", domain_sid)

    @classmethod
    def high_and_critical_filters(cls, domain_sid: Optional[str] = None) -> List[LDAPFilter]:
        """Return high and critical risk filters."""
        return [
            f for f in cls.all_security_filters(domain_sid)
            if f.risk_level in ("high", "critical")
        ]
