"""
LDAPRecon-AI - Pydantic Data Models
====================================

Data models for Active Directory objects used throughout the audit process.
Each model captures security-relevant attributes for risk assessment.

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr
"""

from __future__ import annotations

import datetime
from enum import IntFlag, IntEnum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# UAC (User Account Control) flags - Microsoft AD bit-field
# ---------------------------------------------------------------------------

class UACFlags(IntFlag):
    """User Account Control flag definitions from MS-ADTS 2.2.16."""

    SCRIPT = 0x0001
    ACCOUNTDISABLE = 0x0002
    HOMEDIR_REQUIRED = 0x0008
    LOCKOUT = 0x0010
    PASSWD_NOTREQD = 0x0020
    PASSWD_CANT_CHANGE = 0x0040
    ENCRYPTED_TEXT_PWD_ALLOWED = 0x0080
    TEMP_DUPLICATE_ACCOUNT = 0x0100
    NORMAL_ACCOUNT = 0x0200
    INTERDOMAIN_TRUST_ACCOUNT = 0x0800
    WORKSTATION_TRUST_ACCOUNT = 0x1000
    SERVER_TRUST_ACCOUNT = 0x2000
    DONT_EXPIRE_PASSWORD = 0x10000
    MNS_LOGON_ACCOUNT = 0x20000
    SMARTCARD_REQUIRED = 0x40000
    TRUSTED_FOR_DELEGATION = 0x80000
    NOT_DELEGATED = 0x100000
    USE_DES_KEY_ONLY = 0x200000
    DONT_REQ_PREAUTH = 0x400000
    PASSWORD_EXPIRED = 0x800000
    TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
    PARTIAL_SECRETS_ACCOUNT = 0x04000000


class TrustDirection(IntEnum):
    """Active Directory trust direction values."""
    DISABLED = 0
    INBOUND = 1
    OUTBOUND = 2
    BIDIRECTIONAL = 3


class TrustType(IntEnum):
    """Active Directory trust type values."""
    DOWNLEVEL = 1
    UPLEVEL = 2
    MIT = 3
    DCE = 4


class DelegationType(str):
    """Delegation type constants."""
    UNCONSTRAINED = "unconstrained"
    CONSTRAINED = "constrained"
    RBCD = "resource-based-constrained"


# ---------------------------------------------------------------------------
# Core AD Object Models
# ---------------------------------------------------------------------------

class ADUser(BaseModel):
    """Represents an Active Directory user with security-relevant attributes."""

    dn: str = Field(..., description="Distinguished Name")
    sam_account_name: str = Field(..., description="sAMAccountName")
    display_name: Optional[str] = Field(None, description="Display name")
    sid: Optional[str] = Field(None, description="objectSid as string")
    uac_value: int = Field(0, description="Raw userAccountControl value")
    enabled: bool = Field(True, description="Whether the account is enabled")
    is_admin: bool = Field(False, description="Member of a privileged group")
    admin_count: Optional[int] = Field(None, description="adminCount attribute")
    spns: List[str] = Field(default_factory=list, description="servicePrincipalName list")
    member_of: List[str] = Field(default_factory=list, description="Group memberships (DN)")
    pwd_last_set: Optional[datetime.datetime] = Field(None, description="pwdLastSet timestamp")
    last_logon: Optional[datetime.datetime] = Field(None, description="lastLogonTimestamp")
    account_expires: Optional[datetime.datetime] = Field(None, description="accountExpires")
    when_created: Optional[datetime.datetime] = Field(None, description="whenCreated timestamp")
    description: Optional[str] = Field(None, description="Description attribute")
    email: Optional[str] = Field(None, description="mail attribute")
    password_never_expires: bool = Field(False, description="DONT_EXPIRE_PASSWORD flag set")
    password_not_required: bool = Field(False, description="PASSWD_NOTREQD flag set")
    dont_require_preauth: bool = Field(False, description="DONT_REQ_PREAUTH flag set")
    trusted_for_delegation: bool = Field(False, description="TRUSTED_FOR_DELEGATION flag set")
    trusted_to_auth_for_delegation: bool = Field(False, description="T2A4D flag set")
    use_des_only: bool = Field(False, description="USE_DES_KEY_ONLY flag set")
    is_kerberoastable: bool = Field(False, description="Has SPN and is enabled")
    is_asrep_roastable: bool = Field(False, description="DONT_REQ_PREAUTH and enabled")
    allowed_to_delegate_to: List[str] = Field(default_factory=list, description="msDS-AllowedToDelegateTo")
    risk_score: float = Field(0.0, description="Computed risk score 0-100")
    risk_flags: List[str] = Field(default_factory=list, description="List of risk indicator names")

    class Config:
        json_encoders = {datetime.datetime: lambda v: v.isoformat() if v else None}


class ADGroup(BaseModel):
    """Represents an Active Directory group with membership details."""

    dn: str = Field(..., description="Distinguished Name")
    sam_account_name: str = Field(..., description="sAMAccountName")
    sid: Optional[str] = Field(None, description="objectSid as string")
    description: Optional[str] = Field(None, description="Description attribute")
    group_type: Optional[int] = Field(None, description="groupType value")
    member_count: int = Field(0, description="Direct member count")
    members: List[str] = Field(default_factory=list, description="Direct member DNs")
    nested_members: List[str] = Field(default_factory=list, description="Recursive member DNs")
    member_of: List[str] = Field(default_factory=list, description="Parent group DNs")
    is_privileged: bool = Field(False, description="Is a known privileged group")
    admin_count: Optional[int] = Field(None, description="adminCount attribute")
    when_created: Optional[datetime.datetime] = Field(None, description="whenCreated timestamp")
    managed_by: Optional[str] = Field(None, description="managedBy DN")
    is_empty: bool = Field(False, description="Has zero members")
    risk_flags: List[str] = Field(default_factory=list, description="Risk indicator names")


class ADComputer(BaseModel):
    """Represents an Active Directory computer object."""

    dn: str = Field(..., description="Distinguished Name")
    sam_account_name: str = Field(..., description="sAMAccountName")
    dns_hostname: Optional[str] = Field(None, description="dNSHostName")
    sid: Optional[str] = Field(None, description="objectSid as string")
    operating_system: Optional[str] = Field(None, description="operatingSystem")
    os_version: Optional[str] = Field(None, description="operatingSystemVersion")
    enabled: bool = Field(True, description="Whether the account is enabled")
    uac_value: int = Field(0, description="Raw userAccountControl value")
    spns: List[str] = Field(default_factory=list, description="servicePrincipalName list")
    last_logon: Optional[datetime.datetime] = Field(None, description="lastLogonTimestamp")
    pwd_last_set: Optional[datetime.datetime] = Field(None, description="pwdLastSet timestamp")
    when_created: Optional[datetime.datetime] = Field(None, description="whenCreated timestamp")
    trusted_for_delegation: bool = Field(False, description="Unconstrained delegation")
    trusted_to_auth_for_delegation: bool = Field(False, description="Constrained delegation")
    allowed_to_delegate_to: List[str] = Field(default_factory=list, description="Constrained delegation targets")
    is_dc: bool = Field(False, description="Is a domain controller")
    is_obsolete_os: bool = Field(False, description="Running end-of-life OS")
    stale_days: int = Field(0, description="Days since last logon")
    risk_flags: List[str] = Field(default_factory=list, description="Risk indicator names")


class ADDelegation(BaseModel):
    """Represents a Kerberos delegation configuration found during audit."""

    dn: str = Field(..., description="Distinguished Name of the delegating object")
    sam_account_name: str = Field(..., description="sAMAccountName")
    object_type: str = Field("unknown", description="user or computer")
    delegation_type: str = Field("unknown", description="unconstrained / constrained / rbcd")
    targets: List[str] = Field(default_factory=list, description="Delegation target SPNs or DNs")
    protocol_transition: bool = Field(False, description="T2A4D / protocol transition enabled")
    enabled: bool = Field(True, description="Account is enabled")
    is_dc: bool = Field(False, description="Object is a domain controller")
    risk_level: str = Field("medium", description="low / medium / high / critical")
    risk_reason: str = Field("", description="Explanation of the risk")


class ADGPO(BaseModel):
    """Represents a Group Policy Object."""

    dn: str = Field(..., description="Distinguished Name")
    display_name: Optional[str] = Field(None, description="displayName")
    gpo_id: Optional[str] = Field(None, description="name (GUID)")
    gpc_file_sys_path: Optional[str] = Field(None, description="gPCFileSysPath")
    flags: int = Field(0, description="flags attribute")
    when_created: Optional[datetime.datetime] = Field(None, description="whenCreated")
    when_changed: Optional[datetime.datetime] = Field(None, description="whenChanged")
    version_number: int = Field(0, description="versionNumber")
    is_disabled: bool = Field(False, description="All settings disabled")
    linked_ous: List[str] = Field(default_factory=list, description="OUs where the GPO is linked")


class ADTrust(BaseModel):
    """Represents an Active Directory trust relationship."""

    dn: str = Field(..., description="Distinguished Name")
    trust_partner: str = Field(..., description="Trusted domain FQDN")
    trust_direction: int = Field(0, description="Trust direction value")
    trust_direction_name: str = Field("disabled", description="Human-readable direction")
    trust_type: int = Field(0, description="Trust type value")
    trust_type_name: str = Field("unknown", description="Human-readable type")
    trust_attributes: int = Field(0, description="trustAttributes value")
    when_created: Optional[datetime.datetime] = Field(None, description="whenCreated")
    sid_filtering_enabled: bool = Field(True, description="SID filtering (quarantine) active")
    selective_auth: bool = Field(False, description="Selective authentication enabled")
    is_transitive: bool = Field(False, description="Trust is transitive")
    risk_flags: List[str] = Field(default_factory=list, description="Risk indicator names")


class PasswordPolicy(BaseModel):
    """Represents the domain password policy extracted from the default domain policy."""

    min_password_length: int = Field(0, description="Minimum password length")
    password_history_length: int = Field(0, description="Password history size")
    max_password_age_days: int = Field(0, description="Max password age in days")
    min_password_age_days: int = Field(0, description="Min password age in days")
    lockout_threshold: int = Field(0, description="Account lockout threshold")
    lockout_duration_minutes: int = Field(0, description="Lockout duration in minutes")
    lockout_observation_window_minutes: int = Field(0, description="Observation window in minutes")
    complexity_enabled: bool = Field(False, description="Password complexity required")
    reversible_encryption: bool = Field(False, description="Store passwords with reversible encryption")
    fine_grained_policies_count: int = Field(0, description="Number of fine-grained password policies")


class CategoryScore(BaseModel):
    """Score for a single audit category."""

    category: str = Field(..., description="Category name")
    score: int = Field(100, description="Score 0-100")
    max_score: int = Field(100, description="Maximum possible score")
    findings_count: int = Field(0, description="Number of findings in this category")
    critical_count: int = Field(0, description="Number of critical findings")
    high_count: int = Field(0, description="Number of high findings")
    medium_count: int = Field(0, description="Number of medium findings")
    low_count: int = Field(0, description="Number of low findings")
    details: List[str] = Field(default_factory=list, description="Detail messages")


class SecurityScore(BaseModel):
    """Overall security posture score for the AD domain."""

    domain: str = Field(..., description="Domain FQDN")
    scan_date: datetime.datetime = Field(default_factory=datetime.datetime.utcnow)
    overall_score: int = Field(100, description="Global score 0-100")
    grade: str = Field("A+", description="Letter grade A+ to F")
    category_scores: Dict[str, CategoryScore] = Field(default_factory=dict)
    total_findings: int = Field(0, description="Total number of findings")
    critical_findings: int = Field(0, description="Total critical findings")
    high_findings: int = Field(0, description="Total high findings")
    medium_findings: int = Field(0, description="Total medium findings")
    low_findings: int = Field(0, description="Total low findings")
    top_recommendations: List[str] = Field(default_factory=list, description="Top 10 recommendations")
    mitre_mappings: Dict[str, List[str]] = Field(default_factory=dict, description="MITRE ATT&CK technique mappings")
    cis_mappings: Dict[str, List[str]] = Field(default_factory=dict, description="CIS Benchmark mappings")
    anssi_mappings: Dict[str, List[str]] = Field(default_factory=dict, description="ANSSI AD recommendations mappings")


class AuditResult(BaseModel):
    """Complete audit result container."""

    domain: str = Field(..., description="Domain FQDN")
    base_dn: str = Field("", description="Base DN used for queries")
    scan_start: datetime.datetime = Field(default_factory=datetime.datetime.utcnow)
    scan_end: Optional[datetime.datetime] = Field(None)
    scan_duration_seconds: float = Field(0.0)
    users: List[ADUser] = Field(default_factory=list)
    groups: List[ADGroup] = Field(default_factory=list)
    computers: List[ADComputer] = Field(default_factory=list)
    delegations: List[ADDelegation] = Field(default_factory=list)
    gpos: List[ADGPO] = Field(default_factory=list)
    trusts: List[ADTrust] = Field(default_factory=list)
    password_policy: Optional[PasswordPolicy] = Field(None)
    security_score: Optional[SecurityScore] = Field(None)
    raw_stats: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        json_encoders = {datetime.datetime: lambda v: v.isoformat() if v else None}
