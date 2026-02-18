"""
LDAPRecon-AI - Active Directory LDAP Enumerator
=================================================

Core auditing engine that connects to an AD domain via LDAP/LDAPS,
enumerates security-relevant objects, and flags accounts at risk.

Capabilities:
- User enumeration with full security attribute extraction
- Privileged group membership analysis (including nested groups)
- Computer account inventory and obsolete OS detection
- Kerberos delegation discovery (unconstrained, constrained, RBCD)
- GPO enumeration
- Trust relationship analysis
- Password policy extraction
- Stale / inactive account detection

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr

DISCLAIMER: For authorized security auditing only.
"""

from __future__ import annotations

import datetime
import logging
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple

from ldap3 import (
    ALL,
    ALL_ATTRIBUTES,
    Connection,
    NTLM,
    SASL,
    Server,
    SIMPLE,
    SUBTREE,
    Tls,
)
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from ldaprecon_ai.filters import (
    OBSOLETE_OS_PATTERNS,
    PRIVILEGED_GROUP_NAMES,
    SecurityFilterBuilder,
    UAC_ACCOUNTDISABLE,
    UAC_DONT_EXPIRE_PASSWORD,
    UAC_DONT_REQ_PREAUTH,
    UAC_PASSWD_NOTREQD,
    UAC_SERVER_TRUST_ACCOUNT,
    UAC_TRUSTED_FOR_DELEGATION,
    UAC_TRUSTED_TO_AUTH_FOR_DELEGATION,
    UAC_USE_DES_KEY_ONLY,
)
from ldaprecon_ai.models import (
    ADComputer,
    ADDelegation,
    ADGPO,
    ADGroup,
    ADTrust,
    ADUser,
    AuditResult,
    PasswordPolicy,
    TrustDirection,
    TrustType,
)

logger = logging.getLogger("ldaprecon_ai.enumerator")

# Windows epoch offset: number of 100ns intervals between 1601-01-01 and 1970-01-01
_EPOCH_DIFF = 116444736000000000
_NEVER_EXPIRES = 9223372036854775807  # 0x7FFFFFFFFFFFFFFF


def _filetime_to_datetime(ft: Any) -> Optional[datetime.datetime]:
    """Convert a Windows FILETIME (100ns intervals since 1601-01-01) to a Python datetime."""
    if ft is None:
        return None
    try:
        val = int(ft)
    except (TypeError, ValueError):
        return None
    if val <= 0 or val >= _NEVER_EXPIRES:
        return None
    try:
        timestamp = (val - _EPOCH_DIFF) / 10_000_000
        return datetime.datetime.utcfromtimestamp(timestamp)
    except (OSError, OverflowError, ValueError):
        return None


def _parse_datetime(value: Any) -> Optional[datetime.datetime]:
    """Parse an LDAP generalized-time or FILETIME attribute into a datetime."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value
    if isinstance(value, str):
        for fmt in ("%Y%m%d%H%M%S.0Z", "%Y%m%d%H%M%SZ", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.datetime.strptime(value, fmt)
            except ValueError:
                continue
    return _filetime_to_datetime(value)


def _get_attr(entry: Dict[str, Any], attr: str, default: Any = None) -> Any:
    """Safely retrieve an attribute value from an LDAP entry dictionary."""
    raw = entry.get(attr, default)
    if raw is None:
        return default
    if isinstance(raw, list) and len(raw) == 0:
        return default
    if isinstance(raw, list) and len(raw) == 1:
        return raw[0]
    return raw


def _get_attr_list(entry: Dict[str, Any], attr: str) -> List[str]:
    """Retrieve a multi-valued attribute as a list of strings."""
    raw = entry.get(attr, [])
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    return [str(v) for v in raw]


class LDAPEnumerator:
    """
    Performs comprehensive LDAP enumeration of an Active Directory domain
    for security auditing purposes.

    Parameters
    ----------
    server : str
        LDAP server hostname or IP address.
    domain : str
        AD domain in FQDN format (e.g. ``corp.example.com``).
    username : str
        Username for LDAP bind (``DOMAIN\\user`` or ``user@domain``).
    password : str
        Password for LDAP bind.
    use_ssl : bool
        Whether to use LDAPS (port 636). Defaults to ``True``.
    port : int or None
        Override the LDAP port.
    base_dn : str or None
        Override the search base DN. Derived from the domain if not set.
    page_size : int
        Paged search page size. Defaults to 1000.
    stale_days : int
        Number of days of inactivity before an account is considered stale.
    """

    def __init__(
        self,
        server: str,
        domain: str,
        username: str,
        password: str,
        use_ssl: bool = True,
        port: Optional[int] = None,
        base_dn: Optional[str] = None,
        page_size: int = 1000,
        stale_days: int = 90,
    ) -> None:
        self.server_host = server
        self.domain = domain
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.port = port or (636 if use_ssl else 389)
        self.base_dn = base_dn or self._domain_to_base_dn(domain)
        self.page_size = page_size
        self.stale_days = stale_days

        self._conn: Optional[Connection] = None
        self._domain_sid: Optional[str] = None
        self._privileged_group_dns: List[str] = []
        self._group_member_cache: Dict[str, List[str]] = {}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _domain_to_base_dn(domain: str) -> str:
        """Convert ``corp.example.com`` to ``DC=corp,DC=example,DC=com``."""
        return ",".join(f"DC={part}" for part in domain.split("."))

    def _search(
        self,
        search_filter: str,
        attributes: Optional[List[str]] = None,
        search_base: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Execute a paged LDAP search and return a list of entry attribute dicts."""
        if self._conn is None:
            raise RuntimeError("Not connected. Call connect() first.")

        base = search_base or self.base_dn
        attrs = attributes or [ALL_ATTRIBUTES]
        results: List[Dict[str, Any]] = []

        try:
            entry_generator = self._conn.extend.standard.paged_search(
                search_base=base,
                search_filter=search_filter,
                attributes=attrs,
                search_scope=SUBTREE,
                paged_size=self.page_size,
                generator=True,
            )
            for entry in entry_generator:
                if entry.get("type", "") != "searchResEntry":
                    continue
                attrs_dict = {}
                attrs_dict["dn"] = entry.get("dn", "")
                raw_attrs = entry.get("raw_attributes", entry.get("attributes", {}))
                decoded = entry.get("attributes", {})
                for key in decoded:
                    attrs_dict[key] = decoded[key]
                results.append(attrs_dict)
        except LDAPException as exc:
            logger.error("LDAP search failed: %s | filter=%s", exc, search_filter)
        return results

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        """
        Establish an LDAP connection to the target server.

        Returns ``True`` on success, ``False`` otherwise.
        """
        try:
            tls_config = None
            if self.use_ssl:
                tls_config = Tls(
                    validate=ssl.CERT_NONE,
                    version=ssl.PROTOCOL_TLSv1_2,
                )
            srv = Server(
                self.server_host,
                port=self.port,
                use_ssl=self.use_ssl,
                tls=tls_config,
                get_info=ALL,
            )

            # Determine authentication method
            if "\\" in self.username:
                auth_method = NTLM
            else:
                auth_method = SIMPLE

            self._conn = Connection(
                srv,
                user=self.username,
                password=self.password,
                authentication=auth_method,
                auto_bind=True,
                raise_exceptions=False,
                read_only=True,
            )

            if not self._conn.bound:
                logger.error(
                    "LDAP bind failed: %s (result: %s)",
                    self._conn.last_error,
                    self._conn.result,
                )
                return False

            logger.info(
                "Connected to %s:%d as %s (SSL=%s)",
                self.server_host, self.port, self.username, self.use_ssl,
            )

            # Try to extract domain SID
            self._extract_domain_sid()

            return True

        except Exception as exc:
            logger.error("Connection failed: %s", exc)
            return False

    def disconnect(self) -> None:
        """Close the LDAP connection."""
        if self._conn is not None:
            try:
                self._conn.unbind()
            except Exception:
                pass
            self._conn = None
            logger.info("Disconnected from %s", self.server_host)

    def _extract_domain_sid(self) -> None:
        """Attempt to retrieve the domain SID from the domain root object."""
        try:
            results = self._search(
                "(objectClass=domainDNS)",
                attributes=["objectSid"],
                search_base=self.base_dn,
            )
            if results:
                sid_val = _get_attr(results[0], "objectSid")
                if sid_val:
                    self._domain_sid = str(sid_val)
                    logger.info("Domain SID: %s", self._domain_sid)
        except Exception as exc:
            logger.warning("Could not extract domain SID: %s", exc)

    # ------------------------------------------------------------------
    # User enumeration
    # ------------------------------------------------------------------

    def enumerate_users(self) -> List[ADUser]:
        """
        Enumerate all user accounts and assess their security posture.

        Returns a list of ``ADUser`` objects with risk flags populated.
        """
        logger.info("Enumerating user accounts...")
        filt = SecurityFilterBuilder.all_enabled_users()
        raw_entries = self._search(filt.filter_string, filt.attributes)

        # Also get disabled users for a complete picture
        disabled_filt = SecurityFilterBuilder.all_disabled_users()
        disabled_entries = self._search(disabled_filt.filter_string, disabled_filt.attributes)

        users: List[ADUser] = []

        for entry in raw_entries + disabled_entries:
            user = self._parse_user_entry(entry, is_disabled_query=(entry in disabled_entries))
            users.append(user)

        logger.info("Enumerated %d user accounts", len(users))
        return users

    def _parse_user_entry(self, entry: Dict[str, Any], is_disabled_query: bool = False) -> ADUser:
        """Parse a raw LDAP entry into an ADUser model with risk assessment."""
        dn = entry.get("dn", "")
        sam = str(_get_attr(entry, "sAMAccountName", ""))
        uac = int(_get_attr(entry, "userAccountControl", 0) or 0)
        spns = _get_attr_list(entry, "servicePrincipalName")
        member_of = _get_attr_list(entry, "memberOf")
        admin_count_raw = _get_attr(entry, "adminCount")
        admin_count = int(admin_count_raw) if admin_count_raw is not None else None

        enabled = not bool(uac & UAC_ACCOUNTDISABLE)
        pwd_never_expires = bool(uac & UAC_DONT_EXPIRE_PASSWORD)
        pwd_not_required = bool(uac & UAC_PASSWD_NOTREQD)
        dont_req_preauth = bool(uac & UAC_DONT_REQ_PREAUTH)
        trusted_deleg = bool(uac & UAC_TRUSTED_FOR_DELEGATION)
        t2a4d = bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION)
        des_only = bool(uac & UAC_USE_DES_KEY_ONLY)

        is_kerberoastable = enabled and len(spns) > 0
        is_asrep_roastable = enabled and dont_req_preauth

        allowed_to_delegate = _get_attr_list(entry, "msDS-AllowedToDelegateTo")

        # Check if user belongs to a privileged group
        is_admin = self._is_member_of_privileged(member_of)

        # Build risk flags
        risk_flags: List[str] = []
        risk_score = 0.0

        if is_kerberoastable:
            risk_flags.append("KERBEROASTABLE")
            risk_score += 25.0
            if is_admin:
                risk_flags.append("KERBEROASTABLE_ADMIN")
                risk_score += 30.0

        if is_asrep_roastable:
            risk_flags.append("ASREP_ROASTABLE")
            risk_score += 25.0

        if pwd_never_expires and enabled:
            risk_flags.append("PASSWORD_NEVER_EXPIRES")
            risk_score += 10.0
            if is_admin:
                risk_score += 15.0

        if pwd_not_required and enabled:
            risk_flags.append("PASSWORD_NOT_REQUIRED")
            risk_score += 30.0

        if trusted_deleg and enabled:
            risk_flags.append("UNCONSTRAINED_DELEGATION")
            risk_score += 35.0

        if t2a4d and enabled:
            risk_flags.append("PROTOCOL_TRANSITION")
            risk_score += 20.0

        if des_only:
            risk_flags.append("DES_ONLY_ENCRYPTION")
            risk_score += 20.0

        if admin_count == 1 and not is_admin:
            risk_flags.append("ORPHANED_ADMIN_COUNT")
            risk_score += 10.0

        if not enabled and is_disabled_query:
            risk_flags.append("DISABLED_ACCOUNT")

        # Check for stale password
        pwd_last_set = _parse_datetime(_get_attr(entry, "pwdLastSet"))
        if pwd_last_set and enabled:
            days_since_pwd = (datetime.datetime.utcnow() - pwd_last_set).days
            if days_since_pwd > 365:
                risk_flags.append("STALE_PASSWORD")
                risk_score += 10.0
            if days_since_pwd > 730:
                risk_score += 10.0

        # Check for stale logon
        last_logon = _parse_datetime(_get_attr(entry, "lastLogonTimestamp"))
        if last_logon and enabled:
            days_since_logon = (datetime.datetime.utcnow() - last_logon).days
            if days_since_logon > self.stale_days:
                risk_flags.append("STALE_ACCOUNT")
                risk_score += 5.0

        if allowed_to_delegate and enabled:
            risk_flags.append("CONSTRAINED_DELEGATION")
            risk_score += 15.0

        risk_score = min(risk_score, 100.0)

        return ADUser(
            dn=dn,
            sam_account_name=sam,
            display_name=str(_get_attr(entry, "displayName", "") or ""),
            sid=str(_get_attr(entry, "objectSid", "") or ""),
            uac_value=uac,
            enabled=enabled,
            is_admin=is_admin,
            admin_count=admin_count,
            spns=spns,
            member_of=member_of,
            pwd_last_set=pwd_last_set,
            last_logon=last_logon,
            account_expires=_parse_datetime(_get_attr(entry, "accountExpires")),
            when_created=_parse_datetime(_get_attr(entry, "whenCreated")),
            description=str(_get_attr(entry, "description", "") or ""),
            email=str(_get_attr(entry, "mail", "") or ""),
            password_never_expires=pwd_never_expires,
            password_not_required=pwd_not_required,
            dont_require_preauth=dont_req_preauth,
            trusted_for_delegation=trusted_deleg,
            trusted_to_auth_for_delegation=t2a4d,
            use_des_only=des_only,
            is_kerberoastable=is_kerberoastable,
            is_asrep_roastable=is_asrep_roastable,
            allowed_to_delegate_to=allowed_to_delegate,
            risk_score=risk_score,
            risk_flags=risk_flags,
        )

    def _is_member_of_privileged(self, member_of: List[str]) -> bool:
        """Check if any of the group DNs correspond to a privileged group."""
        for group_dn in member_of:
            cn_part = group_dn.split(",")[0] if group_dn else ""
            cn_name = cn_part.replace("CN=", "").replace("cn=", "")
            if cn_name in PRIVILEGED_GROUP_NAMES:
                return True
            if group_dn in self._privileged_group_dns:
                return True
        return False

    # ------------------------------------------------------------------
    # Group enumeration
    # ------------------------------------------------------------------

    def enumerate_groups(self) -> List[ADGroup]:
        """Enumerate all groups with membership analysis."""
        logger.info("Enumerating groups...")
        filt = SecurityFilterBuilder.all_groups()
        raw_entries = self._search(filt.filter_string, filt.attributes)

        groups: List[ADGroup] = []
        for entry in raw_entries:
            group = self._parse_group_entry(entry)
            groups.append(group)

        # Cache privileged group DNs for user analysis
        self._privileged_group_dns = [g.dn for g in groups if g.is_privileged]

        logger.info("Enumerated %d groups (%d privileged)", len(groups),
                     sum(1 for g in groups if g.is_privileged))
        return groups

    def _parse_group_entry(self, entry: Dict[str, Any]) -> ADGroup:
        """Parse a raw LDAP entry into an ADGroup model."""
        dn = entry.get("dn", "")
        sam = str(_get_attr(entry, "sAMAccountName", ""))
        members = _get_attr_list(entry, "member")
        member_of = _get_attr_list(entry, "memberOf")
        admin_count_raw = _get_attr(entry, "adminCount")
        admin_count = int(admin_count_raw) if admin_count_raw is not None else None

        # Determine if privileged
        is_privileged = sam in PRIVILEGED_GROUP_NAMES or (admin_count is not None and admin_count == 1)

        risk_flags: List[str] = []
        if is_privileged and len(members) > 20:
            risk_flags.append("LARGE_PRIVILEGED_GROUP")
        if len(members) == 0:
            risk_flags.append("EMPTY_GROUP")

        return ADGroup(
            dn=dn,
            sam_account_name=sam,
            sid=str(_get_attr(entry, "objectSid", "") or ""),
            description=str(_get_attr(entry, "description", "") or ""),
            group_type=int(_get_attr(entry, "groupType", 0) or 0),
            member_count=len(members),
            members=members,
            nested_members=[],  # Populated by resolve_nested_groups()
            member_of=member_of,
            is_privileged=is_privileged,
            admin_count=admin_count,
            when_created=_parse_datetime(_get_attr(entry, "whenCreated")),
            managed_by=str(_get_attr(entry, "managedBy", "") or "") or None,
            is_empty=len(members) == 0,
            risk_flags=risk_flags,
        )

    def resolve_nested_groups(self, groups: List[ADGroup]) -> List[ADGroup]:
        """
        Resolve nested group memberships recursively.
        Uses LDAP_MATCHING_RULE_IN_CHAIN (OID 1.2.840.113556.1.4.1941).
        """
        logger.info("Resolving nested group memberships...")
        dn_to_group = {g.dn: g for g in groups}

        for group in groups:
            if not group.is_privileged:
                continue
            try:
                nested_filter = (
                    f"(&(objectClass=user)"
                    f"(memberOf:1.2.840.113556.1.4.1941:={escape_filter_chars(group.dn)}))"
                )
                nested_entries = self._search(nested_filter, ["sAMAccountName", "distinguishedName"])
                group.nested_members = [e.get("dn", "") for e in nested_entries]
                if len(group.nested_members) != group.member_count:
                    logger.debug(
                        "Group %s: %d direct, %d nested members",
                        group.sam_account_name, group.member_count, len(group.nested_members),
                    )
            except LDAPException as exc:
                logger.warning("Nested resolution failed for %s: %s", group.sam_account_name, exc)

        return groups

    # ------------------------------------------------------------------
    # Computer enumeration
    # ------------------------------------------------------------------

    def enumerate_computers(self) -> List[ADComputer]:
        """Enumerate all computer accounts with security assessment."""
        logger.info("Enumerating computer accounts...")
        filt = SecurityFilterBuilder.all_computers()
        raw_entries = self._search(filt.filter_string, filt.attributes)

        computers: List[ADComputer] = []
        for entry in raw_entries:
            computer = self._parse_computer_entry(entry)
            computers.append(computer)

        logger.info("Enumerated %d computer accounts", len(computers))
        return computers

    def _parse_computer_entry(self, entry: Dict[str, Any]) -> ADComputer:
        """Parse a raw LDAP entry into an ADComputer model."""
        dn = entry.get("dn", "")
        sam = str(_get_attr(entry, "sAMAccountName", ""))
        uac = int(_get_attr(entry, "userAccountControl", 0) or 0)
        os_name = str(_get_attr(entry, "operatingSystem", "") or "")
        spns = _get_attr_list(entry, "servicePrincipalName")

        enabled = not bool(uac & UAC_ACCOUNTDISABLE)
        is_dc = bool(uac & UAC_SERVER_TRUST_ACCOUNT)
        trusted_deleg = bool(uac & UAC_TRUSTED_FOR_DELEGATION)
        t2a4d = bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION)
        allowed_to_delegate = _get_attr_list(entry, "msDS-AllowedToDelegateTo")

        # Check for obsolete OS
        is_obsolete = any(obs.lower() in os_name.lower() for obs in OBSOLETE_OS_PATTERNS) if os_name else False

        # Check staleness
        last_logon = _parse_datetime(_get_attr(entry, "lastLogonTimestamp"))
        stale_days = 0
        if last_logon:
            stale_days = (datetime.datetime.utcnow() - last_logon).days

        risk_flags: List[str] = []
        if is_obsolete and enabled:
            risk_flags.append("OBSOLETE_OS")
        if trusted_deleg and not is_dc and enabled:
            risk_flags.append("UNCONSTRAINED_DELEGATION")
        if t2a4d and enabled:
            risk_flags.append("PROTOCOL_TRANSITION")
        if allowed_to_delegate and enabled:
            risk_flags.append("CONSTRAINED_DELEGATION")
        if stale_days > self.stale_days and enabled:
            risk_flags.append("STALE_COMPUTER")

        return ADComputer(
            dn=dn,
            sam_account_name=sam,
            dns_hostname=str(_get_attr(entry, "dNSHostName", "") or "") or None,
            sid=str(_get_attr(entry, "objectSid", "") or ""),
            operating_system=os_name or None,
            os_version=str(_get_attr(entry, "operatingSystemVersion", "") or "") or None,
            enabled=enabled,
            uac_value=uac,
            spns=spns,
            last_logon=last_logon,
            pwd_last_set=_parse_datetime(_get_attr(entry, "pwdLastSet")),
            when_created=_parse_datetime(_get_attr(entry, "whenCreated")),
            trusted_for_delegation=trusted_deleg,
            trusted_to_auth_for_delegation=t2a4d,
            allowed_to_delegate_to=allowed_to_delegate,
            is_dc=is_dc,
            is_obsolete_os=is_obsolete,
            stale_days=stale_days,
            risk_flags=risk_flags,
        )

    # ------------------------------------------------------------------
    # Delegation enumeration
    # ------------------------------------------------------------------

    def enumerate_delegations(self) -> List[ADDelegation]:
        """Discover all Kerberos delegation configurations."""
        logger.info("Enumerating Kerberos delegations...")
        delegations: List[ADDelegation] = []

        # Unconstrained delegation (non-DCs)
        filt_uc = SecurityFilterBuilder.unconstrained_delegation()
        for entry in self._search(filt_uc.filter_string, filt_uc.attributes):
            delegations.append(ADDelegation(
                dn=entry.get("dn", ""),
                sam_account_name=str(_get_attr(entry, "sAMAccountName", "")),
                object_type="computer" if "computer" in str(_get_attr(entry, "objectClass", "")).lower() else "user",
                delegation_type="unconstrained",
                targets=["ANY SERVICE"],
                protocol_transition=False,
                enabled=True,
                is_dc=False,
                risk_level="critical",
                risk_reason="Unconstrained delegation allows impersonation of any user to any service",
            ))

        # Constrained delegation
        filt_cd = SecurityFilterBuilder.constrained_delegation()
        for entry in self._search(filt_cd.filter_string, filt_cd.attributes):
            uac = int(_get_attr(entry, "userAccountControl", 0) or 0)
            has_t2a4d = bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION)
            targets = _get_attr_list(entry, "msDS-AllowedToDelegateTo")
            delegations.append(ADDelegation(
                dn=entry.get("dn", ""),
                sam_account_name=str(_get_attr(entry, "sAMAccountName", "")),
                object_type="computer" if "computer" in str(_get_attr(entry, "objectClass", "")).lower() else "user",
                delegation_type="constrained",
                targets=targets,
                protocol_transition=has_t2a4d,
                enabled=not bool(uac & UAC_ACCOUNTDISABLE),
                is_dc=bool(uac & UAC_SERVER_TRUST_ACCOUNT),
                risk_level="critical" if has_t2a4d else "high",
                risk_reason=(
                    "Constrained delegation with protocol transition allows S4U2Self + S4U2Proxy"
                    if has_t2a4d
                    else "Constrained delegation to specific services"
                ),
            ))

        # RBCD
        filt_rbcd = SecurityFilterBuilder.rbcd_configured()
        for entry in self._search(filt_rbcd.filter_string, filt_rbcd.attributes):
            delegations.append(ADDelegation(
                dn=entry.get("dn", ""),
                sam_account_name=str(_get_attr(entry, "sAMAccountName", "")),
                object_type="computer",
                delegation_type="resource-based-constrained",
                targets=[],
                protocol_transition=False,
                enabled=True,
                is_dc=False,
                risk_level="high",
                risk_reason="RBCD configured - verify authorized principals",
            ))

        logger.info("Found %d delegation configurations", len(delegations))
        return delegations

    # ------------------------------------------------------------------
    # GPO enumeration
    # ------------------------------------------------------------------

    def enumerate_gpos(self) -> List[ADGPO]:
        """Enumerate Group Policy Objects."""
        logger.info("Enumerating GPOs...")
        filt = SecurityFilterBuilder.all_gpos()
        raw_entries = self._search(filt.filter_string, filt.attributes)

        gpos: List[ADGPO] = []
        for entry in raw_entries:
            flags = int(_get_attr(entry, "flags", 0) or 0)
            gpos.append(ADGPO(
                dn=entry.get("dn", ""),
                display_name=str(_get_attr(entry, "displayName", "") or "") or None,
                gpo_id=str(_get_attr(entry, "name", "") or "") or None,
                gpc_file_sys_path=str(_get_attr(entry, "gPCFileSysPath", "") or "") or None,
                flags=flags,
                when_created=_parse_datetime(_get_attr(entry, "whenCreated")),
                when_changed=_parse_datetime(_get_attr(entry, "whenChanged")),
                version_number=int(_get_attr(entry, "versionNumber", 0) or 0),
                is_disabled=(flags == 3),
                linked_ous=[],
            ))

        # Resolve GPO links from OUs
        ou_filt = SecurityFilterBuilder.all_ous()
        ou_entries = self._search(ou_filt.filter_string, ou_filt.attributes)
        gpo_dn_map = {g.dn.lower(): g for g in gpos}

        for ou_entry in ou_entries:
            gp_link = str(_get_attr(ou_entry, "gPLink", "") or "")
            if not gp_link:
                continue
            ou_dn = ou_entry.get("dn", "")
            # Parse gPLink format: [LDAP://cn={GUID},cn=policies,cn=system,DC=...;0]
            import re
            for match in re.finditer(r"\[LDAP://([^;]+);(\d+)\]", gp_link, re.IGNORECASE):
                gpo_dn = match.group(1).lower()
                if gpo_dn in gpo_dn_map:
                    gpo_dn_map[gpo_dn].linked_ous.append(ou_dn)

        logger.info("Enumerated %d GPOs", len(gpos))
        return gpos

    # ------------------------------------------------------------------
    # Trust enumeration
    # ------------------------------------------------------------------

    def enumerate_trusts(self) -> List[ADTrust]:
        """Enumerate trust relationships."""
        logger.info("Enumerating trust relationships...")
        filt = SecurityFilterBuilder.all_trusts()
        raw_entries = self._search(filt.filter_string, filt.attributes)

        trusts: List[ADTrust] = []
        for entry in raw_entries:
            direction = int(_get_attr(entry, "trustDirection", 0) or 0)
            trust_type = int(_get_attr(entry, "trustType", 0) or 0)
            trust_attrs = int(_get_attr(entry, "trustAttributes", 0) or 0)

            # Determine direction name
            direction_map = {0: "disabled", 1: "inbound", 2: "outbound", 3: "bidirectional"}
            direction_name = direction_map.get(direction, "unknown")

            # Determine type name
            type_map = {1: "downlevel", 2: "uplevel", 3: "mit", 4: "dce"}
            type_name = type_map.get(trust_type, "unknown")

            # SID filtering: bit 4 (TRUST_ATTRIBUTE_QUARANTINED_DOMAIN) = 0x4
            sid_filtering = bool(trust_attrs & 0x4)
            # Selective auth: bit 6 = 0x20 for forest, 0x10 for external
            selective_auth = bool(trust_attrs & 0x20) or bool(trust_attrs & 0x10)
            # Transitive: forest trusts (0x8)
            is_transitive = bool(trust_attrs & 0x8)

            risk_flags: List[str] = []
            if not sid_filtering:
                risk_flags.append("SID_FILTERING_DISABLED")
            if direction == 3 and not selective_auth:
                risk_flags.append("BIDIRECTIONAL_NO_SELECTIVE_AUTH")
            if trust_type == 1:
                risk_flags.append("DOWNLEVEL_TRUST")
            if is_transitive and not sid_filtering:
                risk_flags.append("TRANSITIVE_NO_SID_FILTERING")

            trusts.append(ADTrust(
                dn=entry.get("dn", ""),
                trust_partner=str(_get_attr(entry, "trustPartner", "")),
                trust_direction=direction,
                trust_direction_name=direction_name,
                trust_type=trust_type,
                trust_type_name=type_name,
                trust_attributes=trust_attrs,
                when_created=_parse_datetime(_get_attr(entry, "whenCreated")),
                sid_filtering_enabled=sid_filtering,
                selective_auth=selective_auth,
                is_transitive=is_transitive,
                risk_flags=risk_flags,
            ))

        logger.info("Enumerated %d trust relationships", len(trusts))
        return trusts

    # ------------------------------------------------------------------
    # Password policy
    # ------------------------------------------------------------------

    def get_password_policy(self) -> PasswordPolicy:
        """Extract the domain's default password policy."""
        logger.info("Extracting password policy...")
        filt = SecurityFilterBuilder.domain_password_policy()
        entries = self._search(filt.filter_string, filt.attributes, search_base=self.base_dn)

        if not entries:
            logger.warning("Could not retrieve domain password policy")
            return PasswordPolicy()

        entry = entries[0]

        def _timedelta_to_days(val: Any) -> int:
            """Convert AD duration (negative 100ns intervals) to days."""
            if val is None:
                return 0
            try:
                v = abs(int(val))
                return max(0, v // (10_000_000 * 86400))
            except (TypeError, ValueError):
                return 0

        def _timedelta_to_minutes(val: Any) -> int:
            """Convert AD duration to minutes."""
            if val is None:
                return 0
            try:
                v = abs(int(val))
                return max(0, v // (10_000_000 * 60))
            except (TypeError, ValueError):
                return 0

        pwd_properties = int(_get_attr(entry, "pwdProperties", 0) or 0)
        complexity = bool(pwd_properties & 1)
        reversible = bool(pwd_properties & 16)

        # Count fine-grained password policies
        fgpp_filt = SecurityFilterBuilder.fine_grained_password_policies()
        fgpp_entries = self._search(fgpp_filt.filter_string, ["cn"])

        policy = PasswordPolicy(
            min_password_length=int(_get_attr(entry, "minPwdLength", 0) or 0),
            password_history_length=int(_get_attr(entry, "pwdHistoryLength", 0) or 0),
            max_password_age_days=_timedelta_to_days(_get_attr(entry, "maxPwdAge")),
            min_password_age_days=_timedelta_to_days(_get_attr(entry, "minPwdAge")),
            lockout_threshold=int(_get_attr(entry, "lockoutThreshold", 0) or 0),
            lockout_duration_minutes=_timedelta_to_minutes(_get_attr(entry, "lockoutDuration")),
            lockout_observation_window_minutes=_timedelta_to_minutes(
                _get_attr(entry, "lockOutObservationWindow")
            ),
            complexity_enabled=complexity,
            reversible_encryption=reversible,
            fine_grained_policies_count=len(fgpp_entries),
        )

        logger.info("Password policy: min_length=%d, complexity=%s, history=%d",
                     policy.min_password_length, policy.complexity_enabled,
                     policy.password_history_length)
        return policy

    # ------------------------------------------------------------------
    # Full audit
    # ------------------------------------------------------------------

    def run_full_audit(self) -> AuditResult:
        """
        Execute a comprehensive security audit of the Active Directory domain.

        Returns a complete ``AuditResult`` with all enumerated objects and
        risk assessments.
        """
        start_time = time.time()
        scan_start = datetime.datetime.utcnow()
        logger.info("=== Starting full AD audit of %s ===", self.domain)

        # Enumerate groups first (to build privileged group cache)
        groups = self.enumerate_groups()
        groups = self.resolve_nested_groups(groups)

        # Then users (uses privileged group cache)
        users = self.enumerate_users()

        # Computers
        computers = self.enumerate_computers()

        # Delegations
        delegations = self.enumerate_delegations()

        # GPOs
        gpos = self.enumerate_gpos()

        # Trusts
        trusts = self.enumerate_trusts()

        # Password policy
        password_policy = self.get_password_policy()

        scan_end = datetime.datetime.utcnow()
        duration = time.time() - start_time

        # Compute summary stats
        stats = {
            "total_users": len(users),
            "enabled_users": sum(1 for u in users if u.enabled),
            "disabled_users": sum(1 for u in users if not u.enabled),
            "admin_users": sum(1 for u in users if u.is_admin),
            "kerberoastable_users": sum(1 for u in users if u.is_kerberoastable),
            "asrep_roastable_users": sum(1 for u in users if u.is_asrep_roastable),
            "pwd_never_expires_users": sum(1 for u in users if u.password_never_expires and u.enabled),
            "pwd_not_required_users": sum(1 for u in users if u.password_not_required and u.enabled),
            "total_groups": len(groups),
            "privileged_groups": sum(1 for g in groups if g.is_privileged),
            "empty_groups": sum(1 for g in groups if g.is_empty),
            "total_computers": len(computers),
            "domain_controllers": sum(1 for c in computers if c.is_dc),
            "obsolete_os_computers": sum(1 for c in computers if c.is_obsolete_os),
            "stale_computers": sum(1 for c in computers if "STALE_COMPUTER" in c.risk_flags),
            "unconstrained_delegations": sum(1 for d in delegations if d.delegation_type == "unconstrained"),
            "constrained_delegations": sum(1 for d in delegations if d.delegation_type == "constrained"),
            "rbcd_delegations": sum(1 for d in delegations if d.delegation_type == "resource-based-constrained"),
            "total_gpos": len(gpos),
            "disabled_gpos": sum(1 for g in gpos if g.is_disabled),
            "total_trusts": len(trusts),
            "trusts_without_sid_filtering": sum(1 for t in trusts if not t.sid_filtering_enabled),
        }

        result = AuditResult(
            domain=self.domain,
            base_dn=self.base_dn,
            scan_start=scan_start,
            scan_end=scan_end,
            scan_duration_seconds=duration,
            users=users,
            groups=groups,
            computers=computers,
            delegations=delegations,
            gpos=gpos,
            trusts=trusts,
            password_policy=password_policy,
            raw_stats=stats,
        )

        logger.info(
            "=== Audit complete in %.1fs: %d users, %d groups, %d computers, %d delegations ===",
            duration, len(users), len(groups), len(computers), len(delegations),
        )

        return result
