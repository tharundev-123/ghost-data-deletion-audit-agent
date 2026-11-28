"""
Identity Resolver module.
Reconstructs current and historical identifiers for users across identity snapshots and audit logs.
"""

import hashlib
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from code.modules.loader import UserIdentity, UserAuditEntry

logger = logging.getLogger(__name__)


def normalize_string(val: Optional[str]) -> str:
    """Standardizes string by stripping and lowering."""
    if not val:
        return ""
    return val.strip().lower()


def compute_sha256(val: str) -> str:
    """Computes SHA-256 hash of a normalized string."""
    return hashlib.sha256(val.strip().lower().encode("utf-8")).hexdigest()


@dataclass
class ResolutionResult:
    user_id: Optional[str]
    resolved_via: str  # 'CURRENT_EMAIL', 'HISTORICAL_EMAIL', 'NONE'
    matched_value: str
    is_ambiguous: bool = False
    candidate_user_ids: List[str] = field(default_factory=list)


@dataclass
class ResolvedIdentity:
    user_id: str
    primary_name: str
    primary_email: str
    primary_phone: str
    resolved_via: str = "UNKNOWN"
    names: Set[str] = field(default_factory=set)
    emails: Set[str] = field(default_factory=set)
    phones: Set[str] = field(default_factory=set)
    email_hashes: Set[str] = field(default_factory=set)
    account_ids: Set[str] = field(default_factory=set)
    audit_ids: Set[str] = field(default_factory=set)

    def matches_identifier(self, candidate: str) -> bool:
        """Checks if a candidate string matches any resolved identifier."""
        if not candidate:
            return False
        cand_norm = candidate.strip().lower()
        if cand_norm in self.emails:
            return True
        if cand_norm in self.email_hashes:
            return True
        if cand_norm in self.phones:
            return True
        if cand_norm in self.names:
            return True
        if cand_norm == self.user_id.lower():
            return True
        if cand_norm in self.account_ids:
            return True
        return False


class IdentityResolver:
    """Builds an identity resolution graph linking current and historical identifiers."""

    def __init__(
        self,
        identities: List[UserIdentity],
        audit_entries: List[UserAuditEntry],
    ) -> None:
        self.identities = identities
        self.audit_entries = audit_entries

        # Indexes for fast resolution
        self.users_by_id: Dict[str, UserIdentity] = {}
        self.uid_by_current_email: Dict[str, List[str]] = {}
        self.uid_by_audit_email: Dict[str, List[str]] = {}
        self.audit_by_user: Dict[str, List[UserAuditEntry]] = {}

        self._build_indexes()

    def _build_indexes(self) -> None:
        """Constructs lookup tables for current and audit identities."""
        for identity in self.identities:
            uid = identity.user_id.strip()
            self.users_by_id[uid] = identity
            email_norm = normalize_string(identity.email)
            if email_norm:
                self.uid_by_current_email.setdefault(email_norm, []).append(uid)

        for entry in self.audit_entries:
            uid = entry.user_id.strip()
            self.audit_by_user.setdefault(uid, []).append(entry)
            if entry.field_name == "email":
                old_e = normalize_string(entry.old_value)
                new_e = normalize_string(entry.new_value)
                if old_e:
                    uids = self.uid_by_audit_email.setdefault(old_e, [])
                    if uid not in uids:
                        uids.append(uid)
                if new_e:
                    uids = self.uid_by_audit_email.setdefault(new_e, [])
                    if uid not in uids:
                        uids.append(uid)

    def resolve(self, email: str) -> ResolutionResult:
        """Resolves identity and returns detailed resolution diagnostics."""
        email_norm = normalize_string(email)
        if not email_norm:
            return ResolutionResult(user_id=None, resolved_via="NONE", matched_value="", is_ambiguous=False)

        # 1. Check current email snapshot
        if email_norm in self.uid_by_current_email:
            uids = self.uid_by_current_email[email_norm]
            if len(uids) == 1:
                return ResolutionResult(
                    user_id=uids[0],
                    resolved_via="CURRENT_EMAIL",
                    matched_value=email_norm,
                    is_ambiguous=False,
                    candidate_user_ids=uids,
                )
            else:
                return ResolutionResult(
                    user_id=uids[0],
                    resolved_via="CURRENT_EMAIL",
                    matched_value=email_norm,
                    is_ambiguous=True,
                    candidate_user_ids=uids,
                )

        # 2. Check historical audit log
        if email_norm in self.uid_by_audit_email:
            uids = self.uid_by_audit_email[email_norm]
            if len(uids) == 1:
                return ResolutionResult(
                    user_id=uids[0],
                    resolved_via="HISTORICAL_EMAIL",
                    matched_value=email_norm,
                    is_ambiguous=False,
                    candidate_user_ids=uids,
                )
            else:
                return ResolutionResult(
                    user_id=uids[0],
                    resolved_via="HISTORICAL_EMAIL",
                    matched_value=email_norm,
                    is_ambiguous=True,
                    candidate_user_ids=uids,
                )

        return ResolutionResult(user_id=None, resolved_via="NONE", matched_value=email_norm, is_ambiguous=False)

    def resolve_user_id(self, email: str) -> Optional[str]:
        """Resolves canonical user_id from an email address (current or historical)."""
        res = self.resolve(email)
        return res.user_id

    def get_resolved_identity(self, user_id: str, resolved_via: str = "UNKNOWN") -> ResolvedIdentity:
        """Constructs the complete ResolvedIdentity for a user_id."""
        identity = self.users_by_id.get(user_id)
        primary_name = identity.name if identity else ""
        primary_email = identity.email if identity else ""
        primary_phone = identity.phone if identity else ""

        resolved = ResolvedIdentity(
            user_id=user_id,
            primary_name=primary_name,
            primary_email=primary_email,
            primary_phone=primary_phone,
            resolved_via=resolved_via,
        )

        # Add current identifiers
        if primary_name:
            resolved.names.add(primary_name.strip().lower())
        if primary_email:
            e_norm = normalize_string(primary_email)
            resolved.emails.add(e_norm)
            resolved.email_hashes.add(compute_sha256(e_norm))
        if primary_phone:
            resolved.phones.add(primary_phone.strip().lower())
            # Clean non-digit variations of phone
            digits = "".join(ch for ch in primary_phone if ch.isdigit())
            if digits:
                resolved.phones.add(digits)
        if identity and identity.email_hash:
            resolved.email_hashes.add(identity.email_hash.strip().lower())


        # Add historical identifiers from audit log
        for entry in self.audit_by_user.get(user_id, []):
            resolved.audit_ids.add(entry.audit_id)
            field = entry.field_name
            for val in [entry.old_value, entry.new_value]:
                if not val:
                    continue
                v_clean = val.strip()
                v_lower = v_clean.lower()
                if field == "email":
                    resolved.emails.add(v_lower)
                    resolved.email_hashes.add(compute_sha256(v_lower))
                elif field == "phone":
                    resolved.phones.add(v_lower)
                    digits = "".join(ch for ch in v_clean if ch.isdigit())
                    if digits:
                        resolved.phones.add(digits)
                elif field == "name":
                    resolved.names.add(v_lower)

        return resolved
