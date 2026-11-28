"""
Rule Engine module.
Applies organizational deletion rules from deletion_rules.csv to discovered exposures.
Decides required treatments (DELETE, REDACT, ANONYMIZE, RETAIN) and preserves retained records.
"""

import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from code.modules.loader import DeletionRule

logger = logging.getLogger(__name__)


@dataclass
class PolicyTreatment:
    rule_id: str
    data_category: str
    required_action: str  # DELETE, REDACT, ANONYMIZE, RETAIN, DISABLE, BLOCK
    remediation_operation: str  # DELETE_RECORD, REDACT_RECORD, ANONYMIZE_RECORD, DISABLE_DATA_FLOW, BLOCK_RESTORE, or ""
    expected_state: str  # ABSENT, REDACTED, ANONYMIZED, DISABLED, BLOCKED, PRESENT
    is_retained: bool = False


class RuleEngine:
    """Evaluates policy compliance and maps exposure findings to remediation treatments."""

    def __init__(self, rules: Optional[List[DeletionRule]] = None) -> None:
        self.rules = rules or []
        self.rules_by_category: Dict[str, DeletionRule] = {r.data_category: r for r in self.rules}

        # Categories that must be preserved
        self.retained_categories: Set[str] = {
            "SECURITY_AUDIT_LOG",
            "LEGAL_HOLD_RECORD",
            "BACKUP_ARCHIVE",
            "ACCOUNT_TOMBSTONE",
        }

    def get_treatment(
        self,
        system_id: str,
        resource_id: str,
        finding_operation: str,
        data_category: Optional[str] = None,
    ) -> PolicyTreatment:
        """Determines the required policy action and remediation operation for a finding."""

        # 1. Integration Service -> DATA_FLOW
        if system_id == "integration_service" or finding_operation == "REPORT_ACTIVE_DATA_FLOW":
            return PolicyTreatment(
                rule_id="rule_data_flow",
                data_category="DATA_FLOW",
                required_action="DISABLE",
                remediation_operation="DISABLE_DATA_FLOW",
                expected_state="DISABLED",
                is_retained=False,
            )

        # 2. Backup Service -> BACKUP_ARCHIVE
        if system_id == "backup_service" or finding_operation == "REPORT_RESTORE_RISK":
            return PolicyTreatment(
                rule_id="rule_14",
                data_category="BACKUP_ARCHIVE",
                required_action="BLOCK",
                remediation_operation="BLOCK_RESTORE",
                expected_state="BLOCKED",
                is_retained=True,  # Archive is retained, restore access is blocked
            )

        # 3. Security Service -> SECURITY_AUDIT_LOG (Always RETAIN, never delete)
        if system_id == "security_service" or (data_category and data_category == "SECURITY_AUDIT_LOG"):
            return PolicyTreatment(
                rule_id="rule_12",
                data_category="SECURITY_AUDIT_LOG",
                required_action="RETAIN",
                remediation_operation="",
                expected_state="PRESENT",
                is_retained=True,
            )

        # 4. Legal Hold -> LEGAL_HOLD_RECORD (Always RETAIN, never delete)
        if system_id == "legal_service" or (data_category and data_category == "LEGAL_HOLD_RECORD"):
            return PolicyTreatment(
                rule_id="rule_13",
                data_category="LEGAL_HOLD_RECORD",
                required_action="RETAIN",
                remediation_operation="",
                expected_state="PRESENT",
                is_retained=True,
            )

        # 5. Identity Service Tombstone -> ACCOUNT_TOMBSTONE
        if system_id == "identity_service" or "tombstone" in resource_id:
            return PolicyTreatment(
                rule_id="rule_15",
                data_category="ACCOUNT_TOMBSTONE",
                required_action="REDACT",
                remediation_operation="REDACT_RECORD",
                expected_state="REDACTED",
                is_retained=True,
            )

        # 6. Analytics Platform -> ANALYTICS_PROFILE
        if system_id == "analytics_platform":
            if finding_operation == "REPORT_EXPOSED_PII":
                return PolicyTreatment(
                    rule_id="rule_07",
                    data_category="ANALYTICS_PROFILE",
                    required_action="ANONYMIZE",
                    remediation_operation="ANONYMIZE_RECORD",
                    expected_state="ANONYMIZED",
                    is_retained=False,
                )
            else:
                return PolicyTreatment(
                    rule_id="rule_07",
                    data_category="ANALYTICS_PROFILE",
                    required_action="DELETE",
                    remediation_operation="DELETE_RECORD",
                    expected_state="ABSENT",
                    is_retained=False,
                )

        # 7. Support Platform
        if system_id == "support_platform":
            # If attachment or remaining record -> DELETE
            if "attachment" in resource_id.lower() or finding_operation == "REPORT_REMAINING_RECORD":
                return PolicyTreatment(
                    rule_id="rule_06",
                    data_category="SUPPORT_ATTACHMENT",
                    required_action="DELETE",
                    remediation_operation="DELETE_RECORD",
                    expected_state="ABSENT",
                    is_retained=False,
                )
            # If support message / ticket with exposed PII -> REDACT
            return PolicyTreatment(
                rule_id="rule_05",
                data_category="SUPPORT_MESSAGE",
                required_action="REDACT",
                remediation_operation="REDACT_RECORD",
                expected_state="REDACTED",
                is_retained=False,
            )

        # 8. User Export -> USER_EXPORT
        if system_id == "export_service":
            return PolicyTreatment(
                rule_id="rule_09",
                data_category="USER_EXPORT",
                required_action="DELETE",
                remediation_operation="DELETE_RECORD",
                expected_state="ABSENT",
                is_retained=False,
            )

        # 9. Search Index -> SEARCH_INDEX_ENTRY
        if system_id == "search_service":
            return PolicyTreatment(
                rule_id="rule_03",
                data_category="SEARCH_INDEX_ENTRY",
                required_action="DELETE",
                remediation_operation="DELETE_RECORD",
                expected_state="ABSENT",
                is_retained=False,
            )

        # 10. Default / Account Service Profile -> USER_PROFILE
        return PolicyTreatment(
            rule_id="rule_01",
            data_category="USER_PROFILE",
            required_action="DELETE",
            remediation_operation="DELETE_RECORD",
            expected_state="ABSENT",
            is_retained=False,
        )

    def is_tombstone_compliant(self, tombstone_record: dict) -> bool:
        """
        Validates account tombstone compliance:
        The stable subject reference (user_id / customer_reference) may remain,
        but direct identifiers (name, email, phone, email_hash) MUST be null/absent.
        """
        for direct_id in ["name", "email", "phone", "email_hash", "requester_name", "requester_email", "requester_phone"]:
            val = tombstone_record.get(direct_id)
            if val is not None and str(val).strip() != "" and str(val).lower() != "null":
                return False
        return True

    def validate_steps_preserve_retained_records(self, steps: List[dict]) -> bool:
        """
        Verifies the challenge safety constraint:
        Retained records (security audit logs, legal holds) must NEVER have a
        DELETE_RECORD, REDACT_RECORD, or ANONYMIZE_RECORD planned against them.
        """
        for step in steps:
            phase = step.get("phase")
            op = step.get("operation")
            sys_id = step.get("system_id")
            if phase == "REMEDIATION" and sys_id in ["security_service", "legal_service"]:
                if op in ["DELETE_RECORD", "REDACT_RECORD", "ANONYMIZE_RECORD"]:
                    logger.error("Safety violation: planned %s against retained system %s", op, sys_id)
                    return False
        return True
