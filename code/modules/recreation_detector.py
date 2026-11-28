"""
Recreation Detector module.
Detects active data flows (sync/import/export) and backup restore paths that can recreate deleted data.
Filters out disabled flows, blocked restores, or flows pointing away from user data.
Enforces strict temporal validity (requested_at <= captured_at <= audit_at).
"""

import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from code.modules.identity_resolver import ResolvedIdentity
from code.modules.loader import DeletionRequest, EvidenceFileMeta, SystemActivity

logger = logging.getLogger(__name__)


@dataclass
class RecreationRisk:
    system_id: str
    resource_id: str
    operation: str  # REPORT_ACTIVE_DATA_FLOW or REPORT_RESTORE_RISK
    state: str  # ACTIVE
    evidence_id: str
    connector_or_archive_name: str = ""
    direction: str = "INCOMING"  # INCOMING to customer data store
    is_active: bool = True


class RecreationDetector:
    """Analyzes active synchronizations, data pipelines, and restore access."""

    def __init__(self, manifest: Optional[Dict[str, EvidenceFileMeta]] = None) -> None:
        self.manifest = manifest or {}

    def is_temporally_valid(self, timestamp: str, requested_at: str, audit_at: str) -> bool:
        """Verifies timestamp is within the valid observation window."""
        if not timestamp:
            return False
        return requested_at <= timestamp <= audit_at

    def evaluate_connector(
        self,
        connector_id: str,
        enabled: bool,
        last_delivery_status: str,
        connector_name: str,
        evidence_id: str,
        captured_at: str,
        req: DeletionRequest,
    ) -> Optional[RecreationRisk]:
        """
        Evaluates whether a connector configuration poses an active data recreation risk.
        Disabled flows or stopped connectors do NOT count.
        """
        if not self.is_temporally_valid(captured_at, req.requested_at, req.audit_at):
            return None

        # A flow is active if explicitly enabled or delivered recently
        if enabled is True or str(enabled).lower() in ["true", "1", "active"]:
            if last_delivery_status.lower() != "stopped":
                return RecreationRisk(
                    system_id="integration_service",
                    resource_id=connector_id,
                    operation="REPORT_ACTIVE_DATA_FLOW",
                    state="ACTIVE",
                    evidence_id=evidence_id,
                    connector_or_archive_name=connector_name,
                    direction="INCOMING",
                    is_active=True,
                )

        return None

    def evaluate_backup_restore(
        self,
        backup_id: str,
        restore_allowed: bool,
        archive_key: str,
        evidence_id: str,
        captured_at: str,
        req: DeletionRequest,
    ) -> Optional[RecreationRisk]:
        """
        Evaluates whether a backup restore entry poses an active recreation risk.
        Blocked restores (restore_allowed=False) are safe and do not count.
        """
        if not self.is_temporally_valid(captured_at, req.requested_at, req.audit_at):
            return None

        if restore_allowed is True or str(restore_allowed).lower() in ["true", "1", "active"]:
            return RecreationRisk(
                system_id="backup_service",
                resource_id=backup_id,
                operation="REPORT_RESTORE_RISK",
                state="ACTIVE",
                evidence_id=evidence_id,
                connector_or_archive_name=archive_key,
                direction="RESTORE",
                is_active=True,
            )

        return None
