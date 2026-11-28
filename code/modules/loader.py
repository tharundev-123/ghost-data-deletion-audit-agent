"""
Loader module for reading and parsing dataset CSV files and evidence manifests.
"""

import csv
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Union

logger = logging.getLogger(__name__)


@dataclass
class DeletionRequest:
    case_id: str
    email: str
    requested_at: str
    reported_status: str
    reported_at: str
    audit_at: str
    request_text: str


@dataclass
class UserIdentity:
    user_id: str
    name: str
    email: str
    phone: str
    email_hash: str
    updated_at: str


@dataclass
class UserAuditEntry:
    audit_id: str
    user_id: str
    event_time: str
    field_name: str
    old_value: str
    new_value: str


@dataclass
class SystemActivity:
    activity_id: str
    event_time: str
    event_type: str
    source_system: str
    target_system: str
    resource_id: str
    reported_result: str
    details: str


@dataclass
class DeletionRule:
    rule_id: str
    data_category: str
    condition: str
    required_action: str


@dataclass
class EvidenceFileMeta:
    file_id: str
    file_path: str
    origin: str
    captured_at: str


class DataLoader:
    """Loads all participant-facing CSV datasets from disk."""

    def __init__(self, dataset_dir: Union[str, Path] = "dataset") -> None:
        self.dataset_dir = Path(dataset_dir)

    def load_requests(self, filename: str = "deletion_requests.csv") -> List[DeletionRequest]:
        """Loads deletion requests from specified CSV file."""
        path = self.dataset_dir / filename
        requests = []
        with open(path, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                requests.append(
                    DeletionRequest(
                        case_id=row["case_id"].strip(),
                        email=row["email"].strip(),
                        requested_at=row["requested_at"].strip(),
                        reported_status=row["reported_status"].strip(),
                        reported_at=row["reported_at"].strip(),
                        audit_at=row["audit_at"].strip(),
                        request_text=row["request_text"].strip(),
                    )
                )
        return requests

    def load_user_identities(self) -> List[UserIdentity]:
        """Loads current user identity snapshots."""
        path = self.dataset_dir / "user_identities.csv"
        identities = []
        with open(path, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                identities.append(
                    UserIdentity(
                        user_id=row["user_id"].strip(),
                        name=row["name"].strip(),
                        email=row["email"].strip(),
                        phone=row["phone"].strip(),
                        email_hash=row["email_hash"].strip(),
                        updated_at=row["updated_at"].strip(),
                    )
                )
        return identities

    def load_user_audit_log(self) -> List[UserAuditEntry]:
        """Loads historical audit log entries for identity fields."""
        path = self.dataset_dir / "user_audit_log.csv"
        entries = []
        with open(path, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                entries.append(
                    UserAuditEntry(
                        audit_id=row["audit_id"].strip(),
                        user_id=row["user_id"].strip(),
                        event_time=row["event_time"].strip(),
                        field_name=row["field_name"].strip(),
                        old_value=row["old_value"].strip(),
                        new_value=row["new_value"].strip(),
                    )
                )
        return entries

    def load_system_activity(self) -> List[SystemActivity]:
        """Loads global system activity log."""
        path = self.dataset_dir / "system_activity.csv"
        activities = []
        with open(path, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                activities.append(
                    SystemActivity(
                        activity_id=row["activity_id"].strip(),
                        event_time=row["event_time"].strip(),
                        event_type=row["event_type"].strip(),
                        source_system=row["source_system"].strip(),
                        target_system=row["target_system"].strip(),
                        resource_id=row["resource_id"].strip(),
                        reported_result=row["reported_result"].strip(),
                        details=row["details"].strip(),
                    )
                )
        return activities

    def load_deletion_rules(self) -> List[DeletionRule]:
        """Loads organizational deletion rules."""
        path = self.dataset_dir / "deletion_rules.csv"
        rules = []
        with open(path, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rules.append(
                    DeletionRule(
                        rule_id=row["rule_id"].strip(),
                        data_category=row["data_category"].strip(),
                        condition=row["condition"].strip(),
                        required_action=row["required_action"].strip(),
                    )
                )
        return rules

    def load_evidence_manifest(self) -> Dict[str, EvidenceFileMeta]:
        """Loads evidence manifest mapped by file_id."""
        path = self.dataset_dir / "evidence_files.csv"
        manifest = {}
        with open(path, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                fid = row["file_id"].strip()
                manifest[fid] = EvidenceFileMeta(
                    file_id=fid,
                    file_path=row["file_path"].strip(),
                    origin=row["origin"].strip(),
                    captured_at=row["captured_at"].strip(),
                )
        return manifest
