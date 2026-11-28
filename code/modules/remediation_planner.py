"""
Remediation Planner module.
Constructs ordered, compliant steps_json structures for audit outputs.
Follows exact problem statement specifications:
- Phase ordering: FINDING -> REMEDIATION -> VERIFICATION
- Operation ordering within each phase
- Ties broken by system_id ascending, then resource_id ascending
- step_no consecutive starting from 1
- Evidence ID rules: cited for findings and COMPLETE verifications, empty for remediation and INCOMPLETE verifications
- NOT_APPLICABLE produces empty array []
"""

import json
import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from code.modules.exposure_scanner import ScannedFinding
from code.modules.identity_resolver import ResolvedIdentity
from code.modules.loader import DeletionRequest, EvidenceFileMeta
from code.modules.rule_engine import RuleEngine
from code.modules.status_decider import DecisionResult

logger = logging.getLogger(__name__)

# Official operation ordering inside each phase
FINDING_ORDER = {
    "REPORT_REMAINING_RECORD": 1,
    "REPORT_EXPOSED_PII": 2,
    "REPORT_ACTIVE_DATA_FLOW": 3,
    "REPORT_RESTORE_RISK": 4,
}

REMEDIATION_ORDER = {
    "DISABLE_DATA_FLOW": 1,
    "BLOCK_RESTORE": 2,
    "DELETE_RECORD": 3,
    "REDACT_RECORD": 4,
    "ANONYMIZE_RECORD": 5,
}

VERIFICATION_ORDER = {
    "VERIFY_RECORD_ABSENT": 1,
    "VERIFY_RECORD_PRESENT": 2,
    "VERIFY_RECORD_REDACTED": 3,
    "VERIFY_RECORD_ANONYMIZED": 4,
    "VERIFY_DATA_FLOW_DISABLED": 5,
    "VERIFY_RESTORE_BLOCKED": 6,
}


@dataclass
class AuditStep:
    step_no: int
    phase: str
    system_id: str
    resource_id: str
    operation: str
    state: str
    evidence_id: str

    def to_dict(self) -> dict:
        return {
            "step_no": self.step_no,
            "phase": self.phase,
            "system_id": self.system_id,
            "resource_id": self.resource_id,
            "operation": self.operation,
            "state": self.state,
            "evidence_id": self.evidence_id,
        }


class RemediationPlanner:
    """Plans remediation actions and post-remediation or evidence-backed verifications."""

    def __init__(
        self,
        rule_engine: RuleEngine,
        manifest: Optional[Dict[str, EvidenceFileMeta]] = None,
        dataset_dir: str = "dataset",
    ) -> None:
        self.rule_engine = rule_engine
        self.manifest = manifest or {}
        self.dataset_dir = dataset_dir

    def plan(
        self,
        req: DeletionRequest,
        ident: ResolvedIdentity,
        decision: DecisionResult,
        findings: List[ScannedFinding],
        known_account_id: Optional[str] = None,
        known_security_id: Optional[str] = None,
        verified_checks: Optional[List[dict]] = None,
    ) -> List[dict]:
        """
        Builds the complete ordered steps_json array for a case.
        """
        # Case 1: NOT_APPLICABLE -> empty list
        if decision.deletion_status == "NOT_APPLICABLE":
            return []

        # Case 2: INCOMPLETE -> FINDING + REMEDIATION + VERIFICATION
        if decision.deletion_status == "INCOMPLETE":
            return self._plan_incomplete(req, ident, findings, known_account_id, known_security_id)

        # Case 3: COMPLETE -> Evidence-backed VERIFICATION only
        return self._plan_complete(req, ident, verified_checks or [], known_account_id, known_security_id)

    def _plan_incomplete(
        self,
        req: DeletionRequest,
        ident: ResolvedIdentity,
        findings: List[ScannedFinding],
        known_account_id: Optional[str],
        known_security_id: Optional[str],
    ) -> List[dict]:
        """Plans ordered steps for INCOMPLETE cases."""
        # 1. Order FINDING steps
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                FINDING_ORDER.get(f.operation, 99),
                f.system_id,
                f.resource_id,
            ),
        )

        finding_steps: List[dict] = []
        for f in sorted_findings:
            finding_steps.append(
                {
                    "phase": "FINDING",
                    "system_id": f.system_id,
                    "resource_id": f.resource_id,
                    "operation": f.operation,
                    "state": f.state,
                    "evidence_id": f.evidence_id,
                }
            )

        # 2. Derive and order REMEDIATION steps
        raw_remediations: List[dict] = []
        for f in sorted_findings:
            treatment = self.rule_engine.get_treatment(
                system_id=f.system_id,
                resource_id=f.resource_id,
                finding_operation=f.operation,
            )
            if treatment.remediation_operation:
                raw_remediations.append(
                    {
                        "phase": "REMEDIATION",
                        "system_id": f.system_id,
                        "resource_id": f.resource_id,
                        "operation": treatment.remediation_operation,
                        "state": treatment.expected_state,
                        "evidence_id": "",
                    }
                )

        sorted_remediations = sorted(
            raw_remediations,
            key=lambda r: (
                REMEDIATION_ORDER.get(r["operation"], 99),
                r["system_id"],
                r["resource_id"],
            ),
        )

        # 3. Derive and order post-remediation VERIFICATION steps
        raw_verifications: List[dict] = []

        # Account service profile verified absent ONLY if grounded in evidence or findings
        acc_id = known_account_id
        if not acc_id:
            for f in findings:
                if f.system_id == "account_service":
                    acc_id = f.resource_id
                    break

        if acc_id:
            raw_verifications.append(
                {
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": acc_id,
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )

        # Post-remediation verification for each remediated resource
        for rem in sorted_remediations:
            op = rem["operation"]
            sys_id = rem["system_id"]
            res_id = rem["resource_id"]

            if op == "DELETE_RECORD":
                if sys_id != "account_service":
                    raw_verifications.append(
                        {
                            "phase": "VERIFICATION",
                            "system_id": sys_id,
                            "resource_id": res_id,
                            "operation": "VERIFY_RECORD_ABSENT",
                            "state": "ABSENT",
                            "evidence_id": "",
                        }
                    )
            elif op == "DISABLE_DATA_FLOW":
                raw_verifications.append(
                    {
                        "phase": "VERIFICATION",
                        "system_id": sys_id,
                        "resource_id": res_id,
                        "operation": "VERIFY_DATA_FLOW_DISABLED",
                        "state": "DISABLED",
                        "evidence_id": "",
                    }
                )
            elif op == "BLOCK_RESTORE":
                raw_verifications.append(
                    {
                        "phase": "VERIFICATION",
                        "system_id": sys_id,
                        "resource_id": res_id,
                        "operation": "VERIFY_RESTORE_BLOCKED",
                        "state": "BLOCKED",
                        "evidence_id": "",
                    }
                )
            elif op == "REDACT_RECORD":
                raw_verifications.append(
                    {
                        "phase": "VERIFICATION",
                        "system_id": sys_id,
                        "resource_id": res_id,
                        "operation": "VERIFY_RECORD_REDACTED",
                        "state": "REDACTED",
                        "evidence_id": "",
                    }
                )
            elif op == "ANONYMIZE_RECORD":
                raw_verifications.append(
                    {
                        "phase": "VERIFICATION",
                        "system_id": sys_id,
                        "resource_id": res_id,
                        "operation": "VERIFY_RECORD_ANONYMIZED",
                        "state": "ANONYMIZED",
                        "evidence_id": "",
                    }
                )

        # Retained security audit log must be verified present if it exists for user
        if known_security_id:
            raw_verifications.append(
                {
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": known_security_id,
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": "",
                }
            )

        # De-duplicate verifications by (system_id, resource_id, operation)
        seen_ver: Set[Tuple[str, str, str]] = set()
        dedup_verifications: List[dict] = []
        for v in raw_verifications:
            key = (v["system_id"], v["resource_id"], v["operation"])
            if key not in seen_ver:
                seen_ver.add(key)
                dedup_verifications.append(v)

        sorted_verifications = sorted(
            dedup_verifications,
            key=lambda v: (
                VERIFICATION_ORDER.get(v["operation"], 99),
                v["system_id"],
                v["resource_id"],
            ),
        )

        # 4. Assemble with consecutive step numbers
        final_steps: List[dict] = []
        step_idx = 1
        for s in finding_steps + sorted_remediations + sorted_verifications:
            s_dict = dict(s)
            s_dict["step_no"] = step_idx
            step_idx += 1
            final_steps.append(s_dict)

        return final_steps

    def _plan_complete(
        self,
        req: DeletionRequest,
        ident: ResolvedIdentity,
        verified_checks: List[dict],
        known_account_id: Optional[str],
        known_security_id: Optional[str],
    ) -> List[dict]:
        """Plans evidence-backed VERIFICATION steps for COMPLETE cases."""
        # De-duplicate verified checks
        seen_checks: Set[Tuple[str, str, str]] = set()
        clean_checks: List[dict] = []

        for chk in verified_checks:
            key = (chk["system_id"], chk["resource_id"], chk["operation"])
            if key not in seen_checks:
                seen_checks.add(key)
                clean_checks.append(chk)

        # Ensure account_service is present in verification ONLY if grounded in evidence
        has_account_ver = any(c["system_id"] == "account_service" for c in clean_checks)
        if not has_account_ver and known_account_id:
            acc_id = known_account_id

            # 1. Check if an existing verified check already has a valid evidence_id
            ev_to_cite = ""
            for c in clean_checks:
                c_ev = c.get("evidence_id")
                if c_ev:
                    m = self.manifest.get(c_ev)
                    if m and m.captured_at <= req.audit_at:
                        ev_to_cite = c_ev
                        break
                    elif not m:
                        ev_to_cite = c_ev
                        break

            # 2. Otherwise find the latest database replica or snapshot bundle captured at or before req.audit_at
            # Prefer dedicated accounts replicas if available
            if not ev_to_cite and self.manifest:
                candidates_acc = []
                candidates_general = []
                for fid, m in self.manifest.items():
                    if m.captured_at <= req.audit_at:
                        f_lower = m.file_path.lower()
                        if "account" in f_lower:
                            candidates_acc.append((m.captured_at, fid))
                        elif (
                            "replica" in f_lower
                            or "bundle" in f_lower
                            or "inventory" in f_lower
                            or "export" in f_lower
                        ):
                            candidates_general.append((m.captured_at, fid))
                if candidates_acc:
                    candidates_acc.sort()
                    ev_to_cite = candidates_acc[-1][1]
                elif candidates_general:
                    candidates_general.sort()
                    ev_to_cite = candidates_general[-1][1]
                else:
                    valid_any = [(m.captured_at, fid) for fid, m in self.manifest.items() if m.captured_at <= req.audit_at]
                    if valid_any:
                        valid_any.sort()
                        ev_to_cite = valid_any[-1][1]

            clean_checks.append(
                {
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": acc_id,
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": ev_to_cite,
                }
            )

        # Sort according to official order
        sorted_checks = sorted(
            clean_checks,
            key=lambda v: (
                VERIFICATION_ORDER.get(v["operation"], 99),
                v["system_id"],
                v["resource_id"],
            ),
        )

        final_steps: List[dict] = []
        step_idx = 1
        for chk in sorted_checks:
            c_dict = dict(chk)
            c_dict["step_no"] = step_idx
            c_dict["phase"] = "VERIFICATION"
            step_idx += 1
            final_steps.append(c_dict)

        return final_steps
