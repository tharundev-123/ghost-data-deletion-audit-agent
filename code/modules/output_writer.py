"""
Output Writer module.
Serializes audit results to output.csv and runs strict schema and invariant validation.
Fails loudly on any schema violation, bad enum, invalid ordering, or missing case.
"""

import csv
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set, Union

from code.modules.loader import EvidenceFileMeta

logger = logging.getLogger(__name__)

ALLOWED_STATUSES = {"COMPLETE", "INCOMPLETE", "NOT_APPLICABLE"}
ALLOWED_PHASES = ["FINDING", "REMEDIATION", "VERIFICATION"]

ALLOWED_OPERATION_STATES = {
    "REPORT_REMAINING_RECORD": "PRESENT",
    "REPORT_EXPOSED_PII": "PRESENT",
    "REPORT_ACTIVE_DATA_FLOW": "ACTIVE",
    "REPORT_RESTORE_RISK": "ACTIVE",
    "DISABLE_DATA_FLOW": "DISABLED",
    "BLOCK_RESTORE": "BLOCKED",
    "DELETE_RECORD": "ABSENT",
    "REDACT_RECORD": "REDACTED",
    "ANONYMIZE_RECORD": "ANONYMIZED",
    "VERIFY_RECORD_ABSENT": "ABSENT",
    "VERIFY_RECORD_PRESENT": "PRESENT",
    "VERIFY_RECORD_REDACTED": "REDACTED",
    "VERIFY_RECORD_ANONYMIZED": "ANONYMIZED",
    "VERIFY_DATA_FLOW_DISABLED": "DISABLED",
    "VERIFY_RESTORE_BLOCKED": "BLOCKED",
}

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


class SchemaValidationError(Exception):
    """Raised when an output row or step violates schema or policy invariants."""
    pass


class OutputWriter:
    """Writes and validates output.csv conforming to the challenge evaluation contract."""

    def __init__(
        self,
        manifest: Optional[Dict[str, EvidenceFileMeta]] = None,
        expected_row_count: Optional[int] = 518,
    ) -> None:
        self.manifest = manifest or {}
        self.expected_row_count = expected_row_count

    def write_output_csv(
        self,
        results: List[Dict[str, Union[str, List[dict]]]],
        output_path: Union[str, Path] = "output.csv",
        validate: bool = True,
    ) -> None:
        """
        Sorts rows by case_id, writes output.csv, and runs strict schema validation.
        """
        # Sort rows ascending numerically by case_id
        sorted_results = sorted(
            results,
            key=lambda r: (
                int("".join(ch for ch in r["case_id"] if ch.isdigit()))
                if any(ch.isdigit() for ch in r["case_id"])
                else r["case_id"]
            ),
        )

        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)

        rows_to_write = []
        for r in sorted_results:
            cid = r["case_id"]
            status = r["deletion_status"]
            steps = r["steps_json"]
            if isinstance(steps, str):
                steps_str = steps
                steps_list = json.loads(steps)
            else:
                steps_str = json.dumps(steps, separators=(",", ":"))
                steps_list = steps

            rows_to_write.append(
                {
                    "case_id": cid,
                    "deletion_status": status,
                    "steps_json": steps_str,
                    "_parsed_steps": steps_list,
                }
            )

        # Run schema and invariant validation before saving
        if validate:
            self.validate_results(rows_to_write)

        with open(out_file, mode="w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["case_id", "deletion_status", "steps_json"])
            for r in rows_to_write:
                writer.writerow([r["case_id"], r["deletion_status"], r["steps_json"]])

        logger.info("Successfully wrote %d validated rows to %s", len(rows_to_write), out_file)

    def validate_results(self, rows: List[dict]) -> None:
        """
        Comprehensive validation of output structure, ordering, and field integrity.
        """
        if self.expected_row_count and len(rows) != self.expected_row_count:
            raise SchemaValidationError(
                f"Row count mismatch: expected {self.expected_row_count}, got {len(rows)}"
            )

        seen_case_ids: Set[str] = set()

        for idx, row in enumerate(rows):
            cid = row["case_id"]
            status = row["deletion_status"]
            steps = row["_parsed_steps"]

            if cid in seen_case_ids:
                raise SchemaValidationError(f"Duplicate case_id: {cid}")
            seen_case_ids.add(cid)

            if status not in ALLOWED_STATUSES:
                raise SchemaValidationError(f"Invalid deletion_status '{status}' in case {cid}")

            # NOT_APPLICABLE contract: steps_json must be empty []
            if status == "NOT_APPLICABLE":
                if len(steps) != 0:
                    raise SchemaValidationError(
                        f"Case {cid} is NOT_APPLICABLE but has non-empty steps_json ({len(steps)} steps)"
                    )
                continue

            # COMPLETE contract: only VERIFICATION steps, zero REMEDIATION
            if status == "COMPLETE":
                remediations = [s for s in steps if s.get("phase") == "REMEDIATION"]
                if len(remediations) > 0:
                    raise SchemaValidationError(
                        f"Case {cid} is COMPLETE but contains {len(remediations)} REMEDIATION steps"
                    )
                findings = [s for s in steps if s.get("phase") == "FINDING"]
                if len(findings) > 0:
                    raise SchemaValidationError(
                        f"Case {cid} is COMPLETE but contains {len(findings)} FINDING steps"
                    )

            # INCOMPLETE contract: must have at least one finding and remediation
            if status == "INCOMPLETE":
                remediations = [s for s in steps if s.get("phase") == "REMEDIATION"]
                if len(remediations) == 0:
                    raise SchemaValidationError(
                        f"Case {cid} is INCOMPLETE but has 0 REMEDIATION steps"
                    )

            # Validate steps internal ordering and schema
            self._validate_steps_array(cid, status, steps)

    def _validate_steps_array(self, cid: str, status: str, steps: List[dict]) -> None:
        """Validates consecutive step_no, operation enums, phase ordering, and evidence citations."""
        last_phase_rank = 0

        for step_idx, step in enumerate(steps, start=1):
            # 1. Consecutive step_no
            if step.get("step_no") != step_idx:
                raise SchemaValidationError(
                    f"Case {cid} step {step_idx} has incorrect step_no {step.get('step_no')}"
                )

            # 2. Required fields check
            for req_field in ["step_no", "phase", "system_id", "resource_id", "operation", "state", "evidence_id"]:
                if req_field not in step:
                    raise SchemaValidationError(
                        f"Case {cid} step {step_idx} missing required field '{req_field}'"
                    )

            phase = step["phase"]
            op = step["operation"]
            state = step["state"]
            ev_id = step["evidence_id"]
            sys_id = step["system_id"]

            # 3. Phase enum and phase ordering
            if phase not in ALLOWED_PHASES:
                raise SchemaValidationError(f"Case {cid} step {step_idx} has invalid phase '{phase}'")

            phase_rank = ALLOWED_PHASES.index(phase) + 1
            if phase_rank < last_phase_rank:
                raise SchemaValidationError(
                    f"Case {cid} phase ordering violation at step {step_idx}: '{phase}' appeared after later phase"
                )
            last_phase_rank = phase_rank

            # 4. Operation and state matching
            if op not in ALLOWED_OPERATION_STATES:
                raise SchemaValidationError(f"Case {cid} step {step_idx} has unknown operation '{op}'")

            expected_state = ALLOWED_OPERATION_STATES[op]
            if state != expected_state:
                raise SchemaValidationError(
                    f"Case {cid} step {step_idx} operation '{op}' has state '{state}', expected '{expected_state}'"
                )

            # 5. Safety rule: Retained records must never be deleted/redacted
            if phase == "REMEDIATION" and sys_id in ["security_service", "legal_service"]:
                if op in ["DELETE_RECORD", "REDACT_RECORD", "ANONYMIZE_RECORD"]:
                    raise SchemaValidationError(
                        f"Case {cid} planned unsafe remediation '{op}' against retained system '{sys_id}'"
                    )

            # 6. Evidence citation rules
            if phase == "FINDING":
                if not ev_id:
                    raise SchemaValidationError(
                        f"Case {cid} step {step_idx} FINDING must cite evidence_id, got empty string"
                    )
                if self.manifest and ev_id not in self.manifest and not ev_id.startswith("activity_") and not ev_id.startswith("audit_"):
                    raise SchemaValidationError(
                        f"Case {cid} step {step_idx} cites unknown evidence_id '{ev_id}'"
                    )

            elif phase == "REMEDIATION":
                if ev_id != "":
                    raise SchemaValidationError(
                        f"Case {cid} step {step_idx} REMEDIATION must have empty evidence_id, got '{ev_id}'"
                    )

            elif phase == "VERIFICATION":
                if status == "INCOMPLETE":
                    if ev_id != "":
                        raise SchemaValidationError(
                            f"Case {cid} step {step_idx} INCOMPLETE verification must have empty evidence_id, got '{ev_id}'"
                        )
                elif status == "COMPLETE":
                    if not ev_id:
                        raise SchemaValidationError(
                            f"Case {cid} step {step_idx} COMPLETE verification must cite evidence_id, got empty string"
                        )
                    if self.manifest and ev_id not in self.manifest and not ev_id.startswith("activity_") and not ev_id.startswith("audit_"):
                        raise SchemaValidationError(
                            f"Case {cid} step {step_idx} cites unknown evidence_id '{ev_id}'"
                        )
