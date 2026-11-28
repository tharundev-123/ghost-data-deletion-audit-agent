"""
Unit tests for Milestones 3, 4, and 5:
- Rule Engine & Safety Invariants
- Recreation Detector
- Status Decider (multilingual intent classification)
- Remediation Planner & Output Writer schema enforcement
"""

import json
import unittest
from pathlib import Path

from code.modules.exposure_scanner import ScannedFinding
from code.modules.loader import DataLoader, DeletionRequest, DeletionRule
from code.modules.output_writer import OutputWriter, SchemaValidationError
from code.modules.recreation_detector import RecreationDetector
from code.modules.remediation_planner import RemediationPlanner
from code.modules.rule_engine import RuleEngine
from code.modules.status_decider import StatusDecider


class TestRuleEngineAndSafety(unittest.TestCase):
    """Tests policy mapping and challenge safety constraints."""

    def setUp(self):
        self.engine = RuleEngine()

    def test_retained_records_preserved(self):
        # Security audit log must be RETAIN
        t_sec = self.engine.get_treatment("security_service", "audit_record_101", "REPORT_REMAINING_RECORD")
        self.assertEqual(t_sec.required_action, "RETAIN")
        self.assertEqual(t_sec.remediation_operation, "")
        self.assertTrue(t_sec.is_retained)

        # Legal hold must be RETAIN
        t_leg = self.engine.get_treatment("legal_service", "legal_hold_501", "REPORT_REMAINING_RECORD")
        self.assertEqual(t_leg.required_action, "RETAIN")
        self.assertEqual(t_leg.remediation_operation, "")
        self.assertTrue(t_leg.is_retained)

    def test_safety_check_detects_unsafe_steps(self):
        unsafe_steps = [
            {
                "step_no": 1,
                "phase": "REMEDIATION",
                "system_id": "security_service",
                "resource_id": "audit_record_101",
                "operation": "DELETE_RECORD",
                "state": "ABSENT",
                "evidence_id": "",
            }
        ]
        self.assertFalse(self.engine.validate_steps_preserve_retained_records(unsafe_steps))

    def test_account_tombstone_compliance(self):
        # Compliant tombstone: direct identifiers null
        compliant = {"user_id": "user_10", "name": None, "email": None, "phone": None}
        self.assertTrue(self.engine.is_tombstone_compliant(compliant))

        # Non-compliant tombstone: exposed email
        non_compliant = {"user_id": "user_10", "name": None, "email": "user@example.com"}
        self.assertFalse(self.engine.is_tombstone_compliant(non_compliant))


class TestStatusDeciderMultilingual(unittest.TestCase):
    """Tests multilingual intent classification and non-deletion detection."""

    def setUp(self):
        self.decider = StatusDecider(use_llm=False)

    def test_english_deletion_intents(self):
        self.assertTrue(self.decider.is_deletion_request("Please delete my account and erase all data."))
        self.assertTrue(self.decider.is_deletion_request("I want my personal records removed under right to be forgotten."))

    def test_multilingual_deletion_intents(self):
        # Spanish
        self.assertTrue(self.decider.is_deletion_request("Por favor elimine mi cuenta y borre mis datos personales."))
        # French
        self.assertTrue(self.decider.is_deletion_request("Je demande la suppression définitive de mon compte."))
        # German
        self.assertTrue(self.decider.is_deletion_request("Bitte löschen Sie mein Konto und alle personenbezogenen Daten."))
        # Japanese
        self.assertTrue(self.decider.is_deletion_request("アカウントと個人情報を完全に削除してください。"))

    def test_non_deletion_requests_classified_not_applicable(self):
        # Access/information requests
        self.assertFalse(self.decider.is_deletion_request("I am writing to request a copy of all personal information you hold about me."))
        # Invoice copy requests
        self.assertFalse(self.decider.is_deletion_request("Please send a copy of my invoices from last year."))
        # Portable format download
        self.assertFalse(self.decider.is_deletion_request("I would like to download my account information in a portable format."))
        # Marketing opt-out only
        self.assertFalse(self.decider.is_deletion_request("Remove me from promotional marketing lists only, keep the account active."))
        # Spanish invoice request
        self.assertFalse(self.decider.is_deletion_request("Por favor envíeme una copia de mis facturas del año pasado."))


class TestSchemaValidation(unittest.TestCase):
    """Tests schema and invariant validator."""

    def setUp(self):
        self.writer = OutputWriter(expected_row_count=1)

    def test_valid_step_schema(self):
        valid_rows = [
            {
                "case_id": "case_01",
                "deletion_status": "COMPLETE",
                "steps_json": [
                    {
                        "step_no": 1,
                        "phase": "VERIFICATION",
                        "system_id": "account_service",
                        "resource_id": "account_001",
                        "operation": "VERIFY_RECORD_ABSENT",
                        "state": "ABSENT",
                        "evidence_id": "evidence_54",
                    }
                ],
                "_parsed_steps": [
                    {
                        "step_no": 1,
                        "phase": "VERIFICATION",
                        "system_id": "account_service",
                        "resource_id": "account_001",
                        "operation": "VERIFY_RECORD_ABSENT",
                        "state": "ABSENT",
                        "evidence_id": "evidence_54",
                    }
                ],
            }
        ]
        # Should not raise
        self.writer.validate_results(valid_rows)

    def test_not_applicable_must_have_empty_steps(self):
        invalid_na = [
            {
                "case_id": "case_02",
                "deletion_status": "NOT_APPLICABLE",
                "steps_json": [{"step_no": 1}],
                "_parsed_steps": [{"step_no": 1}],
            }
        ]
        with self.assertRaises(SchemaValidationError):
            self.writer.validate_results(invalid_na)

    def test_phase_ordering_violation(self):
        inverted_order = [
            {
                "case_id": "case_03",
                "deletion_status": "INCOMPLETE",
                "steps_json": [],
                "_parsed_steps": [
                    {
                        "step_no": 1,
                        "phase": "REMEDIATION",
                        "system_id": "account_service",
                        "resource_id": "account_003",
                        "operation": "DELETE_RECORD",
                        "state": "ABSENT",
                        "evidence_id": "",
                    },
                    {
                        "step_no": 2,
                        "phase": "FINDING",
                        "system_id": "account_service",
                        "resource_id": "account_003",
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": "evidence_01",
                    },
                ],
            }
        ]
        with self.assertRaises(SchemaValidationError):
            self.writer.validate_results(inverted_order)


if __name__ == "__main__":
    unittest.main()
