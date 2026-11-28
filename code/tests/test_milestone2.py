"""
Test suite for Milestone 2: MediaReader and ExposureScanner.
Validates precision, recall, and evidence accuracy against sample_output.csv.
"""

import json
import unittest
from pathlib import Path
import csv

from code.modules.exposure_scanner import ExposureScanner
from code.modules.identity_resolver import IdentityResolver
from code.modules.loader import DataLoader
from code.modules.media_reader import MediaReader


class TestMilestone2(unittest.TestCase):
    def setUp(self):
        self.loader = DataLoader(dataset_dir="dataset")
        self.identities = self.loader.load_user_identities()
        self.audit_log = self.loader.load_user_audit_log()
        self.resolver = IdentityResolver(self.identities, self.audit_log)
        self.manifest = self.loader.load_evidence_manifest()
        self.media_reader = MediaReader()
        self.scanner = ExposureScanner(
            dataset_dir="dataset",
            manifest=self.manifest,
            media_reader=self.media_reader,
        )
        self.sample_requests = self.loader.load_requests("sample_deletion_requests.csv")
        self.sample_outputs = {}
        with open(Path("dataset") / "sample_output.csv", "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                self.sample_outputs[row["case_id"]] = json.loads(row["steps_json"])

    def test_media_reader(self):
        """Verify media reader extracts text and populates cache."""
        img_path = Path("dataset/evidence/images/account_admin_console_20260926.png")
        if img_path.exists():
            txt = self.media_reader.extract_text(img_path)
            self.assertIn("user_11", txt.lower())

        pdf_path = Path("dataset/evidence/documents/account_history_report_20260718.pdf")
        if pdf_path.exists():
            txt = self.media_reader.extract_text(pdf_path)
            self.assertIn("ingrid.dahl", txt.lower())

    def test_exposure_scanner_precision_and_recall(self):
        """Validate scanner findings against ground-truth sample_output.csv."""
        total_expected = 0
        total_detected = 0
        true_positives = 0
        evidence_matches = 0

        for req in self.sample_requests:
            cid = req.case_id
            expected_steps = self.sample_outputs.get(cid, [])
            expected_findings = [s for s in expected_steps if s.get("phase") == "FINDING"]

            res = self.resolver.resolve(req.email)
            self.assertIsNotNone(res.user_id)
            ident = self.resolver.get_resolved_identity(res.user_id, res.resolved_via)

            scan_res = self.scanner.scan_case(req, ident)
            detected_findings = scan_res.findings

            total_expected += len(expected_findings)
            total_detected += len(detected_findings)

            exp_map = {
                (s["operation"], s["system_id"], s["resource_id"]): s["evidence_id"]
                for s in expected_findings
            }
            det_map = {
                (s.operation, s.system_id, s.resource_id): s.evidence_id
                for s in detected_findings
            }

            for k, ev in det_map.items():
                if k in exp_map:
                    true_positives += 1
                    if ev == exp_map[k]:
                        evidence_matches += 1

            # Assert no false positives or false negatives per case
            self.assertEqual(
                det_map.keys(),
                exp_map.keys(),
                f"Finding mismatch in case {cid}: expected {exp_map.keys()}, got {det_map.keys()}",
            )

        precision = true_positives / total_detected if total_detected > 0 else 0
        recall = true_positives / total_expected if total_expected > 0 else 0
        ev_accuracy = evidence_matches / total_expected if total_expected > 0 else 0

        print(f"\n[Milestone 2 Benchmark on Sample Cases]")
        print(f"Total Expected Findings: {total_expected}")
        print(f"Total Detected Findings: {total_detected}")
        print(f"True Positives:          {true_positives}")
        print(f"Precision:               {precision:.1%}")
        print(f"Recall:                  {recall:.1%}")
        print(f"Evidence ID Accuracy:    {ev_accuracy:.1%}")

        self.assertEqual(precision, 1.0)
        self.assertEqual(recall, 1.0)
        self.assertEqual(ev_accuracy, 1.0)


if __name__ == "__main__":
    unittest.main()
