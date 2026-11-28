"""
Test suite for DataLoader and IdentityResolver (inside code/tests).
"""

import unittest
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver


class TestMilestone1(unittest.TestCase):
    def setUp(self):
        self.loader = DataLoader(dataset_dir="dataset")
        self.identities = self.loader.load_user_identities()
        self.audit_log = self.loader.load_user_audit_log()
        self.sample_requests = self.loader.load_requests("sample_deletion_requests.csv")
        self.all_requests = self.loader.load_requests("deletion_requests.csv")
        self.resolver = IdentityResolver(self.identities, self.audit_log)

    def test_sample_identity_resolution_breakdown(self):
        """Verify detailed resolution breakdown on sample deletion requests."""
        current_cnt = 0
        historical_cnt = 0
        ambiguous_cnt = 0

        for req in self.sample_requests:
            res = self.resolver.resolve(req.email)
            self.assertIsNotNone(res.user_id, f"Failed to resolve sample email: {req.email}")
            self.assertFalse(res.is_ambiguous, f"Ambiguous resolution for email: {req.email}")

            if res.resolved_via == "CURRENT_EMAIL":
                current_cnt += 1
            elif res.resolved_via == "HISTORICAL_EMAIL":
                historical_cnt += 1

            if res.is_ambiguous:
                ambiguous_cnt += 1

        self.assertEqual(current_cnt + historical_cnt, len(self.sample_requests))
        self.assertEqual(ambiguous_cnt, 0)
        print(f"Sample breakdown: Current={current_cnt}, Historical={historical_cnt}, Ambiguous={ambiguous_cnt}")

    def test_all_requests_identity_resolution_breakdown(self):
        """Verify detailed resolution breakdown on all 518 evaluation requests."""
        current_cnt = 0
        historical_cnt = 0
        ambiguous_cnt = 0
        unresolved = []

        for req in self.all_requests:
            res = self.resolver.resolve(req.email)
            if res.is_ambiguous:
                ambiguous_cnt += 1
            if res.resolved_via == "CURRENT_EMAIL":
                current_cnt += 1
            elif res.resolved_via == "HISTORICAL_EMAIL":
                historical_cnt += 1
            else:
                unresolved.append(req.email)

        print(f"Full dataset breakdown: Current={current_cnt}, Historical={historical_cnt}, Ambiguous={ambiguous_cnt}, Unresolved={len(unresolved)}")
        self.assertEqual(current_cnt, 418)
        self.assertEqual(historical_cnt, 100)
        self.assertEqual(ambiguous_cnt, 0)
        self.assertEqual(len(unresolved), 0)


if __name__ == "__main__":
    unittest.main()
