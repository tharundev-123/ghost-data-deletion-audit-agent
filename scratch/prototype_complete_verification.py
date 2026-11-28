import sys, os
sys.path.insert(0, os.path.abspath("."))
import json, csv, glob, re
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader()
identities = loader.load_user_identities()
audit_log = loader.load_user_audit_log()
resolver = IdentityResolver(identities, audit_log)
sample_reqs = loader.load_requests('sample_deletion_requests.csv')
manifest = loader.load_evidence_manifest()

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    sample_outs = {r['case_id']: (r['deletion_status'], json.loads(r['steps_json'])) for r in csv.DictReader(f)}

complete_cases = [req for req in sample_reqs if sample_outs[req.case_id][0] == 'COMPLETE']

print("=== COMPLETE CASES SUMMARY ===")
for req in complete_cases:
    expected_status, expected_steps = sample_outs[req.case_id]
    res = resolver.resolve(req.email)
    uid = res.user_id
    print(f"\n{req.case_id} ({uid}): requested_at={req.requested_at}, audit_at={req.audit_at}")
    for s in expected_steps:
        print(f"  {s['operation']} :: {s['system_id']} :: {s['resource_id']} :: {s['state']} :: ev={s['evidence_id']}")
