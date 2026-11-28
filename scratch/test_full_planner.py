import sys, os
sys.path.insert(0, os.path.abspath("."))
import json, csv, glob, re, sqlite3
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver
from code.modules.exposure_scanner import ExposureScanner
from code.modules.rule_engine import RuleEngine
from code.modules.status_decider import StatusDecider

loader = DataLoader()
identities = loader.load_user_identities()
audit_log = loader.load_user_audit_log()
rules = loader.load_deletion_rules()
manifest = loader.load_evidence_manifest()

resolver = IdentityResolver(identities, audit_log)
scanner = ExposureScanner(manifest=manifest)
rule_engine = RuleEngine(rules)
status_decider = StatusDecider()

sample_reqs = loader.load_requests('sample_deletion_requests.csv')

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    sample_outs = {r['case_id']: (r['deletion_status'], json.loads(r['steps_json'])) for r in csv.DictReader(f)}

# Let's verify how many sample steps match perfectly
# Let's inspect each case
perfect_matches = 0
for req in sample_reqs:
    res = resolver.resolve(req.email)
    ident = resolver.get_resolved_identity(res.user_id)
    scan_res = scanner.scan_case(req, ident)
    decision = status_decider.decide(req, scan_res.findings)
    exp_status, exp_steps = sample_outs[req.case_id]
    
    # compare status
    if decision.deletion_status != exp_status:
        print(f"Status mismatch on {req.case_id}: exp={exp_status}, got={decision.deletion_status}")

print("Done testing status on 32 samples.")
