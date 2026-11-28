import csv
import random

with open("dataset/deletion_requests.csv", encoding="utf-8") as f:
    full_requests = list(csv.DictReader(f))

# Let's run status decider on all 518 cases to get status distribution
import sys
sys.path.insert(0, ".")
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver
from code.modules.exposure_scanner import ExposureScanner
from code.modules.status_decider import StatusDecider
from code.modules.rule_engine import RuleEngine
from code.modules.media_reader import MediaReader

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
rules = loader.load_deletion_rules()
manifest = loader.load_evidence_manifest()
media_reader = MediaReader(cache_dir="cache")
scanner = ExposureScanner("dataset", manifest, media_reader)
decider = StatusDecider(use_llm=False)

not_app_cases = []
complete_cases = []
incomplete_cases = []

for req in loader.load_requests("deletion_requests.csv"):
    res = resolver.resolve(req.email)
    ident = resolver.get_resolved_identity(res.user_id)
    scan_res = scanner.scan_case(req, ident)
    decision = decider.decide(req, scan_res.findings)
    if decision.deletion_status == "NOT_APPLICABLE":
        not_app_cases.append((req, decision))
    elif decision.deletion_status == "COMPLETE":
        complete_cases.append((req, decision))
    else:
        incomplete_cases.append((req, decision))

print(f"Full set distribution:")
print(f"  COMPLETE: {len(complete_cases)} ({len(complete_cases)/len(full_requests)*100:.2f}%)")
print(f"  INCOMPLETE: {len(incomplete_cases)} ({len(incomplete_cases)/len(full_requests)*100:.2f}%)")
print(f"  NOT_APPLICABLE: {len(not_app_cases)} ({len(not_app_cases)/len(full_requests)*100:.2f}%)")

print("\n--- Review of 10 NOT_APPLICABLE request texts ---")
for req, dec in not_app_cases[:10]:
    print(f"[{req.case_id}] (reported={req.reported_status}): {repr(req.request_text)}")

print("\n--- Review of 10 Random COMPLETE cases ---")
random.seed(42)
for req, dec in random.sample(complete_cases, 10):
    print(f"[{req.case_id}] (reported={req.reported_status}) email={req.email}: {repr(req.request_text[:80])}...")
