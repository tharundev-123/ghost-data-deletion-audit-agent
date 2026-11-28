import sys
import os
sys.path.insert(0, os.path.abspath("."))
import csv
import json

from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver
from code.main import build_evidence_resource_index

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
manifest = loader.load_evidence_manifest()
user_accounts, user_audit_records, verified_checks = build_evidence_resource_index("dataset", resolver, manifest)

with open("scratch/sample_run_output.csv", encoding="utf-8") as f:
    pred = {r["case_id"]: json.loads(r["steps_json"]) for r in csv.DictReader(f)}

with open("dataset/sample_output.csv", encoding="utf-8") as f:
    gold = {r["case_id"]: json.loads(r["steps_json"]) for r in csv.DictReader(f)}

for cid in sorted(gold.keys(), key=lambda x: int(x.split('_')[1])):
    g_acc = [s["resource_id"] for s in gold[cid] if s["system_id"] == "account_service" and s["phase"] == "VERIFICATION"]
    p_acc = [s["resource_id"] for s in pred[cid] if s["system_id"] == "account_service" and s["phase"] == "VERIFICATION"]
    g_val = g_acc[0] if g_acc else None
    p_val = p_acc[0] if p_acc else None
    if g_val != p_val:
        print(f"{cid} MISMATCH: gold={g_val} vs pred={p_val}")
    else:
        print(f"{cid} OK: {g_val}")
