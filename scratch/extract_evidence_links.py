import sys
import os
sys.path.insert(0, os.path.abspath("."))
import glob
import json
import sqlite3
import re
import csv
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
manifest = loader.load_evidence_manifest()

# Let's inspect all evidence files and extract every (user_id -> resource_id) link
evidence_resources = {} # (user_id, system_id) -> (resource_id, evidence_id, status/operation)

# 1. Parse JSON files
for p in glob.glob("dataset/evidence/records/*.json"):
    fid = ""
    for m in manifest.values():
        if m.file_path in p.replace("\\", "/") or os.path.basename(m.file_path) == os.path.basename(p):
            fid = m.file_id
            break
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        
        # Snapshots
        for s in d.get("snapshots", []):
            dstore = s.get("data_store")
            for rec in s.get("records", []):
                uid = rec.get("customer_reference") or rec.get("subject_reference") or rec.get("user_id")
                em = rec.get("email") or rec.get("owner_email")
                if not uid and em:
                    uid = resolver.resolve(em).user_id
                rid = rec.get("resource_id")
                if uid and rid and dstore:
                    evidence_resources[(uid, dstore)] = (rid, fid)
                    
        # Service exports
        sexp = d.get("service_exports", {})
        for svc, section in sexp.items():
            for list_name, items in section.items():
                if isinstance(items, list):
                    for it in items:
                        uid = it.get("customer_reference") or it.get("subject_reference") or it.get("user_id")
                        em = it.get("email") or it.get("customer_email") or it.get("owner_email")
                        if not uid and em:
                            uid = resolver.resolve(em).user_id
                        rid = it.get("resource_id")
                        if uid and rid:
                            evidence_resources[(uid, svc)] = (rid, fid)
                            
    except Exception as e:
        pass

print(f"Extracted {len(evidence_resources)} user-system links from JSON")

# Let's check against sample_output.csv
sample_gold = list(csv.DictReader(open("dataset/sample_output.csv", encoding="utf-8")))
sample_reqs = {r["case_id"]: r for r in csv.DictReader(open("dataset/sample_deletion_requests.csv", encoding="utf-8"))}

for row in sample_gold[:10]:
    cid = row["case_id"]
    req = sample_reqs[cid]
    uid = resolver.resolve(req["email"]).user_id
    steps = json.loads(row["steps_json"])
    v_steps = [s for s in steps if s["phase"] == "VERIFICATION"]
    print(f"\n{cid} (user={uid}, status={row['deletion_status']}):")
    for s in v_steps:
        gold_sys, gold_res = s["system_id"], s["resource_id"]
        found = evidence_resources.get((uid, gold_sys))
        print(f"   Gold: {gold_sys:20s} {gold_res:20s} | Found: {found}")
