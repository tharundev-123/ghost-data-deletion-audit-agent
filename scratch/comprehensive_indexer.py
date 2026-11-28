import sys
import os
sys.path.insert(0, os.path.abspath("."))
import csv
import glob
import json
import sqlite3
import re
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())

accounts = {}
audit_records = {}

# 1. Parse all customer_data_snapshot_bundle_*.json
for p in glob.glob("dataset/evidence/records/*.json"):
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
                    res = resolver.resolve(em)
                    uid = res.user_id
                rid = rec.get("resource_id")
                if uid and rid:
                    if dstore == "account_service" or "account_" in rid:
                        accounts[uid] = rid
                    elif dstore == "security_service" or "audit_record" in rid:
                        audit_records[uid] = rid

        # Service exports
        sexp = d.get("service_exports", {})
        for rec in sexp.get("account_service", {}).get("profile_lookups", []):
            rid = rec.get("resource_id")
            prof = rec.get("profile") or {}
            em = prof.get("email")
            uid = prof.get("customer_reference")
            if not uid and em:
                uid = resolver.resolve(em).user_id
            if uid and rid:
                accounts[uid] = rid

        for rec in sexp.get("security_service", {}).get("audit_records", []):
            uid = rec.get("subject_reference")
            rid = rec.get("resource_id")
            if uid and rid:
                audit_records[uid] = rid

    except Exception as e:
        pass

# 2. Parse all databases
for p in glob.glob("dataset/evidence/databases/*.sql"):
    try:
        db = sqlite3.connect(":memory:")
        with open(p, encoding="utf-8") as f:
            db.executescript(f.read())
        cur = db.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall()]
        for t in tables:
            cur.execute(f"PRAGMA table_info({t})")
            cols = [c[1] for c in cur.fetchall()]
            if "resource_id" in cols:
                # check column combinations
                if "customer_reference" in cols:
                    cur.execute(f"SELECT resource_id, customer_reference FROM {t} WHERE customer_reference IS NOT NULL")
                    for rid, cref in cur.fetchall():
                        uid = resolver.resolve(cref).user_id or (cref if cref.startswith("user_") else None)
                        if uid:
                            if "account_" in rid: accounts[uid] = rid
                            elif "audit_record" in rid: audit_records[uid] = rid
                if "subject_reference" in cols:
                    cur.execute(f"SELECT resource_id, subject_reference FROM {t} WHERE subject_reference IS NOT NULL")
                    for rid, sref in cur.fetchall():
                        uid = resolver.resolve(sref).user_id or (sref if sref.startswith("user_") else None)
                        if uid:
                            if "account_" in rid: accounts[uid] = rid
                            elif "audit_record" in rid: audit_records[uid] = rid
                if "record_json" in cols:
                    cur.execute(f"SELECT resource_id, record_json FROM {t}")
                    for rid, rj in cur.fetchall():
                        try:
                            obj = json.loads(rj)
                            uid = obj.get("customer_reference") or obj.get("subject_reference") or obj.get("user_id")
                            em = obj.get("email") or obj.get("owner_email")
                            if not uid and em:
                                uid = resolver.resolve(em).user_id
                            if uid:
                                if "account_" in rid: accounts[uid] = rid
                                elif "audit_record" in rid: audit_records[uid] = rid
                        except: pass
        db.close()
    except Exception as e:
        pass

# 3. Check sample matches
with open("dataset/sample_output.csv", encoding="utf-8") as f:
    sample_gold = {r["case_id"]: json.loads(r["steps_json"]) for r in csv.DictReader(f)}

with open("dataset/sample_deletion_requests.csv", encoding="utf-8") as f:
    sample_reqs = {r["case_id"]: r for r in csv.DictReader(f)}

acc_matches = 0
sec_matches = 0
for cid, steps in sample_gold.items():
    req = sample_reqs[cid]
    uid = resolver.resolve(req["email"]).user_id
    gold_acc = [s["resource_id"] for s in steps if s["system_id"] == "account_service"]
    gold_sec = [s["resource_id"] for s in steps if s["system_id"] == "security_service"]
    
    cand_acc = accounts.get(uid)
    cand_sec = audit_records.get(uid)
    
    if gold_acc and cand_acc == gold_acc[0]: acc_matches += 1
    if gold_sec and cand_sec == gold_sec[0]: sec_matches += 1

print(f"Total accounts found: {len(accounts)}, sample account matches: {acc_matches}/32")
print(f"Total audit records found: {len(audit_records)}, sample audit matches: {sec_matches}/32")
