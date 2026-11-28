import csv
import json
import os
import glob
import re
import sys
sys.path.insert(0, ".")

from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
manifest = loader.load_evidence_manifest()

grounded_user_accounts = {}
grounded_user_audits = {}

# 1. customer_account_handover_*.txt
for fpath in glob.glob("dataset/evidence/records/*.txt"):
    with open(fpath, encoding="utf-8", errors="ignore") as f:
        content = f.read()
    for block in content.split("\n\n"):
        m_acc = re.search(r"account_id:\s*(account_\d+)", block)
        m_usr = re.search(r"customer_reference:\s*(user_\d+)", block)
        if m_acc and m_usr:
            grounded_user_accounts[m_usr.group(1)] = m_acc.group(1)

# 2. SQL dumps
for fpath in glob.glob("dataset/evidence/databases/*.sql"):
    with open(fpath, encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "INSERT INTO" in line and "customer_profiles" in line:
                m = re.search(r"VALUES\s*\(\s*'(account_\d+)'\s*,\s*'(user_\d+)'", line)
                if m:
                    grounded_user_accounts[m.group(2)] = m.group(1)

# 3. Snapshot bundles
for fpath in glob.glob("dataset/evidence/records/customer_data_snapshot_bundle_*.json"):
    with open(fpath, encoding="utf-8") as f:
        d = json.load(f)
    for s in d.get("snapshots", []):
        ds = s.get("data_store")
        for rec in s.get("records", []):
            uid = rec.get("subject_reference") or rec.get("customer_reference")
            if not uid and rec.get("email"):
                r_em = resolver.resolve(rec["email"])
                uid = r_em.user_id
            if uid:
                if ds == "account_service":
                    grounded_user_accounts[uid] = rec["resource_id"]
                elif ds == "security_service":
                    grounded_user_audits[uid] = rec["resource_id"]

# 4. security_audit_ledger_*.json
for fpath in glob.glob("dataset/evidence/records/security_audit_ledger_*.json"):
    with open(fpath, encoding="utf-8") as f:
        d = json.load(f)
    for rec in d.get("records", []):
        sub = rec.get("subject_reference")
        if sub:
            r = resolver.resolve(sub)
            uid = r.user_id or (sub if sub.startswith("user_") else None)
            if uid:
                if rec.get("system") == "account_service":
                    grounded_user_accounts[uid] = rec["resource_id"]
                elif rec.get("system") == "security_service":
                    grounded_user_audits[uid] = rec["resource_id"]

# 5. LINK_RESOURCE_IDENTITY in system_activity.csv
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        if row["event_type"] == "LINK_RESOURCE_IDENTITY":
            det = row["details"]
            m_acc = re.search(r"(account_\d+)", det)
            m_usr = re.search(r"(user_\d+)", det)
            if m_acc and m_usr:
                grounded_user_accounts[m_usr.group(1)] = m_acc.group(1)

print(f"Grounded accounts: {len(grounded_user_accounts)}")
print(f"Grounded audits: {len(grounded_user_audits)}")
