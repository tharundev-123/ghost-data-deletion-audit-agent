import os
import sys
import json
import csv
from datetime import datetime

sys.path.insert(0, '.')

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

with open('dataset/evidence_files.csv', 'r', encoding='utf-8') as f:
    manifest = {r['file_id']: r for r in csv.DictReader(f)}

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

# Build index of evidence contents:
# 1. Lookups in service_resource_exports
import glob
evidence_accounts_404 = {} # fid -> set of account_ids with 404
evidence_accounts_present = {} # fid -> set of account_ids with 200
evidence_analytics_anon = {} # fid -> set of analytics_ids with all PII None
evidence_analytics_pii = {} # fid -> set of analytics_ids with PII

for fpath in glob.glob("dataset/evidence/records/*.json"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m['file_path']) == os.path.basename(fpath):
            fid = m['file_id']
            break
    with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
        d = json.load(f)
    if "service_exports" in d:
        sexp = d["service_exports"]
        for p in sexp.get("account_service", {}).get("profile_lookups", []):
            rid = p.get("resource_id")
            if p.get("status_code") == 404:
                evidence_accounts_404.setdefault(fid, set()).add(rid)
            elif p.get("status_code") == 200:
                evidence_accounts_present.setdefault(fid, set()).add(rid)
        for p in sexp.get("analytics_platform", {}).get("profiles", []):
            rid = p.get("resource_id")
            if not p.get("email") and not p.get("phone") and not p.get("customer_reference") and not p.get("email_hash"):
                evidence_analytics_anon.setdefault(fid, set()).add(rid)
            else:
                evidence_analytics_pii.setdefault(fid, set()).add(rid)
    if "records" in d and "analytics" in fpath:
        for r in d.get("records", []):
            rid = r.get("resource_id")
            if not r.get("email") and not r.get("phone") and not r.get("user_id") and not r.get("email_hash"):
                evidence_analytics_anon.setdefault(fid, set()).add(rid)
            else:
                evidence_analytics_pii.setdefault(fid, set()).add(rid)

# Check log traces (like evidence_94)
for fpath in glob.glob("dataset/evidence/logs/*.log"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m['file_path']) == os.path.basename(fpath):
            fid = m['file_id']
            break
    with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "service=account_service" in line and "http_status=404" in line:
                import re
                m_rid = re.search(r"resource_id=([a-zA-Z0-9_]+)", line)
                if m_rid:
                    evidence_accounts_404.setdefault(fid, set()).add(m_rid.group(1))
            if "service=analytics_platform" in line and "email=null" in line and "phone=null" in line and "customer_reference=null" in line:
                import re
                m_rid = re.search(r"resource_id=([a-zA-Z0-9_]+)", line)
                if m_rid:
                    evidence_analytics_anon.setdefault(fid, set()).add(m_rid.group(1))

print(f"Indexed 404 accounts in {len(evidence_accounts_404)} files, anon analytics in {len(evidence_analytics_anon)} files")
for fid, rset in sorted(evidence_accounts_404.items()):
    print(f"  404 accounts in {fid}: {sorted(list(rset))}")
for fid, rset in sorted(evidence_analytics_anon.items()):
    print(f"  anon analytics in {fid}: {sorted(list(rset))}")
