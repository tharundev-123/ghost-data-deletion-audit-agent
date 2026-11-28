import os
import sys
import json
import csv
import re
from datetime import datetime

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

with open('dataset/evidence_files.csv', 'r', encoding='utf-8') as f:
    manifest = {r['file_id']: r for r in csv.DictReader(f)}

with open('dataset/user_identities.csv', 'r', encoding='utf-8') as f:
    user_by_email = {r['email']: r['user_id'] for r in csv.DictReader(f)}

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

# Build index of 404 accounts and anon analytics with captured_at
evidence_accounts_404 = {} # rid -> list of (captured_at, fid)
evidence_analytics_anon = {} # rid -> list of (captured_at, fid)

import glob
for fpath in glob.glob("dataset/evidence/records/*.json"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m['file_path']) == os.path.basename(fpath):
            fid = m['file_id']
            break
    with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
        d = json.load(f)
    cap = manifest[fid]['captured_at']
    if "service_exports" in d:
        sexp = d["service_exports"]
        for p in sexp.get("account_service", {}).get("profile_lookups", []):
            rid = p.get("resource_id")
            if p.get("status_code") == 404:
                evidence_accounts_404.setdefault(rid, []).append((cap, fid))
        for p in sexp.get("analytics_platform", {}).get("profiles", []):
            rid = p.get("resource_id")
            if not p.get("email") and not p.get("phone") and not p.get("customer_reference") and not p.get("email_hash"):
                evidence_analytics_anon.setdefault(rid, []).append((cap, fid))
    if "records" in d and "analytics" in fpath:
        for r in d.get("records", []):
            rid = r.get("resource_id")
            if not r.get("email") and not r.get("phone") and not r.get("user_id") and not r.get("email_hash"):
                evidence_analytics_anon.setdefault(rid, []).append((cap, fid))

for fpath in glob.glob("dataset/evidence/logs/*.log"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m['file_path']) == os.path.basename(fpath):
            fid = m['file_id']
            break
    cap = manifest[fid]['captured_at']
    with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "service=account_service" in line and ("http_status=404" in line or 'rows="0"' in line):
                m_rid = re.search(r"resource_id=([a-zA-Z0-9_]+)", line)
                if m_rid:
                    evidence_accounts_404.setdefault(m_rid.group(1), []).append((cap, fid))
            if "service=analytics_platform" in line and "email=null" in line and "phone=null" in line and "customer_reference=null" in line:
                m_rid = re.search(r"resource_id=([a-zA-Z0-9_]+)", line)
                if m_rid:
                    evidence_analytics_anon.setdefault(m_rid.group(1), []).append((cap, fid))

# Also check failover accounts replica (evidence_54)
for fpath in glob.glob("dataset/evidence/databases/*failover*.sql"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m['file_path']) == os.path.basename(fpath):
            fid = m['file_id']
            break
    cap = manifest[fid]['captured_at']
    # in failover replica, accounts not in table are absent
    pass

# Now let's test resolving verification steps for all 10 complete cases:
for req in sample_reqs:
    cid = req['case_id']
    g = gold[cid]
    if g['deletion_status'] != 'COMPLETE':
        continue
    g_steps = json.loads(g['steps_json'])
    g_verifs = [s for s in g_steps if s['phase'] == 'VERIFICATION']
    
    req_time = parse_iso(req['requested_at'])
    rep_time = parse_iso(req['reported_at'])
    aud_time = parse_iso(req['audit_at'])
    
    wf_acts = [
        a for a in acts
        if a['source_system'] == 'deletion_worker' and req_time <= parse_iso(a['event_time']) <= rep_time
    ]
    
    print(f"\n[{cid}] req_at={req['requested_at']} rep_at={req['reported_at']} audit_at={req['audit_at']}")
    for a in wf_acts:
        rid = a['resource_id']
        sys_id = a['target_system']
        if sys_id == 'account_service' and a['event_type'] == 'DELETE_RECORD':
            cands = [fid for cap, fid in evidence_accounts_404.get(rid, []) if cap <= req['audit_at']]
            if cands:
                print(f"  account {rid} -> verified absent in {cands[0]}")
        elif sys_id == 'analytics_platform' and a['event_type'] == 'ANONYMIZE_RECORD':
            cands = [fid for cap, fid in evidence_analytics_anon.get(rid, []) if cap <= req['audit_at']]
            if cands:
                print(f"  analytics {rid} -> verified anonymized in {cands[0]}")
    print(f"  Gold verifs: {[(s['system_id'], s['resource_id'], s['evidence_id']) for s in g_verifs]}")
