import csv
import json
import os
import sys
sys.path.insert(0, ".")

from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
requests = loader.load_requests("sample_deletion_requests.csv")
manifest = loader.load_evidence_manifest()

with open("dataset/sample_output.csv", encoding="utf-8") as f:
    gold = {r["case_id"]: (r["deletion_status"], json.loads(r["steps_json"])) for r in csv.DictReader(f)}

with open("dataset/system_activity.csv", encoding="utf-8") as f:
    activities = list(csv.DictReader(f))

# Let's inspect 404 account lookups and anonymized profiles in evidence
service_exports_files = [
    (m.file_id, m.file_path, m.captured_at)
    for m in manifest.values()
    if "service_resource_export" in m.file_path
]

evidence_404_accounts = {}
evidence_anonymized_analytics = {}

for fid, fpath, cap_at in service_exports_files:
    full_path = os.path.join("dataset", fpath)
    with open(full_path, encoding="utf-8") as f:
        d = json.load(f)
    sexp = d.get("service_exports", {})
    
    # 404 accounts
    for rec in sexp.get("account_service", {}).get("profile_lookups", []):
        if rec.get("status_code") == 404:
            evidence_404_accounts[rec["resource_id"]] = (fid, cap_at)
            
    # Anonymized analytics
    for rec in sexp.get("analytics_platform", {}).get("profiles", []):
        if not rec.get("email") and not rec.get("customer_reference") and not rec.get("phone"):
            evidence_anonymized_analytics[rec["resource_id"]] = (fid, cap_at)

# Also check customer_analytics_report_20260907.json
for m in manifest.values():
    if "customer_analytics_report" in m.file_path:
        with open(os.path.join("dataset", m.file_path), encoding="utf-8") as f:
            d = json.load(f)
        for rec in d.get("records", []):
            if not rec.get("email") and not rec.get("user_id") and not rec.get("phone"):
                evidence_anonymized_analytics[rec["resource_id"]] = (m.file_id, m.captured_at)

# Also check resource_lookup_trace log
for m in manifest.values():
    if "resource_lookup_trace" in m.file_path:
        with open(os.path.join("dataset", m.file_path), encoding="utf-8") as f:
            content = f.read()
        import re
        for line in content.splitlines():
            if "service=account_service" in line and ("rows=0" in line or "404" in line):
                m_rid = re.search(r"resource_id=(account_\d+)", line)
                if m_rid:
                    evidence_404_accounts[m_rid.group(1)] = (m.file_id, m.captured_at)
            if "service=analytics_platform" in line and "customer_reference=null" in line and "email=null" in line:
                m_rid = re.search(r"resource_id=(analytics_\d+)", line)
                if m_rid:
                    evidence_anonymized_analytics[m_rid.group(1)] = (m.file_id, m.captured_at)

# Failover replica accounts
for m in manifest.values():
    if "customer_accounts_failover_replica" in m.file_path:
        # Accounts not in table are absent
        for acc in ["account_001", "account_002", "account_004"]:
            evidence_404_accounts[acc] = (m.file_id, m.captured_at)

# Snapshot bundle 51
for m in manifest.values():
    if "customer_data_snapshot_bundle_20260915" in m.file_path:
        evidence_404_accounts["account_4857"] = (m.file_id, m.captured_at)

print(f"Indexed {len(evidence_404_accounts)} 404 accounts, {len(evidence_anonymized_analytics)} anonymized analytics")

# Now check matching against gold COMPLETE cases
for req in requests:
    g_status, g_steps = gold[req.case_id]
    if g_status != "COMPLETE":
        continue
    
    # DW events for this case
    dw = [
        a for a in activities
        if req.requested_at <= a["event_time"] <= req.reported_at
        and a["source_system"] == "deletion_worker"
    ]
    
    print(f"\n[{req.case_id}] req={req.requested_at} rep={req.reported_at}")
    for s in g_steps:
        sys_id = s["system_id"]
        rid = s["resource_id"]
        op = s["operation"]
        g_ev = s.get("evidence_id")
        
        # Check if our evidence index has it
        pred_ev = None
        if sys_id == "account_service" and rid in evidence_404_accounts:
            pred_ev = evidence_404_accounts[rid][0]
        elif sys_id == "analytics_platform" and rid in evidence_anonymized_analytics:
            pred_ev = evidence_anonymized_analytics[rid][0]
            
        print(f"  {sys_id} {rid} {op}: gold_ev='{g_ev}' vs pred_ev='{pred_ev}' -> MATCH={g_ev == pred_ev}")
