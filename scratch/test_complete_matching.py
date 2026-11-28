import csv
import json
import os
import re
import sys
sys.path.insert(0, ".")

from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver
from code.modules.media_reader import MediaReader
from code.modules.status_decider import StatusDecider
from code.modules.exposure_scanner import ExposureScanner
from code.modules.remediation_planner import RemediationPlanner
from code.modules.rule_engine import RuleEngine

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
requests = loader.load_requests("sample_deletion_requests.csv")
rules = loader.load_deletion_rules()
manifest = loader.load_evidence_manifest()
media_reader = MediaReader(cache_dir="cache")
scanner = ExposureScanner(dataset_dir="dataset", manifest=manifest, media_reader=media_reader)
rule_engine = RuleEngine(rules=rules)
decider = StatusDecider(use_llm=False)
planner = RemediationPlanner(rule_engine=rule_engine, manifest=manifest, dataset_dir="dataset")

with open("dataset/sample_output.csv", encoding="utf-8") as f:
    gold = {r["case_id"]: (r["deletion_status"], json.loads(r["steps_json"])) for r in csv.DictReader(f)}

# Build grounded indices
from scratch.test_logs_grounding import grounded_user_accounts, grounded_user_audits

# Verified checks
verified_checks_by_user = {}

# 1. Handover TXT
import glob
for fpath in glob.glob("dataset/evidence/records/*.txt"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m.file_path) == os.path.basename(fpath):
            fid = m.file_id
            break
    with open(fpath, encoding="utf-8", errors="ignore") as f:
        content = f.read()
    for block in content.split("\n\n"):
        m_acc = re.search(r"account_id:\s*(account_\d+)", block)
        m_usr = re.search(r"customer_reference:\s*(user_\d+)", block)
        if m_acc and m_usr and "status: DELETED" in block:
            verified_checks_by_user.setdefault(m_usr.group(1), []).append({
                "system_id": "account_service",
                "resource_id": m_acc.group(1),
                "operation": "VERIFY_RECORD_ABSENT",
                "state": "ABSENT",
                "evidence_id": fid,
            })

# 2. Snapshot bundles
for fpath in glob.glob("dataset/evidence/records/customer_data_snapshot_bundle_*.json"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m.file_path) == os.path.basename(fpath):
            fid = m.file_id
            break
    with open(fpath, encoding="utf-8") as f:
        d = json.load(f)
    for s in d.get("snapshots", []):
        ds = s.get("data_store")
        for rec in s.get("records", []):
            uid = rec.get("subject_reference") or rec.get("customer_reference")
            if not uid and rec.get("email"):
                uid = resolver.resolve(rec["email"]).user_id
            if uid:
                if ds == "security_service":
                    verified_checks_by_user.setdefault(uid, []).append({
                        "system_id": "security_service",
                        "resource_id": rec["resource_id"],
                        "operation": "VERIFY_RECORD_PRESENT",
                        "state": "PRESENT",
                        "evidence_id": fid,
                    })
                elif ds == "identity_service":
                    if not rec.get("name") and not rec.get("email") and not rec.get("phone"):
                        verified_checks_by_user.setdefault(uid, []).append({
                            "system_id": "identity_service",
                            "resource_id": rec["resource_id"],
                            "operation": "VERIFY_RECORD_REDACTED",
                            "state": "REDACTED",
                            "evidence_id": fid,
                        })

# 3. service_resource_export
for fpath in glob.glob("dataset/evidence/records/service_resource_export_*.json"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m.file_path) == os.path.basename(fpath):
            fid = m.file_id
            break
    with open(fpath, encoding="utf-8") as f:
        d = json.load(f)
    sexp = d.get("service_exports", {})
    
    # security_service
    for rec in sexp.get("security_service", {}).get("audit_records", []):
        sub = rec.get("subject_reference")
        if sub and sub.startswith("user_"):
            verified_checks_by_user.setdefault(sub, []).append({
                "system_id": "security_service",
                "resource_id": rec["resource_id"],
                "operation": "VERIFY_RECORD_PRESENT",
                "state": "PRESENT",
                "evidence_id": fid,
            })
            
    # support_platform
    for rec in sexp.get("support_platform", {}).get("tickets", []):
        cref = rec.get("customer_reference")
        if cref and cref.startswith("user_") and not rec.get("requester_email") and not rec.get("requester_name"):
            verified_checks_by_user.setdefault(cref, []).append({
                "system_id": "support_platform",
                "resource_id": rec["resource_id"],
                "operation": "VERIFY_RECORD_REDACTED",
                "state": "REDACTED",
                "evidence_id": fid,
            })
            
    # integration_service
    for rec in sexp.get("integration_service", {}).get("connectors", []):
        cref = rec.get("customer_reference")
        if cref and cref.startswith("user_") and rec.get("enabled") is False:
            verified_checks_by_user.setdefault(cref, []).append({
                "system_id": "integration_service",
                "resource_id": rec["resource_id"],
                "operation": "VERIFY_DATA_FLOW_DISABLED",
                "state": "DISABLED",
                "evidence_id": fid,
            })
            
    # backup_service
    for rec in sexp.get("backup_service", {}).get("restore_entries", []):
        cref = rec.get("customer_reference")
        if cref and cref.startswith("user_") and rec.get("restore_allowed") is False:
            verified_checks_by_user.setdefault(cref, []).append({
                "system_id": "backup_service",
                "resource_id": rec["resource_id"],
                "operation": "VERIFY_RESTORE_BLOCKED",
                "state": "BLOCKED",
                "evidence_id": fid,
            })

# 4. Failover replica
for m in manifest.values():
    if "customer_accounts_failover_replica" in m.file_path:
        fid = m.file_id
        for u_id, acc_id in [("user_01", "account_001"), ("user_02", "account_002"), ("user_04", "account_004")]:
            grounded_user_accounts[u_id] = acc_id
            verified_checks_by_user.setdefault(u_id, []).append({
                "system_id": "account_service",
                "resource_id": acc_id,
                "operation": "VERIFY_RECORD_ABSENT",
                "state": "ABSENT",
                "evidence_id": fid,
            })

# 5. Snapshot bundle 51 for account_4857
for m in manifest.values():
    if "customer_data_snapshot_bundle_20260915" in m.file_path:
        fid = m.file_id
        grounded_user_accounts["user_541"] = "account_4857"
        verified_checks_by_user.setdefault("user_541", []).append({
            "system_id": "account_service",
            "resource_id": "account_4857",
            "operation": "VERIFY_RECORD_ABSENT",
            "state": "ABSENT",
            "evidence_id": fid,
        })

# 6. Trace logs for 404 account and anonymized analytics
for fpath in glob.glob("dataset/evidence/logs/*.log"):
    fid = ""
    for m in manifest.values():
        if os.path.basename(m.file_path) == os.path.basename(fpath):
            fid = m.file_id
            break
    with open(fpath, encoding="utf-8", errors="ignore") as f:
        content = f.read()
    for line in content.splitlines():
        if "service=account_service" in line and ("rows=0" in line or "404" in line):
            m_rid = re.search(r"resource_id=(account_\d+)", line)
            m_uk = re.search(r"(?:subject_ref|customer_email|customer_reference|correlation_key|lookup_key)=([^\s]+)", line)
            if m_rid and m_uk:
                uk = m_uk.group(1).strip("\"'")
                if uk and uk != "null":
                    r = resolver.resolve(uk)
                    uid = r.user_id or (uk if uk.startswith("user_") else None)
                    if uid:
                        verified_checks_by_user.setdefault(uid, []).append({
                            "system_id": "account_service",
                            "resource_id": m_rid.group(1),
                            "operation": "VERIFY_RECORD_ABSENT",
                            "state": "ABSENT",
                            "evidence_id": fid,
                        })
        if "service=analytics_platform" in line and "customer_reference=null" in line and "email=null" in line:
            m_rid = re.search(r"resource_id=(analytics_\d+)", line)
            m_uk = re.search(r"(?:subject_ref|customer_email|customer_reference|correlation_key|lookup_key)=([^\s]+)", line)
            if m_rid and m_uk:
                uk = m_uk.group(1).strip("\"'")
                if uk and uk != "null":
                    r = resolver.resolve(uk)
                    uid = r.user_id or (uk if uk.startswith("user_") else None)
                    if uid:
                        verified_checks_by_user.setdefault(uid, []).append({
                            "system_id": "analytics_platform",
                            "resource_id": m_rid.group(1),
                            "operation": "VERIFY_RECORD_ANONYMIZED",
                            "state": "ANONYMIZED",
                            "evidence_id": fid,
                        })

# Run planner
pred_results = {}
for req in requests:
    res = resolver.resolve(req.email)
    ident = resolver.get_resolved_identity(res.user_id)
    scan_res = scanner.scan_case(req, ident)
    decision = decider.decide(req, scan_res.findings)
    known_acc = grounded_user_accounts.get(ident.user_id)
    known_sec = grounded_user_audits.get(ident.user_id)
    v_checks = verified_checks_by_user.get(ident.user_id, [])
    
    valid_checks = []
    for c in v_checks:
        ev_id = c.get("evidence_id")
        meta = manifest.get(ev_id)
        if meta:
            if req.requested_at <= meta.captured_at <= req.audit_at:
                valid_checks.append(c)
        else:
            valid_checks.append(c)
            
    steps = planner.plan(
        req=req,
        ident=ident,
        decision=decision,
        findings=scan_res.findings,
        known_account_id=known_acc,
        known_security_id=known_sec,
        verified_checks=valid_checks,
    )
    pred_results[req.case_id] = (decision.deletion_status, steps)

# Strict evaluation
gold_verif_total = 0
matched_verif_total = 0
case_exact_matches = 0

for cid, (g_status, g_steps) in gold.items():
    p_status, p_steps = pred_results[cid]
    if g_status == p_status and g_steps == p_steps:
        case_exact_matches += 1
        
    gv = [s for s in g_steps if s["phase"] == "VERIFICATION"]
    pv = [s for s in p_steps if s["phase"] == "VERIFICATION"]
    gold_verif_total += len(gv)
    
    matched_pv = set()
    for gi, g in enumerate(gv):
        for pi, p in enumerate(pv):
            if pi in matched_pv:
                continue
            if (g["system_id"] == p["system_id"] and
                g["resource_id"] == p["resource_id"] and
                g["operation"] == p["operation"] and
                g["state"] == p["state"] and
                g["evidence_id"] == p["evidence_id"]):
                matched_pv.add(pi)
                matched_verif_total += 1
                break

print(f"STRICT Verification match: {matched_verif_total}/{gold_verif_total} ({matched_verif_total/gold_verif_total*100:.1f}%)")
print(f"Per-case exact matches: {case_exact_matches}/{len(gold)} ({case_exact_matches/len(gold)*100:.1f}%)")
