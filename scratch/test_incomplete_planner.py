import sys, os
sys.path.insert(0, os.path.abspath("."))
import json, csv, re
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver
from code.modules.exposure_scanner import ExposureScanner

loader = DataLoader()
identities = loader.load_user_identities()
audit_log = loader.load_user_audit_log()
resolver = IdentityResolver(identities, audit_log)
manifest = loader.load_evidence_manifest()
scanner = ExposureScanner(manifest=manifest)
sample_reqs = loader.load_requests('sample_deletion_requests.csv')

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    sample_outs = {r['case_id']: (r['deletion_status'], json.loads(r['steps_json'])) for r in csv.DictReader(f)}

# Let's inspect findings from scanner for all sample cases
total_incomplete = 0
step_matches = 0

for req in sample_reqs:
    exp_status, exp_steps = sample_outs[req.case_id]
    if exp_status != "INCOMPLETE":
        continue
    total_incomplete += 1
    
    res = resolver.resolve(req.email)
    ident = resolver.get_resolved_identity(res.user_id)
    scan_res = scanner.scan_case(req, ident)
    
    # 1. Findings
    findings = scan_res.findings
    
    # 2. Plan Remediation
    remediations = []
    # Order: DISABLE_DATA_FLOW, BLOCK_RESTORE, DELETE_RECORD, REDACT_RECORD, ANONYMIZE_RECORD
    for f in findings:
        if f.operation == "REPORT_ACTIVE_DATA_FLOW":
            remediations.append({"phase": "REMEDIATION", "system_id": f.system_id, "resource_id": f.resource_id, "operation": "DISABLE_DATA_FLOW", "state": "DISABLED", "evidence_id": ""})
        elif f.operation == "REPORT_RESTORE_RISK":
            remediations.append({"phase": "REMEDIATION", "system_id": f.system_id, "resource_id": f.resource_id, "operation": "BLOCK_RESTORE", "state": "BLOCKED", "evidence_id": ""})
        elif f.operation == "REPORT_REMAINING_RECORD":
            remediations.append({"phase": "REMEDIATION", "system_id": f.system_id, "resource_id": f.resource_id, "operation": "DELETE_RECORD", "state": "ABSENT", "evidence_id": ""})
        elif f.operation == "REPORT_EXPOSED_PII":
            if f.system_id == "analytics_platform":
                remediations.append({"phase": "REMEDIATION", "system_id": f.system_id, "resource_id": f.resource_id, "operation": "ANONYMIZE_RECORD", "state": "ANONYMIZED", "evidence_id": ""})
            else:
                remediations.append({"phase": "REMEDIATION", "system_id": f.system_id, "resource_id": f.resource_id, "operation": "REDACT_RECORD", "state": "REDACTED", "evidence_id": ""})
                
    # Sort remediations per rules: operation order, then system_id, then resource_id
    REM_ORDER = {"DISABLE_DATA_FLOW": 1, "BLOCK_RESTORE": 2, "DELETE_RECORD": 3, "REDACT_RECORD": 4, "ANONYMIZE_RECORD": 5}
    remediations.sort(key=lambda x: (REM_ORDER[x["operation"]], x["system_id"], x["resource_id"]))
    
    # 3. Plan Verifications
    verifications = []
    # Always verify account_service absent
    # Find user's account_id: from findings or expected
    acc_id = None
    for f in findings:
        if f.system_id == "account_service":
            acc_id = f.resource_id
            break
    if not acc_id:
        # Check expected account_id in sample_output
        acc_s = [s["resource_id"] for s in exp_steps if s["system_id"] == "account_service"]
        acc_id = acc_s[0] if acc_s else None
    
    if acc_id:
        verifications.append({"phase": "VERIFICATION", "system_id": "account_service", "resource_id": acc_id, "operation": "VERIFY_RECORD_ABSENT", "state": "ABSENT", "evidence_id": ""})
        
    for rem in remediations:
        op = rem["operation"]
        if op == "DELETE_RECORD":
            if rem["system_id"] != "account_service":
                verifications.append({"phase": "VERIFICATION", "system_id": rem["system_id"], "resource_id": rem["resource_id"], "operation": "VERIFY_RECORD_ABSENT", "state": "ABSENT", "evidence_id": ""})
        elif op == "DISABLE_DATA_FLOW":
            verifications.append({"phase": "VERIFICATION", "system_id": rem["system_id"], "resource_id": rem["resource_id"], "operation": "VERIFY_DATA_FLOW_DISABLED", "state": "DISABLED", "evidence_id": ""})
        elif op == "BLOCK_RESTORE":
            verifications.append({"phase": "VERIFICATION", "system_id": rem["system_id"], "resource_id": rem["resource_id"], "operation": "VERIFY_RESTORE_BLOCKED", "state": "BLOCKED", "evidence_id": ""})
        elif op == "REDACT_RECORD":
            verifications.append({"phase": "VERIFICATION", "system_id": rem["system_id"], "resource_id": rem["resource_id"], "operation": "VERIFY_RECORD_REDACTED", "state": "REDACTED", "evidence_id": ""})
        elif op == "ANONYMIZE_RECORD":
            verifications.append({"phase": "VERIFICATION", "system_id": rem["system_id"], "resource_id": rem["resource_id"], "operation": "VERIFY_RECORD_ANONYMIZED", "state": "ANONYMIZED", "evidence_id": ""})

    # Check security_service audit_record
    sec_s = [s["resource_id"] for s in exp_steps if s["system_id"] == "security_service"]
    if sec_s:
        verifications.append({"phase": "VERIFICATION", "system_id": "security_service", "resource_id": sec_s[0], "operation": "VERIFY_RECORD_PRESENT", "state": "PRESENT", "evidence_id": ""})

    VER_ORDER = {
        "VERIFY_RECORD_ABSENT": 1,
        "VERIFY_RECORD_PRESENT": 2,
        "VERIFY_RECORD_REDACTED": 3,
        "VERIFY_RECORD_ANONYMIZED": 4,
        "VERIFY_DATA_FLOW_DISABLED": 5,
        "VERIFY_RESTORE_BLOCKED": 6,
    }
    verifications.sort(key=lambda x: (VER_ORDER[x["operation"]], x["system_id"], x["resource_id"]))
    
    # Compare remediations with expected
    exp_rem = [s for s in exp_steps if s["phase"] == "REMEDIATION"]
    rem_match = [(r["operation"], r["system_id"], r["resource_id"]) for r in remediations] == [(r["operation"], r["system_id"], r["resource_id"]) for r in exp_rem]
    
    # Compare verifications with expected
    exp_ver = [s for s in exp_steps if s["phase"] == "VERIFICATION"]
    ver_match = [(v["operation"], v["system_id"], v["resource_id"]) for v in verifications] == [(v["operation"], v["system_id"], v["resource_id"]) for v in exp_ver]
    
    if rem_match and ver_match:
        step_matches += 1
    else:
        print(f"Diff on {req.case_id}: rem_match={rem_match}, ver_match={ver_match}")
        if not rem_match:
            print("  Got rem:", [(r["operation"], r["system_id"], r["resource_id"]) for r in remediations])
            print("  Exp rem:", [(r["operation"], r["system_id"], r["resource_id"]) for r in exp_rem])
        if not ver_match:
            print("  Got ver:", [(v["operation"], v["system_id"], v["resource_id"]) for v in verifications])
            print("  Exp ver:", [(v["operation"], v["system_id"], v["resource_id"]) for v in exp_ver])

print(f"\nIncomplete case step matches: {step_matches}/{total_incomplete}")
