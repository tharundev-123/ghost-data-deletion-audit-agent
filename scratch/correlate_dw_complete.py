import csv
import json
import sys
sys.path.insert(0, ".")
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
requests = loader.load_requests("sample_deletion_requests.csv")

with open("dataset/sample_output.csv", encoding="utf-8") as f:
    gold = {r["case_id"]: (r["deletion_status"], json.loads(r["steps_json"])) for r in csv.DictReader(f)}

activities = []
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    activities = list(csv.DictReader(f))

for req in requests:
    g_status, g_steps = gold[req.case_id]
    if g_status != "COMPLETE":
        continue
    res = resolver.resolve(req.email)
    uid = res.user_id
    
    dw = [
        a for a in activities
        if req.requested_at <= a["event_time"] <= req.reported_at
        and a["source_system"] == "deletion_worker"
    ]
    print(f"=== {req.case_id} ({uid}) req: {req.requested_at} -> rep: {req.reported_at} ===")
    print("  Gold verifications:")
    for s in g_steps:
        print(f"    {s['system_id']} {s['resource_id']} {s['operation']} ev={s.get('evidence_id')}")
    print(f"  DW events ({len(dw)}):")
    for a in dw:
        print(f"    {a['event_time']} {a['target_system']} {a['resource_id']} {a['event_type']} {a['reported_result']}")
