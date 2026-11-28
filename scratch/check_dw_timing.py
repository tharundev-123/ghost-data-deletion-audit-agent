import csv
import sys
sys.path.insert(0, ".")
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
requests = loader.load_requests("sample_deletion_requests.csv")

activities = []
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    activities = list(csv.DictReader(f))

for req in requests:
    res = resolver.resolve(req.email)
    uid = res.user_id
    
    # Check all activities between requested_at and reported_at
    # How close is the activity time to requested_at?
    dw_acc = [
        a for a in activities
        if req.requested_at <= a["event_time"] <= req.reported_at
        and a["source_system"] == "deletion_worker"
        and a["target_system"] == "account_service"
    ]
    print(f"[{req.case_id}] {uid} req={req.requested_at} rep={req.reported_at} -> {len(dw_acc)} account events:")
    for a in dw_acc:
        print(f"    {a['event_time']} {a['resource_id']} {a['reported_result']}")
