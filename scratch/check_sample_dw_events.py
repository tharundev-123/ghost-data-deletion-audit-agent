import csv
import json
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
    
    # Find deletion worker activities during the case's deletion window
    dw_events = [
        a for a in activities
        if req.requested_at <= a["event_time"] <= req.reported_at
        and a["source_system"] == "deletion_worker"
    ]
    
    print(f"[{req.case_id}] {uid} ({req.reported_status}): {len(dw_events)} dw events:")
    for a in dw_events:
        print(f"    {a['event_time']} {a['target_system']} {a['resource_id']} {a['event_type']} {a['reported_result']}")
