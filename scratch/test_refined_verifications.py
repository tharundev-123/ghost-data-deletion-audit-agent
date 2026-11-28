import csv
import glob
import json
import os
import re
import sys
sys.path.insert(0, ".")

from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
requests = loader.load_requests("sample_deletion_requests.csv")
manifest = {m.file_id: m for m in loader.load_evidence_manifest()}

# Load system activities
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    activities = list(csv.DictReader(f))

# Let's inspect DW activities for each request
dw_by_user = {}
for req in requests:
    res = resolver.resolve(req.email)
    uid = res.user_id
    if not uid:
        continue
    # Deletion worker events during deletion window
    dw_events = [
        a for a in activities
        if req.requested_at <= a["event_time"] <= req.reported_at
        and a["source_system"] == "deletion_worker"
    ]
    dw_by_user[uid] = dw_events

print(f"Total requests: {len(requests)}, resolved users with DW events: {len([u for u, ev in dw_by_user.items() if ev])}")
