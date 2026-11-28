import csv
from datetime import datetime

# Load sample requests
requests = []
with open("dataset/sample_deletion_requests.csv", encoding="utf-8") as f:
    requests = list(csv.DictReader(f))

# Load all deletion worker activities
worker_acts = []
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["source_system"] == "deletion_worker" and r["target_system"] == "account_service":
            worker_acts.append(r)

print(f"Total account deletion worker activities: {len(worker_acts)}")

# Check timing correlation with sample requests
for req in requests[:15]:
    cid = req["case_id"]
    req_at = req["requested_at"]
    rep_at = req["reported_at"]
    matching = [a for a in worker_acts if req_at <= a["event_time"] <= rep_at]
    print(f"{cid}: requested_at={req_at}, reported_at={rep_at}")
    for m in matching:
        print(f"   match: {m['activity_id']} {m['event_time']} {m['resource_id']}")
