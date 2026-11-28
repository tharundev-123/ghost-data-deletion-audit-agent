import csv
from datetime import datetime

# Load sample requests
requests = {}
with open("dataset/sample_deletion_requests.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        requests[r["case_id"]] = r

# Load sample output account_ids
sample_accounts = {}
with open("dataset/sample_output.csv", encoding="utf-8") as f:
    import json
    for r in csv.DictReader(f):
        steps = json.loads(r["steps_json"])
        for s in steps:
            if s.get("system_id") == "account_service":
                sample_accounts[r["case_id"]] = (s["resource_id"], s.get("evidence_id"))

# Load deletion worker activities for account_service
activities = []
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["source_system"] == "deletion_worker" and r["target_system"] == "account_service":
            activities.append(r)

print(f"Total account_service deletion_worker activities: {len(activities)}")

# For each sample request, find the matching deletion_worker activity
match_count = 0
for cid, req in requests.items():
    gold_acc, gold_ev = sample_accounts.get(cid, ("", ""))
    # Look for activities between requested_at and reported_at + 1 hour (or around reported_at)
    # Actually, reported_at is when the workflow reported completion. The worker submitted the deletion prior to reported_at!
    candidates = [a for a in activities if req["requested_at"] <= a["event_time"] <= req["reported_at"]]
    exact_match = [a for a in candidates if a["resource_id"] == gold_acc]
    if exact_match:
        match_count += 1
        print(f"MATCH: {cid} gold={gold_acc} found in {exact_match[0]['activity_id']} ({exact_match[0]['event_time']})")
    else:
        # Check all activities before reported_at
        cand_all = [a for a in activities if a["resource_id"] == gold_acc]
        print(f"MISS/MULTI: {cid} gold={gold_acc} in window: {[c['resource_id'] for c in candidates]} all: {[c['event_time'] for c in cand_all]}")

print(f"Matches: {match_count}/{len(requests)}")
