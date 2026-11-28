import csv
from datetime import datetime, timezone, timedelta

def parse_iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

# Sample gold
sample_accounts = {}
with open("dataset/sample_output.csv", encoding="utf-8") as f:
    import json
    for r in csv.DictReader(f):
        steps = json.loads(r["steps_json"])
        for s in steps:
            if s.get("system_id") == "account_service":
                sample_accounts[r["case_id"]] = s["resource_id"]

# Load sample requests
sample_reqs = list(csv.DictReader(open("dataset/sample_deletion_requests.csv", encoding="utf-8")))

# Load activities
worker_acts = []
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["source_system"] == "deletion_worker" and r["target_system"] == "account_service":
            worker_acts.append({
                "act_id": r["activity_id"],
                "time": parse_iso(r["event_time"]),
                "acc_id": r["resource_id"],
                "result": r["reported_result"]
            })

matches = 0
for req in sample_reqs:
    cid = req["case_id"]
    gold = sample_accounts.get(cid)
    t_req = parse_iso(req["requested_at"])
    t_rep = parse_iso(req["reported_at"])
    
    # Filter by time window (requested_at to reported_at + 15m)
    cands = [a for a in worker_acts if t_req <= a["time"] <= t_rep + timedelta(minutes=15)]
    
    # If reported_status is COMPLETE or PARTIALLY_COMPLETE, check matching result
    rep_status = req["reported_status"]
    if rep_status == "COMPLETE":
        filtered = [a for a in cands if a["result"] in ["SUCCESS", "PARTIAL", "FAILED"]]
    elif rep_status == "PARTIALLY_COMPLETE":
        filtered = [a for a in cands if a["result"] == "PARTIAL"]
    else:
        filtered = cands

    # Check if gold is in filtered
    has_gold = any(a["acc_id"] == gold for a in cands)
    print(f"{cid} ({rep_status}): gold={gold} | in_cands={has_gold} | cands={[c['acc_id'] for c in cands]}")
    if has_gold:
        matches += 1

print(f"Total in cands: {matches}/{len(sample_reqs)}")
