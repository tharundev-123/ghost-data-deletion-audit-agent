import csv
import json
from datetime import datetime

# Load sample requests
requests = list(csv.DictReader(open("dataset/sample_deletion_requests.csv", encoding="utf-8")))

# Load sample gold outputs
gold = {r["case_id"]: json.loads(r["steps_json"]) for r in csv.DictReader(open("dataset/sample_output.csv", encoding="utf-8"))}

# Load all system activity
acts = list(csv.DictReader(open("dataset/system_activity.csv", encoding="utf-8")))

# For each case, look at gold account_service step
for req in requests:
    cid = req["case_id"]
    g_steps = gold[cid]
    g_acc = [s["resource_id"] for s in g_steps if s["system_id"] == "account_service"]
    g_acc_id = g_acc[0] if g_acc else None
    
    # Let's search all acts for g_acc_id
    matching_acts = [a for a in acts if a["resource_id"] == g_acc_id]
    print(f"{cid} ({req['email']}) -> Gold account: {g_acc_id}")
    for a in matching_acts:
        print(f"   Act: {a['activity_id']} | {a['event_time']} | {a['event_type']} | {a['source_system']} -> {a['target_system']} | details: {a['details']}")
