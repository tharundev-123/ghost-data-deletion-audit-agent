import csv
import json

with open("dataset/system_activity.csv", encoding="utf-8") as f:
    acts = list(csv.DictReader(f))

# Let's see how many deletion_worker account_service events have other events right around them
worker_events = [a for a in acts if a["source_system"] == "deletion_worker" and a["target_system"] == "account_service"]

print(f"Total account deletion worker events: {len(worker_events)}")

# Check what other events happen within +/- 2 minutes of worker_events
links = 0
for w in worker_events[:20]:
    t = w["event_time"]
    w_acc = w["resource_id"]
    # Look at surrounding rows in system_activity
    idx = acts.index(w)
    surrounding = acts[max(0, idx - 5): min(len(acts), idx + 6)]
    user_refs = []
    for s in surrounding:
        for k in ["details", "resource_id"]:
            val = s[k]
            if "user_" in val:
                user_refs.append(val)
    print(f"{w['activity_id']} ({t}) {w_acc} | user_refs: {user_refs}")
