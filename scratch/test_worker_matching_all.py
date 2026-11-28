import csv
from datetime import datetime, timedelta

def parse_iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

# Load all 518 requests
requests = list(csv.DictReader(open("dataset/deletion_requests.csv", encoding="utf-8")))

# Load all deletion worker activities for account_service
activities = []
with open("dataset/system_activity.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["source_system"] == "deletion_worker" and r["target_system"] == "account_service":
            activities.append({
                "act_id": r["activity_id"],
                "time": parse_iso(r["event_time"]),
                "acc_id": r["resource_id"],
                "result": r["reported_result"]
            })

print(f"Total requests: {len(requests)}, total activities: {len(activities)}")

# Let's test timing alignment
matched = 0
unmatched = 0
ambiguous = 0

for req in requests:
    t_req = parse_iso(req["requested_at"])
    t_rep = parse_iso(req["reported_at"])
    # Worker operates between requested_at and reported_at + 15m
    in_win = [a for a in activities if t_req <= a["time"] <= t_rep + timedelta(minutes=15)]
    if len(in_win) == 1:
        matched += 1
    elif len(in_win) == 0:
        unmatched += 1
    else:
        ambiguous += 1

print(f"1-to-1 exact: {matched}, 0 matches: {unmatched}, multiple: {ambiguous}")
