import csv
import json
import os
import glob
from collections import defaultdict

# Read sample outputs
with open("dataset/sample_output.csv", encoding="utf-8") as f:
    sample_out = list(csv.DictReader(f))

# Map case_id to email & user_id
case_info = {}
with open("dataset/sample_deletion_requests.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        case_info[r["case_id"]] = r

# Load identities
user_map = {}
with open("dataset/user_identities.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        user_map[r["email"]] = r["user_id"]

# Also audit log
with open("dataset/user_audit_log.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["field_name"] == "email":
            user_map[r["old_value"]] = r["user_id"]
            user_map[r["new_value"]] = r["user_id"]

account_origins = {}
for row in sample_out:
    cid = row["case_id"]
    steps = json.loads(row["steps_json"])
    for s in steps:
        if s.get("system_id") == "account_service" and s.get("phase") == "VERIFICATION":
            acc_id = s["resource_id"]
            req = case_info[cid]
            uid = user_map.get(req["email"])
            account_origins[cid] = (uid, acc_id, s.get("evidence_id"))

print("Sample accounts to track:")
for cid, (uid, acc, evid) in account_origins.items():
    print(f"{cid}: uid={uid}, acc={acc}, evid={evid}")

# Now let's search where these acc IDs exist across dataset
for cid, (uid, acc, evid) in list(account_origins.items())[:10]:
    matches = []
    # search system_activity
    with open("dataset/system_activity.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if acc in r["resource_id"] or acc in r["details"]:
                matches.append(("system_activity", r["activity_id"], r["event_type"], r["event_time"]))
    
    # search all files under dataset/evidence
    for fpath in glob.glob("dataset/evidence/**/*.*", recursive=True):
        try:
            with open(fpath, encoding="utf-8", errors="ignore") as fp:
                txt = fp.read()
                if acc in txt:
                    matches.append(("evidence", os.path.basename(fpath)))
        except:
            pass
    print(f"--- {cid} {acc} (user={uid}) matches: {matches}")
