import csv
import json

# Let's inspect where account_5521, account_5037, account_6440, etc come from
with open("dataset/sample_output.csv", encoding="utf-8") as f:
    sample_out = list(csv.DictReader(f))

# Let's see all account_service verification steps in sample_output.csv
for row in sample_out:
    steps = json.loads(row["steps_json"])
    for s in steps:
        if s.get("system_id") == "account_service" and s.get("phase") == "VERIFICATION":
            print(f"{row['case_id']} ({row['deletion_status']}): {s['resource_id']} evidence={s['evidence_id']}")
