import csv
import json

with open("dataset/sample_output.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        cid = r["case_id"]
        status = r["deletion_status"]
        steps = json.loads(r["steps_json"])
        v_steps = [s for s in steps if s["phase"] == "VERIFICATION"]
        print(f"=== {cid} ({status}) ({len(v_steps)} verifications) ===")
        for s in v_steps:
            print(f"   [{s['step_no']}] {s['system_id']} | {s['resource_id']} | {s['operation']} | {s['state']} | ev='{s['evidence_id']}'")
