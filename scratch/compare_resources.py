import csv
import json

sample_reqs = {}
with open("dataset/sample_deletion_requests.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        sample_reqs[r["case_id"]] = r

sample_outs = {}
with open("dataset/sample_output.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        sample_outs[r["case_id"]] = r

for cid in sorted(sample_reqs.keys(), key=lambda x: int(x.split('_')[1])):
    req = sample_reqs[cid]
    out = sample_outs[cid]
    steps = json.loads(out["steps_json"])
    acc_step = [s for s in steps if s.get("system_id") == "account_service"]
    sec_step = [s for s in steps if s.get("system_id") == "security_service"]
    print(f"{cid} | req_at={req['requested_at']} | rep_at={req['reported_at']} | status={out['deletion_status']}")
    if acc_step:
        print(f"   account: {acc_step[0]['resource_id']} (ev={acc_step[0]['evidence_id']})")
    if sec_step:
        print(f"   security: {sec_step[0]['resource_id']} (ev={sec_step[0]['evidence_id']})")
