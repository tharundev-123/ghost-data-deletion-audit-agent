import glob
import json

for fpath in glob.glob("dataset/evidence/records/*.json"):
    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
        d = json.load(f)
    if "snapshots" in d:
        for s in d["snapshots"]:
            if s.get("data_store") == "account_service":
                for r in s.get("records", []):
                    print(fpath, r.get("customer_reference"), r.get("email"), r.get("resource_id"))
