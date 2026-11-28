import json

with open("dataset/evidence/records/service_resource_export_20260915_114455.json", encoding="utf-8") as f:
    d = json.load(f)

for svc, section in d["service_exports"].items():
    items = list(section.values())[0]
    for it in items:
        # Check if any user_id or email or time
        print(f"{svc:20s} | {it.get('resource_id')} | obs={it.get('observed_at')} | {it.get('customer_reference')} | {it.get('subject_reference')} | {it.get('email') or it.get('owner_email')}")
