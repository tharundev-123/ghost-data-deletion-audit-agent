with open("dataset/evidence/logs/structured_service_events_eu_west_20260918.log", encoding="utf-8") as f:
    for line in f:
        if "account_3960" in line or "user_61" in line:
            print("case_09 log:", line.strip())

with open("dataset/evidence/logs/resource_lookup_trace_20260926_103856.log", encoding="utf-8") as f:
    for line in f:
        if "account_7566" in line or "user_43" in line:
            print("case_03 log:", line.strip())
