import csv

with open("dataset/system_activity.csv", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

# Find activity_3661 and activity_3600
for target in ["activity_3661", "activity_3600"]:
    for i, r in enumerate(rows):
        if r["activity_id"] == target:
            print(f"=== Target: {target} ===")
            for j in range(max(0, i - 3), min(len(rows), i + 4)):
                print(f"[{j}] {rows[j]['activity_id']} | {rows[j]['event_time']} | {rows[j]['event_type']} | {rows[j]['target_system']} | {rows[j]['resource_id']} | {rows[j]['details']}")
