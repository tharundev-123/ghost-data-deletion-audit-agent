import csv

with open("dataset/system_activity.csv", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

# Let's find rows with account_5521
idx_5521 = [i for i, r in enumerate(rows) if r["resource_id"] == "account_5521"]
print("Rows near account_5521:")
for idx in idx_5521:
    for i in range(max(0, idx - 5), min(len(rows), idx + 6)):
        print(f"[{i}] {rows[i]['activity_id']} | {rows[i]['event_time']} | {rows[i]['event_type']} | {rows[i]['target_system']} | {rows[i]['resource_id']} | {rows[i]['details']}")

idx_5037 = [i for i, r in enumerate(rows) if r["resource_id"] == "account_5037"]
print("\nRows near account_5037:")
for idx in idx_5037:
    for i in range(max(0, idx - 5), min(len(rows), idx + 6)):
        print(f"[{i}] {rows[i]['activity_id']} | {rows[i]['event_time']} | {rows[i]['event_type']} | {rows[i]['target_system']} | {rows[i]['resource_id']} | {rows[i]['details']}")
