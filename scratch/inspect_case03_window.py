import csv

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

# Let's inspect activities for case_03:
# requested_at: 2026-09-13T11:00:00Z, reported_at: 2026-09-15T11:00:00Z
print("=== Activities between 2026-09-15T10:00:00Z and 2026-09-15T11:00:00Z ===")
for a in acts:
    if '2026-09-15T10:00:00Z' <= a['event_time'] <= '2026-09-15T11:00:00Z':
        print(a['event_time'], a['activity_id'], a['source_system'], a['target_system'], a['event_type'], a['resource_id'], a['details'])
