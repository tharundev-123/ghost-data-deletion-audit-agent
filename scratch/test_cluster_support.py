import csv
from datetime import datetime

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

# Map support_id -> account_id & analytics_id, data_flow_id -> account_id & analytics_id, etc.
def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

# Cluster deletion worker activities
del_acts = [a for a in acts if a['source_system'] == 'deletion_worker']
clusters = []
curr = []
for a in del_acts:
    t = parse_iso(a['event_time'])
    if not curr:
        curr.append(a)
    else:
        last_t = parse_iso(curr[-1]['event_time'])
        if (t - last_t).total_seconds() <= 1200: # 20 mins
            curr.append(a)
        else:
            clusters.append(curr)
            curr = [a]
if curr:
    clusters.append(curr)

print(f"Total clusters: {len(clusters)}")

# Let's inspect the correlation for case_26, 27, 28
for c in clusters:
    res = [a['resource_id'] for a in c]
    if 'support_4715' in res:
        print("Cluster for support_4715 (user_26):", [(a['target_system'], a['resource_id']) for a in c])
    if 'support_4707' in res:
        print("Cluster for support_4707 (user_27):", [(a['target_system'], a['resource_id']) for a in c])
    if 'support_2351' in res:
        print("Cluster for support_2351 (user_28):", [(a['target_system'], a['resource_id']) for a in c])
