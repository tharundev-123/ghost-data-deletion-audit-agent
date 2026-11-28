import csv
from datetime import datetime

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

# Cluster deletion worker activities within 10 minutes of each other
clusters = []
curr = []
for a in acts:
    if a['source_system'] != 'deletion_worker':
        continue
    t = parse_iso(a['event_time'])
    if not curr:
        curr.append(a)
    else:
        last_t = parse_iso(curr[-1]['event_time'])
        if (t - last_t).total_seconds() <= 600:
            curr.append(a)
        else:
            clusters.append(curr)
            curr = [a]
if curr:
    clusters.append(curr)

print(f"Total clusters: {len(clusters)}")

# Check clusters containing support_4715 (user_26), support_4707 (user_27), support_2351 (user_28)
for i, c in enumerate(clusters):
    res_ids = [a['resource_id'] for a in c]
    for key in ['support_4715', 'support_4707', 'support_2351', 'account_6440', 'account_3136']:
        if key in res_ids:
            print(f"\nCluster containing {key} (from {c[0]['event_time']} to {c[-1]['event_time']}):")
            for a in c:
                print(f"  {a['target_system']:<20} {a['resource_id']:<18} {a['event_type']}")
