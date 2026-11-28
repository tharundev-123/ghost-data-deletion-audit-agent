import csv
from datetime import datetime

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    rows = list(csv.DictReader(f))

# Filter deletion worker activities
del_acts = [r for r in rows if r['source_system'] == 'deletion_worker']
print(f"Total deletion worker activities: {len(del_acts)}")

# Group activities into clusters where time difference between consecutive events <= 15 minutes
clusters = []
curr_cluster = []

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

for r in del_acts:
    t = parse_iso(r['event_time'])
    if not curr_cluster:
        curr_cluster.append(r)
    else:
        last_t = parse_iso(curr_cluster[-1]['event_time'])
        if (t - last_t).total_seconds() <= 900: # 15 minutes
            curr_cluster.append(r)
        else:
            clusters.append(curr_cluster)
            curr_cluster = [r]
if curr_cluster:
    clusters.append(curr_cluster)

print(f"Total deletion worker clusters: {len(clusters)}")

# Let's inspect some clusters
for i, c in enumerate(clusters[:10]):
    print(f"\nCluster {i+1} ({len(c)} events) from {c[0]['event_time']} to {c[-1]['event_time']}:")
    for r in c:
        print(f"  {r['event_type']:<20} {r['target_system']:<20} {r['resource_id']:<18} {r['reported_result']}")
