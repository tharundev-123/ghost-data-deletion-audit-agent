import os
import sys
import json
import csv
from datetime import datetime

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

with open('dataset/user_identities.csv', 'r', encoding='utf-8') as f:
    user_by_email = {r['email']: r['user_id'] for r in csv.DictReader(f)}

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
        if (t - last_t).total_seconds() <= 1200:
            curr.append(a)
        else:
            clusters.append(curr)
            curr = [a]
if curr:
    clusters.append(curr)

for req in sample_reqs:
    cid = req['case_id']
    uid = user_by_email.get(req['email'])
    req_time = parse_iso(req['requested_at'])
    rep_time = parse_iso(req['reported_at'])
    
    # Matching clusters that end around reported_at (within 90 mins before reported_at)
    matched_clusters = [
        c for c in clusters
        if req_time <= parse_iso(c[0]['event_time']) and parse_iso(c[-1]['event_time']) <= rep_time
    ]
    
    print(f"[{cid}] uid={uid} rep={req['reported_at']} -> {len(matched_clusters)} clusters:")
    for c in matched_clusters:
        print(f"   time: {c[0]['event_time']} to {c[-1]['event_time']}")
        for a in c:
            print(f"     {a['target_system']:<20} {a['resource_id']:<18} {a['event_type']}")
