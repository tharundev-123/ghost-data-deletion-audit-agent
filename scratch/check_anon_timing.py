import csv

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    activities = list(csv.DictReader(f))

anon_activities = [
    a for a in activities
    if a['target_system'] == 'analytics_platform' and a['event_type'] == 'ANONYMIZE_RECORD'
]

print(f"Total ANONYMIZE_RECORD activities in system_activity: {len(anon_activities)}")

for req in sample_reqs:
    cid = req['case_id']
    req_at = req['requested_at']
    rep_at = req['reported_at']
    aud_at = req['audit_at']
    
    matched = [
        a for a in anon_activities
        if req_at <= a['event_time'] <= rep_at
    ]
    if matched:
        print(f"[{cid}] req_at={req_at} rep_at={rep_at} | matched={[a['resource_id'] for a in matched]}")
