import csv
import json

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    gold = {r['case_id']: json.loads(r['steps_json']) for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    activities = list(csv.DictReader(f))

account_activities = [
    a for a in activities
    if a['source_system'] == 'deletion_worker' and a['target_system'] == 'account_service' and a['event_type'] == 'DELETE_RECORD'
]

print(f"Total account deletion activities in system_activity: {len(account_activities)}")

matches = 0
for req in sample_reqs:
    cid = req['case_id']
    req_at = req['requested_at']
    rep_at = req['reported_at']
    
    # Gold account_ids in verification or findings
    gold_steps = gold.get(cid, [])
    gold_accs = [s['resource_id'] for s in gold_steps if s['system_id'] == 'account_service']
    
    # Matching activities
    matched_acts = [
        a for a in account_activities
        if req_at <= a['event_time'] <= rep_at
    ]
    
    print(f"[{cid}] req_at={req_at} rep_at={rep_at} | gold_accs={gold_accs} | matched_acts={[a['resource_id'] for a in matched_acts]}")
