import csv
from datetime import datetime

def parse_seconds(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

del_acts = [
    a for a in acts
    if a['source_system'] == 'deletion_worker' and a['target_system'] == 'account_service' and a['event_type'] == 'DELETE_RECORD'
]

print(f"Total account deletion worker activities: {len(del_acts)}")

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    import json
    gold = {r['case_id']: json.loads(r['steps_json']) for r in csv.DictReader(f)}

exact = 0
for req in sample_reqs:
    cid = req['case_id']
    req_at = req['requested_at']
    rep_at = req['reported_at']
    
    # Gold account_ids in verification
    gold_steps = gold.get(cid, [])
    gold_accs = [s['resource_id'] for s in gold_steps if s['system_id'] == 'account_service']
    
    cands = [a for a in del_acts if req_at <= a['event_time'] <= rep_at]
    if cands:
        cands.sort(key=lambda a: a['event_time'], reverse=True)
        best = cands[0]['resource_id']
        match = (best in gold_accs)
        if match:
            exact += 1
        print(f"[{cid}] rep={rep_at} | matched={best} | gold={gold_accs} | match={match}")
    else:
        print(f"[{cid}] rep={rep_at} | matched=NONE | gold={gold_accs} | match={not gold_accs}")

print(f"\nTotal matches: {exact}/{len(sample_reqs)}")
