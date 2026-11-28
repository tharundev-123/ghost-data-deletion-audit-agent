import csv
from datetime import datetime, timedelta

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    import json
    gold = {r['case_id']: json.loads(r['steps_json']) for r in csv.DictReader(f)}

print("=== Correlating deletion workflows preceding reported_at ===")

for req in sample_reqs:
    cid = req['case_id']
    rep_time = parse_iso(req['reported_at'])
    # Window: [rep_time - 70 mins, rep_time]
    win_start = rep_time - timedelta(minutes=75)
    
    # Workflow activities within 75 mins before reported_at
    wf_acts = [
        a for a in acts
        if a['source_system'] == 'deletion_worker' and win_start <= parse_iso(a['event_time']) <= rep_time
    ]
    
    # Check gold verification steps
    gold_steps = gold.get(cid, [])
    gold_verifs = [s for s in gold_steps if s['phase'] == 'VERIFICATION']
    
    print(f"\n[{cid}] rep_at={req['reported_at']} | found {len(wf_acts)} workflow acts:")
    for a in wf_acts:
        print(f"   {a['event_time']} {a['target_system']:<20} {a['resource_id']:<18} {a['event_type']}")
    print(f"   GOLD VERIFICATIONS: {[(s['system_id'], s['resource_id'], s['operation']) for s in gold_verifs]}")
