import csv
import json
from datetime import datetime

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

with open('dataset/evidence_files.csv', 'r', encoding='utf-8') as f:
    manifest = {r['file_id']: r for r in csv.DictReader(f)}

# Let's inspect the 10 complete cases
print("=== Testing Verification Matching for Complete Cases ===")
for req in sample_reqs:
    cid = req['case_id']
    g = gold[cid]
    if g['deletion_status'] != 'COMPLETE':
        continue
        
    req_time = parse_iso(req['requested_at'])
    rep_time = parse_iso(req['reported_at'])
    aud_time = parse_iso(req['audit_at'])
    
    # Workflow activities within request window
    wf_acts = [
        a for a in acts
        if a['source_system'] == 'deletion_worker' and req_time <= parse_iso(a['event_time']) <= rep_time
    ]
    
    # Target account & analytics
    acc_targets = [a['resource_id'] for a in wf_acts if a['target_system'] == 'account_service' and a['event_type'] == 'DELETE_RECORD']
    anon_targets = [a['resource_id'] for a in wf_acts if a['target_system'] == 'analytics_platform' and a['event_type'] == 'ANONYMIZE_RECORD']
    
    g_steps = json.loads(g['steps_json'])
    print(f"\n[{cid}] req={req['requested_at']} rep={req['reported_at']}")
    print(f"  acc_targets={acc_targets} | anon_targets={anon_targets}")
    print(f"  gold_steps={[(s['system_id'], s['resource_id'], s['operation'], s['evidence_id']) for s in g_steps]}")
