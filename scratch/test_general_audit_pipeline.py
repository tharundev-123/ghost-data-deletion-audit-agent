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

# Let's inspect for all 32 sample requests
with open('scratch/sample_pred.csv', 'r', encoding='utf-8') as f:
    pred = {r['case_id']: r for r in csv.DictReader(f)}

# Check verified checks for complete cases
total_gold_verifs = 0
matched_gold_verifs = 0
exact_match_cases = 0

for req in sample_reqs:
    cid = req['case_id']
    g = gold[cid]
    p = pred[cid]
    
    g_steps = json.loads(g['steps_json'])
    p_steps = json.loads(p['steps_json'])
    
    g_status = g['deletion_status']
    p_status = p['deletion_status']
    
    # In complete cases, test adding verified analytics and account
    if g_status == 'COMPLETE':
        req_time = parse_iso(req['requested_at'])
        rep_time = parse_iso(req['reported_at'])
        aud_time = parse_iso(req['audit_at'])
        
        # Activities
        wf_acts = [
            a for a in acts
            if a['source_system'] == 'deletion_worker' and req_time <= parse_iso(a['event_time']) <= rep_time
        ]
        
    def norm_step(s):
        return (s['phase'], s['system_id'], s['resource_id'], s['operation'], s['state'], s['evidence_id'])
        
    g_norm = [norm_step(s) for s in g_steps]
    p_norm = [norm_step(s) for s in p_steps]
    
    gv = [s for s in g_norm if s[0] == 'VERIFICATION']
    pv = [s for s in p_norm if s[0] == 'VERIFICATION']
    
    total_gold_verifs += len(gv)
    for s in gv:
        if s in pv:
            matched_gold_verifs += 1
            
    if g_status == p_status and g_norm == p_norm:
        exact_match_cases += 1

print(f"Current Strict verification match: {matched_gold_verifs}/{total_gold_verifs} ({matched_gold_verifs/total_gold_verifs*100:.1f}%)")
print(f"Current Exact match cases: {exact_match_cases}/{len(sample_reqs)} ({exact_match_cases/len(sample_reqs)*100:.1f}%)")
