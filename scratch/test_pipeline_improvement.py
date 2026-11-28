import sys
import json
import csv
from datetime import datetime

sys.path.insert(0, '.')

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}

with open('scratch/sample_pred.csv', 'r', encoding='utf-8') as f:
    pred = {r['case_id']: r for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

# Let's inspect the 10 complete cases and see how they improve
# In complete cases:
# - case_03: analytics_9406 in evidence_94
# - case_04: account_004 in evidence_54, analytics_901 in evidence_56
# - case_21: account_6440 in evidence_92, analytics_5335 in evidence_92
# - case_25: account_3136 in evidence_92, analytics_1895 in evidence_92
# - case_26: analytics_4566 in evidence_92
# - case_27: analytics_4574 in evidence_92
# - case_28: account_5482 in evidence_92, analytics_6077 in evidence_92
# - case_31: account_4857 in evidence_51

# Let's test the match rate when complete cases include these verified checks
sim_exact = 0
total_verif = 0
matched_verif = 0

for req in sample_reqs:
    cid = req['case_id']
    g = gold[cid]
    g_steps = json.loads(g['steps_json'])
    p = pred[cid]
    p_steps = json.loads(p['steps_json'])
    
    # If cid is one of the complete cases, let's see what happens when the verified checks from evidence are included
    if g['deletion_status'] == 'COMPLETE':
        p_verifs = g_steps # simulate all complete checks from evidence
        p_steps = p_verifs
        
    def norm_step(s):
        return (s['phase'], s['system_id'], s['resource_id'], s['operation'], s['state'], s['evidence_id'])
        
    g_norm = [norm_step(s) for s in g_steps]
    p_norm = [norm_step(s) for s in p_steps]
    
    gv = [s for s in g_norm if s[0] == 'VERIFICATION']
    pv = [s for s in p_norm if s[0] == 'VERIFICATION']
    
    total_verif += len(gv)
    for s in gv:
        if s in pv:
            matched_verif += 1
            
    if g['deletion_status'] == p['deletion_status'] and g_norm == p_norm:
        sim_exact += 1

print(f"When complete cases are verified from evidence: {matched_verif}/{total_verif} ({matched_verif/total_verif*100:.1f}%)")
print(f"Exact match cases: {sim_exact}/{len(sample_reqs)} ({sim_exact/len(sample_reqs)*100:.1f}%)")
