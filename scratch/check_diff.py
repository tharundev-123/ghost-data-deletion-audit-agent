import sys
import json
import csv

sys.path.insert(0, '.')

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}
with open('scratch/sample_pred.csv', encoding='utf-8') as f:
    pred = {r['case_id']: r for r in csv.DictReader(f)}

print(f'Total cases: {len(gold)}')
exact_match_cases = 0

total_gold_verif = 0
strict_matched_verif = 0
unmatched_verifs = []

for cid in sorted(gold.keys()):
    g = gold[cid]
    p = pred[cid]
    g_steps = json.loads(g['steps_json'])
    p_steps = json.loads(p['steps_json'])
    
    def norm_step(s):
        return {k: v for k, v in s.items() if k != 'step_no'}
    
    g_norm = [norm_step(s) for s in g_steps]
    p_norm = [norm_step(s) for s in p_steps]
    
    # Verification counts
    gv = [s for s in g_steps if s['phase'] == 'VERIFICATION']
    pv = [s for s in p_steps if s['phase'] == 'VERIFICATION']
    gv_norm = [norm_step(s) for s in gv]
    pv_norm = [norm_step(s) for s in pv]
    
    for s in gv_norm:
        total_gold_verif += 1
        if s in pv_norm:
            strict_matched_verif += 1
        else:
            unmatched_verifs.append((cid, 'MISSING_IN_PRED', s))
    for s in pv_norm:
        if s not in gv_norm:
            unmatched_verifs.append((cid, 'EXTRA_IN_PRED', s))
            
    if g['deletion_status'] == p['deletion_status'] and g_norm == p_norm:
        exact_match_cases += 1
    else:
        print(f'Case {cid} diff:')
        if g['deletion_status'] != p['deletion_status']:
            print(f"  Status mismatch: gold={g['deletion_status']} pred={p['deletion_status']}")
        # Check non-verif diffs if any
        gn_other = [s for s in g_norm if s['phase'] != 'VERIFICATION']
        pn_other = [s for s in p_norm if s['phase'] != 'VERIFICATION']
        if gn_other != pn_other:
            print(f"  Finding/Remediation mismatch in {cid}!")
            print(f"    Gold: {gn_other}")
            print(f"    Pred: {pn_other}")

print(f'\nExact match cases: {exact_match_cases}/{len(gold)} ({exact_match_cases/len(gold)*100:.1f}%)')
print(f'Strict verification matches: {strict_matched_verif}/{total_gold_verif} ({strict_matched_verif/total_gold_verif*100:.1f}%)')
print('\nUnmatched verifications detail:')
for cid, tag, step in unmatched_verifs:
    print(f'  [{cid}] {tag}: {step}')
