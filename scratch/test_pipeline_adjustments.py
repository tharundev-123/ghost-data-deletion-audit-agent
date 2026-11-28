import sys
import json
import csv

sys.path.insert(0, '.')

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}

# Let's inspect the current diff and see what changes when we omit guessed account steps
with open('scratch/sample_pred.csv', encoding='utf-8') as f:
    pred = {r['case_id']: r for r in csv.DictReader(f)}

# Simulate omitting guessed account steps (where resource_id was account_{user_num})
total_gold_verif = 0
strict_matched_verif = 0
exact_cases = 0

for cid in sorted(gold.keys()):
    g = gold[cid]
    p = pred[cid]
    g_steps = json.loads(g['steps_json'])
    p_steps = json.loads(p['steps_json'])
    
    # Filter out guessed account steps from p_steps if cid is incomplete and no account finding existed
    if g['deletion_status'] == 'INCOMPLETE':
        findings = [s for s in p_steps if s['phase'] == 'FINDING']
        has_acc_finding = any(s['system_id'] == 'account_service' for s in findings)
        if not has_acc_finding:
            # Omit account_service from verifications
            p_steps = [s for s in p_steps if not (s['phase'] == 'VERIFICATION' and s['system_id'] == 'account_service')]
    
    def norm_step(s):
        return (s['phase'], s['system_id'], s['resource_id'], s['operation'], s['state'], s['evidence_id'])
    
    g_norm = [norm_step(s) for s in g_steps]
    p_norm = [norm_step(s) for s in p_steps]
    
    gv = [s for s in g_norm if s[0] == 'VERIFICATION']
    pv = [s for s in p_norm if s[0] == 'VERIFICATION']
    
    for s in gv:
        total_gold_verif += 1
        if s in pv:
            strict_matched_verif += 1
            
    if g['deletion_status'] == p['deletion_status'] and g_norm == p_norm:
        exact_cases += 1
    else:
        # print remaining diff
        diff_steps = [s for s in pv if s not in gv] + [s for s in gv if s not in pv]
        if diff_steps or g['deletion_status'] != p['deletion_status']:
            print(f"[{cid}] diff:")
            for s in diff_steps:
                print(f"   {s}")

print(f"\nSimulated exact match cases: {exact_cases}/{len(gold)} ({exact_cases/len(gold)*100:.1f}%)")
print(f"Simulated strict verification matches: {strict_matched_verif}/{total_gold_verif} ({strict_matched_verif/total_gold_verif*100:.1f}%)")
