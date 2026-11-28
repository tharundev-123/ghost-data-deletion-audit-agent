import csv
import json

with open("dataset/sample_output.csv", encoding="utf-8") as f:
    gold = {r["case_id"]: (r["deletion_status"], json.loads(r["steps_json"])) for r in csv.DictReader(f)}

with open("scratch/sample_pred.csv", encoding="utf-8") as f:
    pred = {r["case_id"]: (r["deletion_status"], json.loads(r["steps_json"])) for r in csv.DictReader(f)}

print(f"Total cases: {len(gold)}")

gold_verif_total = 0
matched_verif_total = 0
case_exact_matches = 0

diffs = []

for cid, (g_status, g_steps) in gold.items():
    p_status, p_steps = pred.get(cid, ("", []))
    
    # Case exact match check
    if g_status == p_status and g_steps == p_steps:
        case_exact_matches += 1
    else:
        # Check what differs
        pass
        
    gv = [s for s in g_steps if s["phase"] == "VERIFICATION"]
    pv = [s for s in p_steps if s["phase"] == "VERIFICATION"]
    gold_verif_total += len(gv)
    
    # Strict matching: system_id, resource_id, operation, state, evidence_id
    matched_pv = set()
    for gi, g in enumerate(gv):
        found = False
        for pi, p in enumerate(pv):
            if pi in matched_pv:
                continue
            if (g["system_id"] == p["system_id"] and
                g["resource_id"] == p["resource_id"] and
                g["operation"] == p["operation"] and
                g["state"] == p["state"] and
                g["evidence_id"] == p["evidence_id"]):
                matched_pv.add(pi)
                found = True
                matched_verif_total += 1
                break
        if not found:
            diffs.append((cid, g_status, "MISSING_IN_PRED", g))
            
    for pi, p in enumerate(pv):
        if pi not in matched_pv:
            diffs.append((cid, g_status, "EXTRA_IN_PRED", p))

print(f"Strict verification matches: {matched_verif_total}/{gold_verif_total} ({matched_verif_total/gold_verif_total*100:.1f}%)")
print(f"Per-case exact matches: {case_exact_matches}/{len(gold)} ({case_exact_matches/len(gold)*100:.1f}%)")
print(f"\nDifferences count: {len(diffs)}")
for cid, st, dtype, step in diffs:
    print(f"[{cid}] ({st}) {dtype}: {step['system_id']} {step['resource_id']} {step['operation']} {step['state']} ev='{step['evidence_id']}'")
