import csv
import json
from datetime import datetime, timedelta

def parse_iso(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    sample_reqs = list(csv.DictReader(f))

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    gold = {r['case_id']: r for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

# Manifest
with open('dataset/evidence_files.csv', 'r', encoding='utf-8') as f:
    manifest = {r['file_id']: r for r in csv.DictReader(f)}

# Let's inspect for each complete case:
print("=== Complete cases verification check ===")
for req in sample_reqs:
    cid = req['case_id']
    g = gold[cid]
    if g['deletion_status'] != 'COMPLETE':
        continue
    g_steps = json.loads(g['steps_json'])
    g_verifs = [s for s in g_steps if s['phase'] == 'VERIFICATION']
    print(f"\n[{cid}] Gold verifications:")
    for s in g_verifs:
        print(f"  {s['system_id']:<20} {s['resource_id']:<18} {s['operation']:<26} {s['evidence_id']}")
