import csv
import json

targets = {
    'case_18': 'account_5521',
    'case_20': 'account_5037',
    'case_22': 'account_4990',
    'case_23': 'account_410',
    'case_29': 'account_7012',
    'case_30': 'account_4163',
    'case_32': 'account_8858',
}

with open('dataset/sample_deletion_requests.csv', 'r', encoding='utf-8') as f:
    reqs = {r['case_id']: r for r in csv.DictReader(f)}

with open('dataset/system_activity.csv', 'r', encoding='utf-8') as f:
    acts = list(csv.DictReader(f))

for cid, acc in targets.items():
    req = reqs[cid]
    print(f"\nTarget {cid}: {acc} (email: {req['email']}, req: {req['requested_at']}, rep: {req['reported_at']}, aud: {req['audit_at']})")
    for a in acts:
        if acc in str(a.values()):
            print("  Activity:", a)
