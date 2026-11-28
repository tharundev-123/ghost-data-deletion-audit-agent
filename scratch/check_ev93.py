import json

with open('dataset/evidence/records/customer_data_snapshot_bundle_20260917.json', 'r', encoding='utf-8') as f:
    d = json.load(f)
for s in d.get('snapshots', []):
    for r in s.get('records', []):
        if any(a in str(r) for a in ['3136', '3866', '5482', '5684', '6440']):
            print(f"store={s.get('data_store')}:", r)
