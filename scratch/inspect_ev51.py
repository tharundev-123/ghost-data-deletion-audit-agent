import json

with open('dataset/evidence/records/customer_data_snapshot_bundle_20260915.json', 'r', encoding='utf-8') as f:
    d = json.load(f)

for s in d.get('snapshots', []):
    for r in s.get('records', []):
        if '4857' in str(r) or 'user_31' in str(r) or 'a.eze08@gmail.com' in str(r):
            print(f"store={s.get('data_store')}:", r)
