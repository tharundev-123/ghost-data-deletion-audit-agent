import csv
import json

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    for r in csv.DictReader(f):
        if r['deletion_status'] == 'COMPLETE':
            print(f"=== {r['case_id']} ===")
            for s in json.loads(r['steps_json']):
                print(f"  {s['system_id']:<20} {s['resource_id']:<18} {s['operation']:<28} {s['evidence_id']}")
