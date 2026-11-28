import csv
import json

cases = [
    'case_01', 'case_02', 'case_03', 'case_04', 'case_06', 'case_07', 'case_08',
    'case_10', 'case_18', 'case_20', 'case_21', 'case_22', 'case_23', 'case_25',
    'case_26', 'case_27', 'case_28', 'case_29', 'case_30', 'case_31', 'case_32'
]

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    for row in csv.DictReader(f):
        if row['case_id'] in cases:
            print(f"=== {row['case_id']} ({row['deletion_status']}) ===")
            steps = json.loads(row['steps_json'])
            for s in steps:
                print(f"  [{s['phase']}] {s['system_id']} {s['resource_id']} {s['operation']} {s['state']} ev='{s.get('evidence_id')}'")
