import csv
import json

with open('dataset/sample_output.csv', 'r', encoding='utf-8') as f:
    for r in csv.DictReader(f):
        if r['deletion_status'] == 'INCOMPLETE':
            steps = json.loads(r['steps_json'])
            findings = [s for s in steps if s['phase'] == 'FINDING']
            verifs = [s for s in steps if s['phase'] == 'VERIFICATION']
            has_acc_finding = any(s['system_id'] == 'account_service' for s in findings)
            has_acc_verif = any(s['system_id'] == 'account_service' for s in verifs)
            acc_verifs = [s['resource_id'] for s in verifs if s['system_id'] == 'account_service']
            print(f"{r['case_id']}: finding={has_acc_finding}, verif={has_acc_verif}, acc_ids={acc_verifs}")
