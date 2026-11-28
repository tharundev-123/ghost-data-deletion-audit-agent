import json

with open('dataset/evidence/records/service_resource_export_20260915_114455.json', 'r', encoding='utf-8') as f:
    d = json.load(f)

sexp = d['service_exports']

print("=== security_service ===")
for r in sexp['security_service']['audit_records']:
    print(r['observed_at'], r['subject_reference'], r['resource_id'])

print("\n=== account_service ===")
for r in sexp['account_service']['profile_lookups']:
    print(r['observed_at'], r['resource_id'], r['status_code'])

print("\n=== analytics_platform ===")
for r in sexp['analytics_platform']['profiles']:
    if not r.get('email'):
        print(r['observed_at'], r['resource_id'])

print("\n=== support_platform ===")
for r in sexp['support_platform']['tickets']:
    print(r['observed_at'], r.get('customer_reference'), r['resource_id'])

print("\n=== integration_service ===")
for r in sexp['integration_service']['connectors']:
    print(r['observed_at'], r.get('customer_reference'), r['resource_id'])

print("\n=== backup_service ===")
for r in sexp['backup_service']['restore_entries']:
    print(r['observed_at'], r.get('customer_reference'), r['resource_id'])
