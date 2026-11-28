import sys, os
sys.path.insert(0, os.path.abspath("."))
import json, csv, glob, re
from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver

loader = DataLoader()
identities = loader.load_user_identities()
audit_log = loader.load_user_audit_log()
resolver = IdentityResolver(identities, audit_log)
sample_reqs = loader.load_requests('sample_deletion_requests.csv')

with open('dataset/sample_output.csv', encoding='utf-8') as f:
    sample_outs = {r['case_id']: json.loads(r['steps_json']) for r in csv.DictReader(f)}

user_accounts = {}
user_audit_records = {}

# 1. Parse all handover TXT
for fpath in glob.glob('dataset/evidence/records/*.txt'):
    with open(fpath, encoding='utf-8') as f:
        for line in f:
            parts = [p.strip() for p in line.split('|')]
            if len(parts) >= 6:
                sys_id, res_id, rec_type, status, user_key = parts[1], parts[2], parts[3], parts[4], parts[5]
                res = resolver.resolve(user_key)
                uid = res.user_id or (user_key if user_key.startswith('user_') else None)
                if uid:
                    if sys_id == 'account_service':
                        user_accounts[uid] = res_id
                    elif sys_id == 'security_service':
                        user_audit_records[uid] = res_id

# 2. Parse all JSON evidence
for fpath in glob.glob('dataset/evidence/records/*.json'):
    try:
        with open(fpath, encoding='utf-8') as f:
            d = json.load(f)
        if 'service_exports' in d:
            for rec in d['service_exports'].get('security_service', {}).get('audit_records', []):
                uid = rec.get('subject_reference')
                if uid:
                    user_audit_records[uid] = rec['resource_id']
            for rec in d['service_exports'].get('account_service', {}).get('profile_lookups', []):
                prof = rec.get('profile') or {}
                em = prof.get('email')
                if em:
                    res = resolver.resolve(em)
                    if res.user_id:
                        user_accounts[res.user_id] = rec['resource_id']
        if 'snapshots' in d:
            for s in d['snapshots']:
                dstore = s.get('data_store')
                for rec in s.get('records', []):
                    uid = rec.get('subject_reference')
                    if uid:
                        if dstore == 'security_service':
                            user_audit_records[uid] = rec['resource_id']
                        elif dstore == 'account_service':
                            user_accounts[uid] = rec['resource_id']
    except Exception as e:
        pass

# 3. Parse all SQL snapshots
import sqlite3
for fpath in glob.glob('dataset/evidence/databases/*.sql'):
    try:
        with open(fpath, encoding='utf-8') as f:
            content = f.read()
        db = sqlite3.connect(':memory:')
        db.executescript(content)
        cur = db.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall()]
        for t in tables:
            cur.execute(f"PRAGMA table_info({t})")
            cols = [c[1] for c in cur.fetchall()]
            if 'resource_id' in cols and 'record_json' in cols:
                cur.execute(f"SELECT resource_id, origin_system, record_json FROM {t}")
                for rid, orig, rjson in cur.fetchall():
                    try:
                        d = json.loads(rjson)
                        doc = d.get('document', d)
                        for k in ['subject_reference', 'user_id', 'customer_reference', 'email', 'owner_email']:
                            val = doc.get(k)
                            if val:
                                res = resolver.resolve(val)
                                uid = res.user_id or (val if val.startswith('user_') else None)
                                if uid:
                                    if orig == 'security_service' or 'audit_record' in rid:
                                        user_audit_records[uid] = rid
                                    elif orig == 'account_service' or 'account_' in rid:
                                        user_accounts[uid] = rid
                    except:
                        pass
            elif 'resource_id' in cols and 'user_id' in cols:
                cur.execute(f"SELECT resource_id, user_id FROM {t}")
                for rid, uid in cur.fetchall():
                    if 'account_' in rid:
                        user_accounts[uid] = rid
                    elif 'audit_record' in rid:
                        user_audit_records[uid] = rid
        db.close()
    except Exception as e:
        pass

# 4. Parse all logs (both key=value and JSON)
for fpath in glob.glob('dataset/evidence/logs/*.log'):
    try:
        with open(fpath, encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        traces = {}
        for line in lines:
            if '{' in line:
                idx = line.find('{')
                jstr = line[idx:].strip()
                try:
                    obj = json.loads(jstr)
                    tid = obj.get('trace_id')
                    if tid:
                        t = traces.setdefault(tid, {})
                        for k, v in obj.items():
                            t[k] = v
                except:
                    pass
            else:
                m_tr = re.search(r'trace_id=([a-zA-Z0-9_\-]+)', line)
                if m_tr:
                    tid = m_tr.group(1)
                    t = traces.setdefault(tid, {})
                    for m in re.finditer(r'([a-zA-Z0-9_]+)=([^\s]+)', line):
                        t[m.group(1)] = m.group(2).strip('"\'')
        for tid, t in traces.items():
            user_key = t.get('correlation_key') or t.get('subject_ref') or t.get('subject_reference') or t.get('lookup_key') or t.get('customer_email') or t.get('customer_reference')
            if user_key:
                res = resolver.resolve(user_key)
                uid = res.user_id or (user_key if user_key.startswith('user_') else None)
                if uid:
                    svc = t.get('service') or t.get('logger')
                    rid = t.get('resource_id')
                    if svc == 'account_service' and rid:
                        user_accounts[uid] = rid
                    elif svc == 'security_service' and rid:
                        user_audit_records[uid] = rid
    except Exception as e:
        pass

# 5. Parse system_activity.csv for account deletions and links
for act in loader.load_system_activity():
    if act.target_system == 'account_service' and act.resource_id.startswith('account_'):
        # match via time/case or user_id in details
        for ident in identities:
            if ident.email.lower() in act.details.lower() or ident.user_id.lower() in act.details.lower():
                user_accounts[ident.user_id] = act.resource_id

# Check against sample_output
matched_acc = 0
matched_sec = 0
for req in sample_reqs:
    res = resolver.resolve(req.email)
    uid = res.user_id
    steps = sample_outs[req.case_id]
    exp_acc = [s['resource_id'] for s in steps if s['system_id'] == 'account_service']
    exp_sec = [s['resource_id'] for s in steps if s['system_id'] == 'security_service']
    
    num = int(uid.split('_')[1])
    got_acc = user_accounts.get(uid) or f'account_{num:03d}'
    got_sec = user_audit_records.get(uid)
    
    acc_ok = (exp_acc and exp_acc[0] == got_acc) or (not exp_acc and not got_acc)
    sec_ok = (exp_sec and exp_sec[0] == got_sec) or (not exp_sec and not got_sec)
    
    if acc_ok:
        matched_acc += 1
    else:
        print(f'{req.case_id} ACC MISMATCH: exp={exp_acc}, got={got_acc}')
        
    if sec_ok:
        matched_sec += 1
    else:
        print(f'{req.case_id} SEC MISMATCH: exp={exp_sec}, got={got_sec}')

print(f'Matched Account: {matched_acc}/32')
print(f'Matched Security: {matched_sec}/32')
