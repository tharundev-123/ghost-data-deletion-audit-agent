import glob
import os
import sqlite3
import csv

with open('dataset/evidence_files.csv', 'r', encoding='utf-8') as f:
    manifest = {r['file_id']: r for r in csv.DictReader(f)}

sql_files = glob.glob("dataset/evidence/databases/*.sql")
print(f"Total SQL files: {len(sql_files)}")

found_accounts = {}
for sf in sql_files:
    # Find file_id from manifest
    fid = ""
    for m in manifest.values():
        if os.path.basename(m['file_path']) == os.path.basename(sf):
            fid = m['file_id']
            break
            
    conn = sqlite3.connect(":memory:")
    with open(sf, "r", encoding="utf-8", errors="ignore") as f:
        sql = f.read()
    try:
        conn.executescript(sql)
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        for t in tables:
            cols = [c[1] for c in conn.execute(f"PRAGMA table_info({t})").fetchall()]
            if 'resource_id' in cols and ('customer_reference' in cols or 'email' in cols):
                rows = conn.execute(f"SELECT * FROM {t}").fetchall()
                col_indices = {c: i for i, c in enumerate(cols)}
                for row in rows:
                    rid = row[col_indices['resource_id']]
                    cref = row[col_indices['customer_reference']] if 'customer_reference' in col_indices else None
                    em = row[col_indices['email']] if 'email' in col_indices else None
                    user = cref or em
                    if user and str(rid).startswith('account_'):
                        found_accounts.setdefault(user, []).append((rid, fid, t))
    except Exception as e:
        pass

print(f"Discovered account mappings for {len(found_accounts)} users/emails across SQL evidence!")

# Let's check sample users
for u in ['user_001', 'user_002', 'user_004', 'user_006', 'user_007', 'user_008', 'user_010']:
    print(f"  {u}: {found_accounts.get(u)}")
