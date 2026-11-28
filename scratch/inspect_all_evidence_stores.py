import os
import glob
import sqlite3
import json
import csv

print("=== 1. Checking SQL files for user-to-account mappings ===")
for sql_path in glob.glob("dataset/evidence/databases/*.sql"):
    print(f"\n--- {os.path.basename(sql_path)} ---")
    conn = sqlite3.connect(":memory:")
    with open(sql_path, "r", encoding="utf-8", errors="ignore") as f:
        sql = f.read()
    try:
        conn.executescript(sql)
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        print("  Tables:", tables)
        for t in tables:
            cols = [c[1] for c in conn.execute(f"PRAGMA table_info({t})").fetchall()]
            row_count = conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            print(f"    Table {t} ({row_count} rows): cols={cols}")
            if any(c in cols for c in ['email', 'customer_reference', 'user_id', 'subject_reference']):
                samples = conn.execute(f"SELECT * FROM {t} LIMIT 2").fetchall()
                print(f"      Sample: {samples}")
    except Exception as e:
        print("  Error:", e)

print("\n=== 2. Checking Records (JSON) ===")
for jpath in glob.glob("dataset/evidence/records/*.json"):
    print(f"\n--- {os.path.basename(jpath)} ---")
    with open(jpath, "r", encoding="utf-8", errors="ignore") as f:
        d = json.load(f)
    print("  Top keys:", list(d.keys()))
    if "service_exports" in d:
        print("  service_exports keys:", list(d["service_exports"].keys()))
        for k, v in d["service_exports"].items():
            if isinstance(v, dict):
                print(f"    {k}: {list(v.keys())}")
    if "snapshots" in d:
        print("  snapshots count:", len(d["snapshots"]))
        for s in d["snapshots"]:
            print(f"    store={s.get('data_store')}, records={len(s.get('records', []))}")
    if "records" in d:
        print("  records count:", len(d["records"]))
        if len(d["records"]) > 0:
            print("  sample record:", d["records"][0])
