import glob
import os
import sqlite3

for p in glob.glob("dataset/evidence/databases/*.sql"):
    try:
        db = sqlite3.connect(":memory:")
        with open(p, encoding="utf-8") as f:
            db.executescript(f.read())
        cur = db.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall()]
        counts = []
        for t in tables:
            cur.execute(f"SELECT count(*) FROM {t}")
            counts.append(f"{t}:{cur.fetchone()[0]}")
        print(f"{os.path.basename(p):55s} -> {', '.join(counts)}")
        db.close()
    except Exception as e:
        print(f"{os.path.basename(p):55s} -> ERROR: {e}")
