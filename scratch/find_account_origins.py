import os
import glob
import re

account_ids = [
    "account_001", "account_002", "account_004", "account_006", "account_007", "account_008",
    "account_010", "account_5521", "account_5037", "account_6440", "account_4990", "account_410",
    "account_3136", "account_5482", "account_7012", "account_4163", "account_4857", "account_8858",
    "audit_record_6645", "audit_record_5569",
    "analytics_9406", "analytics_901", "analytics_5335", "analytics_1895", "analytics_4566", "analytics_4574", "analytics_6077"
]

files = glob.glob("dataset/**/*", recursive=True)

findings = {acc: [] for acc in account_ids}

for fpath in files:
    if os.path.isdir(fpath) or "sample_output.csv" in fpath or "__pycache__" in fpath:
        continue
    try:
        with open(fpath, encoding="utf-8", errors="ignore") as f:
            content = f.read()
        for acc in account_ids:
            if acc in content:
                findings[acc].append(fpath)
    except Exception:
        pass

for acc, flist in findings.items():
    print(f"{acc}: found in {len(flist)} files -> {flist[:5]}")
