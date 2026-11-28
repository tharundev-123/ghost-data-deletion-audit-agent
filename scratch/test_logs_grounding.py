import glob
import json
import os
import re
import sys
sys.path.insert(0, ".")

from scratch.test_grounded_evidence import grounded_user_accounts, grounded_user_audits, resolver

for fpath in glob.glob("dataset/evidence/logs/*.log"):
    with open(fpath, encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "service=account_service" in line or "service=security_service" in line:
                m_rid = re.search(r"resource_id=([a-zA-Z0-9_\-]+)", line)
                m_uk = re.search(r"(?:subject_ref|customer_email|customer_reference|correlation_key|lookup_key)=([^\s]+)", line)
                if m_rid and m_uk:
                    rid = m_rid.group(1)
                    uk = m_uk.group(1).strip("\"'")
                    if uk and uk != "null":
                        r = resolver.resolve(uk)
                        uid = r.user_id or (uk if uk.startswith("user_") else None)
                        if uid:
                            if "service=account_service" in line:
                                grounded_user_accounts[uid] = rid
                            elif "service=security_service" in line:
                                grounded_user_audits[uid] = rid

print(f"With logs - Grounded accounts: {len(grounded_user_accounts)}, Grounded audits: {len(grounded_user_audits)}")
