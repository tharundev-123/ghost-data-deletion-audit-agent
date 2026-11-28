import os
import re
import csv

print("=== ANTI-HARDCODING AUDIT ===")
# Check code/ directory for any literal case_id, evidence_id, resource_id, email, or user_id
forbidden_patterns = [
    r"\bcase_\d+\b",
    r"\bevidence_\d+\b",
    r"\buser_\d+\b",
    r"[a-zA-Z0-9._%+-]+@(gmail|outlook|yahoo|proton|fastmail|zoho|icloud)\.com",
]

hardcoding_hits = []
for root, dirs, files in os.walk("code"):
    if "__pycache__" in root or "tests" in root or "evaluation" in root or "eval_report" in root:
        continue
    for fname in files:
        if fname.endswith(".py"):
            fpath = os.path.join(root, fname)
            with open(fpath, encoding="utf-8") as f:
                content = f.read()
            for pat in forbidden_patterns:
                matches = re.findall(pat, content)
                if matches:
                    hardcoding_hits.append((fpath, pat, matches[:3]))

print(f"Total hardcoding hits in code/ modules: {len(hardcoding_hits)}")
for fpath, pat, sample in hardcoding_hits:
    print(f"  {fpath}: pattern {pat} -> {sample}")

print("\n=== SECRET SCAN ===")
secret_patterns = [
    (r"AIza[0-9A-Za-z-_]{35}", "Google API Key"),
    (r"sk-[a-zA-Z0-9]{20,}", "OpenAI API Key"),
    (r"(?i)api[_-]?key\s*=\s*['\"][a-zA-Z0-9_\-]{8,}['\"]", "API Key Assignment"),
    (r"(?i)password\s*=\s*['\"][^'\"]+['\"]", "Password Assignment"),
    (r"(?i)secret\s*=\s*['\"][^'\"]+['\"]", "Secret Assignment"),
    (r"[A-Za-z]:\\[Uu]sers\\[^\\]+", "Windows User Absolute Path"),
]

scan_targets = ["code", "output.csv"]
secret_hits = []

for target in scan_targets:
    if os.path.isfile(target):
        with open(target, encoding="utf-8", errors="ignore") as f:
            content = f.read()
        for pat, desc in secret_patterns:
            matches = re.findall(pat, content)
            if matches:
                secret_hits.append((target, desc, matches[:3]))
    else:
        for root, dirs, files in os.walk(target):
            if "__pycache__" in root:
                continue
            for fname in files:
                fpath = os.path.join(root, fname)
                with open(fpath, encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                for pat, desc in secret_patterns:
                    matches = re.findall(pat, content)
                    if matches:
                        secret_hits.append((fpath, desc, matches[:3]))

print(f"Total secret/path hits: {len(secret_hits)}")
for fpath, desc, sample in secret_hits:
    print(f"  {fpath}: {desc} -> {sample}")
