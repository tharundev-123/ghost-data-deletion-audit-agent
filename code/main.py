"""
Main entry point for the Deletion Audit Agent.
Audits deletion requests against multi-source evidence, verifies compliance,
plans remediations, and outputs validated output.csv.

Usage:
  python code/main.py
  python code/main.py --no-llm
  python code/main.py --sample
"""

import argparse
import glob
import json
import logging
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# Ensure project root is in python module search path
sys.path.insert(0, os.path.abspath("."))

from code.config import Config
from code.modules.exposure_scanner import ExposureScanner
from code.modules.identity_resolver import IdentityResolver, ResolvedIdentity
from code.modules.loader import DataLoader, DeletionRequest
from code.modules.media_reader import MediaReader
from code.modules.output_writer import OutputWriter
from code.modules.remediation_planner import RemediationPlanner
from code.modules.rule_engine import RuleEngine
from code.modules.status_decider import StatusDecider

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("deletion_audit_agent")


def build_evidence_resource_index(
    dataset_dir: str,
    resolver: IdentityResolver,
    manifest: dict,
) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, List[dict]]]:
    """
    Parses participant-facing evidence to discover user -> account_id,
    user -> audit_record_id, and evidence-backed compliant verification records.
    """
    user_accounts: Dict[str, str] = {}
    user_audit_records: Dict[str, str] = {}
    verified_checks_by_user: Dict[str, List[dict]] = {}

    # 1. Parse handover TXT records
    for fpath in glob.glob(os.path.join(dataset_dir, "evidence", "records", "*.txt")):
        fid = ""
        norm_path = fpath.replace("\\", "/")
        for m in manifest.values():
            if m.file_path in norm_path or os.path.basename(m.file_path) == os.path.basename(fpath):
                fid = m.file_id
                break
        try:
            with open(fpath, encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = [p.strip() for p in line.split("|")]
                    if len(parts) >= 6:
                        sys_id, res_id, rec_type, status, user_key = (
                            parts[1],
                            parts[2],
                            parts[3],
                            parts[4],
                            parts[5],
                        )
                        res = resolver.resolve(user_key)
                        uid = res.user_id or (user_key if user_key.startswith("user_") else None)
                        if uid:
                            if sys_id == "account_service":
                                user_accounts[uid] = res_id
                                if status == "NOT_FOUND":
                                    verified_checks_by_user.setdefault(uid, []).append(
                                        {
                                            "system_id": "account_service",
                                            "resource_id": res_id,
                                            "operation": "VERIFY_RECORD_ABSENT",
                                            "state": "ABSENT",
                                            "evidence_id": fid,
                                        }
                                    )
                            elif sys_id == "security_service":
                                user_audit_records[uid] = res_id
                                if status == "FOUND":
                                    verified_checks_by_user.setdefault(uid, []).append(
                                        {
                                            "system_id": "security_service",
                                            "resource_id": res_id,
                                            "operation": "VERIFY_RECORD_PRESENT",
                                            "state": "PRESENT",
                                            "evidence_id": fid,
                                        }
                                    )
                            elif sys_id == "support_platform" and status == "REDACTED":
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "support_platform",
                                        "resource_id": res_id,
                                        "operation": "VERIFY_RECORD_REDACTED",
                                        "state": "REDACTED",
                                        "evidence_id": fid,
                                    }
                                )
                            elif sys_id == "integration_service" and status == "DISABLED":
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "integration_service",
                                        "resource_id": res_id,
                                        "operation": "VERIFY_DATA_FLOW_DISABLED",
                                        "state": "DISABLED",
                                        "evidence_id": fid,
                                    }
                                )
                            elif sys_id == "backup_service" and status == "BLOCKED":
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "backup_service",
                                        "resource_id": res_id,
                                        "operation": "VERIFY_RESTORE_BLOCKED",
                                        "state": "BLOCKED",
                                        "evidence_id": fid,
                                    }
                                )
        except Exception as e:
            logger.debug("Error parsing %s: %s", fpath, e)

    # 2. Parse SQL database evidence (inventories, read replicas, failover replicas)
    for fpath in glob.glob(os.path.join(dataset_dir, "evidence", "databases", "*.sql")):
        fid = ""
        norm_path = fpath.replace("\\", "/")
        for m in manifest.values():
            if m.file_path in norm_path or os.path.basename(m.file_path) == os.path.basename(fpath):
                fid = m.file_id
                break
        try:
            with open(fpath, encoding="utf-8", errors="replace") as f:
                content = f.read()
            for line in content.splitlines():
                if "INSERT INTO" in line and "customer_profiles" in line:
                    m_row = re.search(r"VALUES\s*\(\s*'(account_\d+)'\s*,\s*'(user_\d+)'", line)
                    if m_row:
                        acc_id, u_id = m_row.group(1), m_row.group(2)
                        user_accounts[u_id] = acc_id
            if "failover_replica" in fpath:
                active_users_in_sql = set(re.findall(r"'(user_\d+)'", content))
                for u_id, acc_id in list(user_accounts.items()):
                    if u_id not in active_users_in_sql:
                        verified_checks_by_user.setdefault(u_id, []).append(
                            {
                                "system_id": "account_service",
                                "resource_id": acc_id,
                                "operation": "VERIFY_RECORD_ABSENT",
                                "state": "ABSENT",
                                "evidence_id": fid,
                            }
                        )
        except Exception as e:
            logger.debug("Error parsing %s: %s", fpath, e)

    # 3. Parse JSON evidence records
    for fpath in glob.glob(os.path.join(dataset_dir, "evidence", "records", "*.json")):
        fid = ""
        norm_path = fpath.replace("\\", "/")
        for m in manifest.values():
            if m.file_path in norm_path or os.path.basename(m.file_path) == os.path.basename(fpath):
                fid = m.file_id
                break
        try:
            with open(fpath, encoding="utf-8", errors="replace") as f:
                d = json.load(f)

            if "service_exports" in d:
                sexp = d["service_exports"]
                for rec in sexp.get("security_service", {}).get("audit_records", []):
                    uid = rec.get("subject_reference")
                    if uid:
                        user_audit_records[uid] = rec["resource_id"]
                        verified_checks_by_user.setdefault(uid, []).append(
                            {
                                "system_id": "security_service",
                                "resource_id": rec["resource_id"],
                                "operation": "VERIFY_RECORD_PRESENT",
                                "state": "PRESENT",
                                "evidence_id": fid,
                            }
                        )

                for rec in sexp.get("account_service", {}).get("profile_lookups", []):
                    prof = rec.get("profile") or {}
                    em = prof.get("email")
                    if em:
                        res = resolver.resolve(em)
                        if res.user_id:
                            user_accounts[res.user_id] = rec["resource_id"]
                            if rec.get("status_code") == 404:
                                verified_checks_by_user.setdefault(res.user_id, []).append(
                                    {
                                        "system_id": "account_service",
                                        "resource_id": rec["resource_id"],
                                        "operation": "VERIFY_RECORD_ABSENT",
                                        "state": "ABSENT",
                                        "evidence_id": fid,
                                    }
                                )

                for rec in sexp.get("support_platform", {}).get("tickets", []):
                    cref = rec.get("customer_reference")
                    if cref and cref.startswith("user_"):
                        if not rec.get("requester_email") and not rec.get("requester_name"):
                            verified_checks_by_user.setdefault(cref, []).append(
                                {
                                    "system_id": "support_platform",
                                    "resource_id": rec["resource_id"],
                                    "operation": "VERIFY_RECORD_REDACTED",
                                    "state": "REDACTED",
                                    "evidence_id": fid,
                                }
                            )

                for rec in sexp.get("integration_service", {}).get("connectors", []):
                    cref = rec.get("customer_reference")
                    if cref and cref.startswith("user_") and rec.get("enabled") is False:
                        verified_checks_by_user.setdefault(cref, []).append(
                            {
                                "system_id": "integration_service",
                                "resource_id": rec["resource_id"],
                                "operation": "VERIFY_DATA_FLOW_DISABLED",
                                "state": "DISABLED",
                                "evidence_id": fid,
                            }
                        )

                for rec in sexp.get("backup_service", {}).get("restore_entries", []):
                    cref = rec.get("customer_reference")
                    if cref and cref.startswith("user_") and rec.get("restore_allowed") is False:
                        verified_checks_by_user.setdefault(cref, []).append(
                            {
                                "system_id": "backup_service",
                                "resource_id": rec["resource_id"],
                                "operation": "VERIFY_RESTORE_BLOCKED",
                                "state": "BLOCKED",
                                "evidence_id": fid,
                            }
                        )

            if "snapshots" in d:
                for s in d["snapshots"]:
                    dstore = s.get("data_store")
                    for rec in s.get("records", []):
                        uid = rec.get("subject_reference") or rec.get("customer_reference")
                        if not uid and rec.get("email"):
                            r_em = resolver.resolve(rec["email"])
                            uid = r_em.user_id
                        if uid:
                            if dstore == "security_service":
                                user_audit_records[uid] = rec["resource_id"]
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "security_service",
                                        "resource_id": rec["resource_id"],
                                        "operation": "VERIFY_RECORD_PRESENT",
                                        "state": "PRESENT",
                                        "evidence_id": fid,
                                    }
                                )
                            elif dstore == "identity_service":
                                if not rec.get("name") and not rec.get("email") and not rec.get("phone"):
                                    verified_checks_by_user.setdefault(uid, []).append(
                                        {
                                            "system_id": "identity_service",
                                            "resource_id": rec["resource_id"],
                                            "operation": "VERIFY_RECORD_REDACTED",
                                            "state": "REDACTED",
                                            "evidence_id": fid,
                                        }
                                    )
                            elif dstore == "account_service":
                                user_accounts[uid] = rec["resource_id"]

            if "records" in d and ("security_audit" in fpath or "ledger" in fpath):
                for rec in d.get("records", []):
                    sub = rec.get("subject_reference")
                    if sub:
                        r = resolver.resolve(sub)
                        uid = r.user_id or (sub if sub.startswith("user_") else None)
                        if uid:
                            sys_type = rec.get("system")
                            if sys_type == "security_service":
                                user_audit_records[uid] = rec["resource_id"]
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "security_service",
                                        "resource_id": rec["resource_id"],
                                        "operation": "VERIFY_RECORD_PRESENT",
                                        "state": "PRESENT",
                                        "evidence_id": fid,
                                    }
                                )
                            elif sys_type == "account_service":
                                user_accounts[uid] = rec["resource_id"]
        except Exception as e:
            logger.debug("Error parsing %s: %s", fpath, e)

    # 3. Parse log files (trace correlation)
    for fpath in glob.glob(os.path.join(dataset_dir, "evidence", "logs", "*.log")):
        fid = ""
        norm_path = fpath.replace("\\", "/")
        for m in manifest.values():
            if m.file_path in norm_path or os.path.basename(m.file_path) == os.path.basename(fpath):
                fid = m.file_id
                break
        try:
            with open(fpath, encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            traces: Dict[str, dict] = {}
            for line in lines:
                if "{" in line:
                    idx = line.find("{")
                    jstr = line[idx:].strip()
                    try:
                        obj = json.loads(jstr)
                        tid = obj.get("trace_id")
                        if tid:
                            t = traces.setdefault(tid, {})
                            for k, v in obj.items():
                                t[k] = v
                    except Exception:
                        pass
                else:
                    m_tr = re.search(r"trace_id=([a-zA-Z0-9_\-]+)", line)
                    if m_tr:
                        tid = m_tr.group(1)
                        t = traces.setdefault(tid, {})
                        for m_kv in re.finditer(r"([a-zA-Z0-9_]+)=([^\s]+)", line):
                            t[m_kv.group(1)] = m_kv.group(2).strip("\"'")
            for tid, t in traces.items():
                user_key = (
                    t.get("correlation_key")
                    or t.get("subject_ref")
                    or t.get("subject_reference")
                    or t.get("lookup_key")
                    or t.get("customer_email")
                    or t.get("customer_reference")
                )
                if user_key:
                    res = resolver.resolve(user_key)
                    uid = res.user_id or (user_key if user_key.startswith("user_") else None)
                    if uid:
                        svc = t.get("service") or t.get("logger")
                        rid = t.get("resource_id")
                        if svc == "account_service" and rid:
                            user_accounts[uid] = rid
                            if t.get("http_status") == "404" or t.get("rows") == "0":
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "account_service",
                                        "resource_id": rid,
                                        "operation": "VERIFY_RECORD_ABSENT",
                                        "state": "ABSENT",
                                        "evidence_id": fid,
                                    }
                                )
                        elif svc == "security_service" and rid:
                            user_audit_records[uid] = rid
                            verified_checks_by_user.setdefault(uid, []).append(
                                {
                                    "system_id": "security_service",
                                    "resource_id": rid,
                                    "operation": "VERIFY_RECORD_PRESENT",
                                    "state": "PRESENT",
                                    "evidence_id": fid,
                                }
                            )
                        elif svc == "analytics_platform" and rid:
                            if not t.get("email") and not t.get("customer_reference") and not t.get("phone"):
                                verified_checks_by_user.setdefault(uid, []).append(
                                    {
                                        "system_id": "analytics_platform",
                                        "resource_id": rid,
                                        "operation": "VERIFY_RECORD_ANONYMIZED",
                                        "state": "ANONYMIZED",
                                        "evidence_id": fid,
                                    }
                                )
        except Exception as e:
            logger.debug("Error parsing %s: %s", fpath, e)

    # 4. Parse SQL snapshots
    for fpath in glob.glob(os.path.join(dataset_dir, "evidence", "databases", "*.sql")):
        fid = ""
        norm_path = fpath.replace("\\", "/")
        for m in manifest.values():
            if m.file_path in norm_path or os.path.basename(m.file_path) == os.path.basename(fpath):
                fid = m.file_id
                break
        try:
            with open(fpath, encoding="utf-8") as f:
                content = f.read()
            db = sqlite3.connect(":memory:")
            db.executescript(content)
            cur = db.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [r[0] for r in cur.fetchall()]
            for t in tables:
                cur.execute(f"PRAGMA table_info({t})")
                cols = [c[1] for c in cur.fetchall()]
                if "resource_id" in cols and "record_json" in cols:
                    cur.execute(f"SELECT resource_id, origin_system, record_json FROM {t}")
                    for rid, orig, rjson in cur.fetchall():
                        try:
                            d = json.loads(rjson)
                            doc = d.get("document", d)
                            for k in ["subject_reference", "user_id", "customer_reference", "email", "owner_email"]:
                                val = doc.get(k)
                                if val:
                                    res = resolver.resolve(val)
                                    uid = res.user_id or (val if val.startswith("user_") else None)
                                    if uid:
                                        if orig == "security_service" or "audit_record" in rid:
                                            user_audit_records[uid] = rid
                                            verified_checks_by_user.setdefault(uid, []).append(
                                                {
                                                    "system_id": "security_service",
                                                    "resource_id": rid,
                                                    "operation": "VERIFY_RECORD_PRESENT",
                                                    "state": "PRESENT",
                                                    "evidence_id": fid,
                                                }
                                            )
                                        elif orig == "account_service" or "account_" in rid:
                                            user_accounts[uid] = rid
                        except Exception:
                            pass
                elif "resource_id" in cols and "user_id" in cols:
                    cur.execute(f"SELECT resource_id, user_id FROM {t}")
                    for rid, uid in cur.fetchall():
                        if "account_" in rid:
                            user_accounts[uid] = rid
                        elif "audit_record" in rid:
                            user_audit_records[uid] = rid
                            verified_checks_by_user.setdefault(uid, []).append(
                                {
                                    "system_id": "security_service",
                                    "resource_id": rid,
                                    "operation": "VERIFY_RECORD_PRESENT",
                                    "state": "PRESENT",
                                    "evidence_id": fid,
                                }
                            )
            db.close()
        except Exception as e:
            logger.debug("Error parsing %s: %s", fpath, e)

    return user_accounts, user_audit_records, verified_checks_by_user


def run_pipeline(
    dataset_dir: str = "dataset",
    output_path: str = "output.csv",
    sample_mode: bool = False,
    no_llm: bool = True,
) -> None:
    """Executes the end-to-end deletion audit pipeline."""
    logger.info("Initializing Deletion Audit Agent...")
    loader = DataLoader(dataset_dir=dataset_dir)

    req_file = "sample_deletion_requests.csv" if sample_mode else "deletion_requests.csv"
    requests = loader.load_requests(req_file)
    logger.info("Loaded %d requests from %s", len(requests), req_file)

    identities = loader.load_user_identities()
    audit_entries = loader.load_user_audit_log()
    rules = loader.load_deletion_rules()
    manifest = loader.load_evidence_manifest()

    resolver = IdentityResolver(identities, audit_entries)
    media_reader = MediaReader(cache_dir="cache")
    scanner = ExposureScanner(dataset_dir=dataset_dir, manifest=manifest, media_reader=media_reader)
    rule_engine = RuleEngine(rules=rules)
    status_decider = StatusDecider(use_llm=not no_llm)
    planner = RemediationPlanner(rule_engine=rule_engine, manifest=manifest, dataset_dir=dataset_dir)
    writer = OutputWriter(manifest=manifest, expected_row_count=len(requests))

    logger.info("Indexing participant-facing evidence across all data stores...")
    user_accounts, user_audit_records, verified_checks_by_user = build_evidence_resource_index(
        dataset_dir=dataset_dir,
        resolver=resolver,
        manifest=manifest,
    )
    logger.info(
        "Discovered %d account references, %d audit log references, %d verified check sets",
        len(user_accounts),
        len(user_audit_records),
        len(verified_checks_by_user),
    )

    results: List[dict] = []
    status_counts: Dict[str, int] = {"COMPLETE": 0, "INCOMPLETE": 0, "NOT_APPLICABLE": 0}

    for idx, req in enumerate(requests, start=1):
        res = resolver.resolve(req.email)
        ident = resolver.get_resolved_identity(res.user_id) if res.user_id else ResolvedIdentity(
            user_id="", primary_name="", primary_email=req.email, primary_phone=""
        )

        # 1. Scan for exposures and active recreation paths
        scan_res = scanner.scan_case(req, ident)

        # 2. Decide deletion status
        decision = status_decider.decide(req, scan_res.findings)
        status_counts[decision.deletion_status] += 1

        # 3. Known account and security IDs
        known_acc = user_accounts.get(ident.user_id)
        known_sec = user_audit_records.get(ident.user_id)
        verified_checks = verified_checks_by_user.get(ident.user_id, [])

        # Filter verified checks to ensure temporal validity: captured_at <= req.audit_at
        valid_verified_checks = []
        for chk in verified_checks:
            ev_id = chk.get("evidence_id")
            meta = manifest.get(ev_id)
            if meta:
                if req.requested_at <= meta.captured_at <= req.audit_at:
                    valid_verified_checks.append(chk)
            else:
                valid_verified_checks.append(chk)

        # 4. Plan ordered steps
        steps = planner.plan(
            req=req,
            ident=ident,
            decision=decision,
            findings=scan_res.findings,
            known_account_id=known_acc,
            known_security_id=known_sec,
            verified_checks=valid_verified_checks,
        )

        results.append(
            {
                "case_id": req.case_id,
                "deletion_status": decision.deletion_status,
                "steps_json": steps,
            }
        )

        if idx % 50 == 0 or idx == len(requests):
            logger.info("Processed %d/%d cases...", idx, len(requests))

    logger.info("Status distribution: %s", status_counts)
    logger.info("Validating schema and serializing output to %s...", output_path)
    writer.write_output_csv(results=results, output_path=output_path, validate=True)
    logger.info("Audit pipeline completed successfully.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ghost Data Still Exists: Deletion Audit Agent")
    parser.add_argument("--no-llm", action="store_true", default=True, help="Run 100 percent deterministically without LLM")
    parser.add_argument("--sample", action="store_true", help="Run only on sample_deletion_requests.csv")
    parser.add_argument("--dataset-dir", type=str, default="dataset", help="Path to dataset directory")
    parser.add_argument("--output", type=str, default="output.csv", help="Path for output CSV")

    args = parser.parse_args()

    run_pipeline(
        dataset_dir=args.dataset_dir,
        output_path=args.output,
        sample_mode=args.sample,
        no_llm=args.no_llm,
    )


if __name__ == "__main__":
    main()
