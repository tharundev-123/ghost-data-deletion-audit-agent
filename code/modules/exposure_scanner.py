"""
Exposure Scanner module.
Searches multi-modal evidence (SQL databases, JSON bundles, logs, TXT notes, images, PDFs)
for resolved user identifiers with strict temporal filtering (requested_at <= captured_at <= audit_at).
"""

import json
import logging
import os
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from code.modules.identity_resolver import ResolvedIdentity
from code.modules.loader import DeletionRequest, EvidenceFileMeta
from code.modules.media_reader import MediaReader

logger = logging.getLogger(__name__)

# Strict order of FINDING operations per problem statement
FINDING_OP_ORDER = {
    "REPORT_REMAINING_RECORD": 1,
    "REPORT_EXPOSED_PII": 2,
    "REPORT_ACTIVE_DATA_FLOW": 3,
    "REPORT_RESTORE_RISK": 4,
}


@dataclass
class ScannedFinding:
    system_id: str
    resource_id: str
    operation: str
    state: str
    evidence_id: str


@dataclass
class ScanResult:
    case_id: str
    user_id: str
    findings: List[ScannedFinding] = field(default_factory=list)
    valid_evidence_count: int = 0
    excluded_evidence_count: int = 0


class ExposureScanner:
    """Scans evidence files across all data sources for user exposure."""

    def __init__(
        self,
        dataset_dir: str = "dataset",
        manifest: Optional[Dict[str, EvidenceFileMeta]] = None,
        media_reader: Optional[MediaReader] = None,
    ) -> None:
        self.dataset_dir = Path(dataset_dir)
        self.manifest = manifest or {}
        self.media_reader = media_reader or MediaReader()

    def scan_case(
        self,
        req: DeletionRequest,
        ident: ResolvedIdentity,
    ) -> ScanResult:
        """Audits evidence for a specific deletion request with strict temporal boundaries."""
        audit_at = req.audit_at
        requested_at = req.requested_at

        # Strictly filter evidence files: requested_at <= captured_at <= audit_at
        valid_files = [m for m in self.manifest.values() if requested_at <= m.captured_at <= audit_at]
        excluded_count = len(self.manifest) - len(valid_files)

        # Sort valid files descending by captured_at to prioritize latest observations
        valid_files.sort(key=lambda m: m.captured_at, reverse=True)

        logger.debug(
            "Case %s: %d valid evidence files, %d excluded by temporal filter (%s to %s)",
            req.case_id,
            len(valid_files),
            excluded_count,
            requested_at,
            audit_at,
        )

        raw_findings: List[ScannedFinding] = []

        for meta in valid_files:
            fid = meta.file_id
            fpath = self.dataset_dir / meta.file_path
            if not fpath.exists():
                continue

            ext = fpath.suffix.lower()

            # 1. Plain text handover shift notes
            if ext == ".txt":
                self._scan_txt_handover(fpath, fid, audit_at, ident, raw_findings)

            # 2. JSON records and structured service exports
            elif ext == ".json":
                self._scan_json_export(fpath, fid, ident, raw_findings)

            # 3. SQL database snapshots (in-memory SQLite)
            elif ext == ".sql":
                self._scan_sql_snapshot(fpath, fid, ident, raw_findings)

            # 4. Service and application logs with trace correlation
            elif ext == ".log":
                self._scan_log_file(fpath, fid, requested_at, audit_at, ident, raw_findings)

            # 5. Media attachments (PDF documents, PNG screenshots)
            elif ext in [".pdf", ".png"]:
                self._scan_media_file(fpath, fid, ident, raw_findings)

        # Deduplicate findings by (operation, system_id, resource_id)
        unique_map: Dict[Tuple[str, str, str], ScannedFinding] = {}
        for f in raw_findings:
            key = (f.operation, f.system_id, f.resource_id)
            if key not in unique_map:
                unique_map[key] = f

        # Sort findings strictly according to problem specification
        sorted_findings = sorted(
            unique_map.values(),
            key=lambda x: (
                FINDING_OP_ORDER.get(x.operation, 99),
                x.system_id,
                x.resource_id,
            ),
        )

        return ScanResult(
            case_id=req.case_id,
            user_id=ident.user_id,
            findings=sorted_findings,
            valid_evidence_count=len(valid_files),
            excluded_evidence_count=excluded_count,
        )

    def _scan_txt_handover(
        self,
        fpath: Path,
        fid: str,
        audit_at: str,
        ident: ResolvedIdentity,
        findings: List[ScannedFinding],
    ) -> None:
        """Parses pipe-delimited shift handover notes."""
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line_str = line.strip()
                    if not line_str.startswith("-"):
                        continue
                    parts = [p.strip() for p in line_str.lstrip("-").split("|")]
                    if len(parts) >= 6:
                        ts, sys_id, res_id, cat, status, target = (
                            parts[0],
                            parts[1],
                            parts[2],
                            parts[3],
                            parts[4],
                            parts[5],
                        )
                        if ts > audit_at:
                            continue
                        if ident.matches_identifier(target) or ident.matches_identifier(res_id):
                            if cat == "SEARCH_INDEX_ENTRY" and status == "FOUND":
                                findings.append(
                                    ScannedFinding(sys_id, res_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                                )
                            elif cat == "SUPPORT_ATTACHMENT" and status == "FOUND":
                                findings.append(
                                    ScannedFinding(sys_id, res_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                                )
                            elif cat == "ANALYTICS_PROFILE" and status == "IDENTIFIABLE":
                                findings.append(
                                    ScannedFinding(sys_id, res_id, "REPORT_EXPOSED_PII", "PRESENT", fid)
                                )
                            elif cat == "SUPPORT_MESSAGE" and status == "IDENTIFIABLE":
                                findings.append(
                                    ScannedFinding(sys_id, res_id, "REPORT_EXPOSED_PII", "PRESENT", fid)
                                )
                            elif cat == "DATA_FLOW" and status == "ACTIVE":
                                findings.append(
                                    ScannedFinding(sys_id, res_id, "REPORT_ACTIVE_DATA_FLOW", "ACTIVE", fid)
                                )
                            elif cat == "BACKUP_ARCHIVE" and status == "ACTIVE":
                                findings.append(
                                    ScannedFinding(sys_id, res_id, "REPORT_RESTORE_RISK", "ACTIVE", fid)
                                )
        except Exception as e:
            logger.warning("Error scanning TXT handover %s: %s", fpath, e)

    def _scan_json_export(
        self,
        fpath: Path,
        fid: str,
        ident: ResolvedIdentity,
        findings: List[ScannedFinding],
    ) -> None:
        """Parses structured JSON evidence files."""
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception:
            return

        # Case A: Service resource export
        if "service_exports" in data:
            sexp = data["service_exports"]
            # 1. Search service
            for q in sexp.get("search_service", {}).get("index_queries", []):
                if q.get("hits", {}).get("total", 0) > 0:
                    for doc in q["hits"].get("documents", []):
                        doc_id = doc.get("resource_id", q.get("resource_id"))
                        if any(
                            ident.matches_identifier(doc.get(k))
                            for k in ["email", "phone", "display_name", "customer_reference", "email_hash"]
                        ) or ident.matches_identifier(q.get("query")):
                            findings.append(
                                ScannedFinding("search_service", doc_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                            )
            # 2. Support platform tickets
            for t in sexp.get("support_platform", {}).get("tickets", []):
                if ident.matches_identifier(t.get("customer_reference")) or any(
                    ident.matches_identifier(t.get(k)) for k in ["requester_email", "requester_phone", "requester_name"]
                ):
                    if any(t.get(k) is not None for k in ["requester_email", "requester_phone", "requester_name"]):
                        findings.append(
                            ScannedFinding("support_platform", t["resource_id"], "REPORT_EXPOSED_PII", "PRESENT", fid)
                        )
            # 3. Analytics platform profiles
            for p in sexp.get("analytics_platform", {}).get("profiles", []):
                if ident.matches_identifier(p.get("customer_reference")) or any(
                    ident.matches_identifier(p.get(k)) for k in ["email", "phone", "email_hash"]
                ):
                    if any(p.get(k) is not None for k in ["customer_reference", "email", "phone", "email_hash"]):
                        findings.append(
                            ScannedFinding("analytics_platform", p["resource_id"], "REPORT_EXPOSED_PII", "PRESENT", fid)
                        )
            # 4. Integration service connectors
            for c in sexp.get("integration_service", {}).get("connectors", []):
                if ident.matches_identifier(c.get("customer_reference")) or ident.matches_identifier(c.get("customer_email")):
                    if c.get("enabled", False) is True:
                        findings.append(
                            ScannedFinding("integration_service", c["resource_id"], "REPORT_ACTIVE_DATA_FLOW", "ACTIVE", fid)
                        )
            # 5. Backup service restore entries
            for b in sexp.get("backup_service", {}).get("restore_entries", []):
                if ident.matches_identifier(b.get("customer_reference")) or ident.matches_identifier(b.get("customer_email")):
                    if b.get("restore_allowed", False) is True:
                        findings.append(
                            ScannedFinding("backup_service", b["resource_id"], "REPORT_RESTORE_RISK", "ACTIVE", fid)
                        )
            # 6. Export service customer archives
            for ex in sexp.get("export_service", {}).get("exports", []):
                if any(ident.matches_identifier(ex.get(k)) for k in ["customer_reference", "owner_email", "owner_phone"]):
                    findings.append(
                        ScannedFinding("export_service", ex["resource_id"], "REPORT_REMAINING_RECORD", "PRESENT", fid)
                    )
            # 7. Account service lookups
            for acc in sexp.get("account_service", {}).get("profile_lookups", []):
                prof = acc.get("profile") or {}
                if ident.matches_identifier(acc.get("resource_id")) or any(
                    ident.matches_identifier(prof.get(k)) for k in ["email", "phone", "customer_reference"]
                ):
                    if acc.get("status_code") == 200:
                        findings.append(
                            ScannedFinding("account_service", acc["resource_id"], "REPORT_REMAINING_RECORD", "PRESENT", fid)
                        )

        # Case B: Snapshot bundle
        elif "snapshots" in data:
            for sn in data["snapshots"]:
                dstore = sn.get("data_store")
                for rec in sn.get("records", []):
                    if ident.matches_identifier(rec.get("subject_reference")) or any(
                        ident.matches_identifier(rec.get(k)) for k in ["email", "phone", "name", "email_hash"]
                    ):
                        if dstore == "identity_service":
                            if any(rec.get(k) is not None for k in ["email", "phone", "name", "email_hash"]):
                                findings.append(
                                    ScannedFinding(dstore, rec["resource_id"], "REPORT_EXPOSED_PII", "PRESENT", fid)
                                )

        # Case C: Export jobs
        elif "jobs" in data or "records" in data:
            items = data.get("jobs", data.get("records", []))
            for item in items:
                if any(
                    ident.matches_identifier(item.get(k))
                    for k in ["user_id", "customer_reference", "email", "owner_email"]
                ):
                    sys_id = "export_service" if "export" in item.get("resource_id", "") else "account_service"
                    findings.append(
                        ScannedFinding(sys_id, item["resource_id"], "REPORT_REMAINING_RECORD", "PRESENT", fid)
                    )

    def _scan_sql_snapshot(
        self,
        fpath: Path,
        fid: str,
        ident: ResolvedIdentity,
        findings: List[ScannedFinding],
    ) -> None:
        """Executes SQL dump in in-memory SQLite and audits tables."""
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as sf:
                sql_text = sf.read()

            # Fast text search to check if any identifier exists in dump
            if not (any(e in sql_text.lower() for e in ident.emails) or ident.user_id.lower() in sql_text.lower()):
                return

            db = sqlite3.connect(":memory:")
            db.executescript(sql_text)
            cur = db.cursor()

            # Table 1: customer_data_read_replica / primary
            cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('customer_data_read_replica', 'customer_data_primary')"
            )
            if cur.fetchall():
                cur.execute(
                    "SELECT resource_id, origin_system, collection_name, record_json FROM customer_data_read_replica"
                )
                for r_id, o_sys, coll, r_json in cur.fetchall():
                    rec = json.loads(r_json)
                    doc = rec.get("document", rec)
                    if any(
                        ident.matches_identifier(doc.get(k))
                        for k in ["user_id", "customer_reference", "email", "phone", "email_hash", "display_name"]
                    ):
                        if o_sys == "analytics_platform":
                            if any(doc.get(k) is not None for k in ["user_id", "email", "phone", "customer_reference"]):
                                findings.append(
                                    ScannedFinding(o_sys, r_id, "REPORT_EXPOSED_PII", "PRESENT", fid)
                                )
                        elif o_sys in ["account_service", "search_service"]:
                            findings.append(
                                ScannedFinding(o_sys, r_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                            )

            # Table 2: search_documents_primary
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='search_documents_primary'")
            if cur.fetchall():
                cur.execute("SELECT resource_id, display_name, email FROM search_documents_primary")
                for r_id, dn, em in cur.fetchall():
                    if ident.matches_identifier(em) or ident.matches_identifier(dn):
                        findings.append(
                            ScannedFinding("search_service", r_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                        )

            # Table 3: customer_profiles_failover_replica
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='customer_profiles_failover_replica'")
            if cur.fetchall():
                cur.execute("SELECT resource_id, user_id, email, phone FROM customer_profiles_failover_replica")
                for r_id, uid, em, ph in cur.fetchall():
                    if ident.matches_identifier(uid) or ident.matches_identifier(em) or ident.matches_identifier(ph):
                        findings.append(
                            ScannedFinding("account_service", r_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                        )

            # Table 4: backup_restore_entries
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='backup_restore_entries'")
            if cur.fetchall():
                cur.execute("SELECT resource_id, customer_reference, customer_email, restore_allowed FROM backup_restore_entries")
                for r_id, cref, cem, r_allowed in cur.fetchall():
                    if ident.matches_identifier(cref) or ident.matches_identifier(cem):
                        if str(r_allowed) in ["1", "true", "True"]:
                            findings.append(
                                ScannedFinding("backup_service", r_id, "REPORT_RESTORE_RISK", "ACTIVE", fid)
                            )

            db.close()
        except Exception as e:
            logger.warning("Error parsing SQL snapshot %s: %s", fpath, e)

    def _scan_log_file(
        self,
        fpath: Path,
        fid: str,
        requested_at: str,
        audit_at: str,
        ident: ResolvedIdentity,
        findings: List[ScannedFinding],
    ) -> None:
        """Parses log file with correlation across distributed trace IDs."""
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            user_traces: Set[str] = set()

            # First pass: map trace_ids belonging to the target identity
            for line in lines:
                m_ts = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", line)
                if m_ts and (m_ts.group(1) > audit_at or m_ts.group(1) < requested_at):
                    continue
                if (
                    any(e in line.lower() for e in ident.emails)
                    or any(h in line.lower() for h in ident.email_hashes)
                    or ident.user_id.lower() in line.lower()
                ):
                    m_tr = re.search(r"trace_id=([a-zA-Z0-9_\-]+)", line)
                    if m_tr:
                        user_traces.add(m_tr.group(1))

            # Second pass: extract findings from lines matching identity or trace_id
            for line in lines:
                m_ts = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", line)
                if m_ts and (m_ts.group(1) > audit_at or m_ts.group(1) < requested_at):
                    continue

                m_tr = re.search(r"trace_id=([a-zA-Z0-9_\-]+)", line)
                trace_id = m_tr.group(1) if m_tr else None

                line_matches_user = (trace_id and trace_id in user_traces) or (
                    any(e in line.lower() for e in ident.emails)
                    or any(h in line.lower() for h in ident.email_hashes)
                    or ident.user_id.lower() in line.lower()
                )

                if line_matches_user:
                    m_res = re.search(r"resource_id=([a-zA-Z0-9_]+)", line)
                    m_svc = re.search(r"service=([a-zA-Z0-9_]+)", line)
                    if m_res and m_svc:
                        r_id = m_res.group(1)
                        s_id = m_svc.group(1)
                        if "message_pii_scan" in line or (
                            "event=support_ticket_read_completed" in line
                            and "requester_email=" in line
                            and "requester_email=null" not in line
                        ):
                            findings.append(
                                ScannedFinding("support_platform", r_id, "REPORT_EXPOSED_PII", "PRESENT", fid)
                            )
                        elif "index_query_completed" in line and ("result=hit" in line or "total_hits=1" in line):
                            findings.append(
                                ScannedFinding("search_service", r_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                            )
                        elif "restore_candidate_evaluated" in line and "deletion_block=false" in line:
                            findings.append(
                                ScannedFinding("backup_service", r_id, "REPORT_RESTORE_RISK", "ACTIVE", fid)
                            )
                        elif (
                            "connector_heartbeat" in line or "connector_config_read_completed" in line
                        ) and "enabled=true" in line:
                            findings.append(
                                ScannedFinding("integration_service", r_id, "REPORT_ACTIVE_DATA_FLOW", "ACTIVE", fid)
                            )
                        elif "contact_lookup_completed" in line and "rows=1" in line:
                            findings.append(
                                ScannedFinding("analytics_platform", r_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                            )
                        elif "event=analytics_profile_read_completed" in line and "email=" in line and "email=null" not in line:
                            findings.append(
                                ScannedFinding("analytics_platform", r_id, "REPORT_EXPOSED_PII", "PRESENT", fid)
                            )
                        elif "support_replica" in str(fpath) and (
                            "deletion_marker_check" in line and "marker_found=false" in line
                        ):
                            findings.append(
                                ScannedFinding("support_platform", r_id, "REPORT_REMAINING_RECORD", "PRESENT", fid)
                            )
        except Exception as e:
            logger.warning("Error scanning log file %s: %s", fpath, e)

    def _scan_media_file(
        self,
        fpath: Path,
        fid: str,
        ident: ResolvedIdentity,
        findings: List[ScannedFinding],
    ) -> None:
        """Extracts text from media/PDF and scans for resource references."""
        txt = self.media_reader.extract_text(fpath)
        if any(e in txt.lower() for e in ident.emails) or ident.user_id.lower() in txt.lower():
            m_sup = re.search(r"(support_\d+)", txt)
            if m_sup:
                findings.append(
                    ScannedFinding("support_platform", m_sup.group(1), "REPORT_REMAINING_RECORD", "PRESENT", fid)
                )
