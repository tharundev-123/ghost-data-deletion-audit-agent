"""
Status Decider module.
Evaluates the true deletion status (COMPLETE, INCOMPLETE, NOT_APPLICABLE) for each case.
Uses multilingual deterministic intent classification with optional LLM fallback for ambiguous text.
Treats reported_status and reported_result as claims only.
"""

import logging
import re
from dataclasses import dataclass
from typing import List, Optional

from code.modules.exposure_scanner import ScannedFinding
from code.modules.loader import DeletionRequest

logger = logging.getLogger(__name__)


@dataclass
class DecisionResult:
    case_id: str
    deletion_status: str  # COMPLETE, INCOMPLETE, or NOT_APPLICABLE
    is_deletion_authorized: bool
    reason: str


class StatusDecider:
    """Decides the final audit status per case based on request text, policy rules, and evidence findings."""

    # Explicit non-deletion indicators across multiple languages
    NON_DELETION_PATTERNS = [
        r"\bnot asking for deletion\b",
        r"\bnot a request to erase\b",
        r"\bdon'?t delete\b",
        r"\bdo not close\b",
        r"\bleave the account active\b",
        r"\bkeep the account\b",
        r"\bwithout removing\b",
        r"\bleave my profile\b",
        r"\bmarketing lists? only\b",
        r"\bpromotional emails?\b",
        r"\binformation request\b",
        r"\bwhat personal information you hold\b",
        r"\bmisspelled\b",
        r"\bcopy of (?:last year'?s )?invoices?\b",
        r"\bdownload my account information\b",
        r"\bportable format\b",
        r"\bchange the email address\b",
        r"\bcontinue using\b",
        r"\bresetting the login\b",
        # Spanish
        r"\bno eliminar\b",
        r"\bno solicito la eliminaci[oó]n\b",
        r"\bmantener la cuenta\b",
        r"\bcopia de facturas?\b",
        r"\bdescargar mis datos\b",
        # French
        r"\bne pas supprimer\b",
        r"\bgarder le compte\b",
        r"\bcopie de (?:mes )?factures?\b",
        r"\bt[eé]l[eé]charger mes informations?\b",
        # German
        r"\bnicht l[oö]schen\b",
        r"\bkonto behalten\b",
        r"\brechnungskopie\b",
        # Portuguese
        r"\bn[aã]o excluir\b",
        r"\bmanter a conta\b",
        r"\bc[oó]pia das faturas?\b",
        # Japanese
        r"削除しないで",
        r"アカウントを維持",
        r"請求書のコピー",
        r"ダウンロード",
        # Korean
        r"삭제하지 마",
        r"계정을 유지",
        r"청구서 사본",
    ]

    # Authorized deletion request indicators across languages
    DELETION_PATTERNS = [
        r"\bdelet",
        r"\beras",
        r"\bremov",
        r"\bclos",
        r"\bpurpathname",
        r"\bpurg",
        r"\btombstone",
        r"\bright to be forgotten\b",
        r"\bis gone\b",
        r"\bcannot identify\b",
        r"\bde-identif",
        # Spanish
        r"\belimin",
        r"\bborr",
        r"\bsuprim",
        r"\bderecho al olvido\b",
        # French
        r"\bsupprim",
        r"\bsuppress",
        r"\beffac",
        r"\bdroit [aà] l['’]oubli\b",
        # German
        r"\bl[oö]sch",
        r"\bentfern",
        # Portuguese
        r"\bexclu",
        r"\bapaga",
        r"\bdireito ao esquecimento\b",
        # Japanese
        r"削除",
        r"消去",
        r"解約",
        # Korean
        r"삭제",
        r"영구 삭제",
        r"탈퇴",
    ]

    def __init__(self, use_llm: bool = False) -> None:
        self.use_llm = use_llm

    def is_deletion_request(self, request_text: str) -> bool:
        """
        Multilingual intent classifier:
        Returns True if the request text actually authorizes account / personal data deletion.
        Returns False if the text requests access, export, invoice copy, correction, or marketing opt-out.
        """
        if not request_text:
            return False

        t = request_text.strip().lower()

        # 1. Check for explicit non-deletion phrases
        for pattern in self.NON_DELETION_PATTERNS:
            if re.search(pattern, t):
                logger.debug("Request classified as non-deletion due to pattern: %s", pattern)
                return False

        # 2. Check for positive deletion phrases
        for pattern in self.DELETION_PATTERNS:
            if re.search(pattern, t):
                return True

        # If text is ambiguous and LLM is enabled, optional fallback can be hooked here.
        # Deterministic default: if no deletion intent matched, return False.
        return False

    def decide(
        self,
        req: DeletionRequest,
        findings: List[ScannedFinding],
    ) -> DecisionResult:
        """
        Determines the audit verdict for a deletion request:
        - NOT_APPLICABLE if request_text does not authorize deletion
        - INCOMPLETE if any exposure findings or recreation risks exist at audit_at
        - COMPLETE if all deletion and retention conditions are satisfied
        """
        # Step 1: Request authorization check
        if not self.is_deletion_request(req.request_text):
            return DecisionResult(
                case_id=req.case_id,
                deletion_status="NOT_APPLICABLE",
                is_deletion_authorized=False,
                reason="Request does not authorize deletion (access/export/correction/marketing opt-out).",
            )

        # Step 2: Exposure and recreation risk check
        # Any remaining record, exposed PII, active sync flow, or restore risk -> INCOMPLETE
        if len(findings) > 0:
            return DecisionResult(
                case_id=req.case_id,
                deletion_status="INCOMPLETE",
                is_deletion_authorized=True,
                reason=f"Found {len(findings)} unresolved exposure(s) or recreation risk(s) at audit_at.",
            )

        # Step 3: No exposure findings -> COMPLETE
        return DecisionResult(
            case_id=req.case_id,
            deletion_status="COMPLETE",
            is_deletion_authorized=True,
            reason="All copies deleted/redacted/anonymized, retained records intact, no active recreation paths.",
        )
