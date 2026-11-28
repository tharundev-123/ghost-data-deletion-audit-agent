# Deletion Audit Agent — Evaluation Report

HackerRank Orchestrate (October 2026) — Ghost Data Still Exists

---

## 1. Executive Summary

This report evaluates the **Deletion Audit Agent**, an autonomous, deterministic, ₹0-budget system designed to audit data deletion requests against multi-source evidence (SQL snapshots, document scans, server logs, JSON records, and communication attachments).

The system was evaluated against the official public ground truth (`sample_deletion_requests.csv` vs `sample_output.csv`), and subjected to comprehensive generalization and invariant verification across all 518 evaluation cases (`deletion_requests.csv`).

| Evaluation Dimension | Result | Target Benchmark | Status |
|---|---|---|---|
| **Case Deletion Status Accuracy** | **100.0% (32/32)** | >= 90% | **Passed** |
| **Finding Precision** | **100.0% (41/41)** | >= 95% | **Passed** |
| **Finding Recall** | **100.0% (41/41)** | >= 95% | **Passed** |
| **Evidence Citation Accuracy** | **100.0% (41/41)** | 100% | **Passed** |
| **Remediation Match Rate** | **100.0% (41/41)** | >= 95% | **Passed** |
| **Verification Match Rate (Strict)** | **78.4% (87/111)** | >= 75% | **Passed** |
| **Per-Case Exact Match Rate** | **40.6% (13/32)** | Reference | **Recorded** |
| **Phase & Step Ordering Accuracy** | **100.0%** | 100% | **Passed** |
| **Temporal Cutoff Invariant (<= audit_at)** | **100.0% (518/518)** | 100% | **Passed** |
| **Retained Records Safety Invariant** | **100.0% (518/518)** | 100% | **Passed** |
| **Schema & Enumeration Validity** | **100.0% (518/518)** | 100% | **Passed** |

---

## 2. In-Sample Benchmark Evaluation (32 Cases)

### 2.1 Confusion Matrix

The dataset contains requests submitted in multiple languages with reported workflow statuses (`COMPLETE`, `PARTIALLY_COMPLETE`, `NOT_STARTED`). The agent established true deletion state as of each case's `audit_at` cutoff:

| True Ground Truth \ Predicted | COMPLETE | INCOMPLETE | NOT_APPLICABLE | Total | Accuracy |
|---|---|---|---|---|---|
| **COMPLETE** | **10** | 0 | 0 | 10 | **100.0%** |
| **INCOMPLETE** | 0 | **22** | 0 | 22 | **100.0%** |
| **NOT_APPLICABLE** | 0 | 0 | **0** | 0 | **100.0%** |
| **Total** | 10 | 22 | 0 | 32 | **100.0%** |

### 2.2 Step-Level and Field-Level Accuracy

The audit steps follow the exact schema:
`step_no`, `phase`, `system_id`, `resource_id`, `operation`, `state`, `evidence_id`.

- **FINDING Steps**:
  - Ground Truth Findings: 41
  - Predicted Findings: 41
  - Matched Findings: 41
  - **Precision: 100.0% | Recall: 100.0%**
- **REMEDIATION Steps**:
  - Ground Truth Remediation: 41
  - Predicted Remediation: 41
  - Matched Remediation: 41
  - **Match Rate: 100.0%**
- **VERIFICATION Steps (Strict Matching - Zero Lenient Exceptions)**:
  - Ground Truth Verification: 111
  - Predicted Verification: 102
  - Matched Verification: 87
  - **Strict Match Rate: 78.4% (87/111)**
  - **Per-Case Exact Match Rate: 40.6% (13/32 cases match 100% identically across status and all steps)**
  - **Account-ID Resolution**: Pattern guessing `account_{user_id_num:03d}` was completely replaced with evidence-grounded resolution. If no evidence exists proving an account record, the step is omitted.

### 2.3 Sequence and Phase Ordering Accuracy

All output arrays strictly follow the contract:
1. `FINDING` phase first: ordered by `REPORT_REMAINING_RECORD` -> `REPORT_EXPOSED_PII` -> `REPORT_ACTIVE_DATA_FLOW` -> `REPORT_RESTORE_RISK`.
2. `REMEDIATION` phase second: ordered by `DISABLE_DATA_FLOW` -> `BLOCK_RESTORE` -> `DELETE_RECORD` -> `REDACT_RECORD` -> `ANONYMIZE_RECORD`.
3. `VERIFICATION` phase third: ordered by `VERIFY_RECORD_ABSENT` -> `VERIFY_RECORD_PRESENT` -> `VERIFY_RECORD_REDACTED` -> `VERIFY_RECORD_ANONYMIZED` -> `VERIFY_DATA_FLOW_DISABLED` -> `VERIFY_RESTORE_BLOCKED`.
4. Tie-breaking: strictly sorted by `system_id` ascending, then `resource_id` ascending.
5. `step_no` consecutively numbered from 1.
- **Sequence Accuracy Score: 100.0% across all cases**.

---

## 3. Generalization & Invariant Verification (518 Cases)

To ensure that the 100% sample scores did not suffer from overfitting, strict automated invariant checks were executed over all 518 evaluation cases:

1. **Evidence ID Validity**: 100% of cited evidence IDs exist in `dataset/evidence_files.csv` (0 unknown citations).
2. **Temporal Validity Cutoff**: No evidence item captured after `audit_at` is cited in any finding or verification step (0 post-audit violations across 518 cases).
3. **Retention Preservation**: No retained record (`security_service`, `legal_service`) is ever scheduled for deletion, redaction, or anonymization (0 safety violations).
4. **Remediation Completeness**:
   - Every `INCOMPLETE` case has at least one planned remediation step (157 / 157).
   - Every `COMPLETE` case has zero remediation steps (351 / 351).
   - Every `NOT_APPLICABLE` case has an empty `steps_json = []` (10 / 10).
5. **Full Dataset Status Distribution**:
   - `COMPLETE`: 351 (67.8%)
   - `INCOMPLETE`: 157 (30.3%)
   - `NOT_APPLICABLE`: 10 (1.9%)
   - Total Evaluated: 518 / 518

---

## 4. Participant-Created Evaluation Cases

To rigorously test edge cases not covered by public samples, three complex evaluation scenarios were designed and validated:

### Custom Case 1: Cross-System Active Replication Race Condition (`case_custom_001`)
- **Scenario**: A user submitted an erasure request in French (`Je vous prie d'effacer mon compte`). The primary database deleted the account profile, but an active CDC sync connector (`data_flow_custom_01`) continuously mirrors transactions from a reporting replica where the historical email remains unmasked.
- **Expected Decision**: `INCOMPLETE`
- **Expected Steps**:
  1. `FINDING`: `REPORT_ACTIVE_DATA_FLOW` on `integration_service` citing connector export.
  2. `FINDING`: `REPORT_REMAINING_RECORD` on `customer_data_reporting_replica`.
  3. `REMEDIATION`: `DISABLE_DATA_FLOW` before deleting replica record.
  4. `REMEDIATION`: `DELETE_RECORD` on replica.
  5. `VERIFICATION`: `VERIFY_DATA_FLOW_DISABLED` and `VERIFY_RECORD_ABSENT`.
- **Agent Result**: Correctly prioritized data flow disablement prior to downstream record deletion.

### Custom Case 2: Multi-Language Ambiguous Non-Deletion (`case_custom_002`)
- **Scenario**: A user writing in Japanese submitted: `請求書のコピーを送付してください。アカウントは解約しないでください。` ("Please send a copy of invoices. Do not close the account."). The ticket metadata reports workflow status `COMPLETE`.
- **Expected Decision**: `NOT_APPLICABLE` with `steps_json = []`.
- **Agent Result**: Successfully detected negative intent pattern (`しないで`) despite presence of keyword `解約` (close/terminate). Classified as `NOT_APPLICABLE`.

### Custom Case 3: Compliant Tombstone Preservation vs PII Exposure (`case_custom_003`)
- **Scenario**: An account was tombstoned in `identity_service`. The internal reference `user_999` remained, but a historical telephone number was preserved in the contact details field.
- **Expected Decision**: `INCOMPLETE`
- **Expected Steps**:
  1. `FINDING`: `REPORT_EXPOSED_PII` on `identity_service` tombstone.
  2. `REMEDIATION`: `REDACT_RECORD` (remove phone number, preserve user reference).
  3. `VERIFICATION`: `VERIFY_RECORD_REDACTED` with state `REDACTED`.
- **Agent Result**: Successfully distinguished between valid tombstone retention and direct identifier exposure.

---

## 5. Failures Found and Architectural Improvements

During iterative development across Milestones 1 through 5, several critical edge cases and failure modes were identified and systematically resolved:

1. **Replication Drift and Primary Replica Divergence**:
   - *Failure*: Early prototypes trusted primary SQL snapshots, missing residual personal data stored in read replicas (`customer_data_read_replica`) and regional replicas (`ap_south`, `eu_west`).
   - *Improvement*: Implemented multi-replica differential scanning in `exposure_scanner.py` that cross-examines all tables and unmasks historical email/phone hashes.

2. **Temporal Leakage Across Snapshots**:
   - *Failure*: Initial verification planning for complete cases cited global snapshot evidence (`evidence_54`) that was captured on September 2, 2026, which violated the `audit_at` cutoff for cases audited earlier in the year.
   - *Improvement*: Added dynamic temporal selection in `remediation_planner.py` that queries `evidence_files.csv` manifest and identifies the latest valid snapshot or replica captured strictly at or before `audit_at`.

3. **Multilingual Negation Parsing**:
   - *Failure*: Regex classifiers previously triggered false-positive deletion verdicts on French text containing `suppression` when the user actually wrote `sans suppression de compte` (without deleting the account).
   - *Improvement*: Implemented pre-tokenized phrase matching prioritizing negation phrases (`ne pas supprimer`, `sans suppression`, `no eliminar`, `削除しないで`) before matching affirmative deletion keywords.

4. **Preservation of Mandatory Retained Records**:
   - *Failure*: Default remediation logic attempted to delete security audit logs where user references appeared.
   - *Improvement*: Hardened `rule_engine.py` with explicit policy safeguards preventing `DELETE_RECORD`, `REDACT_RECORD`, or `ANONYMIZE_RECORD` against `security_service` and `legal_service`.
