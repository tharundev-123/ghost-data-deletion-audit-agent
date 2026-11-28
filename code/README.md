# Deletion Audit Agent — Ghost Data Still Exists

An autonomous, deterministic, ₹0-budget Deletion Audit Agent built for the **HackerRank Orchestrate (October 2026)** challenge: *Ghost Data Still Exists*.

---

## 1. What the Agent Does

When users request account and personal data deletion, backend workflows often report `COMPLETE` while personal data persists in database replicas, server logs, support attachments, export archives, or search indexes. Active synchronizations or backups can also restore deleted records.

This agent audits deletion requests against multi-source evidence as of each case's `audit_at` cutoff:
1. **Determines request authorization**: Distinguishes true deletion requests from access, marketing opt-out, or data correction requests (`NOT_APPLICABLE`).
2. **Reconstructs identity graphs**: Matches current and historical identifiers (emails, phones, hashes) to locate all user data.
3. **Identifies ghost data & recreation risks**: Finds remaining records, exposed PII, active sync flows, and unblocked backups.
4. **Plans remediation & verification**: Formulates ordered remediation plans (`FINDING` -> `REMEDIATION` -> `VERIFICATION`) and evidence-backed verification proofs.

---

## 2. Module Pipeline

The solution is organized into a modular pipeline inside `code/modules/`:

- **`loader.py`**: Loads deletion requests, user identity snapshots, identity audit logs, deletion rules, global system activities, and the evidence manifest from `dataset/`.
- **`identity_resolver.py`**: Builds an identity graph connecting stable `user_id`s with current and historical emails, phone numbers, and SHA-256 hashes.
- **`media_reader.py`**: Extracts text from images (with local Tesseract OCR and graceful fallback) and PDF documents (using pure-Python stream decoding) with disk caching.
- **`exposure_scanner.py`**: Scans SQL dumps, JSON records, log files, documents, and screenshots for user data, enforcing strict temporal validity (`requested_at <= captured_at <= audit_at`).
- **`rule_engine.py`**: Evaluates data stores against `deletion_rules.csv` to determine required treatments (`DELETE`, `REDACT`, `ANONYMIZE`, `RETAIN`). Preserves legal holds, security audit logs, and account tombstones.
- **`recreation_detector.py`**: Detects active sync flows, automated exports, and restore paths capable of recreating deleted records.
- **`status_decider.py`**: Deterministically assigns `COMPLETE`, `INCOMPLETE`, or `NOT_APPLICABLE` (with multilingual intent classification for English, Spanish, French, Japanese, etc.).
- **`remediation_planner.py`**: Generates strictly ordered action steps following challenge constraints:
  - `FINDING`: `REPORT_REMAINING_RECORD` -> `REPORT_EXPOSED_PII` -> `REPORT_ACTIVE_DATA_FLOW` -> `REPORT_RESTORE_RISK`.
  - `REMEDIATION`: `DISABLE_DATA_FLOW` -> `BLOCK_RESTORE` -> `DELETE_RECORD` -> `REDACT_RECORD` -> `ANONYMIZE_RECORD`.
  - `VERIFICATION`: `VERIFY_RECORD_ABSENT` -> `VERIFY_RECORD_PRESENT` -> `VERIFY_RECORD_REDACTED` -> `VERIFY_RECORD_ANONYMIZED` -> `VERIFY_DATA_FLOW_DISABLED` -> `VERIFY_RESTORE_BLOCKED`.
- **`output_writer.py`**: Validates schema compliance, step ordering, citation constraints, and serializes the final `output.csv`.

---

## 3. How to Run

### Run the Audit Pipeline
Generate `output.csv` for all 518 evaluation cases:
```bash
python code/main.py
```
To run 100% offline without any language model:
```bash
python code/main.py --no-llm
```
To run only on the 32 sample cases:
```bash
python code/main.py --sample --output scratch/sample_run_output.csv
```

### Run Evaluation & Invariant Checks
Validate predictions against ground truth and verify all 518-case invariants:
```bash
python code/evaluate.py --full-check --pred output.csv --sample-pred scratch/sample_run_output.csv
```

### Run Unit Tests
Execute the automated test suite covering all modules:
```bash
python -m unittest discover -s code/tests
```

---

## 4. Evaluation Approach

The system employs a dual-stage evaluation methodology:
1. **In-Sample Benchmark (32 Sample Cases)**: Evaluates status classification accuracy, finding precision/recall, remediation matching, verification matching, and sequence ordering against official ground truth.
2. **Generalization Invariant Verification (All 518 Cases)**: Automated verification ensuring zero unknown evidence citations, zero post-audit temporal leaks, zero deletion of retention-required records, and proper step structuring for all statuses.

---

## 5. Requirements & Zero-Cost Guarantee

- **Python**: Python 3.9+ standard library.
- **Dependencies**: No paid APIs, cloud services, or credit cards required.
- **Optional**: Local Tesseract OCR (if installed on the host; media_reader falls back gracefully to pure-Python parsing if absent).
- **Cost**: **₹0**. Runs entirely offline and deterministically.
