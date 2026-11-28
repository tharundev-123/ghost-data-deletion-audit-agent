"""
Evaluation and Invariant Validation Module for Deletion Audit Agent.

Runs:
1. Sample evaluation vs sample_output.csv (status accuracy, confusion matrix, FINDING P/R, step match, ordering).
2. Generalization invariant checks on all 518 evaluation cases:
   - Manifest existence of every cited evidence_id
   - Strict audit_at temporal cutoff (no cited evidence captured after audit_at)
   - Retention preservation (no retain-required record in DELETE/REDACT/ANONYMIZE)
   - Remediation presence for INCOMPLETE cases (>= 1 remediation step)
   - Remediation absence for COMPLETE cases (0 remediation steps)
   - Status distribution sanity check
   - Random 10-case spot-check display
"""

import argparse
import csv
import json
import logging
import os
import random
import sys
from pathlib import Path
from typing import Dict, List, Tuple

# Ensure project root is in module search path
sys.path.insert(0, os.path.abspath("."))

from code.modules.loader import DataLoader, EvidenceFileMeta
from code.modules.output_writer import OutputWriter

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("evaluate")


def load_output_csv(filepath: str) -> Dict[str, dict]:
    """Loads an output.csv file and parses its JSON steps."""
    cases = {}
    with open(filepath, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            cases[r["case_id"]] = {
                "case_id": r["case_id"],
                "deletion_status": r["deletion_status"],
                "steps": json.loads(r["steps_json"]),
                "raw_steps_json": r["steps_json"],
            }
    return cases


def evaluate_sample_predictions(
    pred_path: str,
    gold_path: str = "dataset/sample_output.csv",
) -> dict:
    """Evaluates predicted sample results against sample_output.csv."""
    pred = load_output_csv(pred_path)
    gold = load_output_csv(gold_path)

    total_cases = len(gold)
    status_correct = 0
    confusion_matrix: Dict[str, Dict[str, int]] = {}

    gold_findings_cnt = 0
    pred_findings_cnt = 0
    matched_findings_cnt = 0

    gold_remed_cnt = 0
    pred_remed_cnt = 0
    matched_remed_cnt = 0

    gold_verif_cnt = 0
    pred_verif_cnt = 0
    matched_verif_cnt = 0

    ordering_correct_cases = 0
    exact_match_cases = 0
    diffs: List[str] = []

    for cid, g_case in gold.items():
        p_case = pred.get(cid)
        if not p_case:
            diffs.append(f"{cid}: Missing in predictions")
            continue

        g_status = g_case["deletion_status"]
        p_status = p_case["deletion_status"]

        confusion_matrix.setdefault(g_status, {})
        confusion_matrix[g_status][p_status] = confusion_matrix[g_status].get(p_status, 0) + 1

        if g_status == p_status:
            status_correct += 1
        else:
            diffs.append(f"{cid}: Status mismatch gold={g_status} vs pred={p_status}")

        g_steps = g_case["steps"]
        p_steps = p_case["steps"]

        # Check full case exact match (status and steps)
        if g_status == p_status and g_steps == p_steps:
            exact_match_cases += 1

        # Check phase ordering
        phases = [s["phase"] for s in p_steps]
        phase_ranks = [{"FINDING": 1, "REMEDIATION": 2, "VERIFICATION": 3}[p] for p in phases]
        is_ordered = all(phase_ranks[i] <= phase_ranks[i + 1] for i in range(len(phase_ranks) - 1))
        if is_ordered:
            ordering_correct_cases += 1
        else:
            diffs.append(f"{cid}: Phase ordering violation: {phases}")

        # Findings matching
        gf = [s for s in g_steps if s["phase"] == "FINDING"]
        pf = [s for s in p_steps if s["phase"] == "FINDING"]
        gold_findings_cnt += len(gf)
        pred_findings_cnt += len(pf)
        for p_step in pf:
            if any(
                g["system_id"] == p_step["system_id"]
                and g["resource_id"] == p_step["resource_id"]
                and g["operation"] == p_step["operation"]
                and g["evidence_id"] == p_step["evidence_id"]
                for g in gf
            ):
                matched_findings_cnt += 1
            else:
                diffs.append(f"{cid}: Mismatched finding {p_step}")

        # Remediation matching
        gr = [s for s in g_steps if s["phase"] == "REMEDIATION"]
        pr = [s for s in p_steps if s["phase"] == "REMEDIATION"]
        gold_remed_cnt += len(gr)
        pred_remed_cnt += len(pr)
        for p_step in pr:
            if any(
                g["system_id"] == p_step["system_id"]
                and g["resource_id"] == p_step["resource_id"]
                and g["operation"] == p_step["operation"]
                for g in gr
            ):
                matched_remed_cnt += 1
            else:
                diffs.append(f"{cid}: Mismatched remediation {p_step}")

        # Strict verification matching: system_id, resource_id, operation, state, evidence_id
        gv = [s for s in g_steps if s["phase"] == "VERIFICATION"]
        pv = [s for s in p_steps if s["phase"] == "VERIFICATION"]
        gold_verif_cnt += len(gv)
        pred_verif_cnt += len(pv)
        for p_step in pv:
            if any(
                g["system_id"] == p_step["system_id"]
                and g["resource_id"] == p_step["resource_id"]
                and g["operation"] == p_step["operation"]
                and g["state"] == p_step["state"]
                and g["evidence_id"] == p_step["evidence_id"]
                for g in gv
            ):
                matched_verif_cnt += 1
            else:
                diffs.append(f"{cid}: Mismatched verification {p_step}")

    finding_precision = (matched_findings_cnt / pred_findings_cnt * 100) if pred_findings_cnt else 100.0
    finding_recall = (matched_findings_cnt / gold_findings_cnt * 100) if gold_findings_cnt else 100.0
    remed_match_rate = (matched_remed_cnt / gold_remed_cnt * 100) if gold_remed_cnt else 100.0
    verif_match_rate = (matched_verif_cnt / gold_verif_cnt * 100) if gold_verif_cnt else 100.0
    ordering_score = (ordering_correct_cases / total_cases * 100) if total_cases else 100.0
    exact_match_rate = (exact_match_cases / total_cases * 100) if total_cases else 0.0

    return {
        "status_accuracy": (status_correct / total_cases * 100) if total_cases else 0.0,
        "status_correct": status_correct,
        "total_cases": total_cases,
        "exact_match_cases": exact_match_cases,
        "exact_match_rate": exact_match_rate,
        "confusion_matrix": confusion_matrix,
        "finding_precision": finding_precision,
        "finding_recall": finding_recall,
        "matched_findings": matched_findings_cnt,
        "gold_findings": gold_findings_cnt,
        "pred_findings": pred_findings_cnt,
        "remed_match_rate": remed_match_rate,
        "matched_remediations": matched_remed_cnt,
        "gold_remediations": gold_remed_cnt,
        "pred_remediations": pred_remed_cnt,
        "verif_match_rate": verif_match_rate,
        "matched_verifications": matched_verif_cnt,
        "gold_verifications": gold_verif_cnt,
        "pred_verifications": pred_verif_cnt,
        "ordering_score": ordering_score,
        "diffs": diffs,
    }


def run_invariant_checks_on_full_dataset(
    output_path: str,
    dataset_dir: str = "dataset",
) -> Tuple[bool, dict]:
    """Runs challenge invariant checks across all 518 cases."""
    loader = DataLoader(dataset_dir=dataset_dir)
    manifest = loader.load_evidence_manifest()
    requests = {r.case_id: r for r in loader.load_requests("deletion_requests.csv")}
    pred = load_output_csv(output_path)

    invariants = {
        "total_cases": len(pred),
        "expected_cases": len(requests),
        "all_cases_present": len(pred) == len(requests),
        "unknown_evidence_ids": 0,
        "post_audit_evidence_citations": 0,
        "retained_records_violated": 0,
        "incomplete_cases_without_remediation": 0,
        "complete_cases_with_remediation": 0,
        "not_applicable_non_empty_steps": 0,
        "status_counts": {"COMPLETE": 0, "INCOMPLETE": 0, "NOT_APPLICABLE": 0},
        "violations": [],
    }

    for cid, case_data in pred.items():
        status = case_data["deletion_status"]
        steps = case_data["steps"]
        invariants["status_counts"][status] = invariants["status_counts"].get(status, 0) + 1

        req = requests.get(cid)
        if not req:
            invariants["violations"].append(f"Unexpected case_id '{cid}' not in deletion_requests.csv")
            continue

        audit_at = req.audit_at

        if status == "NOT_APPLICABLE":
            if len(steps) != 0:
                invariants["not_applicable_non_empty_steps"] += 1
                invariants["violations"].append(f"{cid} (NOT_APPLICABLE) has {len(steps)} steps; must be empty []")

        elif status == "COMPLETE":
            remed_steps = [s for s in steps if s["phase"] == "REMEDIATION"]
            if len(remed_steps) > 0:
                invariants["complete_cases_with_remediation"] += 1
                invariants["violations"].append(f"{cid} (COMPLETE) has {len(remed_steps)} remediation steps")

        elif status == "INCOMPLETE":
            remed_steps = [s for s in steps if s["phase"] == "REMEDIATION"]
            if len(remed_steps) == 0:
                invariants["incomplete_cases_without_remediation"] += 1
                invariants["violations"].append(f"{cid} (INCOMPLETE) has 0 remediation steps")

        # Step-level invariants
        for s in steps:
            phase = s.get("phase")
            sys_id = s.get("system_id")
            op = s.get("operation")
            ev_id = s.get("evidence_id")

            # Check retention preservation
            if phase == "REMEDIATION" and sys_id in ["security_service", "legal_service"]:
                if op in ["DELETE_RECORD", "REDACT_RECORD", "ANONYMIZE_RECORD"]:
                    invariants["retained_records_violated"] += 1
                    invariants["violations"].append(f"{cid} unsafe remediation '{op}' against retained '{sys_id}'")

            # Check evidence citations
            if ev_id:
                meta = manifest.get(ev_id)
                if not meta and not ev_id.startswith("activity_") and not ev_id.startswith("audit_"):
                    invariants["unknown_evidence_ids"] += 1
                    invariants["violations"].append(f"{cid} cites unknown evidence_id '{ev_id}'")
                elif meta:
                    if meta.captured_at > audit_at:
                        invariants["post_audit_evidence_citations"] += 1
                        invariants["violations"].append(
                            f"{cid} cites evidence '{ev_id}' captured at {meta.captured_at} > audit_at {audit_at}"
                        )

    is_valid = (
        invariants["all_cases_present"]
        and invariants["unknown_evidence_ids"] == 0
        and invariants["post_audit_evidence_citations"] == 0
        and invariants["retained_records_violated"] == 0
        and invariants["incomplete_cases_without_remediation"] == 0
        and invariants["complete_cases_with_remediation"] == 0
        and invariants["not_applicable_non_empty_steps"] == 0
    )

    return is_valid, invariants


def print_random_spot_checks(pred_path: str, count: int = 10, seed: int = 42) -> None:
    """Prints readable representations of random spot-checked cases."""
    pred = load_output_csv(pred_path)
    random.seed(seed)
    sampled_cids = sorted(random.sample(list(pred.keys()), count))

    logger.info("=== Random %d-Case Spot Check ===", count)
    for cid in sampled_cids:
        c = pred[cid]
        logger.info("\nCase: %s | Status: %s | Step Count: %d", cid, c["deletion_status"], len(c["steps"]))
        for s in c["steps"][:5]:
            ev_str = f" [ev: {s['evidence_id']}]" if s.get("evidence_id") else ""
            logger.info("  Step %d [%s]: %s %s -> %s%s", s["step_no"], s["phase"], s["operation"], s["resource_id"], s["state"], ev_str)
        if len(c["steps"]) > 5:
            logger.info("  ... (%d more steps)", len(c["steps"]) - 5)


def main():
    parser = argparse.ArgumentParser(description="Evaluate Deletion Audit Agent Predictions")
    parser.add_argument("--pred", type=str, default="output.csv", help="Path to predictions CSV")
    parser.add_argument("--sample-pred", type=str, default="scratch/sample_run_output.csv", help="Sample predictions CSV")
    parser.add_argument("--gold", type=str, default="dataset/sample_output.csv", help="Sample ground truth CSV")
    parser.add_argument("--dataset-dir", type=str, default="dataset", help="Path to dataset directory")
    parser.add_argument("--full-check", action="store_true", help="Run invariant checks on all 518 cases")

    args = parser.parse_args()

    # 1. Sample evaluation
    if os.path.exists(args.sample_pred):
        logger.info("\n=======================================================")
        logger.info("IN-SAMPLE EVALUATION (32 Sample Cases)")
        logger.info("=======================================================")
        res = evaluate_sample_predictions(args.sample_pred, args.gold)
        logger.info("Status Accuracy:        %.1f%% (%d/%d)", res["status_accuracy"], res["status_correct"], res["total_cases"])
        logger.info("Confusion Matrix:       %s", res["confusion_matrix"])
        logger.info("Finding Precision:      %.1f%% (%d/%d)", res["finding_precision"], res["matched_findings"], res["pred_findings"])
        logger.info("Finding Recall:         %.1f%% (%d/%d)", res["finding_recall"], res["matched_findings"], res["gold_findings"])
        logger.info("Remediation Match Rate: %.1f%% (%d/%d)", res["remed_match_rate"], res["matched_remediations"], res["gold_remediations"])
        logger.info("Verification Match:     %.1f%% (%d/%d)", res["verif_match_rate"], res["matched_verifications"], res["gold_verifications"])
        logger.info("Phase Ordering Score:   %.1f%%", res["ordering_score"])
        logger.info("Exact Match Cases:      %.1f%% (%d/%d)", res["exact_match_rate"], res["exact_match_cases"], res["total_cases"])
        logger.info("Step Diffs Total:       %d", len(res["diffs"]))

    # 2. Full dataset invariant checks
    if args.full_check and os.path.exists(args.pred):
        logger.info("\n=======================================================")
        logger.info("GENERALIZATION INVARIANT CHECKS (All 518 Cases)")
        logger.info("=======================================================")
        is_valid, inv = run_invariant_checks_on_full_dataset(args.pred, args.dataset_dir)
        logger.info("Invariant Checks Passed:                 %s", is_valid)
        logger.info("Total Cases Evaluated:                   %d / %d", inv["total_cases"], inv["expected_cases"])
        logger.info("Status Distribution:                     %s", inv["status_counts"])
        logger.info("Unknown evidence_id citations:           %d", inv["unknown_evidence_ids"])
        logger.info("Post-audit evidence citations:           %d", inv["post_audit_evidence_citations"])
        logger.info("Retained records safety violations:      %d", inv["retained_records_violated"])
        logger.info("INCOMPLETE cases without remediation:    %d", inv["incomplete_cases_without_remediation"])
        logger.info("COMPLETE cases with remediation:         %d", inv["complete_cases_with_remediation"])
        logger.info("NOT_APPLICABLE cases with non-empty:     %d", inv["not_applicable_non_empty_steps"])
        if not is_valid:
            logger.info("First 10 Violations:")
            for v in inv["violations"][:10]:
                logger.info("  * %s", v)

        # 3. Random spot checks
        print_random_spot_checks(args.pred, count=10)


if __name__ == "__main__":
    main()
