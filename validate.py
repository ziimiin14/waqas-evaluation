"""
Standalone validation script for the evaluation pipeline.

Checks:
  1. All required artifacts exist
  2. Every JSON file parses cleanly
  3. One LLM evaluation record exists per case in cases.json
  4. Final scores are in [0, 100] and use a valid status enum
  5. report.md was generated after prior stages (via pipeline_manifest.json)
  6. LLM call log entries match the case IDs in llm_evaluations.json
  7. pipeline_manifest.json reflects a completed run

Usage:
  python validate.py
  python validate.py --cases path/to/cases.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REQUIRED_ARTIFACTS = [
    "cases.json",
    "rule_checks.json",
    "llm_evaluations.json",
    "final_scores.json",
    "report.md",
    "llm_calls.jsonl",
    "pipeline_manifest.json",
]

STAGE_ORDER = [
    "INIT",
    "CASES_LOADED",
    "RULE_CHECKS_COMPLETE",
    "LLM_EVAL_COMPLETE",
    "SCORES_AGGREGATED",
    "REPORT_GENERATED",
    "VALIDATION_COMPLETE",
    "RESULTS_FINALISED",
]

REPORT_STAGE = "REPORT_GENERATED"
PRECEDING_REPORT = [s for s in STAGE_ORDER if STAGE_ORDER.index(s) < STAGE_ORDER.index(REPORT_STAGE)]

VALID_TRISTATE = {"pass", "warning", "fail"}
VALID_RISK = {"low", "medium", "high"}
VALID_STATUS = {"pass", "review", "fail"}


def check(condition: bool, message: str, errors: list[str]) -> None:
    if not condition:
        errors.append(message)


def load_json(path: str) -> tuple[object, str | None]:
    try:
        return json.loads(Path(path).read_text()), None
    except json.JSONDecodeError as exc:
        return None, f"{path}: invalid JSON — {exc}"
    except FileNotFoundError:
        return None, f"{path}: file not found"


def validate(cases_path: str = "cases.json") -> list[str]:
    errors: list[str] = []

    # 1. Required artifacts exist
    for artifact in REQUIRED_ARTIFACTS:
        target = cases_path if artifact == "cases.json" else artifact
        if not Path(target).exists():
            errors.append(f"MISSING artifact: {target}")

    # Load and parse JSON artifacts
    cases, err = load_json(cases_path)
    if err:
        errors.append(err)
        return errors  # Can't continue without cases
    assert isinstance(cases, list)

    rule_checks, err = load_json("rule_checks.json")
    if err:
        errors.append(err)

    llm_evals, err = load_json("llm_evaluations.json")
    if err:
        errors.append(err)

    final_scores, err = load_json("final_scores.json")
    if err:
        errors.append(err)

    manifest, err = load_json("pipeline_manifest.json")
    if err:
        errors.append(err)

    # Parse llm_calls.jsonl
    llm_calls: list[dict] = []
    if Path("llm_calls.jsonl").exists():
        for i, line in enumerate(Path("llm_calls.jsonl").read_text().splitlines(), 1):
            if not line.strip():
                continue
            try:
                llm_calls.append(json.loads(line))
            except json.JSONDecodeError as exc:
                errors.append(f"llm_calls.jsonl line {i}: invalid JSON — {exc}")

    case_ids = {c["case_id"] for c in cases}

    # 2. One LLM evaluation per case
    if isinstance(llm_evals, list):
        eval_ids = {e["case_id"] for e in llm_evals}
        check(
            case_ids == eval_ids,
            f"LLM eval count mismatch — cases: {sorted(case_ids)}, evals: {sorted(eval_ids)}",
            errors,
        )
        check(
            len(llm_evals) == len(cases),
            f"Duplicate LLM evals: {len(llm_evals)} records for {len(cases)} cases",
            errors,
        )

        # Validate each LLM eval record structure
        for record in llm_evals:
            cid = record.get("case_id", "<unknown>")
            check(record.get("policy_adherence") in VALID_TRISTATE, f"{cid}: invalid policy_adherence", errors)
            check(record.get("customer_helpfulness") in VALID_TRISTATE, f"{cid}: invalid customer_helpfulness", errors)
            check(record.get("risk_level") in VALID_RISK, f"{cid}: invalid risk_level", errors)
            check(isinstance(record.get("reasoning"), list), f"{cid}: reasoning must be a list", errors)
            check(isinstance(record.get("policy_violations"), list), f"{cid}: policy_violations must be a list", errors)

    # 3. Final scores computed in code (deterministic fields present, sane values)
    if isinstance(final_scores, list):
        score_ids = {s["case_id"] for s in final_scores}
        check(case_ids == score_ids, f"Final score case mismatch: {case_ids ^ score_ids}", errors)

        for s in final_scores:
            cid = s.get("case_id", "<unknown>")
            score = s.get("final_score")
            check(isinstance(score, (int, float)), f"{cid}: final_score must be numeric", errors)
            if isinstance(score, (int, float)):
                check(0 <= score <= 100, f"{cid}: final_score {score} out of [0, 100]", errors)
            check(s.get("final_status") in VALID_STATUS, f"{cid}: invalid final_status", errors)
            check(isinstance(s.get("score_explanation"), list), f"{cid}: score_explanation must be a list", errors)

    # 4. report.md generated after prior stages
    if isinstance(manifest, dict):
        stages_done = set(manifest.get("stages", {}).keys())
        for prereq in PRECEDING_REPORT:
            check(
                prereq in stages_done,
                f"report.md exists but stage {prereq!r} is not marked complete in manifest",
                errors,
            )
        check(
            "RESULTS_FINALISED" in stages_done,
            "Pipeline not fully complete — RESULTS_FINALISED not in manifest",
            errors,
        )

    # 5. LLM call log entries match eval records
    if llm_calls and isinstance(llm_evals, list):
        log_case_ids = {r["case_id"] for r in llm_calls}
        check(
            case_ids == log_case_ids,
            f"LLM call log case mismatch: log has {sorted(log_case_ids)}, expected {sorted(case_ids)}",
            errors,
        )
        required_log_fields = {"stage", "case_id", "timestamp", "provider", "model", "prompt_hash", "input_artifacts", "output_artifact"}
        for entry in llm_calls:
            missing = required_log_fields - set(entry.keys())
            if missing:
                errors.append(f"llm_calls.jsonl entry for {entry.get('case_id')!r}: missing fields {missing}")

    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate evaluation pipeline outputs")
    parser.add_argument("--cases", default="cases.json", help="Path to cases.json")
    args = parser.parse_args()

    print(f"Validating pipeline outputs (cases: {args.cases})...")
    errors = validate(args.cases)

    if errors:
        print(f"\n[FAIL] {len(errors)} validation error(s):")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    else:
        print("[PASS] All validation checks passed.")
        sys.exit(0)


if __name__ == "__main__":
    main()
