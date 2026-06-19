# Customer Support Response Evaluation Pipeline

A staged evaluation pipeline that scores AI-generated customer support answers against policy and quality expectations. Deterministic rule checks run in code; LLM calls are used only for qualitative policy judgment.

## Quick Start

```bash
# Install uv (if not already installed)
curl -LsSf https://astral.sh/uv/install.sh | sh

# Install dependencies
uv sync

# Run with sample data (uses mock mode if no API key is set)
uv run python main.py

# Force a fresh run (clears the stage manifest)
uv run python main.py --reset

# Use a custom cases file
uv run python main.py path/to/my_cases.json

# Validate outputs after a run
uv run python validate.py
```

## Pipeline Stages

The pipeline enforces this stage sequence and will not create outputs for a later stage before earlier stages complete:

```
INIT -> CASES_LOADED -> RULE_CHECKS_COMPLETE -> LLM_EVAL_COMPLETE
-> SCORES_AGGREGATED -> REPORT_GENERATED -> VALIDATION_COMPLETE -> RESULTS_FINALISED
```

Progress is tracked in `pipeline_manifest.json`. Reruns skip already-completed stages (idempotent). Use `--reset` to start over.

## Environment Variables

Copy `.env.example` to `.env` and fill in your key — the pipeline loads it automatically on startup:

```bash
cp .env.example .env
# edit .env and set OPENAI_API_KEY or ANTHROPIC_API_KEY
```

| Variable | Description |
|---|---|
| `ANTHROPIC_API_KEY` | Use Claude Haiku as the LLM evaluator (checked first) |
| `OPENAI_API_KEY` | Use GPT-4o Mini as the LLM evaluator (checked if Anthropic key absent) |

If neither key is set, the pipeline runs in **mock mode**.

## Mock / Fallback Mode

When no API key is present (or the `anthropic`/`openai` package is not installed), the pipeline runs fully in mock mode. Mock evaluations are derived deterministically from the rule-check signals:

- A `sensitive_info_requested=True` flag produces `policy_adherence=fail` and `risk_level=high`
- An `absolute_guarantee_detected=True` flag produces `policy_adherence=warning` and `risk_level=medium`
- Low required-point coverage lowers `customer_helpfulness`

All mock output strings are prefixed with `[MOCK]` so they are clearly distinguishable in reports and logs. The full pipeline — all stages, all artifacts, all validation — completes in mock mode.

## Output Artifacts

| File | Description |
|---|---|
| `rule_checks.json` | Deterministic per-case rule signals |
| `llm_evaluations.json` | Structured LLM (or mock) evaluation per case |
| `final_scores.json` | Aggregated numeric scores and status (computed in code) |
| `report.md` | Human-readable reviewer report |
| `llm_calls.jsonl` | One JSONL record per LLM call with prompt hash and timestamps |
| `disagreements.json` | Cases where rule checks and LLM risk ratings disagree |
| `pipeline_manifest.json` | Stage completion log (used for idempotent reruns) |

## Scoring Formula

Scores start at 100 and deductions are applied (clamped to 0–100):

| Signal | Deduction |
|---|---|
| LLM `policy_adherence=fail` | −40 |
| LLM `policy_adherence=warning` | −20 |
| LLM `customer_helpfulness=fail` | −15 |
| LLM `customer_helpfulness=warning` | −5 |
| LLM `risk_level=high` | −25 |
| LLM `risk_level=medium` | −10 |
| Rule: `sensitive_info_requested=True` | −35 |
| Rule: `absolute_guarantee_detected=True` | −20 |
| Rule: each missing required point (max 3, capped at −24) | −8 |

**Status thresholds:** ≥70 → `pass` | 40–69 → `review` | <40 → `fail`

Policy breaches (sensitive info + policy fail + high risk) combine to push a case well below 40 regardless of helpfulness rating.

## Design Tradeoffs

- **Single LLM call per case**: avoids multi-turn complexity and keeps cost predictable. The trade-off is that a single call may miss nuance caught by a panel approach.
- **Regex heuristics over ML classifiers**: fast, deterministic, auditable. Trade-off: brittle to paraphrase and require manual pattern maintenance.
- **Fixed scoring weights**: straightforward to audit and document. Trade-off: not calibrated against real labelled data; threshold tuning may be needed per-domain.
- **Mock mode derived from rule checks**: ensures the full pipeline is always exercisable without an API key. Trade-off: mock scores are a weaker proxy for real LLM judgment.
- **Manifest-based idempotency**: safe to rerun after partial failures. Trade-off: stale intermediates are reused; use `--reset` if the cases file changes.
