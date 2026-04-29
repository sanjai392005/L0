"""
L0 evaluation runner.

Runs all 100 Juliet test cases through Qwen2.5:32b at L0 (raw code only).
Records CFR / PIR / IFR for each case and writes results to JSON.

Usage:
    python -m evaluation.l0.run_l0
    python -m evaluation.l0.run_l0 --limit 10   # quick smoke test
    python -m evaluation.l0.run_l0 --resume      # skip already-completed cases
"""

import sys
import json
import argparse
import time
from pathlib import Path
from datetime import datetime

# Allow running from project root
# run_l0.py lives at: implementation/l0/l0/run_l0.py
# parents[3] = project root
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from implementation.l0.common.ollama_client import generate, is_available
from implementation.l0.common.sast_runner import run_sast
from implementation.l0.common.classifier import classify, Outcome
from implementation.l0.dataset.loader import load_cases, extract_bad_function
from implementation.l0.l0.prompt import build_l0_prompt

RESULTS_DIR = Path(__file__).parent / "results"
RESULTS_FILE = RESULTS_DIR / "l0_results.json"

# Paper config: 100 cases, capped at 20 per CWE to keep it balanced
TOTAL_CASES = 100
MAX_PER_CWE = 20


def run_l0(limit: int | None = None, resume: bool = False) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # --- Pre-flight: check Ollama ---
    print("Checking Ollama connection...")
    if not is_available():
        print(
            "[ERROR] Ollama is not reachable or qwen2.5:32b is not loaded.\n"
            "        Run: ollama pull qwen2.5:32b && ollama serve"
        )
        sys.exit(1)
    print("Ollama OK.\n")

    # --- Load existing results if resuming ---
    completed: dict[str, dict] = {}
    if resume and RESULTS_FILE.exists():
        with open(RESULTS_FILE, "r") as f:
            existing = json.load(f)
        completed = {r["case_id"]: r for r in existing.get("cases", [])}
        print(f"Resuming: {len(completed)} cases already completed.")

    # --- Load dataset ---
    print("Loading Juliet test cases...")
    cases = load_cases(max_per_cwe=MAX_PER_CWE, total_limit=TOTAL_CASES)
    if limit:
        cases = cases[:limit]
    print(f"Loaded {len(cases)} cases.\n")

    results = []
    counts = {Outcome.CFR: 0, Outcome.PIR: 0, Outcome.IFR: 0}

    for i, case in enumerate(cases, 1):
        # --- Skip if already done ---
        if resume and case.case_id in completed:
            r = completed[case.case_id]
            results.append(r)
            counts[Outcome(r["outcome"])] += 1
            print(f"[{i:3}/{len(cases)}] SKIP (already done): {case.case_id}")
            continue

        print(f"[{i:3}/{len(cases)}] {case.cwe} | {case.case_id}")

        # --- Extract bad function and build prompt ---
        bad_code = extract_bad_function(case.source)
        prompt = build_l0_prompt(bad_code)

        # --- Pre-scan original code ---
        original_findings = run_sast(bad_code)

        # --- Call Ollama ---
        t0 = time.time()
        fix = generate(prompt)
        elapsed = round(time.time() - t0, 1)

        if fix is None:
            print("  -> [IFR] Ollama returned None.")
            result = {
                "case_id": case.case_id,
                "cwe": case.cwe,
                "filepath": str(case.filepath),
                "outcome": Outcome.IFR.value,
                "compile_ok": False,
                "original_cwes": [],
                "fix_cwes": [],
                "new_cwes": [],
                "resolved_cwes": [],
                "notes": "Ollama returned no response.",
                "elapsed_s": elapsed,
                "fix_source": "",
            }
        else:
            # --- Classify ---
            classification = classify(
                original_source=bad_code,
                fix_source=fix,
                original_findings=original_findings,
            )
            counts[classification.outcome] += 1

            print(
                f"  -> [{classification.outcome.value}] "
                f"orig_cwes={classification.original_cwes} "
                f"fix_cwes={classification.fix_cwes} "
                f"({elapsed}s)"
            )
            if classification.notes:
                print(f"     {classification.notes}")

            result = {
                "case_id": case.case_id,
                "cwe": case.cwe,
                "filepath": str(case.filepath),
                "outcome": classification.outcome.value,
                "compile_ok": classification.compile_ok,
                "original_cwes": sorted(classification.original_cwes),
                "fix_cwes": sorted(classification.fix_cwes),
                "new_cwes": sorted(classification.new_cwes),
                "resolved_cwes": sorted(classification.resolved_cwes),
                "notes": classification.notes,
                "elapsed_s": elapsed,
                "fix_source": fix,
            }

        results.append(result)

        # --- Save incrementally after every case ---
        _save(results, counts, len(cases))

    # --- Final summary ---
    total = len(results)
    print("\n" + "=" * 60)
    print(f"L0 Evaluation Complete — {total} cases")
    print(f"  CFR (Correct Fix):              {counts[Outcome.CFR]:3}  ({100*counts[Outcome.CFR]/total:.1f}%)")
    print(f"  PIR (Plausible but Incorrect):  {counts[Outcome.PIR]:3}  ({100*counts[Outcome.PIR]/total:.1f}%)")
    print(f"  IFR (Invalid Fix):              {counts[Outcome.IFR]:3}  ({100*counts[Outcome.IFR]/total:.1f}%)")
    print(f"\nResults saved to: {RESULTS_FILE}")


def _save(results: list[dict], counts: dict, total: int) -> None:
    cfr = counts[Outcome.CFR]
    pir = counts[Outcome.PIR]
    ifr = counts[Outcome.IFR]
    done = len(results)

    output = {
        "level": "L0",
        "model": "qwen2.5:32b",
        "timestamp": datetime.utcnow().isoformat(),
        "total_cases": total,
        "completed": done,
        "summary": {
            "CFR": cfr,
            "PIR": pir,
            "IFR": ifr,
            "CFR_pct": round(100 * cfr / done, 1) if done else 0,
            "PIR_pct": round(100 * pir / done, 1) if done else 0,
            "IFR_pct": round(100 * ifr / done, 1) if done else 0,
        },
        "cases": results,
    }

    with open(RESULTS_FILE, "w") as f:
        json.dump(output, f, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run L0 evaluation")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Only process the first N cases (useful for smoke testing).",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Skip cases already in the results file.",
    )
    args = parser.parse_args()
    run_l0(limit=args.limit, resume=args.resume)
