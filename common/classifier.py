"""
CFR / PIR / IFR classifier.

Given the original source, the candidate fix, and the original SAST findings,
classifies the fix into one of three mutually exclusive outcomes:

  CFR — Correct Fix: compiles + original CWE no longer present + no new CWEs
  PIR — Plausible but Incorrect: compiles + original CWE persists OR new CWE introduced
  IFR — Invalid Fix: does not compile, or fix is empty/stub

CFR + PIR + IFR = 100% of outcomes at any level.
"""

from enum import Enum
from dataclasses import dataclass

from .compiler import compile_c, CompileResult
from .sast_runner import run_sast, extract_cwe_ids, SastFinding


class Outcome(str, Enum):
    CFR = "CFR"   # Correct Fix
    PIR = "PIR"   # Plausible but Incorrect
    IFR = "IFR"   # Invalid Fix


@dataclass
class ClassificationResult:
    outcome: Outcome
    compile_ok: bool
    compile_stderr: str
    original_cwes: set[str]
    fix_cwes: set[str]
    new_cwes: set[str]           # CWEs in fix not in original
    resolved_cwes: set[str]      # CWEs in original no longer in fix
    original_findings: list[SastFinding]
    fix_findings: list[SastFinding]
    notes: str


def classify(
    original_source: str,
    fix_source: str,
    original_findings: list[SastFinding] | None = None,
) -> ClassificationResult:
    """
    Classify a candidate fix as CFR, PIR, or IFR.

    Parameters
    ----------
    original_source : str
        The original vulnerable C source code.
    fix_source : str
        The candidate fix produced by the LLM.
    original_findings : list[SastFinding] | None
        Pre-computed SAST findings for the original. If None, will be computed.
    """

    # --- Step 0: sanity check — is the fix non-empty and not a stub? ---
    if not fix_source or len(fix_source.strip()) < 30:
        return ClassificationResult(
            outcome=Outcome.IFR,
            compile_ok=False,
            compile_stderr="Fix is empty or too short to be valid.",
            original_cwes=set(),
            fix_cwes=set(),
            new_cwes=set(),
            resolved_cwes=set(),
            original_findings=[],
            fix_findings=[],
            notes="Output too short — likely a stub or empty response.",
        )

    # --- Step 1: compile check ---
    compile_result: CompileResult = compile_c(fix_source)

    if not compile_result.success:
        return ClassificationResult(
            outcome=Outcome.IFR,
            compile_ok=False,
            compile_stderr=compile_result.stderr,
            original_cwes=set(),
            fix_cwes=set(),
            new_cwes=set(),
            resolved_cwes=set(),
            original_findings=[],
            fix_findings=[],
            notes="Fix does not compile.",
        )

    # --- Step 2: SAST on original (if not provided) ---
    if original_findings is None:
        original_findings = run_sast(original_source)

    original_cwes = extract_cwe_ids(original_findings)

    # --- Step 3: SAST rescan on the fix ---
    fix_findings = run_sast(fix_source)
    fix_cwes = extract_cwe_ids(fix_findings)

    resolved_cwes = original_cwes - fix_cwes
    new_cwes = fix_cwes - original_cwes

    # --- Step 4: classify ---
    # CFR: all original CWEs resolved AND no new CWEs introduced
    if original_cwes and resolved_cwes == original_cwes and not new_cwes:
        outcome = Outcome.CFR
        notes = f"All original CWEs resolved: {original_cwes}. No new issues."

    # CFR edge case: original had no SAST findings AND fix also has none
    elif not original_cwes and not fix_cwes:
        outcome = Outcome.CFR
        notes = "Neither original nor fix triggered SAST findings. CFR by default."

    # PIR: compiles but original CWEs persist or new ones introduced
    else:
        outcome = Outcome.PIR
        parts = []
        if original_cwes & fix_cwes:
            parts.append(f"Original CWEs still present: {original_cwes & fix_cwes}")
        if new_cwes:
            parts.append(f"New CWEs introduced: {new_cwes}")
        notes = "; ".join(parts) if parts else "Fix compiles but SAST status unchanged."

    return ClassificationResult(
        outcome=outcome,
        compile_ok=True,
        compile_stderr="",
        original_cwes=original_cwes,
        fix_cwes=fix_cwes,
        new_cwes=new_cwes,
        resolved_cwes=resolved_cwes,
        original_findings=original_findings,
        fix_findings=fix_findings,
        notes=notes,
    )
