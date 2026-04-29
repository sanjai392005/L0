"""
Juliet dataset loader.

Loads C test case files from the target CWE directories.
Each loaded case contains the full file source and metadata.

Target CWEs (from paper methodology):
  CWE-190  Integer Overflow
  CWE-122  Heap Buffer Overflow
  CWE-416  Use After Free
  CWE-606  Unchecked Loop Condition
  CWE-789  Unrestricted Memory Allocation

We deliberately exclude CWE-476 (Null Pointer Dereference) as it produces
trivially solvable cases the model resolves from training memory alone.
"""

import os
import random
from dataclasses import dataclass, field
from pathlib import Path

# Map CWE ID -> directory name in Juliet testcases/
CWE_DIRS = {
    "CWE-190": "CWE190_Integer_Overflow",
    "CWE-122": "CWE122_Heap_Based_Buffer_Overflow",
    "CWE-416": "CWE416_Use_After_Free",
    "CWE-606": "CWE606_Unchecked_Loop_Condition",
    "CWE-789": "CWE789_Uncontrolled_Mem_Alloc",
}

# Default Juliet testcases root
# loader.py lives at: implementation/l0/dataset/loader.py
# parents[0] = implementation/l0/dataset
# parents[1] = implementation/l0
# parents[2] = implementation
# parents[3] = project root (cve_llm)
DEFAULT_JULIET_ROOT = Path(__file__).resolve().parents[3] / "datasets" / "C" / "testcases"


@dataclass
class TestCase:
    case_id: str          # e.g. "CWE190__char_fscanf_add_01"
    cwe: str              # e.g. "CWE-190"
    filepath: Path
    source: str           # full file contents


def load_cases(
    juliet_root: Path = DEFAULT_JULIET_ROOT,
    target_cwes: list[str] | None = None,
    max_per_cwe: int | None = None,
    total_limit: int | None = None,
    seed: int = 42,
) -> list[TestCase]:
    """
    Recursively find all .c files under the target CWE directories,
    load their source, and return a list of TestCase objects.

    Parameters
    ----------
    juliet_root : Path
        Path to the Juliet testcases/ directory.
    target_cwes : list[str] | None
        CWE IDs to include. Defaults to all five target CWEs.
    max_per_cwe : int | None
        Cap the number of cases per CWE to balance the sample.
    total_limit : int | None
        If set, randomly sample this many cases total after per-CWE capping.
    seed : int
        Random seed for reproducibility.
    """
    rng = random.Random(seed)

    if target_cwes is None:
        target_cwes = list(CWE_DIRS.keys())

    cases: list[TestCase] = []

    for cwe in target_cwes:
        dirname = CWE_DIRS.get(cwe)
        if not dirname:
            print(f"[WARN] Unknown CWE: {cwe}, skipping.")
            continue

        cwe_dir = juliet_root / dirname
        if not cwe_dir.exists():
            print(f"[WARN] Directory not found: {cwe_dir}, skipping.")
            continue

        cwe_files: list[Path] = sorted(cwe_dir.rglob("*.c"))

        if max_per_cwe is not None:
            rng.shuffle(cwe_files)
            cwe_files = cwe_files[:max_per_cwe]

        for fpath in cwe_files:
            try:
                source = fpath.read_text(encoding="utf-8", errors="replace")
            except Exception as e:
                print(f"[WARN] Could not read {fpath}: {e}")
                continue

            # Build a readable case_id from the filename
            case_id = f"{cwe}__{fpath.stem.replace(dirname + '_', '')}"

            cases.append(TestCase(
                case_id=case_id,
                cwe=cwe,
                filepath=fpath,
                source=source,
            ))

    # Final random sub-sample if requested
    if total_limit is not None and len(cases) > total_limit:
        rng.shuffle(cases)
        cases = cases[:total_limit]

    return cases


def extract_bad_function(source: str) -> str:
    """
    Extract only the code guarded by #ifndef OMITBAD ... #endif.
    This isolates the vulnerable function the LLM needs to fix.

    If the guard is not found, returns the full source.
    """
    lines = source.splitlines(keepends=True)
    inside = False
    bad_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped == "#ifndef OMITBAD":
            inside = True
            continue
        if inside and stripped == "#endif /* OMITBAD */":
            break
        if inside:
            bad_lines.append(line)

    return "".join(bad_lines).strip() if bad_lines else source
