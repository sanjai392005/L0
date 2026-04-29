"""
Compiler wrapper using GCC.
Checks whether a given C source string compiles successfully.
"""

import subprocess
import tempfile
import os
from dataclasses import dataclass


@dataclass
class CompileResult:
    success: bool
    stderr: str


def compile_c(
    source: str,
    extra_flags: list[str] | None = None,
) -> CompileResult:
    """
    Write source to a temp file and attempt to compile it with GCC.
    Uses -fsyntax-only for a fast compile check (no linking needed).
    Returns CompileResult indicating success and any compiler stderr.
    """
    flags = extra_flags or []

    with tempfile.NamedTemporaryFile(
        suffix=".c",
        mode="w",
        delete=False,
        encoding="utf-8",
    ) as f:
        f.write(source)
        tmp_path = f.name

    try:
        result = subprocess.run(
            ["gcc", "-fsyntax-only", "-w", *flags, tmp_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return CompileResult(
            success=result.returncode == 0,
            stderr=result.stderr.strip(),
        )
    except subprocess.TimeoutExpired:
        return CompileResult(success=False, stderr="Compilation timed out.")
    except Exception as e:
        return CompileResult(success=False, stderr=str(e))
    finally:
        os.unlink(tmp_path)
