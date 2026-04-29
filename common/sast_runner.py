"""
SAST runner using cppcheck.

Runs cppcheck on a given C source string and returns the list of
findings as (id, severity, message) tuples.

We use cppcheck because it is:
  - free and CLI-driven
  - CWE-aware (--enable=all reports CWE IDs in XML output)
  - already installed at /usr/bin/cppcheck
"""

import subprocess
import tempfile
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass


@dataclass
class SastFinding:
    cwe: str          # e.g. "CWE-190" or "" if not mapped
    rule_id: str      # cppcheck's internal id, e.g. "integerOverflow"
    severity: str     # error / warning / style / performance
    message: str
    line: int


def run_sast(source: str) -> list[SastFinding]:
    """
    Write source to a temp file, run cppcheck with XML output,
    and return a list of SastFinding objects.
    """
    with tempfile.NamedTemporaryFile(
        suffix=".c",
        mode="w",
        delete=False,
        encoding="utf-8",
    ) as f:
        f.write(source)
        tmp_path = f.name

    findings: list[SastFinding] = []

    try:
        result = subprocess.run(
            [
                "cppcheck",
                "--enable=all",
                "--inconclusive",
                "--xml",
                "--xml-version=2",
                "--suppress=missingIncludeSystem",
                "--suppress=unusedFunction",
                tmp_path,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )

        # cppcheck writes XML to stderr
        xml_output = result.stderr.strip()
        if not xml_output:
            return findings

        root = ET.fromstring(xml_output)
        for error in root.iter("error"):
            cwe_raw = error.get("cwe", "")
            cwe = f"CWE-{cwe_raw}" if cwe_raw else ""
            rule_id = error.get("id", "")
            severity = error.get("severity", "")
            msg = error.get("msg", "")

            # Get line from first <location> child
            location = error.find("location")
            line = int(location.get("line", 0)) if location is not None else 0

            findings.append(SastFinding(
                cwe=cwe,
                rule_id=rule_id,
                severity=severity,
                message=msg,
                line=line,
            ))

    except subprocess.TimeoutExpired:
        print("[SAST] cppcheck timed out.")
    except ET.ParseError as e:
        print(f"[SAST] XML parse error: {e}")
    except Exception as e:
        print(f"[SAST] Unexpected error: {e}")
    finally:
        os.unlink(tmp_path)

    return findings


def extract_cwe_ids(findings: list[SastFinding]) -> set[str]:
    """Return the set of CWE IDs from a finding list, e.g. {'CWE-190'}."""
    return {f.cwe for f in findings if f.cwe}
