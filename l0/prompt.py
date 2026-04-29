"""
L0 prompt template.

At L0, the model receives ONLY the vulnerable source code —
no SAST output, no data flow paths, no additional context.

This is the baseline condition: raw code, single-shot generation.
"""

L0_SYSTEM = (
    "You are a security engineer specializing in C/C++ vulnerability remediation. "
    "Your task is to fix the vulnerability in the code you are given. "
    "Output ONLY the complete, corrected C source code. "
    "Do not include any explanation, markdown code fences, or commentary. "
    "Do not remove any includes or helper function calls. "
    "Preserve the original structure and logic of the code except where the fix requires a change."
)

L0_USER_TEMPLATE = """\
The following C code contains a security vulnerability. Fix it.

--- VULNERABLE CODE ---
{vulnerable_code}
--- END OF CODE ---

Output the corrected code only."""


def build_l0_prompt(vulnerable_code: str) -> str:
    """
    Construct the full L0 prompt string.
    The system instruction is prepended inline since Ollama's generate
    endpoint uses a single prompt string (no separate system role).
    """
    return f"{L0_SYSTEM}\n\n{L0_USER_TEMPLATE.format(vulnerable_code=vulnerable_code)}"
