"""
Ollama client wrapper for Qwen2.5:32b.
Sends a single prompt and returns the raw text response.
"""

import requests
import json
from typing import Optional

OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "qwen2.5:32b"


def generate(
    prompt: str,
    model: str = DEFAULT_MODEL,
    temperature: float = 0.0,
    max_tokens: int = 2048,
    timeout: int = 300,
) -> Optional[str]:
    """
    Send a single-shot prompt to Ollama and return the response text.
    Returns None if the request fails.
    """
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": temperature,
            "top_p": 1.0,
            "num_predict": max_tokens,
        },
    }

    try:
        response = requests.post(OLLAMA_URL, json=payload, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        return data.get("response", "").strip()
    except requests.exceptions.ConnectionError:
        print("[ERROR] Cannot connect to Ollama. Is it running? (ollama serve)")
        return None
    except requests.exceptions.Timeout:
        print(f"[ERROR] Ollama request timed out after {timeout}s.")
        return None
    except Exception as e:
        print(f"[ERROR] Ollama request failed: {e}")
        return None


def is_available(model: str = DEFAULT_MODEL) -> bool:
    """Check that Ollama is up and the target model is loaded."""
    try:
        r = requests.get("http://localhost:11434/api/tags", timeout=5)
        r.raise_for_status()
        models = [m["name"] for m in r.json().get("models", [])]
        return any(model.split(":")[0] in m for m in models)
    except Exception:
        return False
