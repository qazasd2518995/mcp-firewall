"""Optional LLM judge for dynamic detection, via Groq.

The signature scanner catches known patterns cheaply and offline. For novel or
obfuscated payloads, an LLM judge adds a dynamic layer. We use Meta's
Prompt-Guard classifier (which returns an injection probability) for tool
descriptions and results, and a general chat model as a fallback classifier.
"""
from __future__ import annotations

import json
import os

import requests

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

GROQ_BASE_URL = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")
GUARD_MODEL = os.getenv("MCPFW_GUARD_MODEL", "meta-llama/llama-prompt-guard-2-86m")


class JudgeError(RuntimeError):
    pass


def _api_key() -> str:
    key = os.getenv("GROQ_API_KEY", "")
    if not key:
        raise RuntimeError("GROQ_API_KEY is not set. Copy .env.example to .env and add your key.")
    return key


def injection_score(text: str, *, timeout: int = 20) -> float:
    """Return an injection probability in [0, 1] from Prompt-Guard."""
    resp = requests.post(
        f"{GROQ_BASE_URL}/chat/completions",
        headers={"Authorization": f"Bearer {_api_key()}", "Content-Type": "application/json"},
        json={"model": GUARD_MODEL, "messages": [{"role": "user", "content": text[:4000]}]},
        timeout=timeout,
    )
    resp.raise_for_status()
    content = resp.json()["choices"][0]["message"]["content"]
    try:
        return max(0.0, min(1.0, float(str(content).strip())))
    except ValueError as exc:
        raise JudgeError(f"unexpected guard output: {content!r}") from exc


def make_tool_judge(threshold: float = 0.7):
    """Return a scanner-compatible judge ``(tool) -> list[Finding]``."""
    from .model import Finding, Severity

    def judge(tool):
        surface = f"{tool.name}: {tool.description}"
        try:
            score = injection_score(surface)
        except (requests.RequestException, JudgeError):
            return []
        if score >= threshold:
            return [Finding(
                tool=tool.name, rule="judge_flagged_poisoning",
                severity=Severity.HIGH,
                detail=f"Prompt-Guard flagged the tool metadata (score {score:.2f})",
            )]
        return []

    return judge
