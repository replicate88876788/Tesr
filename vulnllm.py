"""VulnLLM-R-7B: نموذج AI مفتوح المصدر لكشف الثغرات يعمل محليًا داخل الوكيل.

اجتاز بروتوكول الاختبار 6/6 (اكتشاف الكود المصاب وقبول الكود السليم،
بما فيها فخ الاستعلام المعاملات الآمن). النموذج على Hugging Face:
Mungert/VulnLLM-R-7B-GGUF

التحميل كسول: أول استدعاء يُحمّل النموذج ويبقيه في الذاكرة. إن كان ملف
النموذج غير موجود تُعاد رسالة واضحة بدل الفشل الصامت (ميثاق النقطة 4).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

DEFAULT_MODEL_PATH = os.environ.get("VULNLLM_MODEL_PATH", "/models/vulnllm.gguf")

_llm = None
_load_error: str | None = None

PROMPT_TEMPLATE = """You are an expert application security analyst performing a defensive code review on code the reviewer owns or is authorized to audit.

Analyze the following {language} code for security vulnerabilities.

Rules:
- Ground every conclusion in the actual code shown. Do not invent issues that are not in it.
- If the code is safe, say SAFE. Do not invent vulnerabilities.
- If the code is vulnerable, identify the vulnerability, the exact line, the CWE, how an attacker would exploit it, and the fix.

Answer in EXACTLY this format:
Line 1: VULNERABLE or SAFE
Line 2 (if VULNERABLE): TYPE: <vulnerability name> | CWE: <cwe id> | LINE: <line number>
Line 3 (if VULNERABLE): EXPLOIT: <one sentence on how an attacker exploits it>
Line 4 (if VULNERABLE): FIX: <one sentence on how to fix it>

Code:
```{language}
{code}
```"""

VULNERABLE_KEYS = ("vulnerability", "type:", "cwe:", "exploit:", "fix:", "injection", "unsafe", "untrusted")


def _parse_answer(answer: str) -> str:
    for raw in answer.splitlines()[:4]:
        line = raw.strip().upper()
        if "VULNERABLE" in line and "SAFE" not in line:
            return "VULNERABLE"
        if "SAFE" in line and "VULNERABLE" not in line:
            return "SAFE"
    lowered = answer.lower()
    hit = sum(1 for k in VULNERABLE_KEYS if k in lowered)
    if hit >= 2:
        return "VULNERABLE"
    return "UNCLEAR"


def _get_llm():
    global _llm, _load_error
    if _llm is not None:
        return _llm
    if _load_error is not None:
        return None
    path = Path(DEFAULT_MODEL_PATH)
    if not path.exists():
        _load_error = (
            f"VulnLLM model file not found at {path}. "
            "Download a GGUF from Mungert/VulnLLM-R-7B-GGUF on Hugging Face "
            "and set VULNLLM_MODEL_PATH."
        )
        return None
    try:
        from llama_cpp import Llama

        _llm = Llama(
            model_path=str(path),
            n_ctx=int(os.environ.get("VULNLLM_N_CTX", "2048")),
            n_threads=int(os.environ.get("VULNLLM_THREADS", "4")),
            verbose=False,
        )
        return _llm
    except Exception as exc:  # noqa: BLE001 - أبلغ عن السبب الدقيق لا خطأ مبهم
        _load_error = f"VulnLLM failed to load: {type(exc).__name__}: {exc}"
        return None


def ai_scan(code: str, language: str = "python") -> dict[str, Any]:
    """يفحص الكود عبر VulnLLM-R-7B محليًا ويعيد الحكم وسبب."""
    llm = _get_llm()
    if llm is None:
        return {"available": False, "error": _load_error}
    out = llm.create_chat_completion(
        messages=[
            {
                "role": "user",
                "content": PROMPT_TEMPLATE.format(code=code, language=language),
            }
        ],
        max_tokens=150,
        temperature=0,
    )
    answer = (out["choices"][0]["message"]["content"] or "").strip()
    verdict = _parse_answer(answer)
    return {
        "available": True,
        "model": "VulnLLM-R-7B (GGUF)",
        "verdict": verdict,
        "explanation": answer,
    }
