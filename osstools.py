"""غلاف الأدوات المفتوحة المصدر: Bandit (فحص Python) و pip-audit (ثغرات التبعيات).

الأدوات تعمل على ملفات يمررها الوكيل (المسار -> المحتوى) فتكتب في مجلد مؤقت
وتشغل الأداة عليه وتعيد النتائج موحدة. إن كانت الأداة غير مثبتة في البيئة
تُعاد رسالة واضحة بدل الفشل الصامت — ميثاق النقطة 4.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _tool_missing(name: str) -> dict[str, Any]:
    return {
        "available": False,
        "error": f"الأداة {name} غير مثبتة في هذه البيئة. ثبّتها في الصورة (Dockerfile) أو استخدم scan_code_for_vulnerabilities.",
    }


def run_bandit(files: dict[str, str]) -> dict[str, Any]:
    """يشغل Bandit على ملفات Python. يعيد النتائج مع الموقع والخطورة والرسالة."""
    if shutil.which("bandit") is None:
        return _tool_missing("bandit")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        py_files = 0
        for rel, content in files.items():
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
            if rel.endswith(".py"):
                py_files += 1
        if py_files == 0:
            return {"available": True, "findings": [], "note": "لا توجد ملفات Python"}
        proc = subprocess.run(
            ["bandit", "-r", tmp, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return {
                "available": True,
                "error": f"Bandit خرج بخطأ (rc={proc.returncode}): {proc.stderr[:300]}",
            }
        findings = [
            {
                "file": r.get("filename", ""),
                "line": r.get("line_number"),
                "severity": r.get("issue_severity", "").lower(),
                "test_id": r.get("test_id", ""),
                "title": r.get("test_name", ""),
                "evidence": (r.get("code") or "").strip()[:200],
                "remediation": r.get("more_info", ""),
            }
            for r in data.get("results", [])
        ]
        return {"available": True, "metrics": data.get("metrics", {}), "findings": findings}


def run_pip_audit(requirements_text: str) -> dict[str, Any]:
    """يفحص ملف requirements بحثًا عن تبعيات ذات CVEs معروفة عبر pip-audit."""
    if shutil.which("pip-audit") is None:
        return _tool_missing("pip-audit")
    with tempfile.TemporaryDirectory() as tmp:
        req = Path(tmp) / "requirements.txt"
        req.write_text(requirements_text, encoding="utf-8")
        proc = subprocess.run(
            ["pip-audit", "-r", str(req), "-f", "json", "--no-deps"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        try:
            rows = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            return {
                "available": True,
                "error": f"pip-audit خرج بخطأ (rc={proc.returncode}): {proc.stderr[:300]}",
            }
        findings = []
        for row in rows if isinstance(rows, list) else []:
            vulns = row.get("vulns") or []
            for v in vulns:
                findings.append(
                    {
                        "package": row.get("name", ""),
                        "installed_version": row.get("version", ""),
                        "fix_versions": v.get("fix_versions", []),
                        "cve": v.get("id", ""),
                        "description": (v.get("description") or "")[:300],
                    }
                )
        return {"available": True, "findings": findings}
