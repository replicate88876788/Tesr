"""اختبارات وكيل حارس الثغرات: أنماط الثغرات وأدوات الفحص المفتوحة."""

from __future__ import annotations

import pytest

from osstools import run_bandit, run_pip_audit
from vulnpatterns import category_names, scan_code

VULNERABLE_PY = """import os
import pickle


def load_user(user_id):
    user_id = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    data = pickle.loads(request.data)
    os.system("ping " + request.args.get("host"))
    return data


API_KEY = "sk-abcdefghij1234567890abcdefgh"
"""

SAFE_PY = """import subprocess
import hashlib as _unused  # noqa: F401


def add(a: int, b: int) -> int:
    return a + b


def run_task(name: str) -> str:
    result = subprocess.run(["echo", name], capture_output=True, check=True)
    return result.stdout.decode()
"""


class TestScanCode:
    def test_detects_sql_injection(self):
        findings = scan_code(VULNERABLE_PY)
        assert any(f["category"] == "sql_injection" for f in findings)

    def test_detects_command_injection(self):
        findings = scan_code(VULNERABLE_PY)
        assert any(f["category"] == "os_command_injection" for f in findings)

    def test_detects_hardcoded_secret(self):
        findings = scan_code(VULNERABLE_PY)
        assert any(f["category"] == "hardcoded_secrets" for f in findings)

    def test_detects_deserialization(self):
        findings = scan_code(VULNERABLE_PY)
        assert any(f["category"] == "insecure_deserialization" for f in findings)

    def test_findings_carry_evidence_and_line(self):
        for f in scan_code(VULNERABLE_PY):
            assert f["line"] >= 1
            assert f["evidence"]
            assert f["severity"] in ("critical", "high", "medium", "low")

    def test_safe_code_has_no_findings(self):
        assert scan_code(SAFE_PY) == []

    def test_findings_sorted_by_severity(self):
        findings = scan_code(VULNERABLE_PY)
        severities = [f["severity"] for f in findings]
        assert severities == sorted(
            severities,
            key=lambda s: {"critical": 0, "high": 1, "medium": 2, "low": 3}[s],
        )

    def test_categories_cover_charter(self):
        cats = set(category_names())
        assert {
            "sql_injection",
            "os_command_injection",
            "xss",
            "path_traversal",
            "hardcoded_secrets",
            "weak_crypto",
            "insecure_deserialization",
            "ssrf",
            "auth_bypass",
            "insecure_config",
        } <= cats


class TestBandit:
    def test_detects_shell_true_and_pickle(self):
        result = run_bandit({"app.py": VULNERABLE_PY})
        if not result.get("available"):
            pytest.skip("bandit not installed")
        ids = {f["test_id"] for f in result["findings"]}
        assert "B403" in ids  # pickle
        assert any(i.startswith("B6") for i in ids)  # subprocess/os.system

    def test_clean_code_passes(self):
        result = run_bandit({"app.py": SAFE_PY})
        if not result.get("available"):
            pytest.skip("bandit not installed")
        serious = [
            f for f in result["findings"] if f["severity"] in ("medium", "high")
        ]
        assert serious == []


class TestPipAudit:
    def test_reports_unavailable_without_binary(self, monkeypatch):
        monkeypatch.setattr("osstools.shutil.which", lambda _: None)
        result = run_pip_audit("flask==1.0")
        assert result["available"] is False


def test_safe_py_is_syntactically_clean():
    compile(SAFE_PY, "safe.py", "exec")
