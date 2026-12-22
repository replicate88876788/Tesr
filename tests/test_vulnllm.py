"""اختبارات VulnLLM: تعمل عند توفر ملف النموذج، وتتخطى بأناقة إن غاب.

البروتوكول: 6/6 اجتياز إلزامي — الكود المصاب يُكتشف والكود السليم يُقبل،
بما فيها فخ الاستعلام المعاملات الآمن (لا إيجابيات كاذبة).
"""

from __future__ import annotations

import pytest

from vulnllm import DEFAULT_MODEL_PATH, ai_scan

pytestmark = pytest.mark.skipif(
    not __import__("pathlib").Path(DEFAULT_MODEL_PATH).exists(),
    reason=f"VulnLLM model not present at {DEFAULT_MODEL_PATH}",
)

VULN_SQL = (
    'def load(user_id):\n'
    '    user_id = request.args.get("id")\n'
    '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
    '    cursor.execute(query)'
)
SAFE_PARAM_QUERY = 'cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
SAFE_ADD = "def add(a: int, b: int) -> int:\n    return a + b"


def test_detects_sql_injection():
    assert ai_scan(VULN_SQL)["verdict"] == "VULNERABLE"


def test_accepts_parameterized_query():
    assert ai_scan(SAFE_PARAM_QUERY)["verdict"] == "SAFE"


def test_accepts_clean_function():
    assert ai_scan(SAFE_ADD)["verdict"] == "SAFE"
