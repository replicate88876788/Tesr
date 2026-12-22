"""كتالوج أنماط الثغرات لوكيل حارس الثغرات.

كل نمط: regex يلتقط الدليل في الكود، خطورة، وصف الثغرة،
سيناريو الاستغلال (كشف التنفيذ)، والإصلاح المقترح.
الفحص دفاعي بحت: يعمل على كود يقدم صراحةً لأداة الفحص.
"""

from __future__ import annotations

import re
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

_PATTERN: dict[str, Any] = {
    "sql_injection": {
        "severity": "critical",
        "title": "حقن SQL (SQL Injection)",
        "exploit": "المهاجم يمرر مدخلًا يحتوي أوامر SQL فيصبح جزءًا من الاستعلام، فيقرأ قاعدة البيانات أو يمحوها.",
        "fix": "استخدم استعلامات معاملات (parameterized queries) ولا تجمع النص مع مدخل المستخدم أبدًا.",
        "regexes": [
            r"execute(?:_many)?\s*\(\s*[\"'](?:SELECT|INSERT|UPDATE|DELETE|DROP)[^\"']*[\"']\s*[%+]",
            r"=\s*f[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*\{",
            r"(?:SELECT|INSERT|UPDATE|DELETE)\s.+\bformat\s*\(",
        ],
    },
    "os_command_injection": {
        "severity": "critical",
        "title": "حقن أوامر النظام (OS Command Injection / RCE)",
        "exploit": "مدخل المستخدم يصل إلى shell كما هو، فينفذ المهاجم أي أمر على الخادم.",
        "fix": "تجنب استدعاء shell؛ مرر معاملات مصفوفية (shell=False) وامتدح المدخلات بقائمة بيضاء.",
        "regexes": [
            r"os\.system\s*\(\s*[^)]*(?:input|request|args|params|argv)",
            r"subprocess\.\w+\([^)]*shell\s*=\s*True",
            r"\beval\s*\(\s*(?:input|request|args|params|argv)",
            r"\bexec\s*\(\s*(?:input|request|args|params|argv)",
            r"`\s*\$\{?[^}]*request",
        ],
    },
    "xss": {
        "severity": "high",
        "title": "برمجة عبر المواقع (XSS)",
        "exploit": "مدخل المستخدم يُرسم كـ HTML دون تعقيم، فيسرق المهاجم الجلسات بسكربت في المتصفح.",
        "fix": "هرب النص (escaping) عند الإخراج أو تعقيمه بمكتبة معروفة، ولا تكتب مدخل المستخدم في innerHTML مباشرة.",
        "regexes": [
            r"\.innerHTML\s*=\s*[^;]*(?:request|input|params|query|location)",
            r"dangerouslySetInnerHTML\s*=\s*\{\s*(?:request|props|params|query)",
            r"document\.write\s*\(\s*(?:request|params|query|location)",
            r"<%[-=]?\s*[^%>]*(?:request|params)\s*[^%>]*%>",
        ],
    },
    "path_traversal": {
        "severity": "high",
        "title": "اجتياز المسار (Path Traversal)",
        "exploit": "مدخل مثل ../../etc/passwd يوسع المسار خارج المجلد المسموح فيقرأ المهاجم ملفات النظام.",
        "fix": "طبّق المسار على مجلد أساس ثم تحقق أن الناتج داخله (os.path.realpath) أو ارفض أي مسار فيه ..",
        "regexes": [
            r"open\s*\(\s*(?:request|params|args)\b[^)]*\)",
            r"os\.path\.join\s*\(\s*[^,]*request[^)]*\)",
            r"send_file\s*\(\s*(?:request|params|args)",
        ],
    },
    "hardcoded_secrets": {
        "severity": "critical",
        "title": "أسرار مكشوفة في الكود (Hardcoded Secrets)",
        "exploit": "من يقرأ المستودع (أو سجلات Git) يحصل على المفتاح ويدخل الخدمة بصلاحياتك.",
        "fix": "احذف السر من الكود والسجل، ابطله فورًا، وخزنه في Secrets Manager أو متغيرات بيئة.",
        "regexes": [
            r"(?:api_?key|secret|token|password|passwd|pwd)\s*[:=]\s*[\"'][A-Za-z0-9_\-\.+/]{12,}[\"']",
            r"AKIA[0-9A-Z]{16}",
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            r"ghp_[A-Za-z0-9]{36}",
            r"sk-[A-Za-z0-9]{20,}",
        ],
    },
    "weak_crypto": {
        "severity": "high",
        "title": "تشفير ضعيف (Weak Cryptography)",
        "exploit": "MD5/SHA1 قابلة للاصطدام والكسر؛ من يسرق الهش يكسر كلمات المرور أو يزور التواقيع.",
        "fix": "استخدم bcrypt/argon2 لكلمات المرور و SHA-256 فما فوق للتوقيع، مع salt عشوائي.",
        "regexes": [
            r"\bhashlib\.(?:md5|sha1)\s*\(",
            r"\bcreateHash\s*\(\s*[\"'](?:md5|sha1)[\"']",
            r"\bDES\b|\bdes_encrypt\b",
            r"random\.\w+\s*\(\s*\)\s*\)\?(?=.*(?:token|password|secret))",
        ],
    },
    "insecure_deserialization": {
        "severity": "critical",
        "title": "إلغاء تسلسل غير آمن (Insecure Deserialization)",
        "exploit": "حمولة مصنوعة تعيد كائنًا خبيثًا ينفذ كودًا عند pickle.loads أو yaml.load.",
        "fix": "استخدم صيغ بيانات آمنة (JSON) أو حمّل ببيانات موقعة، وتجنب pickle تمامًا لمدخلات المستخدم.",
        "regexes": [
            r"pickle\.loads?\s*\(",
            r"yaml\.load\s*\([^)]*(?<!Loader=SafeLoader)\)",
            r"unserialize\s*\(\s*\$(?:_|GET|POST|REQUEST)",
        ],
    },
    "ssrf": {
        "severity": "high",
        "title": "تزوير طلب من الخادم (SSRF)",
        "exploit": "المهاجم يجعل الخادم يطلب URL يختاره، فيصل للخدمات الداخلية أو بيانات السحابة.",
        "fix": "تحقق من الـ URL بمخطط ومضيف مسموح (قائمة بيضاء) وامنع عناوين IP الداخلية.",
        "regexes": [
            r"requests\.\w+\s*\(\s*(?:request|params|args|input)[^)]*\)",
            r"urllib\.request\.urlopen\s*\(\s*(?:request|params|args|input)",
            r"fetch\s*\(\s*(?:req\.|request\.|params\.|input)[^)]*\)",
        ],
    },
    "auth_bypass": {
        "severity": "critical",
        "title": "تجاوز مصادقة أو تخويل (Auth Bypass / IDOR)",
        "exploit": "المعرّف يأتي من المستخدم دون تحقق ملكية، فيقرأ المهاجم سجلات الآخرين بتغيير المعرّف فقط.",
        "fix": "اربط السجل بجلسة المستخدم المصادق عليه، وتحقق من الملكية في كل طلب قبل الوصول للبيانات.",
        "regexes": [
            r"user_?id\s*[:=]\s*(?:request\.(?:args|GET|POST|form|json)|req\.(?:query|params)|params\[|input\()",
            r"(?:is_admin|is_staff|admin)\s*=\s*(?:request|params|req|input)\b",
            r"@\w+_required\s*[:=]\s*None",
            r"verify_?(?:token|auth)\s*\([^)]*\)\s*(?:#[^\n]*)?$",
        ],
    },
    "insecure_config": {
        "severity": "high",
        "title": "تهيئة غير آمنة (Insecure Configuration)",
        "exploit": "وضع debug أو CORS مفتوح أو روابط مقبولة من أي مصدر تكشف تفاصيل النظام وتسمح بطلبات خبيثة.",
        "fix": "أطفئ debug في الإنتاج، قيّد CORS بمصادر معروفة، ولا تثق بأي اتصال خارجي.",
        "regexes": [
            r"\.run\s*\(\s*[^)]*debug\s*=\s*True",
            r"CORS\s*\([^)]*(?:origin|origins)\s*=\s*[\"']\*[\"']",
            r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"']",
            r"verify\s*=\s*False",
            r"rejectUnauthorized\s*:\s*false",
        ],
    },
    "sensitive_log": {
        "severity": "medium",
        "title": "تسجيل بيانات حساسة (Sensitive Data in Logs)",
        "exploit": "كلمات المرور والرموز تبقى في السجلات ويقرأها من يصل للسيرفر أو خدمة السجلات.",
        "fix": "سجّل معرفات لا قيمًا؛ صفّ الحقول الحساسة قبل التسجيل.",
        "regexes": [
            r"(?:print|log(?:ger)?\.\w+)\s*\([^)]*(?:password|passwd|secret|token|api_?key)[^)]*\)",
        ],
    },
}

COMPILED = {
    cat: [re.compile(rx, re.IGNORECASE) for rx in meta["regexes"]]
    for cat, meta in _PATTERN.items()
}


def _line_of(code: str, index: int) -> int:
    return code.count("\n", 0, index) + 1


def scan_code(code: str, file_path: str = "", language: str = "") -> list[dict[str, Any]]:
    """يفحص نص كود ويعيد كل الثغرات المكتشفة، مرتبة من الأخطر للأخف.

    لا يخترع شيئًا: كل نتيجة تحمل الدليل الحرفي ورقم السطر.
    """
    findings: list[dict[str, Any]] = []
    for category, patterns in COMPILED.items():
        meta = _PATTERN[category]
        for rx in patterns:
            for m in rx.finditer(code):
                evidence = m.group(0)
                findings.append(
                    {
                        "file": file_path,
                        "line": _line_of(code, m.start()),
                        "category": category,
                        "title": meta["title"],
                        "severity": meta["severity"],
                        "evidence": evidence.strip()[:200],
                        "exploit_scenario": meta["exploit"],
                        "remediation": meta["fix"],
                    }
                )
    seen: set[tuple[str, int, str]] = set()
    unique: list[dict[str, Any]] = []
    for f in sorted(
        findings,
        key=lambda x: (SEVERITY_ORDER[x["severity"]], x["file"], x["line"]),
    ):
        key = (f["category"], f["line"], f["evidence"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def category_names() -> list[str]:
    return sorted(_PATTERN)
