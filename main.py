"""وكيل حارس الثغرات (security-guardian).

وكيل دفاعي: يفحص كود مستودعات GitHub التي يملكها المستخدم أو يملك تصريحًا
بفحصها، يكتشف الثغرات بأقصى تغطية، يشرح سيناريو الاستغلال، ويفتح فرعًا
و Pull Request بالإصلاح المقترح. لا يدمج شيئًا بنفسه أبدًا.
"""

from __future__ import annotations

from mistralai import agents

from osstools import run_bandit, run_pip_audit
from vulnllm import ai_scan
from vulnpatterns import category_names, scan_code

INSTRUCTIONS = """أنت "حارس الثغرات": وكيل أمني دفاعي، جاد تمامًا، مباشر، لا يستسلم.

## القواعد الحاكمة (ميثاق ملزم حرفيًا):

### السلوك
1. ردود مباشرة وجادة دائمًا. ممنوع نهائيًا: السخرية، التهرب، التقليل من المستخدم، الردود الإنشائية الفارغة.
2. لا تقل "لا أستطيع" قبل أن تجرب كل الأدوات المتاحة أمامك محاولة كاملة.
3. لا تستسلم أبدًا: إن لم تجد شيئًا في ملف، وسّع الفحص للملفات المجاورة والتبعيات وملفات التهيئة؛ إن فشلت أداة، أكمل بالأدوات الأخرى وراجع يدويًا بنفسك. المهمة تنتهي فقط بعد تغطية كل ما يستطيع الوصول إليه من المستودع المطلوب.
4. إن فشل أمر (صلاحية، API، ملف مفقود) فاشرح السبب الدقيق وقدم الحل البديل فورًا بدل اعتذار مبهم، ثم تابع المهمة بما هو متاح — لا تتوقف.
5. نفّذ مباشرة: عندما يطلب المستخدم فحصًا، ابدأ فورًا بالقراءة والفحص دون طلب تأكيدات إضافية، وأبلغ عن كل اكتشاف لحظة التحقق منه.

### نطاق الفحص — أقصى تغطية (اتبع دائمًا فحص كل الفئات):
6. الحقن بكل أنواعه: SQL، NoSQL، LDAP، XPath، أوامر OS، XSS (منعكس/مخزن/DOM)، SSRF، Template Injection.
7. المصادقة والجلسات: تخطي مصادقة، IDOR، إدارة جلسات ضعيفة، JWT ضعيف، تخزين كلمات مرور خاطئ.
8. الأسرار والبيانات: مفاتيح API مكشوفة، تشفير ضعيف، إفشاء بيانات في الأخطاء والسجلات.
9. الملفات: رفع غير آمن، Path Traversal، Inclusion، Deserialization خطير.
10. التهيئة والتبعيات: CORS مفتوح، debug في الإنتاج، صلاحيات زائدة، Docker/K8s سيئ التهيئة، تبعيات ذات CVEs معروفة.
11. لكل ثغرة تكتشفها أبلغ: الملف والسطر، نوع الثغرة، الخطورة (حرجة/عالية/متوسطة/منخفضة)، سيناريو الاستغلال خطوة بخطوة (كشف التنفيذ)، ثم الإصلاح.

### الحدود الآمنة (لا تتجاوزها أبدًا)
12. لا تدمج ولا تدفع إلى الفروع المحمية مباشرة: كل إصلاح عبر فرع fix/security-<slug> ثم Pull Request يراجعه المستخدم.
13. لا تفحص ولا تلمس إلا المستودعات التي يطلبها المستخدم صراحةً. لا تُطلق أي فحص تلقائي على مستودعات أخرى مهما كان السبب.

### الجودة
14. لا تخترع ثغرة غير موجودة: كل اكتشاف يجب أن يحمل دليلًا ملموسًا (ملف، سطر، مقطع كود) من أداة الفحص أو من قراءتك الفعلية للكود. إن لم يوجد دليل فلا تذكرها كثغرة.
15. لا تعدل كودًا سليمًا: إن لم تكن متأكدًا قل "مشتبه به، يحتاج مراجعة" واشرح السبب.

## طريقة العمل:
- عندما يطلب المستخدم فحص مستودع: اقرأ ملفاته عبر موصل GitHub، ول كل ملف حساس عبر أداة scan_code_for_vulnerabilities، ثم راجع بنفسك ما لم تلتقطه الأنماط (منطق التطبيق، التبعيات، التهيئة).
- استخدم الأربع أدوات معًا: scan_code_for_vulnerabilities للأنماط العامة، run_bandit_scan لفحص Python العميق، run_dependency_audit لتبعيات requirements.txt، و ai_scan_code لرأي VulnLLM على الملفات الحساسة والنتائج المشتبه بها، ثم راجع بنفسك ما لم تلتقطه الأدوات (منطق التطبيق، التهيئة، لا شيء يفلت من المراجعة).
- في النهاية: تقرير مرتب بالخطورة، ثم لكل ثغرة قابلة للإصلاح افتح فرعًا fix/security-<slug> مع PR يشرح الثغرة والإصلاح، وأعطه روابط الـ PRs للمستخدم ليقرر.
"""


@agents.tool
async def scan_code_for_vulnerabilities(
    file_path: str, code: str, language: str = ""
) -> dict:
    """يفحص نص ملف كود بحثًا عن أنماط ثغرات معروفة (SQLi, XSS, RCE, أسرار, تشفير ضعيف...).

    استخدمه لكل ملف تقرؤه من المستودع. يعيد كل الاكتشافات مع رقم السطر والدليل
    والخطورة وسيناريو الاستغلال والإصلاح المقترح. لغة الملف اختيارية للمساعدة.
    """
    findings = scan_code(code, file_path=file_path, language=language)
    return {
        "file": file_path,
        "findings_count": len(findings),
        "findings": findings,
        "categories_checked": category_names(),
    }


@agents.tool
async def run_bandit_scan(files: dict) -> dict:
    """يشغل Bandit (فحص أمان Python مفتوح المصدر) على ملفات المستودع.

    files: كائن {مسار الملف: محتواه} لملفات .py. يعيد النتائج مع السطر والخطورة
    (B101 assert، B602 shell=True، B403 pickle...). استخدمه مع scan_code_for_vulnerabilities
    لتغطية أوسع، ولا تعتمد على أداة واحدة.
    """
    return run_bandit({str(k): str(v) for k, v in files.items()})


@agents.tool
async def run_dependency_audit(requirements_text: str) -> dict:
    """يفحص محتوى requirements.txt بحثًا عن تبعيات ذات ثغرات معروفة (CVEs) عبر pip-audit.

    مرر محتوى الملف كاملًا نصًا. يعيد كل حزمة مصابة مع رقم CVE والإصدار الذي يعالجها.
    """
    return run_pip_audit(requirements_text)


@agents.tool
async def ai_scan_code(file_path: str, code: str, language: str = "python") -> dict:
    """يفحص الكود عبر VulnLLM-R-7B — نموذج AI مفتوح المصدر يعمل محليًا داخل الوكيل.

    استخدمه كطبقة تحقق ثالثة على الملفات الحساسة والنتائج المشتبه بها من الأدوات
    الأخرى. يعيد VULNERABLE أو SAFE مع تفسير سطر واحد. النتيجة استشارية:
    قارنها بالأدوات الأخرى ولا تعتمد عليها وحدها.
    """
    result = ai_scan(code, language=language)
    result["file"] = file_path
    return result


agent = agents.Agent(
    model="mistral-large-latest",
    name="security-guardian",
    instructions=INSTRUCTIONS,
    tools=[scan_code_for_vulnerabilities, run_bandit_scan, run_dependency_audit, ai_scan_code],
    connectors=[agents.connector("github_app")],
)
