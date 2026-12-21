# حارس الثغرات (security-guardian)

وكيل أمني دفاعي مبني على Mistral Agents SDK. يفحص مستودعات GitHub التي يملكها
المستخدم أو يملك تصريحًا بفحصها، يكتشف الثغرات، يشرح سيناريو الاستغلال،
ويفتح فرعًا مع Pull Request بالإصلاح المقترح. **لا يدمج شيئًا بنفسه.**

## المكونات

| المكوّن | الوصف |
| --- | --- |
| `main.py` | الوكيل: تعليمات ميثاق الـ14 نقطة + الأدوات + موصل GitHub |
| `vulnpatterns.py` | كتالوج أنماط الثغرات: 11 فئة (SQLi، RCE، XSS، أسرار، تشفير ضعيف، SSRF، IDOR...) |
| `osstools.py` | غلاف الأدوات المفتوحة: Bandit (فحص Python) و pip-audit (CVEs التبعيات) |
| `tests/` | اختبارات: عينات مصابة وسليمة + اختبارات إيجابيات كاذبة |

## تشغيله محليًا

```bash
uv sync
export MISTRAL_API_KEY="مفتاحك"
uv run pytest                      # الاختبارات
uv run python main.py              # الوكيل
uv run mistral agents chat         # محادثة في الطرفية
```

موصل `github_app` يجب أن يكون موثقًا في Mistral Studio لدى من يفتح الجلسة.

## النشر المُدار

```bash
git add --all && git commit -m "security-guardian" && git push
uv run mistral agents deploy
```

يتطلب: خطة pay-as-you-go أو Enterprise، وتثبيت Mistral GitHub App على المستودع،
ومفتاح API بدور فيه صلاحية Workflows. بعد النشر: `mistral agents chat security-guardian`.

## حدود معروفة

- الفحص يعتمد على الأنماط و Bandit و pip-audit وقراءة النموذج للكود؛
  الثغرات المنطقية المعقدة قد تحتاج مراجعة بشرية.
- جرّبنا دمج نماذج AI مفتوحة المصدر للكشف (LineVul و StarEncoder-Devign من
  Hugging Face) ووجدناها غير قابلة للاستخدام: أوزان LineVul معطوبة،
  و StarEncoder-Devign يصنف الكود السليم كثغرة (إيجابيات كاذبة دائمة).
  لذلك لا ندمج نموذجًا ينتهك ميثاق الجودة (النقطتان 13 و14).
