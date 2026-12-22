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
| `vulnllm.py` | VulnLLM-R-7B: نموذج AI مفتوح المصدر لكشف الثغرات يعمل محليًا (اجتاز 6/6) |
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

- الفحص يعتمد على الأنماط و Bandit و pip-audit و VulnLLM وقراءة النموذج للكود؛
  الثغرات المنطقية المعقدة قد تحتاج مراجعة بشرية.
- جرّبنا 10 نماذج AI مفتوحة المصدر للكشف قبل VulnLLM ورفضناها جميعًا ببروتوكول
  اختبار صارم (5 عينات مصابة + 5 سليمة، بينها فخاخ صعبة: استعلام معاملات،
  تعقيم html.escape، bcrypt، حماية traversal): أوزان LineVul معطوبة، و
  SecureBERT2.0 (Cisco) يصنف الكود السليم كثغرة بثقة 0.994، و
  security-lora (Qwen2.5-Coder-3B Q8) كشف المصاب 5/5 لكنه علّم كل الكود
  السليم كثغرة (0/5).
  **VulnLLM-R-7B وحده اجتاز 10/10** في نسخة Q4_0 (و6/6 في Q2)، لذا دُمج فقط.
- لتفعيل VulnLLM في النشر: ابنِ الصورة مع `VULNLLM_ENABLE=1` (يضيف ~4.3GB
  للصورة) أو اربط المسار عبر `VULNLLM_MODEL_PATH`. بدونه تُعاد رسالة واضحة
  من الأداة والفحص يعمل بالأدوات الأخرى.
