FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY . .
RUN uv sync --no-dev

RUN uv run --with bandit bandit --version \
    && uv pip install --system bandit pip-audit || true

# VulnLLM (اختياري): نزّل نموذج GGUF لتشغيل الفحص الذكي محليًا.
# ARG VULNLLM_QUANT=q4_0
ARG VULNLLM_ENABLE=0
RUN if [ "$VULNLLM_ENABLE" = "1" ]; then \
        mkdir -p /models && curl -sL -o /models/vulnllm.gguf \
        "https://huggingface.co/Mungert/VulnLLM-R-7B-GGUF/resolve/main/VulnLLM-R-7B-q4_0.gguf"; \
    fi

CMD ["uv", "run", "--no-sync", "python", "main.py"]
