FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1

COPY pyproject.toml ./
RUN uv sync --no-dev --no-install-project

COPY . .
RUN uv sync --no-dev

RUN uv run --with bandit bandit --version \
    && uv pip install --system bandit pip-audit || true

CMD ["uv", "run", "--no-sync", "python", "main.py"]
