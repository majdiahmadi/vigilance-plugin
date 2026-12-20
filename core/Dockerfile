FROM ghcr.io/astral-sh/uv:0.12.13@sha256:b485bd65cc2cf1c9a93b3554012c9c3778cf7b1b5fd3d3096ce9e1226c97e1e6 AS tooling
FROM python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
COPY --from=tooling /uv /usr/local/bin/uv
WORKDIR /opt/vigilance
COPY pyproject.toml uv.lock ./
COPY src ./src
ENV UV_PYTHON_DOWNLOADS=never VIRTUAL_ENV=/opt/vigilance/.venv PYTHONDONTWRITEBYTECODE=1
RUN uv sync --locked --python /usr/local/bin/python --no-dev --no-editable \
    && mkdir /data \
    && chown 10001:10001 /data \
    && useradd --no-create-home --uid 10001 vigilance
USER 10001:10001
ENV PATH="/opt/vigilance/.venv/bin:$PATH"
EXPOSE 8000
CMD ["vigilance-server", "serve", "--bind", "0.0.0.0"]
