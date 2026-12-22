FROM python:3.13-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir --upgrade pip build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --wheel --outdir /wheels

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MOZARD_DATABASE_URL=sqlite:////data/mozard.db
RUN useradd --create-home --uid 10001 mozard && mkdir /data && chown mozard /data
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir "$(ls /wheels/*.whl)[postgres]" && rm -rf /wheels
COPY examples/demo_rag /opt/demo_rag
USER mozard
WORKDIR /work
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --start-interval=2s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health')"
ENTRYPOINT ["mozard"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
