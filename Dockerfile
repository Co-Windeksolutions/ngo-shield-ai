# syntax=docker/dockerfile:1.7
FROM python:3.11.2-slim-bullseye@sha256:2f749ef90f54fd4b3c77cde78eec23ab5b8199d9ac84e4ced6ae523ef223ef7b AS build
WORKDIR /build
COPY requirements.txt .
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked \
    python -m pip install --target=/out/app/python-packages -r requirements.txt \
 && install -d -o 10001 -g 10001 /out/app/state \
 && ln -s /usr/bin/python3.11 /out/app/python

FROM gcr.io/distroless/python3-debian12:nonroot@sha256:0f8ca62dea61023c1fe02e445bd154ee02b2d97aec377f965ae3c641ec838e61
ENV PATH=/app:/usr/bin \
    PYTHONPATH=/app/python-packages \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    STREAMLIT_CONFIG_DIR=/tmp/.streamlit
COPY --from=build --chown=10001:10001 /out/app/ /app/
COPY --chown=10001:10001 app.py dashboard.py generate_logs.py /app/
COPY --chown=10001:10001 ngo_shield/ /app/ngo_shield/
COPY --chown=10001:10001 data/ /app/data/
COPY --chown=10001:10001 migrations/ /app/migrations/
WORKDIR /app
USER 10001:10001
ENTRYPOINT []
EXPOSE 8501
CMD ["python", "-m", "streamlit", "run", "dashboard.py", "--global.developmentMode=false", "--server.address=0.0.0.0", "--server.port=8501"]
