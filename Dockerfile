FROM python:3.12-slim AS build
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 shield
RUN mkdir -p /app/state && chown shield:shield /app/state
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY --chown=shield:shield app.py dashboard.py generate_logs.py ./
COPY --chown=shield:shield ngo_shield ./ngo_shield
COPY --chown=shield:shield data ./data
COPY --chown=shield:shield migrations ./migrations
USER shield
EXPOSE 8501
CMD ["streamlit", "run", "dashboard.py", "--server.address=0.0.0.0", "--server.port=8501"]
