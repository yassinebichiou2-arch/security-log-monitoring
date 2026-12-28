# ---------- Étape 1 : construction des dépendances ----------
FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---------- Étape 2 : image finale ----------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder /install /usr/local
COPY worker.py rules_engine.py ml_forecast.py ./
RUN useradd --create-home --uid 1000 worker
USER worker
CMD ["python", "-u", "worker.py"]
