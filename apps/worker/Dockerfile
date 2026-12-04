FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY apps/worker/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY apps/agent/ apps/agent/
COPY apps/worker/ apps/worker/
COPY packages/ packages/
COPY policies/ policies/
COPY rules/ rules/
COPY tests/ tests/
COPY pytest.ini .
CMD ["python", "-m", "apps.worker.main"]
