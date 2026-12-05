FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY policies.json run.py README.md SUBMISSION.md ./
COPY src/ ./src/
COPY tests/ ./tests/

CMD ["python", "run.py"]
