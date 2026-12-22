FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip==26.3.1 && pip install --no-cache-dir -r requirements.txt
COPY src ./ics_ids
COPY scenarios ./scenarios
COPY config/attack-mapping.json config/ids-policy.json ./config/
USER 10001:10001

CMD ["python", "-m", "ics_ids.simulator"]
