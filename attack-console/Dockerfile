FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

FROM base AS receiver
COPY attack-console/receiver.py ./
USER 10001:10001
CMD ["python", "receiver.py"]

FROM base AS console
RUN pip install --no-cache-dir paho-mqtt==2.1.0
RUN mkdir -p /var/lib/experiments && chown 10001:10001 /var/lib/experiments
COPY attack-console/experiments.py ./
COPY attack-console/mqtt_validation.py attack-console/mqtt_validation_bridge.py ./
COPY src/web_security.py src/wazuh_demo.py ./
COPY attack-console/server.py attack-console/index.html attack-console/console.css attack-console/console.js attack-console/catalogue.json ./
USER 10001:10001
EXPOSE 8080
CMD ["python", "server.py"]
