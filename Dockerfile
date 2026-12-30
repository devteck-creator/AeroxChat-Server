FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip check
COPY . .
# Keine Pings vom Server: Die App haelt ihre Verbindung selbst offen. Neuere uvicorn-Versionen trennen sonst stille Handys.
ENV UVICORN_WS_PING_INTERVAL=0
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
