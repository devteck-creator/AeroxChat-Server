FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip check
COPY . .
# Lesbar fuer alle, denn der Dienst laeuft ohne Root-Rechte. Die Dateien gehoeren weiter root, er kann sie nicht aendern.
RUN chmod -R a+rX /app
# Keine Pings vom Server: Die App haelt ihre Verbindung selbst offen. Neuere uvicorn-Versionen trennen sonst stille Handys.
ENV UVICORN_WS_PING_INTERVAL=0
# Die Absenderadresse prueft calls.py selbst.
ENV UVICORN_PROXY_HEADERS=false
USER 10001:10001
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
