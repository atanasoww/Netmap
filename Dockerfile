FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap snmp iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY netmap ./netmap
ENV PYTHONUNBUFFERED=1 NETMAP_HOST=0.0.0.0 NETMAP_PORT=8088
VOLUME ["/app/data"]
EXPOSE 8088
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('NETMAP_PORT','8088'), timeout=4)"
CMD ["python", "-m", "netmap", "--no-browser", "-c", "/app/config.toml"]
