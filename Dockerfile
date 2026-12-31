FROM python:3.14-slim-trixie AS base

# testssl.sh / nmap / nikto の実行に必要なパッケージ
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates git nmap testssl.sh procps tzdata openssh-client \
      perl libjson-perl libnet-ssleay-perl libio-socket-ssl-perl libxml-writer-perl \
 && rm -rf /var/lib/apt/lists/*

# Debian の nikto は古いため、公式リポジトリの特定コミットを使う
ARG NIKTO_COMMIT=312645d873478a77986627ab1fc8cffe595e85d4
RUN git init -q /opt/nikto \
 && cd /opt/nikto \
 && git fetch -q --depth 1 https://github.com/sullo/nikto.git "$NIKTO_COMMIT" \
 && git checkout -q FETCH_HEAD \
 && rm -rf .git

WORKDIR /srv
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY agent ./agent

FROM base AS test
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests ./tests
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
