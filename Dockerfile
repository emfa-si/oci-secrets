# oci-secrets: PROD OCI Vault write/read console and k3s secret mirror.
# Runs behind Traefik TLS in namespace corp-oci-secrets; no host networking,
# no instance principal, no writable filesystem.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin ocisecrets

COPY oci_secrets ./oci_secrets
RUN chmod -R a-w /app

USER 10001
EXPOSE 8080
ENTRYPOINT ["python", "-m", "oci_secrets"]
