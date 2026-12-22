# syntax=docker/dockerfile:1
ARG ROCKY_IMAGE=rockylinux:9
FROM ${ROCKY_IMAGE}

LABEL org.opencontainers.image.title="Grupo 2 - Apache HTTPS e BIND - opcao A"
LABEL org.opencontainers.image.source="https://github.com/Roublu/script_https_rocky"

RUN dnf -y update \
    && dnf -y install httpd mod_ssl bind bind-utils openssl curl python3 \
    && dnf clean all \
    && mkdir -p /run/httpd /run/named /var/named/dynamic /var/lib/rocky-https/pki \
    && chown named:named /run/named /var/named/dynamic

WORKDIR /app
COPY docker/ /app/docker/

ENV PYTHONUNBUFFERED=1 LC_ALL=C \
    LAB_DOMAIN=www.apachehttps.com.br \
    LAB_HOSTNAME=srv.apachehttps.com.br \
    LAB_PUBLIC_IP=127.0.0.1

EXPOSE 53/tcp 53/udp 80/tcp 443/tcp
VOLUME ["/var/lib/rocky-https/pki"]
HEALTHCHECK --interval=30s --timeout=15s --start-period=60s --retries=3 \
    CMD ["python3", "/app/docker/servidor.py", "health"]
ENTRYPOINT ["python3", "/app/docker/servidor.py"]
CMD ["serve"]
