# syntax=docker/dockerfile:1.7
#
# honeylure sensor image.
#  - stdlib-only Python app: no pip install step, minimal attack surface
#  - runs as an unprivileged, shell-less UID; designed for a read-only rootfs
#  - for reproducible builds pin the base image by digest, e.g.
#      FROM python:3.12-slim-bookworm@sha256:<digest>
#    (`docker buildx imagetools inspect python:3.12-slim-bookworm` prints it)

FROM python:3.12-slim-bookworm

ARG UID=10001
ARG GID=10001

LABEL org.opencontainers.image.title="honeylure" \
      org.opencontainers.image.description="Low-interaction web/API honeypot sensor" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    HONEYLURE_BIND=0.0.0.0 \
    HONEYLURE_PORT=8080 \
    HONEYLURE_LOG_DIR=/data/logs \
    HONEYLURE_DATA_DIR=/data

# Unprivileged system user with no login shell and no home directory contents.
RUN groupadd --system --gid "${GID}" honeylure \
 && useradd --system --uid "${UID}" --gid honeylure --no-create-home \
            --home-dir /nonexistent --shell /usr/sbin/nologin honeylure \
 && mkdir -p /data/logs /data/reports \
 && chown -R honeylure:honeylure /data \
 && chmod 0750 /data /data/logs /data/reports \
 # drop setuid/setgid bits: nothing in this image should ever gain privileges
 && (find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true)

WORKDIR /app
COPY --chown=root:root --chmod=0755 honeylure/ /app/honeylure/

USER honeylure:honeylure
EXPOSE 8080
VOLUME ["/data"]

# TCP-level check: opens and closes a socket without sending a request,
# so health checks never show up in the attack logs.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import socket,os; socket.create_connection(('127.0.0.1', int(os.environ.get('HONEYLURE_PORT','8080'))), 2).close()"]

ENTRYPOINT ["python", "-m", "honeylure"]
CMD ["serve"]
