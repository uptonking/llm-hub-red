ARG UPSTREAM_IMAGE=ghcr.io/assast/outlookemail:v3.0.37@sha256:89078015b21036ecb07d8b44bf5a22bed09a03d8a2b19cd980a8366bcf6edcd0
FROM ${UPSTREAM_IMAGE}

LABEL org.opencontainers.image.source="https://github.com/uptonking/llm-hub-red" \
      org.opencontainers.image.description="outlookEmail (pigeon) with Stalwart IMAP Junk Mail compatibility and direct SMTP Compose support"

COPY pigeon_smtp.py /app/outlook_web/pigeon_smtp.py
COPY apply_pigeon_patches.py /tmp/apply_pigeon_patches.py

RUN set -eux; \
    python3 /tmp/apply_pigeon_patches.py --app-dir /app; \
    python3 -m py_compile \
      /app/outlook_web/pigeon_smtp.py \
      /app/outlook_web/segments/01_bootstrap.py \
      /app/outlook_web/segments/05_routes_refresh_mail.py; \
    rm -f /tmp/apply_pigeon_patches.py
