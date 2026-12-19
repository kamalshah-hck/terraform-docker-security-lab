# Secure Terraform + Docker Deployment Lab — hardened Dockerfile
# Controls: pinned base (no :latest), non-root runtime user, no secrets in
# image, no build tools in final image, healthcheck, minimal copy surface.
#
# Saturday hardening step: replace the tag pin below with a digest pin
# (python:3.12.7-slim-bookworm@sha256:<digest>) after `docker pull` shows the
# digest on Kamal's machine, then rebuild and record the digest in evidence.

FROM python:3.12.7-slim-bookworm

# Dedicated non-root user/group (fixed UID/GID for predictable file ownership)
RUN groupadd --system --gid 10001 appgroup \
 && useradd --system --uid 10001 --gid appgroup --no-create-home appuser

WORKDIR /app

# Copy only the application file. .dockerignore keeps .env, evidence,
# terraform state and everything else out of the build context.
COPY --chown=appuser:appgroup app.py /app/app.py

# No secrets, tokens, or credentials are set here. APP_SECRET is injected at
# runtime via Compose env_file / `docker run --env-file` only.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOST=0.0.0.0 \
    APP_PORT=8080

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).status==200 else 1)"

ENTRYPOINT ["python3", "/app/app.py"]
