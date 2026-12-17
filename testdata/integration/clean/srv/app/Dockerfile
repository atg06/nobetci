# FAKE test fixture: hardened Dockerfile
FROM python:3.12.4-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY . /app
RUN useradd --system --no-create-home app
USER app
EXPOSE 8080
HEALTHCHECK CMD wget -q --spider http://localhost:8080/health || exit 1
CMD ["/app/run"]
