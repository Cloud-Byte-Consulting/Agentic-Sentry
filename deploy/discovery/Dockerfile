# ARD discovery — reference registry conforming to the ARD spec (v0.9).
# Serves the capability manifest, /search, /agents, and an /mcp shim the gateway
# proxies to. Zero-dependency Python stdlib server; the catalog is baked in but
# can be overridden by mounting a file at /app/ai-catalog.json (CATALOG_PATH).
FROM python:3.12-alpine

WORKDIR /app
COPY server.py ai-catalog.json /app/

ENV PORT=3009 \
    HOST=0.0.0.0 \
    CATALOG_PATH=/app/ai-catalog.json

EXPOSE 3009
HEALTHCHECK --interval=30s --timeout=3s --start-period=3s --retries=3 \
    CMD wget -qO- http://127.0.0.1:3009/healthz || exit 1

ENTRYPOINT ["python", "server.py"]
