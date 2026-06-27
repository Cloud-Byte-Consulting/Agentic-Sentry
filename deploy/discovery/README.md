# ARD Discovery Service

A real (no-stub) [Agentic Resource Discovery (ARD)](https://github.com/ards-project/ard-spec)
catalog/search backend for the Agentic Sentry gateway. Zero-dependency Python
stdlib server; conforms to ARD spec v0.9 (passes the `conformance-test` manifest
and registry suites).

## Endpoints

| Route | Purpose |
|-------|---------|
| `GET /.well-known/ai-catalog.json` | capability manifest (the catalog) |
| `POST /search` | ARD semantic search — `{"query":{"text":"…"}}` |
| `POST /explore` | ARD facets |
| `GET /agents` | deterministic listing |
| `GET /healthz` | container health |
| `POST /mcp` | JSON-RPC MCP shim (`resource_discovery.{search,list_agents,get_catalog}`) — what the gateway proxies to via `ARD_MCP_URL` |

## Publishing verified tools

Edit [`ai-catalog.json`](ai-catalog.json) (baked into the image) or mount your own
at `/app/ai-catalog.json` (`CATALOG_PATH`). Each entry is a tool you have
verified: a URN identifier, media `type`, `url`, `capabilities`, and
`representativeQueries` for search. Adding an entry = blessing it.

## Run / build

It is the `discovery` service in [`docker-compose.yml`](../../docker-compose.yml):

```bash
docker compose up -d --build discovery     # builds agentic-sentry-discovery:local
curl localhost:3009/.well-known/ai-catalog.json
```

Validate conformance with the ARD CLI:

```bash
conformance-test manifest http://127.0.0.1:3009/.well-known/ai-catalog.json
conformance-test registry http://127.0.0.1:3009
```

## ARD spec alignment & enforcement

Read-only discovery (`search`, `list_agents`, `get_catalog`) is allow-listed in
[`mcp-policies/policies/mcp_auth.rego`](../../mcp-policies/policies/mcp_auth.rego);
`register_*` / `publish_*` / `index_*` are denied by default. The gateway v2
proxy will forward allowed `tools/call` to `ARD_MCP_URL`; v1 returns the OPA
allow/deny decision only (agents can hit `:3009` directly in the meantime).
