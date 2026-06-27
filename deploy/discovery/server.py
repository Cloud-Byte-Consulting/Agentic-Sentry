#!/usr/bin/env python3
"""
Agentic Resource Discovery (ARD) reference registry — Cloud-Byte-Consulting.

A real (no-stub) discovery service conforming to the ARD spec, so the Agentic
Sentry gateway and agents can discover the tools you have verified:

  GET  /.well-known/ai-catalog.json   capability manifest (the catalog)
  POST /search                        ARD semantic search ({"query":{"text":...}})
  POST /explore                       ARD facets
  GET  /agents                        deterministic listing
  GET  /healthz                       container health
  POST /mcp                           JSON-RPC MCP shim (resource_discovery.* tools)
                                      — the endpoint the gateway proxies to (ARD_MCP_URL)

Publish a verified tool by adding it to the catalog at CATALOG_PATH (default
/app/ai-catalog.json) and restarting. Zero dependencies (Python stdlib only).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "3009"))
HOST = os.environ.get("HOST", "0.0.0.0")
CATALOG_PATH = os.environ.get(
    "CATALOG_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai-catalog.json")
)


def load_catalog():
    try:
        with open(CATALOG_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:  # noqa: BLE001 - serve empty rather than crash
        sys.stderr.write(f"[ard] no catalog at {CATALOG_PATH} ({exc}); serving empty\n")
        return {
            "specVersion": "1.0",
            "host": {"displayName": "ARD", "identifier": "did:web:localhost"},
            "entries": [],
        }


CATALOG = load_catalog()
ENTRIES = CATALOG.get("entries", [])


def search_entries(text):
    text = (text or "").lower()
    out = []
    for entry in ENTRIES:
        score, matched = 50, False
        hay = (entry.get("displayName", "") + " " + entry.get("description", "")).lower()
        if text and text in hay:
            score, matched = score + 30, True
        for rq in entry.get("representativeQueries", []):
            if text and text in rq.lower():
                score, matched = score + 40, True
                break
        for cap in entry.get("capabilities", []):
            if text and text in cap.lower():
                score, matched = score + 20, True
        if matched or len(text) < 3:  # tiny/empty query lists everything
            out.append({**entry, "score": min(score, 100)})
    out.sort(key=lambda e: e["score"], reverse=True)
    return out


MCP_TOOLS = [
    {"name": "resource_discovery.search", "description": "Search the catalog by query text"},
    {"name": "resource_discovery.list_agents", "description": "List catalog entries"},
    {"name": "resource_discovery.get_catalog", "description": "Return the full capability manifest"},
]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("[ard] " + (fmt % args) + "\n")

    def _json(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz":
            self._json(200, {"status": "ok"})
        elif path in ("/.well-known/ai-catalog.json", "/ai-catalog.json"):
            self._json(200, CATALOG)
        elif path == "/agents":
            self._json(200, {"items": ENTRIES, "total": len(ENTRIES), "pageToken": None})
        else:
            self._json(404, {"errorCode": "NOT_FOUND", "message": f"GET {path}"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            req = self._read_json()
        except Exception as exc:  # noqa: BLE001
            self._json(400, {"errorCode": "INVALID_ARGUMENT", "message": f"invalid json: {exc}"})
            return
        if path == "/search":
            text = (req.get("query") or {}).get("text", "")
            self._json(200, {"results": search_entries(text), "referrals": [], "pageToken": None})
        elif path == "/explore":
            counts = {}
            for entry in ENTRIES:
                etype = entry.get("type", "unknown")
                counts[etype] = counts.get(etype, 0) + 1
            self._json(200, {
                "resultType": "facets",
                "facets": {"type": {
                    "buckets": [{"value": k, "count": v} for k, v in counts.items()],
                    "otherCount": 0,
                }},
            })
        elif path == "/mcp":
            self._mcp(req)
        else:
            self._json(404, {"errorCode": "NOT_FOUND", "message": f"POST {path}"})

    def _mcp(self, req):
        rid = req.get("id")
        method = req.get("method")

        def ok(result):
            self._json(200, {"jsonrpc": "2.0", "id": rid, "result": result})

        def err(code, msg):
            self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}})

        if method == "initialize":
            ok({
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "ard-discovery", "version": "0.9.0"},
                "capabilities": {"tools": {}},
            })
        elif method == "tools/list":
            ok({"tools": MCP_TOOLS})
        elif method == "tools/call":
            params = req.get("params") or {}
            name = params.get("name", "")
            args = params.get("arguments") or {}
            tool = name.split(".", 1)[1] if "." in name else name
            if tool == "search":
                results = search_entries(args.get("query") or args.get("text") or "")
                ok({"content": [{"type": "text", "text": json.dumps({"results": results})}]})
            elif tool == "list_agents":
                ok({"content": [{"type": "text", "text": json.dumps({"items": ENTRIES})}]})
            elif tool == "get_catalog":
                ok({"content": [{"type": "text", "text": json.dumps(CATALOG)}]})
            else:
                err(-32601, f"unknown tool {name}")
        else:
            err(-32601, f"unknown method {method}")


def main():
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    sys.stderr.write(
        f"[ard] discovery listening on {HOST}:{PORT}, catalog={CATALOG_PATH}, entries={len(ENTRIES)}\n"
    )
    httpd.serve_forever()


if __name__ == "__main__":
    main()
