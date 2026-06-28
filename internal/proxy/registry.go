package proxy

import (
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
)

// Backend is one registered upstream MCP server. URL is the Streamable-HTTP base
// (no trailing /mcp); the gateway appends /mcp on use.
type Backend struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

var (
	regMu     sync.RWMutex
	regLoaded bool
	regByName map[string]Backend
	regOrder  []string
)

// LoadRegistry (re)builds the config-driven backend registry from the environment:
//   - MCP_BACKENDS         — JSON list of {"name","url"} (the config-driven path), or
//   - MCP_BACKENDS_FILE    — a path to that same JSON,
//   - MCP_BACKEND_<NAME>_URL — per-server env vars (back-compat, enumerable),
//   - ARD_MCP_URL          — back-compat alias for ard / resource_discovery.
//
// Idempotent: call once at startup (and from tests after setting env). The generic
// MCP_BACKEND_URL fallback is intentionally NOT a named server — it stays handled by
// ResolveBackend so a missing registry entry can still resolve a single default.
func LoadRegistry() {
	byName := map[string]Backend{}
	var order []string
	add := func(name, url string) {
		name = strings.ToLower(strings.TrimSpace(name))
		url = strings.TrimSuffix(strings.TrimSpace(url), "/mcp")
		if name == "" || url == "" {
			return
		}
		if _, ok := byName[name]; !ok {
			order = append(order, name)
		}
		byName[name] = Backend{Name: name, URL: url}
	}

	raw := os.Getenv("MCP_BACKENDS")
	if raw == "" {
		if p := os.Getenv("MCP_BACKENDS_FILE"); p != "" {
			if b, err := os.ReadFile(p); err == nil {
				raw = string(b)
			}
		}
	}
	if raw != "" {
		var list []Backend
		if err := json.Unmarshal([]byte(raw), &list); err == nil {
			for _, b := range list {
				add(b.Name, b.URL)
			}
		} else {
			log.Printf("proxy: MCP_BACKENDS parse error (ignored, no JSON backends loaded): %v", err)
		}
	}
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "MCP_BACKEND_URL" || !strings.HasPrefix(k, "MCP_BACKEND_") || !strings.HasSuffix(k, "_URL") {
			continue
		}
		add(strings.TrimSuffix(strings.TrimPrefix(k, "MCP_BACKEND_"), "_URL"), v)
	}
	if v := os.Getenv("ARD_MCP_URL"); v != "" {
		add("ard", v)
		add("resource_discovery", v)
	}

	regMu.Lock()
	regByName, regOrder, regLoaded = byName, order, true
	regMu.Unlock()
}

func ensureRegistry() {
	regMu.RLock()
	loaded := regLoaded
	regMu.RUnlock()
	if !loaded {
		LoadRegistry()
	}
}

// Backends returns the registered backends in load order — enumerable so the gateway
// can aggregate tools/list across every custom MCP server.
func Backends() []Backend {
	ensureRegistry()
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Backend, 0, len(regOrder))
	for _, n := range regOrder {
		out = append(out, regByName[n])
	}
	return out
}

// lookup returns the base URL for a registered server (no /mcp).
func lookup(serverName string) (string, bool) {
	ensureRegistry()
	regMu.RLock()
	defer regMu.RUnlock()
	b, ok := regByName[strings.ToLower(strings.TrimSpace(serverName))]
	if !ok {
		return "", false
	}
	return b.URL, true
}
