package proxy

import (
	"fmt"
	"os"
	"strings"
)

// ResolveBackend maps an MCP server_name to an upstream Streamable HTTP base URL
// (without trailing /mcp). Returns empty when no backend is configured.
func ResolveBackend(serverName string) string {
	serverName = strings.ToLower(strings.TrimSpace(serverName))
	// ponytail: hardcoded ARD until runtime catalog resolution has a second consumer.
	if serverName == "" || serverName == "default" ||
		serverName == "resource_discovery" || serverName == "ard" {
		return strings.TrimSuffix(envOr("ARD_MCP_URL", ""), "/mcp")
	}
	if v := os.Getenv("MCP_BACKEND_" + strings.ToUpper(serverName) + "_URL"); v != "" {
		return strings.TrimSuffix(v, "/mcp")
	}
	if v := envOr("MCP_BACKEND_URL", ""); v != "" {
		return strings.TrimSuffix(v, "/mcp")
	}
	return ""
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// BackendURL returns the full MCP endpoint for serverName or an error when unset.
// The config-driven registry (LoadRegistry) is consulted first; ResolveBackend is the
// env-var / back-compat fallback (the generic MCP_BACKEND_URL and ARD default).
func BackendURL(serverName string) (string, error) {
	base, ok := lookup(serverName)
	if !ok {
		base = ResolveBackend(serverName)
	}
	if base == "" {
		return "", fmt.Errorf("no backend configured for server %q", serverName)
	}
	return strings.TrimSuffix(base, "/") + "/mcp", nil
}
