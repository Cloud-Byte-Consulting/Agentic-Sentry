package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLoadRegistry_JSONEnvAndArd(t *testing.T) {
	t.Setenv("MCP_BACKENDS", `[{"name":"github","url":"http://gh:9000"},{"name":"weather","url":"http://wx:9001/mcp"}]`)
	t.Setenv("MCP_BACKEND_CUSTOM_URL", "http://custom:9002")
	t.Setenv("ARD_MCP_URL", "http://ard:3009")
	LoadRegistry()

	got := map[string]string{}
	for _, b := range Backends() {
		got[b.Name] = b.URL
	}
	if got["github"] != "http://gh:9000" {
		t.Errorf("github = %q", got["github"])
	}
	if got["weather"] != "http://wx:9001" { // trailing /mcp trimmed
		t.Errorf("weather /mcp not trimmed: %q", got["weather"])
	}
	if got["custom"] != "http://custom:9002" {
		t.Errorf("env-var backend custom = %q", got["custom"])
	}
	if got["ard"] != "http://ard:3009" || got["resource_discovery"] != "http://ard:3009" {
		t.Errorf("ard alias missing: %v", got)
	}
}

func TestBackendURL_RegistryThenError(t *testing.T) {
	t.Setenv("MCP_BACKENDS", `[{"name":"github","url":"http://gh:9000"}]`)
	t.Setenv("MCP_BACKEND_URL", "")
	t.Setenv("ARD_MCP_URL", "")
	LoadRegistry()

	if u, err := BackendURL("github"); err != nil || u != "http://gh:9000/mcp" {
		t.Fatalf("github BackendURL = %q, %v", u, err)
	}
	if _, err := BackendURL("nope"); err == nil {
		t.Error("expected error for unregistered server with no fallback")
	}
}

func TestBackendURL_GenericFallback(t *testing.T) {
	t.Setenv("MCP_BACKENDS", "")
	t.Setenv("MCP_BACKEND_URL", "http://default:9999")
	LoadRegistry()
	if u, err := BackendURL("anything"); err != nil || u != "http://default:9999/mcp" {
		t.Fatalf("generic fallback = %q, %v", u, err)
	}
}

func TestForwardToolsList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"tools-list","result":{"tools":[{"name":"get_repo"},{"name":"create_issue"}]}}`))
	}))
	defer srv.Close()

	tools, err := ForwardToolsList(nil, srv.URL, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0]["name"] != "get_repo" {
		t.Fatalf("unexpected tools: %v", tools)
	}
}
