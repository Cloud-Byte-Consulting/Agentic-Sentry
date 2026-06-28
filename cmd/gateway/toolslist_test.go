package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cloud-byte-consulting/agentic-sentry/internal/proxy"
)

func TestHandleToolsList_AggregatesAndNamespaces(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"tools-list","result":{"tools":[{"name":"get_repo"}]}}`))
	}))
	defer backend.Close()

	t.Setenv("MCP_BACKENDS", `[{"name":"github","url":"`+backend.URL+`"}]`)
	t.Setenv("ARD_MCP_URL", "")
	proxy.LoadRegistry()

	resp, status := handleToolsList(jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/list"}, "sess-1")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("result type %T", resp.Result)
	}
	tools, _ := result["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("expected 1 aggregated tool, got %d", len(tools))
	}
	tool := tools[0].(map[string]any)
	if tool["name"] != "github.get_repo" {
		t.Errorf("namespacing: got %v, want github.get_repo", tool["name"])
	}
}

func TestHandleToolsList_SkipsDownBackend(t *testing.T) {
	t.Setenv("MCP_BACKENDS", `[{"name":"dead","url":"http://127.0.0.1:1"}]`)
	t.Setenv("ARD_MCP_URL", "")
	proxy.LoadRegistry()

	resp, status := handleToolsList(jsonRPCRequest{ID: json.RawMessage(`1`)}, "sess-1")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if tools := resp.Result.(map[string]any)["tools"].([]any); len(tools) != 0 {
		t.Errorf("down backend should be skipped, got %d tools", len(tools))
	}
}

func TestHandleToolsCall_StripsNamespaceAndNormalizes(t *testing.T) {
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"allow":true,"verdict":"allow","reason":"ok"}}`))
	}))
	defer opa.Close()
	t.Setenv("OPA_URL", opa.URL)

	var gotName string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		gotName = req.Params.Name
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":{"content":[]}}`))
	}))
	defer backend.Close()
	t.Setenv("MCP_BACKENDS", `[{"name":"github","url":"`+backend.URL+`"}]`)
	t.Setenv("ARD_MCP_URL", "")
	proxy.LoadRegistry()

	// Client uses the namespaced + mixed-case name the gateway advertised in tools/list.
	params, _ := json.Marshal(toolsCallParams{Name: "GitHub.get_repo"})
	resp, status := handleToolsCall(jsonRPCRequest{ID: json.RawMessage(`1`), Method: "tools/call", Params: params}, "sess-1", nil)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("status=%d err=%v", status, resp.Error)
	}
	if gotName != "get_repo" {
		t.Errorf("backend received %q, want get_repo (namespace + casing stripped)", gotName)
	}
}
