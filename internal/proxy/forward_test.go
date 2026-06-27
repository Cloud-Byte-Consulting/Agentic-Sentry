package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestResolveBackend_ARD(t *testing.T) {
	t.Setenv("ARD_MCP_URL", "http://discovery:3009/mcp")
	if got := ResolveBackend("resource_discovery"); got != "http://discovery:3009" {
		t.Fatalf("got %q", got)
	}
	if got := ResolveBackend("ard"); got != "http://discovery:3009" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveBackend_Unknown(t *testing.T) {
	t.Setenv("ARD_MCP_URL", "")
	if got := ResolveBackend("github"); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestForwardToolsCall(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			t.Fatalf("path %q", r.URL.Path)
		}
		if r.Header.Get("MCP-Session-Id") != "sess-1" {
			t.Fatalf("session %q", r.Header.Get("MCP-Session-Id"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	t.Setenv("ARD_MCP_URL", upstream.URL+"/mcp")
	url, err := BackendURL("ard")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ard.search","arguments":{}}}`)
	out, status, err := ForwardToolsCall(nil, url, body, "sess-1")
	if err != nil || status != http.StatusOK {
		t.Fatalf("forward: status=%d err=%v", status, err)
	}
	result, rpcErr, err := ParseToolsCallResponse(out)
	if err != nil || rpcErr != nil || len(result) == 0 {
		t.Fatalf("parse: result=%s err=%v rpcErr=%v", result, err, rpcErr)
	}
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
