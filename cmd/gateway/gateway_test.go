package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloud-byte-consulting/agentic-sentry/internal/auth"
)

func TestHandleToolsCall_AllowAndForward(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"proxied"}]}}`))
	}))
	defer backend.Close()

	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"allow":true,"reason":"ok"}}`))
	}))
	defer opa.Close()

	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("ARD_MCP_URL", backend.URL+"/mcp")

	params, _ := json.Marshal(toolsCallParams{Name: "ard.search", Arguments: map[string]any{}})
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/call", Params: params}
	resp, status := handleToolsCall(req, "sess-test", nil)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if resp.Error != nil {
		t.Fatalf("error: %+v", resp.Error)
	}
	b, _ := json.Marshal(resp.Result)
	if !bytes.Contains(b, []byte("proxied")) {
		t.Fatalf("result %s", b)
	}
}

func TestHandleToolsCall_Deny(t *testing.T) {
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"allow":false,"reason":"denied by policy"}}`))
	}))
	defer opa.Close()

	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("GATEWAY_API_TOKEN", "test-token")

	params, _ := json.Marshal(toolsCallParams{Name: "github.create_issue", Arguments: map[string]any{}})
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/call", Params: params}
	resp, status := handleToolsCall(req, "sess-test", nil)
	if status != http.StatusOK || resp.Error == nil || resp.Error.Code != -32001 {
		t.Fatalf("expected deny, got status=%d resp=%+v", status, resp)
	}
}

func TestHandleToolsCall_EmitsAuthzDecisionLog(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	defer backend.Close()

	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"verdict":"allow","reason":"ok"}}`))
	}))
	defer opa.Close()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("MCP_BACKEND_GITHUB_URL", backend.URL)
	t.Setenv("OE_AUDIT_LOG", logPath)

	params, _ := json.Marshal(toolsCallParams{Name: "github.create_issue", Arguments: map[string]any{}})
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`7`), Method: "tools/call", Params: params}
	subject := &auth.Subject{SubjectID: "entra-oid-123", SubjectEmail: "alex@example.com", Provider: "azure"}
	resp, status := handleToolsCall(req, "sess-emit", subject)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("expected allow+forward, got status=%d resp=%+v", status, resp)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var line decisionLogLine
	if err := json.Unmarshal(bytes.TrimSpace(data), &line); err != nil {
		t.Fatalf("audit line not parseable JSON: %v (%q)", err, data)
	}
	if line.Plane != "mcp" {
		t.Errorf("plane = %q, want mcp", line.Plane)
	}
	if line.SessionID != "sess-emit" {
		t.Errorf("session_id = %q, want sess-emit", line.SessionID)
	}
	if line.SubjectID != "entra-oid-123" {
		t.Errorf("subject_id = %q, want entra-oid-123", line.SubjectID)
	}
	if line.Verdict != "allow" {
		t.Errorf("verdict = %q, want allow", line.Verdict)
	}
	if line.ServerName != "github" || line.ToolName != "create_issue" {
		t.Errorf("server/tool = %q/%q, want github/create_issue", line.ServerName, line.ToolName)
	}
}

func TestHandleToolsCall_TristateHTTP428(t *testing.T) {
	// GATEWAY_TRISTATE_HTTP=true: require_approval surfaces as HTTP 428 with a
	// distinct JSON-RPC code; the call is NOT forwarded (fail-closed signal to
	// an ASK-capable client).
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"verdict":"require_approval","reason":"Approval required (scenario policy)"}}`))
	}))
	defer opa.Close()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("GATEWAY_TRISTATE_HTTP", "true")
	t.Setenv("OE_AUDIT_LOG", logPath)

	params, _ := json.Marshal(toolsCallParams{Name: "member-assistant.get_member_account", Arguments: map[string]any{}})
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`3`), Method: "tools/call", Params: params}
	resp, status := handleToolsCall(req, "sess-428", nil)
	if status != http.StatusPreconditionRequired || resp.Error == nil || resp.Error.Code != -32004 {
		t.Fatalf("expected 428/-32004, got status=%d resp=%+v", status, resp)
	}

	// The decision log records the true verdict, not a collapse.
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var line decisionLogLine
	if err := json.Unmarshal(bytes.TrimSpace(data), &line); err != nil {
		t.Fatalf("audit line not parseable JSON: %v (%q)", err, data)
	}
	if line.Verdict != "require_approval" {
		t.Errorf("verdict = %q, want require_approval", line.Verdict)
	}
}

func TestHandleToolsCall_TristateHTTP403(t *testing.T) {
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"verdict":"deny","reason":"Denied by scenario token floor (deny_tokens)"}}`))
	}))
	defer opa.Close()

	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("GATEWAY_TRISTATE_HTTP", "true")

	params, _ := json.Marshal(toolsCallParams{Name: "member-assistant.transfer_funds", Arguments: map[string]any{}})
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`4`), Method: "tools/call", Params: params}
	resp, status := handleToolsCall(req, "sess-403", nil)
	if status != http.StatusForbidden || resp.Error == nil || resp.Error.Code != -32001 {
		t.Fatalf("expected 403/-32001, got status=%d resp=%+v", status, resp)
	}
}

func TestHandleToolsCall_LegacyCollapseWithoutTristate(t *testing.T) {
	// Env unset: require_approval collapses to deny at HTTP 200 (legacy shape),
	// and the log records the collapsed verdict the gateway actually enforced.
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"verdict":"require_approval","reason":"ask"}}`))
	}))
	defer opa.Close()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("GATEWAY_TRISTATE_HTTP", "")
	t.Setenv("OE_AUDIT_LOG", logPath)

	params, _ := json.Marshal(toolsCallParams{Name: "member-assistant.get_member_account", Arguments: map[string]any{}})
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`5`), Method: "tools/call", Params: params}
	resp, status := handleToolsCall(req, "sess-legacy", nil)
	if status != http.StatusOK || resp.Error == nil || resp.Error.Code != -32001 {
		t.Fatalf("expected legacy 200/-32001, got status=%d resp=%+v", status, resp)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var line decisionLogLine
	if err := json.Unmarshal(bytes.TrimSpace(data), &line); err != nil {
		t.Fatalf("audit line not parseable JSON: %v (%q)", err, data)
	}
	if line.Verdict != "deny" {
		t.Errorf("verdict = %q, want deny (legacy collapse)", line.Verdict)
	}
}

func TestEmitDecisionLog_NoEnvNoFile(t *testing.T) {
	// OE_AUDIT_LOG unset => opt-in, emit nothing (zero behavior change).
	t.Setenv("OE_AUDIT_LOG", "")
	emitDecisionLog("mcp", "s", "subj", "github", "create_issue", "allow", "ok") // must not panic
}

func TestBindSession(t *testing.T) {
	// First authenticated subject claims a fresh session id (trust-on-first-use).
	if !bindSession("sess-bind-A", "subjectA") {
		t.Fatal("first bind should succeed")
	}
	// Same subject, same id: idempotent, still ok.
	if !bindSession("sess-bind-A", "subjectA") {
		t.Fatal("same-subject re-bind should succeed")
	}
	// A DIFFERENT subject replaying the same id is rejected (the anti-spoof gate).
	if bindSession("sess-bind-A", "subjectB") {
		t.Fatal("different subject on a bound session id must be rejected")
	}
	// The original owner is still accepted after the rejected attempt (no rebind).
	if !bindSession("sess-bind-A", "subjectA") {
		t.Fatal("owner should still be accepted after a rejected mismatch")
	}
	// Empty subject or empty session id is a no-op (auth-disabled / static token):
	// binds nothing, never blocks.
	if !bindSession("sess-bind-C", "") {
		t.Fatal("empty subject must not block")
	}
	if !bindSession("", "subjectA") {
		t.Fatal("empty session id must not block")
	}
	// A different subject can still claim a different, unbound id.
	if !bindSession("sess-bind-D", "subjectB") {
		t.Fatal("a different unbound id should bind to a new subject")
	}
}
