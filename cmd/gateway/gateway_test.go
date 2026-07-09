package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cloud-byte-consulting/agentic-sentry/internal/approval"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/auth"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/proxy"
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
	proxy.LoadRegistry()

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

func TestHandleToolsCall_TriStateHTTP(t *testing.T) {
	tests := []struct {
		name       string
		enabled    string
		verdict    string
		wantStatus int
		wantCode   int
	}{
		{name: "legacy deny stays JSON-RPC over HTTP 200", verdict: "deny", wantStatus: http.StatusOK, wantCode: -32001},
		{name: "legacy approval stays JSON-RPC over HTTP 200", verdict: "require_approval", wantStatus: http.StatusOK, wantCode: -32001},
		{name: "opt-in deny returns forbidden", enabled: "true", verdict: "deny", wantStatus: http.StatusForbidden, wantCode: -32001},
		{name: "opt-in approval returns precondition required", enabled: "true", verdict: "require_approval", wantStatus: http.StatusPreconditionRequired, wantCode: -32004},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var backendCalls atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				backendCalls.Add(1)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
			}))
			defer backend.Close()

			opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"result":{"verdict":"` + tt.verdict + `","reason":"policy result"}}`))
			}))
			defer opa.Close()

			logPath := filepath.Join(t.TempDir(), "audit.jsonl")
			t.Setenv("OPA_URL", opa.URL)
			t.Setenv("GATEWAY_TRISTATE_HTTP", tt.enabled)
			t.Setenv("OE_AUDIT_LOG", logPath)
			t.Setenv("MCP_BACKENDS", `[{"name":"github","url":"`+backend.URL+`"}]`)
			t.Setenv("ARD_MCP_URL", "")
			proxy.LoadRegistry()

			params, _ := json.Marshal(toolsCallParams{Name: "github.transfer_funds", Arguments: map[string]any{}})
			req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`9`), Method: "tools/call", Params: params}
			resp, status := handleToolsCall(req, "sess-tristate", nil)

			if status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", status, tt.wantStatus)
			}
			if resp.Error == nil || resp.Error.Code != tt.wantCode {
				t.Fatalf("expected policy JSON-RPC error, got %+v", resp)
			}
			if got := backendCalls.Load(); got != 0 {
				t.Fatalf("backend calls = %d, want 0", got)
			}

			data, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			var line decisionLogLine
			if err := json.Unmarshal(bytes.TrimSpace(data), &line); err != nil {
				t.Fatalf("parse audit log: %v", err)
			}
			if line.Verdict != tt.verdict {
				t.Errorf("audit verdict = %q, want %q", line.Verdict, tt.verdict)
			}
		})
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
	proxy.LoadRegistry()

	params, _ := json.Marshal(toolsCallParams{
		Name:      "github.create_issue",
		Arguments: map[string]any{},
		Meta:      toolsCallMeta{TaskRef: "task-linear-clo-112"},
	})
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
	if line.TaskRef != "task-linear-clo-112" {
		t.Errorf("task_ref = %q, want task-linear-clo-112", line.TaskRef)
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

func TestHandleToolsCall_ApprovalResumeIsBoundAndOneTime(t *testing.T) {
	var backendCalls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backendCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":["approved"]}}`))
	}))
	defer backend.Close()

	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"verdict":"require_approval","reason":"minimum necessary"}}`))
	}))
	defer opa.Close()

	store, err := approval.NewStore(filepath.Join(t.TempDir(), "ask_receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("GATEWAY_TRISTATE_HTTP", "true")
	t.Setenv("MCP_BACKENDS", `[{"name":"member-assistant","url":"`+backend.URL+`"}]`)
	t.Setenv("ARD_MCP_URL", "")
	proxy.LoadRegistry()

	params := toolsCallParams{
		Name:      "member-assistant.get_member_account",
		Arguments: map[string]any{"member_id": "M-1001"},
		Meta:      toolsCallMeta{TaskRef: "CLO-112"},
	}
	encoded, _ := json.Marshal(params)
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`9`), Method: "tools/call", Params: encoded}
	subject := &auth.Subject{SubjectID: "associate-1", Provider: "static"}

	resp, status := handleToolsCallWithApprovals(req, "session-1", subject, store)
	if status != http.StatusPreconditionRequired || resp.Error == nil {
		t.Fatalf("initial response = status %d, %+v", status, resp)
	}
	data, ok := resp.Error.Data.(map[string]any)
	if !ok {
		t.Fatalf("approval error data = %#v", resp.Error.Data)
	}
	approvalID, _ := data["approval_id"].(string)
	if approvalID == "" {
		t.Fatalf("approval id missing from %#v", data)
	}
	if got := backendCalls.Load(); got != 0 {
		t.Fatalf("backend calls before approval = %d", got)
	}
	pending, ok := store.Get(approvalID)
	if !ok || pending.Status != approval.StatusPending {
		t.Fatalf("pending record = %+v, ok=%v", pending, ok)
	}

	_, err = store.Resolve(approvalID, approval.Resolution{
		Decision:   approval.DecisionApprove,
		ApproverID: "supervisor-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	params.Meta.ApprovalID = approvalID
	encoded, _ = json.Marshal(params)
	req.Params = encoded
	resp, status = handleToolsCallWithApprovals(req, "session-1", subject, store)
	if status != http.StatusOK || resp.Error != nil {
		t.Fatalf("approved response = status %d, %+v", status, resp)
	}
	if got := backendCalls.Load(); got != 1 {
		t.Fatalf("backend calls after approval = %d, want 1", got)
	}

	resp, status = handleToolsCallWithApprovals(req, "session-1", subject, store)
	if status != http.StatusForbidden || resp.Error == nil {
		t.Fatalf("replay response = status %d, %+v", status, resp)
	}
	if got := backendCalls.Load(); got != 1 {
		t.Fatalf("backend calls after replay = %d, want 1", got)
	}
}

func TestHandleToolsCall_ApprovalCannotAuthorizeChangedArguments(t *testing.T) {
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"verdict":"require_approval","reason":"minimum necessary"}}`))
	}))
	defer opa.Close()
	store, err := approval.NewStore(filepath.Join(t.TempDir(), "ask_receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPA_URL", opa.URL)
	t.Setenv("GATEWAY_TRISTATE_HTTP", "true")

	params := toolsCallParams{
		Name:      "member-assistant.get_member_account",
		Arguments: map[string]any{"member_id": "M-1001"},
		Meta:      toolsCallMeta{TaskRef: "CLO-112"},
	}
	encoded, _ := json.Marshal(params)
	req := jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`10`), Method: "tools/call", Params: encoded}
	subject := &auth.Subject{SubjectID: "associate-1"}
	resp, _ := handleToolsCallWithApprovals(req, "session-1", subject, store)
	data := resp.Error.Data.(map[string]any)
	approvalID := data["approval_id"].(string)
	_, err = store.Resolve(approvalID, approval.Resolution{
		Decision:   approval.DecisionApprove,
		ApproverID: "supervisor-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	params.Arguments["member_id"] = "M-9999"
	params.Meta.ApprovalID = approvalID
	encoded, _ = json.Marshal(params)
	req.Params = encoded
	resp, status := handleToolsCallWithApprovals(req, "session-1", subject, store)
	if status != http.StatusForbidden || resp.Error == nil {
		t.Fatalf("changed-arguments response = status %d, %+v", status, resp)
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
	// while the audit log preserves OPA's true verdict for examiner evidence.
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
	if line.Verdict != "require_approval" {
		t.Errorf("verdict = %q, want require_approval", line.Verdict)
	}
}

func TestEmitDecisionLog_NoEnvNoFile(t *testing.T) {
	// OE_AUDIT_LOG unset => opt-in, emit nothing (zero behavior change).
	t.Setenv("OE_AUDIT_LOG", "")
	emitDecisionLog("mcp", "task", "s", "subj", "github", "create_issue", "allow", "ok") // must not panic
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
