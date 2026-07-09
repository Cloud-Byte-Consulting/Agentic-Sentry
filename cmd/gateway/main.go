package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cloud-byte-consulting/agentic-sentry/internal/admin"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/approval"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/auth"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/proxy"
)

const defaultOPAURL = "http://127.0.0.1:8181/v1/data/mcp/auth/decision"

// sseSlots bounds concurrent GET /mcp event-streams (authenticated availability
// hardening). ponytail: fixed cap; make it env-tunable if a deployment needs more.
var sseSlots = make(chan struct{}, 256)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type opaInput struct {
	ServerName   string         `json:"server_name"`
	ToolName     string         `json:"tool_name"`
	Arguments    map[string]any `json:"arguments"`
	SubjectID    string         `json:"subject_id,omitempty"`
	SubjectEmail string         `json:"subject_email,omitempty"`
	Provider     string         `json:"provider,omitempty"`
	Groups       []string       `json:"groups,omitempty"`
	// SessionID carries the MCP-Session-Id so OPA decision logs can correlate a
	// connector-MCP tools/call back to the session (plan risk 2). See main.go:131.
	SessionID string `json:"session_id,omitempty"`
}

type opaDecision struct {
	Allow   bool   `json:"allow"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

type toolsCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
	Meta      toolsCallMeta  `json:"_meta,omitempty"`
}

type toolsCallMeta struct {
	TaskRef    string `json:"task_ref,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

func main() {
	addr := envOr("GATEWAY_ADDR", "127.0.0.1:8080")
	configs, staticToken, err := auth.LoadFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	authenticator, err := auth.New(configs, staticToken)
	if err != nil {
		log.Fatal(err)
	}
	if len(configs) > 0 {
		log.Printf("OIDC auth enabled (%d provider(s))", len(configs))
	} else {
		log.Print("static token auth (GATEWAY_API_TOKEN)")
	}
	proxy.LoadRegistry()
	log.Printf("backend registry: %d server(s)", len(proxy.Backends()))
	var approvalStore *approval.Store
	var approvalHandler *approval.Handler
	if receiptPath := strings.TrimSpace(os.Getenv("GATEWAY_APPROVAL_LOG")); receiptPath != "" {
		approvalStore, err = approval.NewStore(receiptPath)
		if err != nil {
			log.Fatal(err)
		}
		approvalHandler, err = approval.NewHandler(
			approvalStore,
			os.Getenv("GATEWAY_APPROVAL_SUPERVISOR_TOKEN"),
			os.Getenv("GATEWAY_APPROVAL_SUPERVISOR_ID"),
		)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("durable approval API enabled (%s)", receiptPath)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		handleMCPWithApprovals(w, r, authenticator, approvalStore)
	})
	mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
		handleMCPStream(w, r, authenticator)
	})

	adminHandler, err := admin.NewHandler()
	if err != nil {
		log.Fatal(err)
	}
	admin.Register(mux, adminHandler)
	approval.Register(mux, approvalHandler)
	if adminHandler != nil {
		log.Print("entra bootstrap admin API enabled")
	}

	// No WriteTimeout (it would cut the long-lived GET /mcp SSE stream); ReadHeaderTimeout
	// closes slow-loris header attacks, IdleTimeout reaps idle keep-alives.
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Printf("gateway listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func handleMCP(w http.ResponseWriter, r *http.Request, authenticator *auth.Authenticator) {
	handleMCPWithApprovals(w, r, authenticator, nil)
}

func handleMCPWithApprovals(
	w http.ResponseWriter,
	r *http.Request,
	authenticator *auth.Authenticator,
	approvals *approval.Store,
) {
	subject, ok := authenticator.Authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !checkOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	// ponytail: 1MB cap is a fixed heuristic; upgrade path = per-method limits.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json-rpc", http.StatusBadRequest)
		return
	}

	// Session binding (plan risk 2): the chosen header is MCP-Session-Id (reuse the
	// MCP transport header rather than a bespoke X-Omnigent-Session). Intent: this
	// id ties an Omnigent session_id ↔ connector-MCP tools/call so OPA decision
	// logs correlate by session; it is now threaded into the OPA input (see
	// queryOPA). The id is now *bound* to the authenticated subject below via
	// bindSession (trust-on-first-use): a session id replayed under a different
	// subject is rejected (403), so the correlation join cannot be spoofed.
	sessionID := r.Header.Get("MCP-Session-Id")
	if req.Method != "initialize" && sessionID == "" {
		http.Error(w, "MCP-Session-Id required", http.StatusBadRequest)
		return
	}

	// Bind the session id to the authenticated subject (plan risk 2). Trust-on-
	// first-use: the first authenticated subject to present a session id owns it;
	// a later request replaying the same id under a DIFFERENT subject is rejected,
	// so the OPA/audit correlation join (keyed on this id) can't be spoofed.
	subjectID := ""
	if subject != nil {
		subjectID = subject.SubjectID
	}
	if sessionID != "" && !bindSession(sessionID, subjectID) {
		http.Error(w, "MCP-Session-Id bound to a different subject", http.StatusForbidden)
		return
	}

	resp, status := dispatchWithApprovals(req, sessionID, subject, approvals)
	w.Header().Set("Content-Type", "application/json")
	if req.Method == "initialize" && sessionID == "" {
		minted := newSessionID()
		w.Header().Set("MCP-Session-Id", minted)
		bindSession(minted, subjectID) // a freshly minted id belongs to this subject
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func dispatch(req jsonRPCRequest, sessionID string, subject *auth.Subject) (jsonRPCResponse, int) {
	return dispatchWithApprovals(req, sessionID, subject, nil)
}

func dispatchWithApprovals(
	req jsonRPCRequest,
	sessionID string,
	subject *auth.Subject,
	approvals *approval.Store,
) (jsonRPCResponse, int) {
	switch req.Method {
	case "initialize":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]string{
					"name":    "agentic-sentry",
					"version": "0.1.0",
				},
			},
		}, http.StatusOK
	case "tools/list":
		return handleToolsList(req, sessionID)
	case "tools/call":
		return handleToolsCallWithApprovals(req, sessionID, subject, approvals)
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found"},
		}, http.StatusOK
	}
}

func handleToolsCall(req jsonRPCRequest, sessionID string, subject *auth.Subject) (jsonRPCResponse, int) {
	return handleToolsCallWithApprovals(req, sessionID, subject, nil)
}

func handleToolsCallWithApprovals(
	req jsonRPCRequest,
	sessionID string,
	subject *auth.Subject,
	approvals *approval.Store,
) (jsonRPCResponse, int) {
	var params toolsCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32602, Message: "invalid params"},
		}, http.StatusOK
	}

	serverName, toolName := splitToolName(params.Name)
	taskRef := strings.TrimSpace(params.Meta.TaskRef)
	if len(taskRef) > 256 {
		taskRef = taskRef[:256]
	}
	// Canonicalize at the trust boundary so the identity OPA authorizes is EXACTLY the
	// identity we route to (BackendURL/lookup lowercases) — otherwise "GitHub" is
	// authorized while "github" is routed, and a case-sensitive denylist rule is evaded.
	serverName = strings.ToLower(strings.TrimSpace(serverName))
	decision, err := queryOPA(serverName, toolName, params.Arguments, subject, sessionID)
	subjectID := ""
	if subject != nil {
		subjectID = subject.SubjectID
	}
	if err != nil {
		// OPA unreachable / query failed → fail closed AND record the denial, so an
		// infra-denied call still leaves an authz trace (no silent audit gap).
		emitDecisionLog("mcp", taskRef, sessionID, subjectID, serverName, toolName, "deny", decision.Reason)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32000, Message: decision.Reason},
		}, denyStatus()
	}
	// Audit correlation (plane="mcp"): record the rendered verdict keyed by the
	// MCP-Session-Id + Entra subject so the read-side join can correlate this
	// tools/call. Preserve OPA's true tri-state verdict even though both deny and
	// require_approval prevent backend execution at this gateway boundary.
	emitDecisionLog("mcp", taskRef, sessionID, subjectID, serverName, toolName, decision.Verdict, decision.Reason)
	if decision.Verdict == "require_approval" && approvals != nil {
		approvalRequest := approval.Request{
			TaskRef: taskRef, SessionID: sessionID, SubjectID: subjectID,
			ServerName: serverName, ToolName: toolName,
			Arguments: params.Arguments, Reason: decision.Reason,
		}
		fingerprint, fingerprintErr := approval.Fingerprint(approvalRequest)
		if fingerprintErr != nil {
			return approvalErrorResponse(req.ID, -32000, "approval fingerprint failed", nil), http.StatusInternalServerError
		}
		approvalID := strings.TrimSpace(params.Meta.ApprovalID)
		if approvalID == "" {
			record, requestErr := approvals.Request(approvalRequest)
			if requestErr != nil {
				return approvalErrorResponse(req.ID, -32000, "approval persistence failed", nil), http.StatusInternalServerError
			}
			return approvalErrorResponse(
				req.ID, -32004, decision.Reason,
				map[string]any{"approval_id": record.ID, "status": record.Status},
			), http.StatusPreconditionRequired
		}

		record, found := approvals.Get(approvalID)
		if !found || record.Fingerprint != fingerprint {
			return approvalErrorResponse(req.ID, -32005, "approval does not match this request", nil), http.StatusForbidden
		}
		switch record.Status {
		case approval.StatusPending:
			return approvalErrorResponse(
				req.ID, -32004, decision.Reason,
				map[string]any{"approval_id": record.ID, "status": record.Status},
			), http.StatusPreconditionRequired
		case approval.StatusApproved:
			if consumeErr := approvals.Consume(approvalID, fingerprint); consumeErr != nil {
				return approvalErrorResponse(req.ID, -32005, "approval could not be consumed", nil), http.StatusForbidden
			}
			decision.Allow = true
		case approval.StatusDenied, approval.StatusConsumed:
			return approvalErrorResponse(req.ID, -32005, "approval denied or already used", nil), http.StatusForbidden
		default:
			return approvalErrorResponse(req.ID, -32005, "invalid approval state", nil), http.StatusForbidden
		}
	}
	if !decision.Allow {
		errorCode := -32001
		if decision.Verdict == "require_approval" && tristateHTTP() {
			errorCode = -32004
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: errorCode, Message: decision.Reason},
		}, policyDenialHTTPStatus(decision.Verdict)
	}

	backendURL, err := proxy.BackendURL(serverName)
	if err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32002, Message: err.Error()},
		}, http.StatusOK
	}

	// Strip the "<server>." namespace from the forwarded tool name: the backend knows
	// it as <tool>, not <server>.<tool> (which the gateway added in tools/list). Other
	// params fields (e.g. arguments) are preserved.
	var fwdParams map[string]any
	_ = json.Unmarshal(req.Params, &fwdParams)
	if fwdParams == nil {
		fwdParams = map[string]any{}
	}
	fwdParams["name"] = toolName
	if metadata, ok := fwdParams["_meta"].(map[string]any); ok {
		delete(metadata, "approval_id")
		if len(metadata) == 0 {
			delete(fwdParams, "_meta")
		}
	}
	strippedParams, _ := json.Marshal(fwdParams)
	forwardBody, _ := json.Marshal(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      req.ID,
		Method:  "tools/call",
		Params:  strippedParams,
	})
	out, status, err := proxy.ForwardToolsCall(nil, backendURL, forwardBody, sessionID)
	if err != nil {
		msg := "backend proxy failed"
		if status >= 500 {
			msg = fmt.Sprintf("backend error: %s", err.Error())
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32003, Message: msg},
		}, http.StatusOK
	}

	var upstream jsonRPCResponse
	if err := json.Unmarshal(out, &upstream); err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32003, Message: "invalid backend response"},
		}, http.StatusOK
	}
	upstream.JSONRPC = "2.0"
	upstream.ID = req.ID
	return upstream, http.StatusOK
}

func approvalErrorResponse(id json.RawMessage, code int, message string, data any) jsonRPCResponse {
	return jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: message, Data: data},
	}
}

// handleToolsList aggregates tools/list across every registered backend, namespacing
// each tool as "<server>.<tool>" so a follow-up tools/call routes back to its backend.
// ponytail: surfaces the registered CATALOG un-policy-filtered — per-call OPA in
// handleToolsCall is the authorization gate (ADR-0002 Layer 2). A down backend is
// skipped (logged), never fatal, so one bad server can't blank the whole catalog.
func handleToolsList(req jsonRPCRequest, sessionID string) (jsonRPCResponse, int) {
	tools := []any{}
	for _, b := range proxy.Backends() {
		bt, err := proxy.ForwardToolsList(nil, strings.TrimSuffix(b.URL, "/")+"/mcp", sessionID)
		if err != nil {
			log.Printf("tools/list: backend %q unavailable: %v", b.Name, err)
			continue
		}
		for _, t := range bt {
			if n, ok := t["name"].(string); ok {
				t["name"] = b.Name + "." + n
			}
			tools = append(tools, t)
		}
	}
	return jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  map[string]any{"tools": tools},
	}, http.StatusOK
}

// handleMCPStream serves the MCP Streamable-HTTP server→client channel (GET /mcp,
// text/event-stream). The gateway has no unsolicited server messages, so the stream is
// an authenticated keep-alive that stays open until the client disconnects — this is
// what lets Streamable-HTTP clients (Cursor / Gemini / Claude) establish a session
// instead of treating a 405 as a broken server.
func handleMCPStream(w http.ResponseWriter, r *http.Request, authenticator *auth.Authenticator) {
	if _, ok := authenticator.Authenticate(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !checkOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	// Bound concurrent long-lived streams (authenticated availability hardening).
	select {
	case sseSlots <- struct{}{}:
		defer func() { <-sseSlots }()
	default:
		http.Error(w, "too many streams", http.StatusServiceUnavailable)
		return
	}
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	// Per-write deadline so a stalled / slow reader can't pin this goroutine forever
	// (the keepalive write would otherwise block once the OS send buffer fills).
	write := func(s string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(w, s); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !write(": connected\n\n") {
		return
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !write(": ping\n\n") {
				return
			}
		}
	}
}

func queryOPA(serverName, toolName string, args map[string]any, subject *auth.Subject, sessionID string) (opaDecision, error) {
	if args == nil {
		args = map[string]any{}
	}
	input := opaInput{
		ServerName: serverName,
		ToolName:   toolName,
		Arguments:  args,
		SessionID:  sessionID,
	}
	if subject != nil {
		input.SubjectID = subject.SubjectID
		input.SubjectEmail = subject.SubjectEmail
		input.Provider = subject.Provider
		if len(subject.Groups) > 0 {
			input.Groups = subject.Groups
		}
	}
	payload := map[string]any{"input": input}
	body, _ := json.Marshal(payload)

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Post(envOr("OPA_URL", defaultOPAURL), "application/json", bytes.NewReader(body))
	if err != nil {
		return opaDecision{Verdict: "deny", Reason: "Policy Engine unreachable"}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return opaDecision{Verdict: "deny", Reason: "OPA server error"}, fmt.Errorf("opa status %d", resp.StatusCode)
	}

	var parsed struct {
		Result opaDecision `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return opaDecision{Verdict: "deny", Reason: "OPA server error"}, err
	}

	// Tri-state verdict supersedes the legacy boolean when present (staged
	// migration, plan risk 10 — bundles emit both fields during cutover).
	// require_approval has no human channel at the bare MCP gateway, so it FAILS
	// CLOSED (no backend execution) here. Opt-in transport signaling preserves it
	// as HTTP 428 so an orchestrator can render the ASK. A bundle without a verdict
	// field falls back to `allow`.
	switch parsed.Result.Verdict {
	case "allow":
		parsed.Result.Allow = true
	case "deny", "require_approval":
		parsed.Result.Allow = false
	default:
		// Bundles from before the tri-state migration only return `allow`. Give
		// those decisions an explicit verdict so auditing remains truthful.
		if parsed.Result.Allow {
			parsed.Result.Verdict = "allow"
		} else {
			parsed.Result.Verdict = "deny"
		}
	}
	return parsed.Result, nil
}

// policyDenialHTTPStatus keeps JSON-RPC-over-HTTP 200 as the compatibility
// default. Deployments may opt into transport-level tri-state signaling for
// policy decisions; neither status permits the backend call to run.
func policyDenialHTTPStatus(verdict string) int {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("GATEWAY_TRISTATE_HTTP")), "true") {
		return http.StatusOK
	}
	switch verdict {
	case "require_approval":
		return http.StatusPreconditionRequired
	case "deny":
		return http.StatusForbidden
	default:
		return http.StatusOK
	}
}

// tristateHTTP reports whether the gateway surfaces the tri-state verdict as
// HTTP statuses (allow=200 / require_approval=428 / deny=403) instead of the
// legacy JSON-RPC-error-at-200 shape. Opt-in: GATEWAY_TRISTATE_HTTP=true.
func tristateHTTP() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("GATEWAY_TRISTATE_HTTP")), "true")
}

// denyStatus is the HTTP status carrying a deny (or fail-closed error):
// 403 under tri-state HTTP, legacy 200 otherwise.
func denyStatus() int {
	if tristateHTTP() {
		return http.StatusForbidden
	}
	return http.StatusOK
}

func splitToolName(name string) (serverName, toolName string) {
	if i := strings.Index(name, "."); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "default", name
}

func checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	allowed := envOr("GATEWAY_ALLOWED_ORIGINS", "http://localhost,http://127.0.0.1")
	for _, o := range strings.Split(allowed, ",") {
		if strings.TrimSpace(o) == origin {
			return true
		}
	}
	return false
}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sessionOwners binds an MCP-Session-Id to the subject that first presented it
// (trust-on-first-use), so a session id minted for one subject can't be replayed
// by another — making the OPA/audit correlation join (which keys on the session
// id) trustworthy rather than spoofable. Closes plan risk 2.
//
// ponytail: in-memory, per-instance, unbounded. Fine for a single gateway; add a
// TTL/LRU or a shared store (e.g. Redis keyed by session id) for multi-instance
// deployments or long-running processes.
var (
	sessionOwnersMu sync.RWMutex
	sessionOwners   = map[string]string{} // MCP-Session-Id -> subjectID
)

// bindSession enforces session↔subject ownership. The first authenticated
// subject to present a session id claims it; a subsequent call under a DIFFERENT
// subject returns false (reject). An empty session id or subject id is a no-op
// (returns true) — e.g. static-token / auth-disabled mode binds nothing.
func bindSession(sessionID, subjectID string) bool {
	if sessionID == "" || subjectID == "" {
		return true
	}
	sessionOwnersMu.RLock()
	owner, ok := sessionOwners[sessionID]
	sessionOwnersMu.RUnlock()
	if ok {
		return owner == subjectID
	}
	sessionOwnersMu.Lock()
	defer sessionOwnersMu.Unlock()
	// Re-check under the write lock in case another goroutine bound it meanwhile.
	if owner, ok := sessionOwners[sessionID]; ok {
		return owner == subjectID
	}
	sessionOwners[sessionID] = subjectID
	return true
}

// decisionLogLine is one contract-A authz decision record (JSONL). Field order
// and json tags match docs/architecture/audit-correlation-design.md §2.
type decisionLogLine struct {
	TS         string `json:"ts"`
	Plane      string `json:"plane"`
	TaskRef    string `json:"task_ref,omitempty"`
	SessionID  string `json:"session_id"`
	SubjectID  string `json:"subject_id"`
	ServerName string `json:"server_name"`
	ToolName   string `json:"tool_name"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
}

// emitDecisionLog appends one contract-A JSONL decision line to the file named
// by env OE_AUDIT_LOG. Unset env => no emit (opt-in, zero behavior change).
// Best-effort: any write failure is logged to stderr and never blocks the
// request.
//
// ponytail: O_APPEND single-line write is atomic on POSIX for lines < PIPE_BUF;
// no lock. Add a mutex or a shared writer if lines ever exceed that.
func emitDecisionLog(plane, taskRef, sessionID, subjectID, serverName, toolName, verdict, reason string) {
	path := os.Getenv("OE_AUDIT_LOG")
	if path == "" {
		return
	}
	line, err := json.Marshal(decisionLogLine{
		TS:         time.Now().UTC().Format(time.RFC3339),
		Plane:      plane,
		TaskRef:    taskRef,
		SessionID:  sessionID,
		SubjectID:  subjectID,
		ServerName: serverName,
		ToolName:   toolName,
		Verdict:    verdict,
		Reason:     reason,
	})
	if err != nil {
		log.Printf("audit log: marshal failed: %v", err)
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("audit log: open %s failed: %v", path, err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		log.Printf("audit log: write failed: %v", err)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
