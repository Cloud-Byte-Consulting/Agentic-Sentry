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
	"github.com/cloud-byte-consulting/agentic-sentry/internal/auth"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/proxy"
)

const defaultOPAURL = "http://127.0.0.1:8181/v1/data/mcp/auth/decision"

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

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		handleMCP(w, r, authenticator)
	})
	// ponytail: v1 JSON-only; no GET/SSE stream yet
	mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "SSE not implemented in v1", http.StatusMethodNotAllowed)
	})

	adminHandler, err := admin.NewHandler()
	if err != nil {
		log.Fatal(err)
	}
	admin.Register(mux, adminHandler)
	if adminHandler != nil {
		log.Print("entra bootstrap admin API enabled")
	}

	log.Printf("gateway listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

func handleMCP(w http.ResponseWriter, r *http.Request, authenticator *auth.Authenticator) {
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

	resp, status := dispatch(req, sessionID, subject)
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
	switch req.Method {
	case "initialize":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{},
				"serverInfo": map[string]string{
					"name":    "agentic-sentry",
					"version": "0.1.0",
				},
			},
		}, http.StatusOK
	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []any{},
			},
		}, http.StatusOK
	case "tools/call":
		return handleToolsCall(req, sessionID, subject)
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "method not found"},
		}, http.StatusOK
	}
}

func handleToolsCall(req jsonRPCRequest, sessionID string, subject *auth.Subject) (jsonRPCResponse, int) {
	var params toolsCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32602, Message: "invalid params"},
		}, http.StatusOK
	}

	serverName, toolName := splitToolName(params.Name)
	allowed, reason, err := queryOPA(serverName, toolName, params.Arguments, subject, sessionID)
	subjectID := ""
	if subject != nil {
		subjectID = subject.SubjectID
	}
	if err != nil {
		// OPA unreachable / query failed → fail closed AND record the denial, so an
		// infra-denied call still leaves an authz trace (no silent audit gap).
		emitDecisionLog("mcp", sessionID, subjectID, serverName, toolName, "deny", reason)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32000, Message: reason},
		}, http.StatusOK
	}
	// Audit correlation (plane="mcp"): record the rendered verdict keyed by the
	// MCP-Session-Id + Entra subject so the read-side join can correlate this
	// tools/call. The gateway collapses require_approval → deny (fail-closed,
	// queryOPA), so the logged verdict is the bool the gateway actually enforced.
	verdict := "deny"
	if allowed {
		verdict = "allow"
	}
	emitDecisionLog("mcp", sessionID, subjectID, serverName, toolName, verdict, reason)
	if !allowed {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32001, Message: reason},
		}, http.StatusOK
	}

	backendURL, err := proxy.BackendURL(serverName)
	if err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32002, Message: err.Error()},
		}, http.StatusOK
	}

	forwardBody, _ := json.Marshal(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      req.ID,
		Method:  "tools/call",
		Params:  req.Params,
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

func queryOPA(serverName, toolName string, args map[string]any, subject *auth.Subject, sessionID string) (bool, string, error) {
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
		return false, "Policy Engine unreachable", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, "OPA server error", fmt.Errorf("opa status %d", resp.StatusCode)
	}

	var parsed struct {
		Result opaDecision `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return false, "OPA server error", err
	}

	// Tri-state verdict supersedes the legacy boolean when present (staged
	// migration, plan risk 10 — bundles emit both fields during cutover).
	// require_approval has no human channel at the bare MCP gateway, so it FAILS
	// CLOSED (deny) here: only an Omnigent-mediated session can render the ASK
	// (plan risk 8). A bundle without a verdict field falls back to `allow`.
	switch parsed.Result.Verdict {
	case "allow":
		return true, parsed.Result.Reason, nil
	case "deny", "require_approval":
		return false, parsed.Result.Reason, nil
	default:
		return parsed.Result.Allow, parsed.Result.Reason, nil
	}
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
func emitDecisionLog(plane, sessionID, subjectID, serverName, toolName, verdict, reason string) {
	path := os.Getenv("OE_AUDIT_LOG")
	if path == "" {
		return
	}
	line, err := json.Marshal(decisionLogLine{
		TS:         time.Now().UTC().Format(time.RFC3339),
		Plane:      plane,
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
