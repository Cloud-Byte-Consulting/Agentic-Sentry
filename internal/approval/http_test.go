package approval

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestHandlerRequiresSupervisorTokenAndUsesConfiguredIdentity(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "ask_receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.Request(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(store, "supervisor-secret", "supervisor-1")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(mux, handler)

	unauthorized := httptest.NewRequest(
		http.MethodPost,
		"/v1/approvals/"+record.ID+"/resolve",
		bytes.NewBufferString(`{"decision":"approve"}`),
	)
	unauthorizedResult := httptest.NewRecorder()
	mux.ServeHTTP(unauthorizedResult, unauthorized)
	if unauthorizedResult.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", unauthorizedResult.Code)
	}

	request := httptest.NewRequest(
		http.MethodPost,
		"/v1/approvals/"+record.ID+"/resolve",
		bytes.NewBufferString(`{"decision":"approve"}`),
	)
	request.Header.Set("Authorization", "Bearer supervisor-secret")
	result := httptest.NewRecorder()
	mux.ServeHTTP(result, request)
	if result.Code != http.StatusOK {
		t.Fatalf("resolve status = %d, body=%s", result.Code, result.Body.String())
	}
	var resolved Record
	if err := json.Unmarshal(result.Body.Bytes(), &resolved); err != nil {
		t.Fatal(err)
	}
	if resolved.Status != StatusApproved || resolved.ApproverID != "supervisor-1" {
		t.Fatalf("resolved = %+v", resolved)
	}
}

func TestHandlerReturnsPendingApprovalForSupervisorSurface(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "ask_receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.Request(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(store, "supervisor-secret", "supervisor-1")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(mux, handler)

	request := httptest.NewRequest(http.MethodGet, "/v1/approvals/"+record.ID, nil)
	request.Header.Set("Authorization", "Bearer supervisor-secret")
	result := httptest.NewRecorder()
	mux.ServeHTTP(result, request)
	if result.Code != http.StatusOK {
		t.Fatalf("get status = %d, body=%s", result.Code, result.Body.String())
	}
	var pending Record
	if err := json.Unmarshal(result.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	if pending.ID != record.ID || pending.Status != StatusPending {
		t.Fatalf("pending = %+v", pending)
	}
}
