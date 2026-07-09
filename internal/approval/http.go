package approval

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

type Handler struct {
	store      *Store
	token      string
	approverID string
}

func NewHandler(store *Store, token, approverID string) (*Handler, error) {
	if store == nil {
		return nil, errors.New("approval store is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("approval supervisor token is required")
	}
	if strings.TrimSpace(approverID) == "" {
		return nil, errors.New("approval supervisor identity is required")
	}
	return &Handler{store: store, token: token, approverID: approverID}, nil
}

func Register(mux *http.ServeMux, handler *Handler) {
	if handler == nil {
		return
	}
	mux.HandleFunc("GET /v1/approvals/{approval_id}", handler.get)
	mux.HandleFunc("POST /v1/approvals/{approval_id}/resolve", handler.resolve)
}

func (h *Handler) get(w http.ResponseWriter, request *http.Request) {
	if !h.authorized(request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	record, ok := h.store.Get(request.PathValue("approval_id"))
	if !ok {
		http.Error(w, "approval not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (h *Handler) resolve(w http.ResponseWriter, request *http.Request) {
	if !h.authorized(request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	request.Body = http.MaxBytesReader(w, request.Body, 4096)
	var body struct {
		Decision Decision `json:"decision"`
	}
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		http.Error(w, "invalid resolution", http.StatusBadRequest)
		return
	}
	if err := ensureEOF(decoder); err != nil {
		http.Error(w, "invalid resolution", http.StatusBadRequest)
		return
	}
	record, err := h.store.Resolve(request.PathValue("approval_id"), Resolution{
		Decision: body.Decision, ApproverID: h.approverID,
	})
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "approval not found", http.StatusNotFound)
		return
	}
	if errors.Is(err, ErrNotPending) {
		http.Error(w, "approval already resolved", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "invalid resolution", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (h *Handler) authorized(request *http.Request) bool {
	provided := strings.TrimSpace(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
	if len(provided) != len(h.token) || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return errors.New("unexpected trailing JSON")
}
