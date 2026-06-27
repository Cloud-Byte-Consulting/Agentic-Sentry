package admin

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/cloud-byte-consulting/agentic-sentry/internal/auth"
	"github.com/cloud-byte-consulting/agentic-sentry/internal/entra"
)

// Handler serves admin endpoints protected by a static bearer token.
type Handler struct {
	entraCfg   entra.Config
	adminToken string
}

// NewHandler builds admin routes when ENTRA_BOOTSTRAP_ENABLED=true.
func NewHandler() (*Handler, error) {
	cfg, err := entra.LoadConfig()
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, nil
	}
	token := os.Getenv("GATEWAY_ADMIN_TOKEN")
	if token == "" {
		token = os.Getenv("GATEWAY_API_TOKEN")
	}
	if token == "" {
		return nil, errAdminTokenRequired
	}
	return &Handler{entraCfg: cfg, adminToken: token}, nil
}

var errAdminTokenRequired = &adminError{msg: "GATEWAY_ADMIN_TOKEN or GATEWAY_API_TOKEN required when ENTRA_BOOTSTRAP_ENABLED=true"}

type adminError struct {
	msg string
}

func (e *adminError) Error() string { return e.msg }

// Register mounts admin routes on mux. No-op when bootstrap disabled.
func Register(mux *http.ServeMux, h *Handler) {
	if h == nil {
		return
	}
	mux.HandleFunc("POST /admin/entra/bootstrap", h.handleBootstrap)
	mux.HandleFunc("POST /admin/entra/sync-groups-to-opa", h.handleSyncGroups)
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) bool {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if !auth.StaticMatch(h.adminToken, token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

type bootstrapRequest struct {
	SyncOPA bool `json:"sync_opa"`
}

func (h *Handler) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	var req bootstrapRequest
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	}
	result, err := entra.Bootstrap(r.Context(), h.entraCfg)
	if err != nil {
		log.Printf("admin entra bootstrap: %v", err)
		http.Error(w, "bootstrap failed", http.StatusBadGateway)
		return
	}
	if req.SyncOPA {
		if err := entra.SyncGroupsToOPA(r.Context(), h.entraCfg.OPABaseURL, result.Groups); err != nil {
			log.Printf("admin entra sync opa: %v", err)
			http.Error(w, "opa sync failed", http.StatusBadGateway)
			return
		}
	}
	writeJSON(w, result)
}

type syncRequest struct {
	FromEntra bool `json:"from_entra"` // true = lookup by name; false = require body groups
	Groups    entra.GroupIDs `json:"groups,omitempty"`
}

func (h *Handler) handleSyncGroups(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	var req syncRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && err.Error() != "EOF" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	groups := req.Groups
	if req.FromEntra || (groups.Readers == "" && groups.Operators == "" && groups.Admins == "") {
		var err error
		groups, err = entra.LookupGroupsByName(r.Context(), h.entraCfg)
		if err != nil {
			log.Printf("admin entra lookup groups: %v", err)
			http.Error(w, "group lookup failed", http.StatusBadGateway)
			return
		}
	}
	if groups.Readers == "" || groups.Operators == "" || groups.Admins == "" {
		http.Error(w, "groups required", http.StatusBadRequest)
		return
	}
	if err := entra.SyncGroupsToOPA(r.Context(), h.entraCfg.OPABaseURL, groups); err != nil {
		log.Printf("admin entra sync opa: %v", err)
		http.Error(w, "opa sync failed", http.StatusBadGateway)
		return
	}
	// overlay is the durable tenant-data document: save response .overlay to
	// mcp-policies/tenant-data/mcp/auth/config/data.json, then rebuild + upload
	// the bundle so GUIDs survive OPA restarts (the PUT above is dev-only).
	writeJSON(w, map[string]any{"synced": true, "groups": groups, "overlay": entra.GroupOverlay(groups)})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
