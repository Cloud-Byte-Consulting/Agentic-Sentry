package entra

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// GroupRBACConfig is the OPA data document for Entra group object IDs.
type GroupRBACConfig struct {
	ReaderGroups   []string `json:"reader_groups"`
	OperatorGroups []string `json:"operator_groups"`
	AdminGroups    []string `json:"admin_groups"`
}

// GroupOverlay returns the OPA data document for the three RBAC group sets.
// This is both the PUT /v1/data/mcp/auth/config body (dev, ephemeral) and the
// durable tenant-data overlay: write it to
// mcp-policies/tenant-data/mcp/auth/config/data.json, then rebuild + upload the
// bundle so the GUIDs survive OPA restarts (see docs/entra-testing.md).
func GroupOverlay(groups GroupIDs) map[string]any {
	return map[string]any{
		"group_rbac": GroupRBACConfig{
			ReaderGroups:   []string{groups.Readers},
			OperatorGroups: []string{groups.Operators},
			AdminGroups:    []string{groups.Admins},
		},
	}
}

// SyncGroupsToOPA pushes group IDs into OPA's data API at data.mcp.auth.config.group_rbac.
func SyncGroupsToOPA(ctx context.Context, opaBaseURL string, groups GroupIDs) error {
	body, err := json.Marshal(GroupOverlay(groups))
	if err != nil {
		return err
	}
	url := trimSlash(opaBaseURL) + "/v1/data/mcp/auth/config"
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("opa put: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("opa put status %d", resp.StatusCode)
	}
	return nil
}

// LookupGroupsByName resolves default group display names to object IDs via Graph.
func LookupGroupsByName(ctx context.Context, cfg Config) (GroupIDs, error) {
	if !cfg.Enabled {
		return GroupIDs{}, fmt.Errorf("entra bootstrap disabled")
	}
	client := NewClient(cfg.TenantID, cfg.ClientID, cfg.ClientSecret)
	names := GroupNames
	ids := make([]string, len(names))
	for i, name := range names {
		g, err := client.findGroupByDisplayName(ctx, name)
		if err != nil {
			return GroupIDs{}, err
		}
		if g == nil {
			return GroupIDs{}, fmt.Errorf("group %q not found", name)
		}
		ids[i] = strField(g, "id")
	}
	return GroupIDs{
		Readers:   ids[0],
		Operators: ids[1],
		Admins:    ids[2],
	}, nil
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
