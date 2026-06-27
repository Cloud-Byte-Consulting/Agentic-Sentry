package entra

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// GroupIDs holds Entra security group object IDs for three-tier RBAC.
type GroupIDs struct {
	Readers   string `json:"reader_groups"`
	Operators string `json:"operator_groups"`
	Admins    string `json:"admin_groups"`
}

// BootstrapResult is returned by Entra bootstrap.
type BootstrapResult struct {
	GatewayAppID   string   `json:"gateway_app_id"`
	GatewayObject  string   `json:"gateway_object_id"`
	ServicePrincipal string `json:"service_principal_id"`
	Groups         GroupIDs `json:"groups"`
	CreatedApp     bool     `json:"created_app"`
}

// Bootstrap creates or updates the gateway app registration, security groups,
// and enterprise app assignments. Idempotent: safe to re-run.
func Bootstrap(ctx context.Context, cfg Config) (BootstrapResult, error) {
	if !cfg.Enabled {
		return BootstrapResult{}, fmt.Errorf("entra bootstrap disabled")
	}
	client := NewClient(cfg.TenantID, cfg.ClientID, cfg.ClientSecret)

	app, created, err := ensureGatewayApp(ctx, client, cfg)
	if err != nil {
		return BootstrapResult{}, err
	}
	appID := strField(app, "appId")
	objectID := strField(app, "id")

	if err := exposeAPI(ctx, client, objectID, appID, cfg.MCPScope); err != nil {
		return BootstrapResult{}, fmt.Errorf("expose api: %w", err)
	}
	if err := configureGroupsClaim(ctx, client, objectID); err != nil {
		return BootstrapResult{}, fmt.Errorf("groups claim: %w", err)
	}

	sp, err := ensureServicePrincipal(ctx, client, appID)
	if err != nil {
		return BootstrapResult{}, err
	}
	spID := strField(sp, "id")

	if err := patchServicePrincipal(ctx, client, spID); err != nil {
		return BootstrapResult{}, fmt.Errorf("app role assignment required: %w", err)
	}

	ids, err := ensureGroups(ctx, client, spID)
	if err != nil {
		return BootstrapResult{}, err
	}

	return BootstrapResult{
		GatewayAppID:     appID,
		GatewayObject:    objectID,
		ServicePrincipal: spID,
		Groups:           ids,
		CreatedApp:       created,
	}, nil
}

func patchServicePrincipal(ctx context.Context, c *Client, spID string) error {
	_, err := c.do(ctx, "PATCH", "/servicePrincipals/"+spID, map[string]any{
		"appRoleAssignmentRequired": true,
	}, nil)
	return err
}

func ensureGatewayApp(ctx context.Context, c *Client, cfg Config) (map[string]any, bool, error) {
	if cfg.GatewayAppID != "" {
		app, err := c.findApplicationByAppID(ctx, cfg.GatewayAppID)
		if err != nil {
			return nil, false, err
		}
		if app != nil {
			return app, false, nil
		}
	}
	app, err := c.findApplicationByDisplayName(ctx, cfg.AppName)
	if err != nil {
		return nil, false, err
	}
	if app != nil {
		return app, false, nil
	}
	app, err = c.createApplication(ctx, cfg.AppName)
	if err != nil {
		return nil, false, err
	}
	return app, true, nil
}

func exposeAPI(ctx context.Context, c *Client, objectID, appID, scopeValue string) error {
	app, err := c.getApplication(ctx, objectID)
	if err != nil {
		return err
	}
	scopeID, err := scopeIDForValue(app, scopeValue)
	if err != nil {
		return err
	}
	// ponytail: PATCH replaces oauth2PermissionScopes list; upgrade path = merge existing scopes
	return c.patchApplication(ctx, objectID, map[string]any{
		"identifierUris": []string{"api://" + appID},
		"api": map[string]any{
			"requestedAccessTokenVersion": 2,
			"oauth2PermissionScopes": []map[string]any{{
				"adminConsentDescription": "Access Agentic Sentry MCP gateway",
				"adminConsentDisplayName": "Access Agentic Sentry MCP gateway",
				"id":                      scopeID,
				"isEnabled":               true,
				"type":                    "User",
				"userConsentDescription":  "Access Agentic Sentry MCP gateway on your behalf",
				"userConsentDisplayName":  "Access Agentic Sentry MCP gateway",
				"value":                   scopeValue,
			}},
		},
	})
}

func (c *Client) getApplication(ctx context.Context, objectID string) (map[string]any, error) {
	var app map[string]any
	if _, err := c.do(ctx, "GET", "/applications/"+objectID, nil, &app); err != nil {
		return nil, err
	}
	return app, nil
}

func scopeIDForValue(app map[string]any, scopeValue string) (string, error) {
	api, _ := app["api"].(map[string]any)
	if api != nil {
		if scopes, ok := api["oauth2PermissionScopes"].([]any); ok {
			for _, s := range scopes {
				sm, _ := s.(map[string]any)
				if sm != nil && sm["value"] == scopeValue {
					if id, ok := sm["id"].(string); ok && id != "" {
						return id, nil
					}
				}
			}
		}
	}
	return newScopeUUID()
}

func configureGroupsClaim(ctx context.Context, c *Client, objectID string) error {
	return c.patchApplication(ctx, objectID, map[string]any{
		"groupMembershipClaims": "ApplicationGroup",
		"optionalClaims": map[string]any{
			"accessToken": []map[string]any{{"name": "groups", "essential": false}},
			"idToken":     []map[string]any{{"name": "groups", "essential": false}},
		},
	})
}

func ensureServicePrincipal(ctx context.Context, c *Client, appID string) (map[string]any, error) {
	sp, err := c.findServicePrincipal(ctx, appID)
	if err != nil {
		return nil, err
	}
	if sp != nil {
		return sp, nil
	}
	return c.createServicePrincipal(ctx, appID)
}

func ensureGroups(ctx context.Context, c *Client, spID string) (GroupIDs, error) {
	names := GroupNames
	ids := make([]string, len(names))
	for i, name := range names {
		id, err := c.ensureGroup(ctx, name)
		if err != nil {
			return GroupIDs{}, fmt.Errorf("group %s: %w", name, err)
		}
		ids[i] = id
		if err := c.assignGroupToApp(ctx, spID, id); err != nil {
			return GroupIDs{}, fmt.Errorf("assign %s: %w", name, err)
		}
	}
	return GroupIDs{
		Readers:   ids[0],
		Operators: ids[1],
		Admins:    ids[2],
	}, nil
}

func newScopeUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
