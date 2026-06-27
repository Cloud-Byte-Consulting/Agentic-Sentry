package entra

import (
	"fmt"
	"os"
	"strconv"
)

const (
	defaultAppName  = "Agentic Sentry Gateway"
	defaultMCPScope = "mcp.access"
)

// GroupNames are the default Entra security group display names for three-tier RBAC.
var GroupNames = []string{"agent-readers", "agent-operators", "agent-admins"}

// Config holds Entra bootstrap settings from environment.
type Config struct {
	Enabled      bool
	TenantID     string
	ClientID     string // bootstrap Graph app (application permissions)
	ClientSecret string
	GatewayAppID string // existing gateway app client ID; empty = create/find by name
	AppName      string
	MCPScope     string
	OPABaseURL   string // e.g. http://opa:8181
}

// LoadConfig reads ENTRA_BOOTSTRAP_* and related env vars.
func LoadConfig() (Config, error) {
	cfg := Config{
		Enabled:      boolEnv("ENTRA_BOOTSTRAP_ENABLED"),
		TenantID:     os.Getenv("AZURE_TENANT_ID"),
		ClientID:     os.Getenv("AZURE_BOOTSTRAP_CLIENT_ID"),
		ClientSecret: os.Getenv("AZURE_BOOTSTRAP_CLIENT_SECRET"),
		GatewayAppID: os.Getenv("AZURE_CLIENT_ID"),
		AppName:      envOr("ENTRA_GATEWAY_APP_NAME", defaultAppName),
		MCPScope:     envOr("ENTRA_MCP_SCOPE", defaultMCPScope),
		OPABaseURL:   envOr("OPA_BASE_URL", "http://127.0.0.1:8181"),
	}
	if !cfg.Enabled {
		return cfg, nil
	}
	if cfg.TenantID == "" {
		return Config{}, fmt.Errorf("AZURE_TENANT_ID required when ENTRA_BOOTSTRAP_ENABLED=true")
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return Config{}, fmt.Errorf("AZURE_BOOTSTRAP_CLIENT_ID and AZURE_BOOTSTRAP_CLIENT_SECRET required when ENTRA_BOOTSTRAP_ENABLED=true")
	}
	return cfg, nil
}

func boolEnv(key string) bool {
	v, err := strconv.ParseBool(os.Getenv(key))
	return err == nil && v
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
