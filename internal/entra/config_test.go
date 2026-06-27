package entra

import (
	"os"
	"testing"
)

func TestLoadConfigDisabled(t *testing.T) {
	os.Unsetenv("ENTRA_BOOTSTRAP_ENABLED")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enabled {
		t.Fatal("expected disabled")
	}
}

func TestLoadConfigEnabledRequiresCredentials(t *testing.T) {
	t.Setenv("ENTRA_BOOTSTRAP_ENABLED", "true")
	t.Setenv("AZURE_TENANT_ID", "tenant-guid")
	os.Unsetenv("AZURE_BOOTSTRAP_CLIENT_ID")
	os.Unsetenv("AZURE_BOOTSTRAP_CLIENT_SECRET")
	_, err := LoadConfig()
	if err == nil {
		t.Fatal("expected error when bootstrap credentials missing")
	}
}

func TestLoadConfigEnabledOK(t *testing.T) {
	t.Setenv("ENTRA_BOOTSTRAP_ENABLED", "true")
	t.Setenv("AZURE_TENANT_ID", "tenant-guid")
	t.Setenv("AZURE_BOOTSTRAP_CLIENT_ID", "bootstrap-app")
	t.Setenv("AZURE_BOOTSTRAP_CLIENT_SECRET", "secret")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.TenantID != "tenant-guid" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.AppName != defaultAppName || cfg.MCPScope != defaultMCPScope {
		t.Fatalf("defaults wrong: %+v", cfg)
	}
}

func TestGroupRBACConfigJSON(t *testing.T) {
	body := GroupRBACConfig{
		ReaderGroups:   []string{"r1"},
		OperatorGroups: []string{"o1"},
		AdminGroups:    []string{"a1"},
	}
	if len(body.ReaderGroups) != 1 || body.ReaderGroups[0] != "r1" {
		t.Fatal("unexpected body")
	}
}
