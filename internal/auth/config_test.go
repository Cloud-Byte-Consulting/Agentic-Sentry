package auth

import (
	"os"
	"strings"
	"testing"
)

func TestProviderFromEnvAzure(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "abc-123")
	t.Setenv("AZURE_CLIENT_ID", "app-id")

	cfg, err := providerFromEnv("azure")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://login.microsoftonline.com/abc-123/v2.0"
	if cfg.Issuer != want {
		t.Fatalf("issuer = %q, want %q", cfg.Issuer, want)
	}
	if len(cfg.Audiences) != 2 || cfg.Audiences[0] != "app-id" {
		t.Fatalf("audiences = %v", cfg.Audiences)
	}
}

func TestProviderFromEnvOkta(t *testing.T) {
	t.Setenv("OKTA_DOMAIN", "https://dev-123.okta.com")
	t.Setenv("OKTA_CLIENT_ID", "cid")
	t.Setenv("OKTA_AUTH_SERVER", "custom")

	cfg, err := providerFromEnv("okta")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://dev-123.okta.com/oauth2/custom"
	if cfg.Issuer != want {
		t.Fatalf("issuer = %q, want %q", cfg.Issuer, want)
	}
}

func TestProviderFromEnvOktaDefaultAuthServer(t *testing.T) {
	t.Setenv("OKTA_DOMAIN", "corp.okta.com")
	t.Setenv("OKTA_CLIENT_ID", "cid")
	os.Unsetenv("OKTA_AUTH_SERVER")

	cfg, err := providerFromEnv("okta")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://corp.okta.com/oauth2/default" {
		t.Fatalf("issuer = %q", cfg.Issuer)
	}
}

func TestLoadFromEnvRequiresTokenWhenNoOIDC(t *testing.T) {
	os.Unsetenv("OIDC_PROVIDERS")
	os.Unsetenv("GATEWAY_API_TOKEN")

	_, _, err := LoadFromEnv()
	if err == nil {
		t.Fatal("expected error without OIDC or static token")
	}
}

func TestLoadFromEnvProviderOrder(t *testing.T) {
	t.Setenv("OIDC_PROVIDERS", "azure, google ,okta")
	t.Setenv("AZURE_TENANT_ID", "t1")
	t.Setenv("AZURE_CLIENT_ID", "a1")
	t.Setenv("GOOGLE_CLIENT_ID", "g1")
	t.Setenv("OKTA_DOMAIN", "x.okta.com")
	t.Setenv("OKTA_CLIENT_ID", "o1")
	t.Setenv("GATEWAY_API_TOKEN", "dev")
	t.Setenv("GATEWAY_ALLOW_STATIC_TOKEN", "true")

	configs, token, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if token != "dev" {
		t.Fatalf("token = %q", token)
	}
	if len(configs) != 3 {
		t.Fatalf("got %d providers", len(configs))
	}
	names := []string{configs[0].Name, configs[1].Name, configs[2].Name}
	if strings.Join(names, ",") != "azure,google,okta" {
		t.Fatalf("order = %v", names)
	}
}

func TestLoadFromEnvStaticTokenIgnoredWithOIDC(t *testing.T) {
	t.Setenv("OIDC_PROVIDERS", "google")
	t.Setenv("GOOGLE_CLIENT_ID", "g1")
	t.Setenv("GATEWAY_API_TOKEN", "leaked-dev-token")
	t.Setenv("GATEWAY_ALLOW_STATIC_TOKEN", "")

	_, token, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		t.Fatalf("static token should be dropped when OIDC set without opt-in; got %q", token)
	}
}

func TestProviderFromEnvAzureRequiresClientID(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "t1")
	os.Unsetenv("AZURE_CLIENT_ID")

	if _, err := providerFromEnv("azure"); err == nil {
		t.Fatal("expected error when AZURE_CLIENT_ID is unset")
	}
}

func TestRequireHTTPS(t *testing.T) {
	if err := requireHTTPS("https://issuer.example.com"); err != nil {
		t.Fatalf("https should pass: %v", err)
	}
	if err := requireHTTPS("http://localhost:8080"); err != nil {
		t.Fatalf("localhost http should pass: %v", err)
	}
	if err := requireHTTPS("http://issuer.example.com"); err == nil {
		t.Fatal("non-local http should be rejected")
	}
}

func TestLoadFromEnvRejectsInsecureJWKS(t *testing.T) {
	t.Setenv("OIDC_PROVIDERS", "generic")
	t.Setenv("OIDC_ISSUER", "https://issuer.example.com")
	t.Setenv("OIDC_CLIENT_ID", "cid")
	t.Setenv("OIDC_JWKS_URL", "http://issuer.example.com/jwks")

	if _, _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error for non-https JWKS URL")
	}
}

func TestLoadFromEnvAllowsLoopbackJWKS(t *testing.T) {
	t.Setenv("OIDC_PROVIDERS", "generic")
	t.Setenv("OIDC_ISSUER", "http://localhost:8080")
	t.Setenv("OIDC_CLIENT_ID", "cid")
	t.Setenv("OIDC_JWKS_URL", "http://127.0.0.1:8080/jwks")

	if _, _, err := LoadFromEnv(); err != nil {
		t.Fatalf("loopback issuer/jwks should pass: %v", err)
	}
}

func TestProviderFromEnvAWS(t *testing.T) {
	t.Setenv("AWS_OIDC_ISSUER", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_ABC/")
	t.Setenv("AWS_OIDC_CLIENT_ID", "pool-client")

	cfg, err := providerFromEnv("aws")
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(cfg.Issuer, "/") {
		t.Fatalf("issuer should not have trailing slash: %q", cfg.Issuer)
	}
	if cfg.Audiences[0] != "pool-client" {
		t.Fatalf("aud = %v", cfg.Audiences)
	}
}
