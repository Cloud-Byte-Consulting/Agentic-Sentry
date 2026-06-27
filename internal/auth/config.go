package auth

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// ProviderConfig holds OIDC issuer settings for one IdP.
type ProviderConfig struct {
	Name      string
	Issuer    string
	Audiences []string
	JWKSURL   string // empty = fetch jwks_uri from .well-known/openid-configuration
}

// LoadFromEnv parses OIDC_PROVIDERS and per-provider env vars.
// Returns provider configs and optional GATEWAY_API_TOKEN (static dev fallback).
// When OIDC_PROVIDERS is unset, staticToken must be non-empty.
func LoadFromEnv() ([]ProviderConfig, string, error) {
	staticToken := os.Getenv("GATEWAY_API_TOKEN")
	raw := os.Getenv("OIDC_PROVIDERS")
	if raw == "" {
		if staticToken == "" {
			return nil, "", fmt.Errorf("GATEWAY_API_TOKEN is required when OIDC_PROVIDERS is unset")
		}
		return nil, staticToken, nil
	}

	var configs []ProviderConfig
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(strings.ToLower(name))
		if name == "" {
			continue
		}
		cfg, err := providerFromEnv(name)
		if err != nil {
			return nil, "", err
		}
		if err := requireHTTPS(cfg.Issuer); err != nil {
			return nil, "", fmt.Errorf("provider %s issuer: %w", cfg.Name, err)
		}
		if cfg.JWKSURL != "" {
			if err := requireHTTPS(cfg.JWKSURL); err != nil {
				return nil, "", fmt.Errorf("provider %s jwks url: %w", cfg.Name, err)
			}
		}
		configs = append(configs, cfg)
	}
	if len(configs) == 0 {
		return nil, "", fmt.Errorf("OIDC_PROVIDERS is set but no valid providers parsed")
	}

	// Fail closed: with OIDC configured, a static token must not bypass OIDC + RBAC.
	// It is honored only when GATEWAY_ALLOW_STATIC_TOKEN is explicitly enabled.
	if staticToken != "" && !boolEnv("GATEWAY_ALLOW_STATIC_TOKEN") {
		log.Print("warning: GATEWAY_API_TOKEN ignored because OIDC_PROVIDERS is set; " +
			"set GATEWAY_ALLOW_STATIC_TOKEN=true to re-enable the static token")
		staticToken = ""
	}
	return configs, staticToken, nil
}

// requireHTTPS rejects non-https URLs unless the host is loopback (dev/local).
func requireHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url %q: %w", raw, err)
	}
	if u.Scheme == "https" {
		return nil
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return nil
	default:
		return fmt.Errorf("insecure url %q: https required (except localhost)", raw)
	}
}

func boolEnv(key string) bool {
	v, err := strconv.ParseBool(os.Getenv(key))
	return err == nil && v
}

func providerFromEnv(name string) (ProviderConfig, error) {
	switch name {
	case "azure":
		tenant := os.Getenv("AZURE_TENANT_ID")
		if tenant == "" {
			return ProviderConfig{}, fmt.Errorf("AZURE_TENANT_ID required for azure provider")
		}
		cid := os.Getenv("AZURE_CLIENT_ID")
		if cid == "" {
			return ProviderConfig{}, fmt.Errorf("AZURE_CLIENT_ID required for azure provider (audience must be enforced)")
		}
		issuer := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenant)
		return ProviderConfig{Name: "azure", Issuer: issuer, Audiences: []string{cid, "api://" + cid}}, nil

	case "google":
		cid := os.Getenv("GOOGLE_CLIENT_ID")
		if cid == "" {
			return ProviderConfig{}, fmt.Errorf("GOOGLE_CLIENT_ID required for google provider")
		}
		return ProviderConfig{
			Name: "google", Issuer: "https://accounts.google.com", Audiences: []string{cid},
		}, nil

	case "aws":
		issuer := strings.TrimSuffix(os.Getenv("AWS_OIDC_ISSUER"), "/")
		cid := os.Getenv("AWS_OIDC_CLIENT_ID")
		if issuer == "" || cid == "" {
			return ProviderConfig{}, fmt.Errorf("AWS_OIDC_ISSUER and AWS_OIDC_CLIENT_ID required for aws provider")
		}
		return ProviderConfig{Name: "aws", Issuer: issuer, Audiences: []string{cid}}, nil

	case "generic", "oidc":
		issuer := strings.TrimSuffix(os.Getenv("OIDC_ISSUER"), "/")
		cid := os.Getenv("OIDC_CLIENT_ID")
		if issuer == "" || cid == "" {
			return ProviderConfig{}, fmt.Errorf("OIDC_ISSUER and OIDC_CLIENT_ID required for generic provider")
		}
		return ProviderConfig{
			Name: "generic", Issuer: issuer, Audiences: []string{cid},
			JWKSURL: os.Getenv("OIDC_JWKS_URL"),
		}, nil

	case "okta":
		domain := os.Getenv("OKTA_DOMAIN")
		cid := os.Getenv("OKTA_CLIENT_ID")
		if domain == "" || cid == "" {
			return ProviderConfig{}, fmt.Errorf("OKTA_DOMAIN and OKTA_CLIENT_ID required for okta provider")
		}
		domain = strings.TrimPrefix(strings.TrimPrefix(domain, "https://"), "http://")
		domain = strings.TrimSuffix(domain, "/")
		authServer := envOr("OKTA_AUTH_SERVER", "default")
		issuer := fmt.Sprintf("https://%s/oauth2/%s", domain, authServer)
		return ProviderConfig{Name: "okta", Issuer: issuer, Audiences: []string{cid}}, nil

	default:
		return ProviderConfig{}, fmt.Errorf("unknown OIDC provider %q (want azure, google, aws, generic, okta)", name)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
