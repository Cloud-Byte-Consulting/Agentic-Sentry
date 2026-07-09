package auth

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// Subject holds identity claims forwarded to OPA when present.
type Subject struct {
	SubjectID    string
	SubjectEmail string
	Provider     string   // matched IdP: azure, google, aws, okta, generic
	Groups       []string // normalized group IDs or names from token
}

// Authenticator validates Bearer JWTs against configured OIDC providers.
// The static token is honored only when OIDC is unset or when it survived the
// GATEWAY_ALLOW_STATIC_TOKEN gate in LoadFromEnv (empty here = disabled).
type Authenticator struct {
	providers     []validatedProvider
	staticToken   string
	staticSubject *Subject
	oidcEnabled   bool
}

type validatedProvider struct {
	name      string
	issuer    string
	audiences []string
	jwks      keyfunc.Keyfunc
}

// New builds an Authenticator and fetches JWKS for each provider.
func New(configs []ProviderConfig, staticToken string) (*Authenticator, error) {
	a := &Authenticator{
		staticToken: staticToken,
		oidcEnabled: len(configs) > 0,
	}
	if subjectID := strings.TrimSpace(os.Getenv("GATEWAY_STATIC_SUBJECT_ID")); subjectID != "" {
		a.staticSubject = &Subject{
			SubjectID:    subjectID,
			SubjectEmail: strings.TrimSpace(os.Getenv("GATEWAY_STATIC_SUBJECT_EMAIL")),
			Provider:     "static",
		}
	}
	for _, cfg := range configs {
		jwksURL := cfg.JWKSURL
		if jwksURL == "" {
			var err error
			jwksURL, err = fetchJWKSURL(cfg.Issuer)
			if err != nil {
				return nil, fmt.Errorf("provider %s: %w", cfg.Name, err)
			}
		}
		jwks, err := keyfunc.NewDefaultCtx(context.Background(), []string{jwksURL})
		if err != nil {
			return nil, fmt.Errorf("provider %s jwks: %w", cfg.Name, err)
		}
		a.providers = append(a.providers, validatedProvider{
			name:      cfg.Name,
			issuer:    cfg.Issuer,
			audiences: cfg.Audiences,
			jwks:      jwks,
		})
	}
	return a, nil
}

// Authenticate checks Authorization / X-API-Key. Returns subject when JWT validated.
func (a *Authenticator) Authenticate(r *http.Request) (*Subject, bool) {
	if StaticMatch(a.staticToken, r.Header.Get("X-API-Key")) {
		return a.staticSubject, true
	}

	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, false
	}
	tokenStr := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if tokenStr == "" {
		return nil, false
	}

	// Static bearer fallback — skip JWT path when token matches (constant-time).
	if StaticMatch(a.staticToken, tokenStr) {
		return a.staticSubject, true
	}
	if !a.oidcEnabled {
		return nil, false
	}
	return a.validateJWT(tokenStr)
}

func (a *Authenticator) validateJWT(tokenStr string) (*Subject, bool) {
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	unverified, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, false
	}
	claims, ok := unverified.Claims.(jwt.MapClaims)
	if !ok {
		return nil, false
	}
	iss, _ := claims["iss"].(string)

	var prov *validatedProvider
	for i := range a.providers {
		if issuersMatch(a.providers[i].issuer, iss) {
			prov = &a.providers[i]
			break
		}
	}
	if prov == nil {
		return nil, false
	}

	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}),
		jwt.WithIssuer(prov.issuer),
		jwt.WithExpirationRequired(),
	}
	if len(prov.audiences) > 0 {
		opts = append(opts, jwt.WithAudience(prov.audiences...))
	}

	parsed, err := jwt.Parse(tokenStr, prov.jwks.Keyfunc, opts...)
	if err != nil || !parsed.Valid {
		return nil, false
	}
	verified, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, false
	}
	return subjectFromClaims(prov.name, verified), true
}

func issuersMatch(configured, tokenIss string) bool {
	return strings.TrimSuffix(configured, "/") == strings.TrimSuffix(tokenIss, "/")
}

func subjectFromClaims(provider string, c jwt.MapClaims) *Subject {
	sub := &Subject{Provider: provider}
	if v, ok := c["sub"].(string); ok {
		sub.SubjectID = v
	}
	// Entra: prefer the stable Object ID (oid) over the per-app pairwise sub, so
	// subject_id stays consistent across apps/audiences (the routing-map / audit
	// "Entra OID" contract). Falls back to sub when oid is absent.
	if provider == "azure" {
		if v, ok := c["oid"].(string); ok && v != "" {
			sub.SubjectID = v
		}
	}
	for _, key := range []string{"email", "preferred_username", "upn"} {
		if v, ok := c[key].(string); ok && v != "" {
			sub.SubjectEmail = v
			break
		}
	}
	sub.Groups = groupsFromClaims(provider, c)
	return sub
}

// groupsFromClaims extracts normalized group identifiers per IdP.
func groupsFromClaims(provider string, c jwt.MapClaims) []string {
	switch provider {
	case "azure":
		groups := stringSliceFromClaim(c, "groups")
		if len(groups) == 0 && hasGroupOverage(c) {
			// ponytail: groups overage (>~200 groups) omits "groups" and points to
			// Microsoft Graph via _claim_names/_claim_sources. v1 cannot resolve Graph,
			// so emit a sentinel that belongs to no RBAC set → group-gated ops fail closed.
			// Upgrade path: resolve membership via Microsoft Graph.
			return []string{"_overage"}
		}
		return groups
	case "google":
		// Workspace admins must map groups into the token (custom OIDC claim "groups").
		return stringSliceFromClaim(c, "groups")
	case "aws":
		return stringSliceFromClaim(c, "cognito:groups")
	case "okta":
		return stringSliceFromClaim(c, "groups")
	case "generic":
		claim := os.Getenv("OIDC_GROUPS_CLAIM")
		if claim == "" {
			claim = "groups"
		}
		return stringSliceFromClaim(c, claim)
	default:
		return nil
	}
}

// hasGroupOverage reports whether the token signals an Entra groups overage,
// where the real "groups" claim is replaced by a Microsoft Graph reference.
func hasGroupOverage(c jwt.MapClaims) bool {
	names, ok := c["_claim_names"].(map[string]interface{})
	if !ok {
		return false
	}
	_, ok = names["groups"]
	return ok
}

func stringSliceFromClaim(c jwt.MapClaims, key string) []string {
	v, ok := c[key]
	if !ok {
		return nil
	}
	switch arr := v.(type) {
	case []string:
		out := make([]string, 0, len(arr))
		for _, s := range arr {
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	case []interface{}:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
