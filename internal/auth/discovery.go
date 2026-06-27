package auth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type oidcDiscovery struct {
	JWKSURI string `json:"jwks_uri"`
}

func fetchJWKSURL(issuer string) (string, error) {
	issuer = strings.TrimSuffix(issuer, "/")
	if err := requireHTTPS(issuer); err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	url := issuer + "/.well-known/openid-configuration"

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("discovery fetch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovery fetch: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}

	var doc oidcDiscovery
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("discovery parse: %w", err)
	}
	if doc.JWKSURI == "" {
		return "", fmt.Errorf("discovery missing jwks_uri")
	}
	if err := requireHTTPS(doc.JWKSURI); err != nil {
		return "", fmt.Errorf("discovery jwks_uri: %w", err)
	}
	return doc.JWKSURI, nil
}
