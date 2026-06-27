package entra

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const graphBase = "https://graph.microsoft.com/v1.0"

// defaultAppRoleID is Entra's built-in "default" app role for enterprise app assignment.
const defaultAppRoleID = "00000000-0000-0000-0000-000000000000"

// Client calls Microsoft Graph with client-credentials tokens.
type Client struct {
	tenantID     string
	clientID     string
	clientSecret string
	http         *http.Client
	token        string
	tokenExpiry  time.Time
}

// NewClient builds a Graph client for the given bootstrap app credentials.
func NewClient(tenantID, clientID, clientSecret string) *Client {
	return &Client{
		tenantID:     tenantID,
		clientID:     clientID,
		clientSecret: clientSecret,
		http:         &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) ensureToken(ctx context.Context) error {
	if c.token != "" && time.Now().Before(c.tokenExpiry.Add(-30*time.Second)) {
		return nil
	}
	form := url.Values{
		"client_id":     {c.clientID},
		"client_secret": {c.clientSecret},
		"scope":         {"https://graph.microsoft.com/.default"},
		"grant_type":    {"client_credentials"},
	}
	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", c.tenantID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("token request status %d", resp.StatusCode)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return err
	}
	if parsed.AccessToken == "" {
		return fmt.Errorf("empty access token")
	}
	c.token = parsed.AccessToken
	c.tokenExpiry = time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second)
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) (int, error) {
	if err := c.ensureToken(ctx); err != nil {
		return 0, err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, graphBase+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("graph %s %s: status %d", method, path, resp.StatusCode)
	}
	return resp.StatusCode, nil
}

type listResponse struct {
	Value []json.RawMessage `json:"value"`
}

func (c *Client) findApplicationByAppID(ctx context.Context, appID string) (map[string]any, error) {
	filter := url.QueryEscape(fmt.Sprintf("appId eq '%s'", appID))
	var out listResponse
	if _, err := c.do(ctx, http.MethodGet, "/applications?$filter="+filter, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Value) == 0 {
		return nil, nil
	}
	var app map[string]any
	if err := json.Unmarshal(out.Value[0], &app); err != nil {
		return nil, err
	}
	return app, nil
}

func (c *Client) findApplicationByDisplayName(ctx context.Context, name string) (map[string]any, error) {
	filter := url.QueryEscape(fmt.Sprintf("displayName eq '%s'", strings.ReplaceAll(name, "'", "''")))
	var out listResponse
	if _, err := c.do(ctx, http.MethodGet, "/applications?$filter="+filter, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Value) == 0 {
		return nil, nil
	}
	var app map[string]any
	if err := json.Unmarshal(out.Value[0], &app); err != nil {
		return nil, err
	}
	return app, nil
}

func (c *Client) createApplication(ctx context.Context, displayName string) (map[string]any, error) {
	var app map[string]any
	_, err := c.do(ctx, http.MethodPost, "/applications", map[string]string{
		"displayName":    displayName,
		"signInAudience": "AzureADMyOrg",
	}, &app)
	return app, err
}

func (c *Client) patchApplication(ctx context.Context, objectID string, patch any) error {
	_, err := c.do(ctx, http.MethodPatch, "/applications/"+objectID, patch, nil)
	return err
}

func (c *Client) findServicePrincipal(ctx context.Context, appID string) (map[string]any, error) {
	filter := url.QueryEscape(fmt.Sprintf("appId eq '%s'", appID))
	var out listResponse
	if _, err := c.do(ctx, http.MethodGet, "/servicePrincipals?$filter="+filter, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Value) == 0 {
		return nil, nil
	}
	var sp map[string]any
	if err := json.Unmarshal(out.Value[0], &sp); err != nil {
		return nil, err
	}
	return sp, nil
}

func (c *Client) createServicePrincipal(ctx context.Context, appID string) (map[string]any, error) {
	var sp map[string]any
	_, err := c.do(ctx, http.MethodPost, "/servicePrincipals", map[string]string{"appId": appID}, &sp)
	return sp, err
}

func (c *Client) findGroupByDisplayName(ctx context.Context, name string) (map[string]any, error) {
	filter := url.QueryEscape(fmt.Sprintf("displayName eq '%s'", strings.ReplaceAll(name, "'", "''")))
	var out listResponse
	if _, err := c.do(ctx, http.MethodGet, "/groups?$filter="+filter, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Value) == 0 {
		return nil, nil
	}
	var g map[string]any
	if err := json.Unmarshal(out.Value[0], &g); err != nil {
		return nil, err
	}
	return g, nil
}

func (c *Client) createSecurityGroup(ctx context.Context, displayName string) (map[string]any, error) {
	var g map[string]any
	_, err := c.do(ctx, http.MethodPost, "/groups", map[string]any{
		"displayName":     displayName,
		"mailEnabled":     false,
		"mailNickname":    strings.ReplaceAll(displayName, " ", "-"),
		"securityEnabled": true,
	}, &g)
	return g, err
}

func (c *Client) ensureGroup(ctx context.Context, displayName string) (string, error) {
	g, err := c.findGroupByDisplayName(ctx, displayName)
	if err != nil {
		return "", err
	}
	if g != nil {
		return g["id"].(string), nil
	}
	created, err := c.createSecurityGroup(ctx, displayName)
	if err != nil {
		return "", err
	}
	return created["id"].(string), nil
}

func (c *Client) hasAppRoleAssignment(ctx context.Context, spID, groupID string) (bool, error) {
	filter := url.QueryEscape(fmt.Sprintf("principalId eq '%s'", groupID))
	var out listResponse
	if _, err := c.do(ctx, http.MethodGet, "/servicePrincipals/"+spID+"/appRoleAssignedTo?$filter="+filter, nil, &out); err != nil {
		return false, err
	}
	return len(out.Value) > 0, nil
}

func (c *Client) assignGroupToApp(ctx context.Context, spID, groupID string) error {
	ok, err := c.hasAppRoleAssignment(ctx, spID, groupID)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	_, err = c.do(ctx, http.MethodPost, "/servicePrincipals/"+spID+"/appRoleAssignedTo", map[string]string{
		"principalId": groupID,
		"resourceId":  spID,
		"appRoleId":   defaultAppRoleID,
	}, nil)
	return err
}

func strField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}
