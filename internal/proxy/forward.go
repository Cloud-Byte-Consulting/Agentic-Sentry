package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ForwardToolsCall proxies a tools/call JSON-RPC request to an upstream MCP server.
func ForwardToolsCall(client *http.Client, backendURL string, body []byte, sessionID string) ([]byte, int, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequest(http.MethodPost, backendURL, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set("MCP-Session-Id", sessionID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("backend unreachable: %w", err)
	}
	defer resp.Body.Close()

	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 500 {
		return out, resp.StatusCode, fmt.Errorf("backend status %d", resp.StatusCode)
	}
	return out, resp.StatusCode, nil
}

// ForwardToolsList queries a backend's tools/list and returns its tool objects (raw
// maps) so the gateway can aggregate + namespace them across registered backends.
func ForwardToolsList(client *http.Client, backendURL, sessionID string) ([]map[string]any, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tools-list", "method": "tools/list"})
	out, status, err := ForwardToolsCall(client, backendURL, body, sessionID)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("backend tools/list status %d", status)
	}
	var parsed struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, err
	}
	return parsed.Result.Tools, nil
}

// ParseToolsCallResponse unmarshals a JSON-RPC response from the upstream MCP server.
func ParseToolsCallResponse(body []byte) (json.RawMessage, *jsonRPCError, error) {
	var parsed struct {
		Result json.RawMessage `json:"result"`
		Error  *jsonRPCError   `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, nil, err
	}
	return parsed.Result, parsed.Error, nil
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
