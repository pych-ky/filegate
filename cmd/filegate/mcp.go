// Stdio MCP handshake, tool schemas and local API dispatch.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"filegate.local/filegate/internal/api"
	"filegate.local/filegate/internal/broker"
)

// MCP は固定ツールだけを同じ Unix API へ転送する。
func mcp(c *http.Client, data string) int {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	output := json.NewEncoder(os.Stdout)
	initialized, ready := false, false
	for scanner.Scan() {
		var r struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if json.Unmarshal(scanner.Bytes(), &r) != nil || r.JSONRPC != "2.0" {
			if output.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "INVALID_REQUEST"}}) != nil {
				return 2
			}
			continue
		}
		if len(r.ID) == 0 {
			if r.Method == "notifications/initialized" && initialized {
				ready = true
			}
			continue
		}
		response := map[string]any{"jsonrpc": "2.0", "id": r.ID}
		if r.Method != "initialize" && r.Method != "ping" && !ready {
			response["error"] = map[string]any{"code": -32000, "message": "NOT_INITIALIZED"}
			if output.Encode(response) != nil {
				return 2
			}
			continue
		}
		switch r.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string         `json:"protocolVersion"`
				Capabilities    map[string]any `json:"capabilities"`
				ClientInfo      map[string]any `json:"clientInfo"`
			}
			if initialized || json.Unmarshal(r.Params, &p) != nil || p.ProtocolVersion == "" || p.Capabilities == nil || p.ClientInfo == nil {
				response["error"] = map[string]any{"code": -32602, "message": "INVALID_INITIALIZE"}
				break
			}
			initialized = true
			response["result"] = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "filegate", "version": "0.1.0-dev"}}
		case "ping":
			response["result"] = map[string]any{}
		case "tools/list":
			response["result"] = map[string]any{"tools": mcpTools()}
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
				Meta      json.RawMessage `json:"_meta"`
			}
			var meta map[string]any
			if api.DecodeObject(r.Params, &p) != nil || len(p.Meta) != 0 && api.DecodeObject(p.Meta, &meta) != nil {
				response["error"] = map[string]any{"code": -32602, "message": "INVALID_ARGUMENT"}
				break
			}
			if len(p.Arguments) == 0 {
				p.Arguments = json.RawMessage(`{}`)
			}
			body, status, err := mcpCall(c, data, p.Name, p.Arguments)
			if err != nil {
				code := "INVALID_ARGUMENT"
				switch err.Error() {
				case "WAIT_STATUS_UNAVAILABLE", "WAIT_INTERRUPTED", "SERVICE_UNAVAILABLE", "INVALID_RESPONSE", "CONFIGURATION_ERROR", "INVALID_INPUT_PATH", "INPUT_ROOT_NOT_ALLOWED":
					code = err.Error()
				}
				body, _ = json.Marshal(map[string]string{"error": code})
				status = 400
			}
			response["result"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(body)}}, "isError": status >= 400}
		default:
			response["error"] = map[string]any{"code": -32601, "message": "METHOD_NOT_FOUND"}
		}
		if output.Encode(response) != nil {
			return 2
		}
	}
	if scanner.Err() != nil {
		return 2
	}
	return 0
}

// mcpTools returns the input schemas for the fixed MCP tool set.
func mcpTools() []any {
	var tools []any
	for _, name := range []string{"list_jobs", "get_job", "wait_job", "cancel_job", "rescan_job", "release_file", "get_release", "abort_release", "submit_file", "submit_url"} {
		properties := map[string]any{}
		required := []string{"job_id"}
		var optional []string
		switch name {
		case "release_file":
			required = []string{"job_id", "destination_id", "idempotency_key"}
		case "get_release", "abort_release":
			required = []string{"release_id"}
		case "submit_file":
			required = []string{"path", "idempotency_key"}
			optional = []string{"expected_type", "expected_sha256"}
		case "submit_url":
			required = []string{"url", "expected_type", "idempotency_key"}
			optional = []string{"expected_sha256"}
		case "wait_job":
			properties["timeout"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 30, "default": 30}
		case "list_jobs":
			required = []string{}
			properties["state"] = map[string]any{"type": "string", "enum": []string{"all", "active", "PASS", "HOLD", "BLOCK", "stale"}, "default": "all"}
			properties["cursor"] = map[string]any{"type": "string", "maxLength": 256}
			properties["limit"] = map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 100}
		}
		for _, field := range append(required, optional...) {
			properties[field] = map[string]string{"type": "string"}
		}
		tools = append(tools, map[string]any{"name": name, "description": name, "inputSchema": map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}})
	}
	return tools
}

// mcpCall validates a tool invocation and dispatches its local API request.
func mcpCall(c *http.Client, data, name string, args json.RawMessage) (json.RawMessage, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var values map[string]json.RawMessage
	if api.DecodeObject(args, &values) != nil {
		return nil, 0, errors.New("INVALID_ARGUMENT")
	}
	for _, value := range values {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
	}
	if name == "submit_url" {
		var p struct {
			URL          string  `json:"url"`
			Key          string  `json:"idempotency_key"`
			ExpectedType string  `json:"expected_type"`
			Hash         *string `json:"expected_sha256"`
		}
		if api.DecodeObject(args, &p) != nil || p.URL == "" || p.Key == "" || p.ExpectedType == "" {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		return call(ctx, c, "POST", "/v1/jobs/url", broker.Request{SourceKind: "url", URL: p.URL, IdempotencyKey: p.Key, ExpectedType: &p.ExpectedType, ExpectedSHA256: p.Hash})
	}
	if name == "submit_file" {
		var p struct {
			Path         string  `json:"path"`
			Key          string  `json:"idempotency_key"`
			ExpectedType *string `json:"expected_type"`
			Hash         *string `json:"expected_sha256"`
		}
		if err := api.DecodeObject(args, &p); err != nil {
			return nil, 0, err
		}
		if p.Path == "" || p.Key == "" {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		rootID, source, err := localInput(data, p.Path)
		if err != nil {
			return nil, 0, err
		}
		return call(ctx, c, "POST", "/v1/jobs", broker.Request{SourceKind: "local", RootID: rootID, Source: source, IdempotencyKey: p.Key, ExpectedType: p.ExpectedType, ExpectedSHA256: p.Hash})
	}
	if name == "wait_job" {
		p := struct {
			JobID   string `json:"job_id"`
			Timeout int    `json:"timeout"`
		}{Timeout: 30}
		if api.DecodeObject(args, &p) != nil || !validID(p.JobID) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		if p.Timeout < 0 || p.Timeout > 30 {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		return waitJob(ctx, c, p.JobID, time.Duration(p.Timeout)*time.Second)
	}
	if name == "get_release" || name == "abort_release" {
		var p struct {
			ReleaseID string `json:"release_id"`
		}
		if api.DecodeObject(args, &p) != nil || !validReleaseID(p.ReleaseID) {
			return nil, 0, errors.New("INVALID_ARGUMENT")
		}
		path := "/v1/releases/" + p.ReleaseID
		if name == "abort_release" {
			return call(ctx, c, "POST", path+"/abort", struct{}{})
		}
		return call(ctx, c, "GET", path, nil)
	}
	if name == "release_file" {
		var p struct {
			JobID       string `json:"job_id"`
			Destination string `json:"destination_id"`
			Key         string `json:"idempotency_key"`
		}
		if err := api.DecodeObject(args, &p); err != nil {
			return nil, 0, err
		}
		return call(ctx, c, "POST", "/v1/releases", map[string]string{"job_id": p.JobID, "destination": p.Destination, "idempotency_key": p.Key})
	}
	if name == "list_jobs" {
		p := struct {
			Cursor string `json:"cursor"`
			Limit  int    `json:"limit"`
			State  string `json:"state"`
		}{Limit: 100, State: "all"}
		if err := api.DecodeObject(args, &p); err != nil {
			return nil, 0, err
		}
		path, err := listPath(p.Cursor, p.Limit, p.State)
		if err != nil {
			return nil, 0, err
		}
		return call(ctx, c, "GET", path, nil)
	}
	var p struct {
		JobID string `json:"job_id"`
	}
	if err := api.DecodeObject(args, &p); err != nil || !validID(p.JobID) {
		return nil, 0, errors.New("INVALID_ARGUMENT")
	}
	path := "/v1/jobs/" + p.JobID
	switch name {
	case "get_job":
		return call(ctx, c, "GET", path, nil)
	case "cancel_job":
		return call(ctx, c, "POST", path+"/cancel", struct{}{})
	case "rescan_job":
		return call(ctx, c, "POST", path+"/rescan", struct{}{})
	}
	return nil, 0, errors.New("UNKNOWN_TOOL")
}
