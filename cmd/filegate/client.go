// Local API transport and input-root configuration for CLI and MCP clients.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filegate.local/filegate/internal/api"
	"filegate.local/filegate/internal/broker"
)

type clientConfig struct {
	InputRoots map[string]string `json:"input_roots"`
}

// writeClientConfig saves the input roots for later client requests.
func writeClientConfig(data string, config clientConfig) error {
	body, err := json.Marshal(config)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(data, ".client-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(body); err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(temporary.Name(), filepath.Join(data, "client.json")); err != nil {
		return err
	}
	directory, err := os.Open(data)
	if err != nil {
		return err
	}
	err = directory.Sync()
	closeErr = directory.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// localInput chooses the most specific configured input root for a path.
func localInput(data, path string) (string, string, error) {
	file, err := os.OpenFile(filepath.Join(data, "client.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", "", errors.New("CONFIGURATION_ERROR")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 || info.Mode().Perm()&0077 != 0 {
		return "", "", errors.New("CONFIGURATION_ERROR")
	}
	body, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	var config clientConfig
	if err != nil || len(body) > 64<<10 || api.DecodeObject(body, &config) != nil {
		return "", "", errors.New("CONFIGURATION_ERROR")
	}
	input, err := filepath.Abs(path)
	if err != nil || path == "" {
		return "", "", errors.New("INVALID_INPUT_PATH")
	}
	best, rootID, source := 0, "", ""
	for id, root := range config.InputRoots {
		rel, err := filepath.Rel(root, input)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
			(len(root) > best || len(root) == best && (rootID == "" || id < rootID)) {
			rootID, source, best = id, rel, len(root)
		}
	}
	if rootID == "" {
		return "", "", errors.New("INPUT_ROOT_NOT_ALLOWED")
	}
	return rootID, source, nil
}

// newClient configures HTTP requests over the local Unix socket.
func newClient(data string) *http.Client {
	socket := filepath.Join(data, "filegate.sock")
	transport := &http.Transport{DisableKeepAlives: true, Proxy: nil, ExpectContinueTimeout: 130 * time.Second,
		// Dial the local socket regardless of the HTTP authority.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
		}}
	return &http.Client{Transport: transport, Timeout: 130 * time.Second}
}

// call sends a local API request with an optional JSON body.
func call(ctx context.Context, c *http.Client, method, path string, value any) (json.RawMessage, int, error) {
	var input io.Reader
	if value != nil {
		data, err := json.Marshal(value)
		if err != nil {
			return nil, 0, err
		}
		input = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://filegate"+path, input)
	if err != nil {
		return nil, 0, err
	}
	if value != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path == "/v1/jobs/url" {
		if intake, ok := value.(broker.Request); ok {
			req.Header.Set("Idempotency-Key", intake.IdempotencyKey)
		}
	}
	return receive(c, req)
}

// receive reads and validates a size-limited JSON response.
func receive(c *http.Client, req *http.Request) (json.RawMessage, int, error) {
	response, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, broker.MaxClientResponseBytes+1))
	if err != nil || len(body) > broker.MaxClientResponseBytes || !json.Valid(body) {
		return nil, 0, errors.New("INVALID_RESPONSE")
	}
	return json.RawMessage(body), response.StatusCode, nil
}
