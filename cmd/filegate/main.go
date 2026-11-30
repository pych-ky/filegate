// FileGate command line, service startup, and MCP entry point.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"filegate.local/filegate/internal/api"
	"filegate.local/filegate/internal/broker"
)

// main enforces the core dump policy before dispatching the CLI.
func main() {
	if disableCoreDumps() != nil {
		os.Exit(failure("CORE_DUMP_POLICY_FAILED"))
	}
	os.Exit(run(os.Args[1:]))
}

// run parses global flags and dispatches commands.
func run(args []string) int {
	base, err := os.UserConfigDir()
	if err != nil {
		return failure("CONFIGURATION_ERROR")
	}
	flags := flag.NewFlagSet("filegate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	data := flags.String("data-dir", filepath.Join(base, "FileGate", "app"), "")
	if flags.Parse(args) != nil {
		return failure("INVALID_ARGUMENT")
	}
	args = flags.Args()
	if len(args) == 0 {
		return failure("COMMAND_REQUIRED")
	}
	abs, err := filepath.Abs(*data)
	if err != nil {
		return failure("CONFIGURATION_ERROR")
	}
	if args[0] == "serve" {
		return serve(abs, args[1:])
	}
	if args[0] == "runtime-replace" {
		return replaceRuntime(abs, args[1:])
	}
	if args[0] == "state-compact" {
		return compactState(abs, args[1:])
	}
	client := newClient(abs)
	defer client.CloseIdleConnections()
	if args[0] == "mcp" {
		return mcp(client, abs)
	}
	if args[0] == "ui" {
		return runUI(client, args[1:])
	}
	return command(client, abs, args)
}

// failure writes the CLI error response and returns its exit code.
func failure(code string) int {
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": "4", "error": code})
	return 2
}

// emit prints an API reply and maps its status to a CLI exit code.
func emit(raw json.RawMessage, status int, err error) int {
	if err != nil {
		return failure("SERVICE_UNAVAILABLE")
	}
	_, writeErr := fmt.Fprintln(os.Stdout, strings.TrimRight(string(raw), "\r\n"))
	if writeErr != nil || status >= 400 {
		return 2
	}
	return 0
}

// command parses flags and dispatches a client command to the local API.
func command(c *http.Client, data string, args []string) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	metadata, err := readMetadata(ctx, args)
	if err != nil {
		return failure(err.Error())
	}
	if metadata != nil {
		return submitMetadata(ctx, c, data, args[1], *metadata)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	key := flags.String("idempotency-key", "", "")
	expected := flags.String("expected-type", "", "")
	hash := flags.String("expected-sha256", "", "")
	destination := flags.String("destination", "default", "")
	destinationPath := flags.String("destination-path", "", "")
	timeout := flags.Int("timeout", 600, "")
	requirePass := flags.Bool("require-pass", false, "")
	urlStdin := flags.Bool("url-stdin", false, "")
	cursor := flags.String("cursor", "", "")
	state := flags.String("state", "all", "")
	limit := flags.Int("limit", 100, "")
	_ = flags.Bool("json", false, "")
	positionals, options, err := splitOptions(args[1:], map[string]bool{"json": true, "require-pass": true, "url-stdin": true})
	if err != nil || flags.Parse(options) != nil {
		return failure("INVALID_ARGUMENT")
	}
	seen := map[string]bool{}
	// Track options explicitly supplied by the caller.
	flags.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	if seen["destination-path"] && args[0] != "destination-rebind" {
		return failure("INVALID_ARGUMENT")
	}
	if (seen["cursor"] || seen["limit"] || seen["state"]) && args[0] != "list" {
		return failure("INVALID_ARGUMENT")
	}
	if *urlStdin && (args[0] != "submit" || len(positionals) != 1 || positionals[0] != "url") {
		return failure("INVALID_ARGUMENT")
	}
	switch args[0] {
	case "health", "list":
		if len(positionals) != 0 {
			return failure("INVALID_ARGUMENT")
		}
		var path string
		if args[0] == "health" {
			path = "/v1/health"
		} else {
			path, err = listPath(*cursor, *limit, *state)
			if err != nil {
				return failure("INVALID_ARGUMENT")
			}
		}
		return emit(call(ctx, c, "GET", path, nil))
	case "inspect", "cancel", "rescan":
		if len(positionals) != 1 || !validID(positionals[0]) {
			return failure("INVALID_ARGUMENT")
		}
		path := "/v1/jobs/" + positionals[0]
		method := "GET"
		var body any
		if args[0] != "inspect" {
			path += "/" + args[0]
			method = "POST"
			body = struct{}{}
		}
		return emit(call(ctx, c, method, path, body))
	case "submit":
		if !*urlStdin || *key == "" {
			return failure("INVALID_ARGUMENT")
		}
		if *expected == "" {
			return failure("EXPECTED_TYPE_REQUIRED")
		}
		source, err := readURL(ctx, os.Stdin)
		if err != nil {
			return failure(err.Error())
		}
		r := broker.Request{SourceKind: "url", URL: source, IdempotencyKey: *key, ExpectedType: expected}
		if seen["expected-sha256"] {
			r.ExpectedSHA256 = hash
		}
		return emit(call(ctx, c, "POST", "/v1/jobs/url", r))
	case "release":
		if len(positionals) != 1 || !validID(positionals[0]) || *key == "" {
			return failure("INVALID_ARGUMENT")
		}
		return emit(call(ctx, c, "POST", "/v1/releases", map[string]string{"job_id": positionals[0], "destination": *destination, "idempotency_key": *key}))
	case "release-status", "release-abort":
		if len(positionals) != 1 || !validReleaseID(positionals[0]) {
			return failure("INVALID_ARGUMENT")
		}
		path := "/v1/releases/" + positionals[0]
		if args[0] == "release-abort" {
			return emit(call(ctx, c, "POST", path+"/abort", struct{}{}))
		}
		return emit(call(ctx, c, "GET", path, nil))
	case "destinations":
		if len(positionals) != 0 {
			return failure("INVALID_ARGUMENT")
		}
		return emit(call(ctx, c, "GET", "/v1/release-destinations", nil))
	case "destination-disable":
		if len(positionals) != 1 || !validDestinationID(positionals[0]) {
			return failure("INVALID_ARGUMENT")
		}
		return emit(call(ctx, c, "POST", "/v1/release-destinations/"+positionals[0]+"/disable", struct{}{}))
	case "destination-rebind":
		if len(positionals) != 1 || !validDestinationID(positionals[0]) || *destinationPath == "" || *hash == "" {
			return failure("INVALID_ARGUMENT")
		}
		return emit(call(ctx, c, "POST", "/v1/release-destinations/"+positionals[0]+"/rebind", map[string]string{"path": *destinationPath, "expected_sha256": *hash}))
	case "prune":
		if len(positionals) != 0 {
			return failure("INVALID_ARGUMENT")
		}
		return emit(call(ctx, c, "POST", "/v1/prune", struct{}{}))
	case "wait":
		if len(positionals) != 1 || !validID(positionals[0]) || *timeout < 0 || *timeout > 86400 {
			return failure("INVALID_ARGUMENT")
		}
		raw, status, err := waitJob(ctx, c, positionals[0], time.Duration(*timeout)*time.Second)
		if err != nil {
			return failure(err.Error())
		}
		if status >= 400 {
			return emit(raw, status, nil)
		}
		var result struct {
			broker.Job
			WaitTimedOut bool `json:"wait_timed_out"`
		}
		if json.Unmarshal(raw, &result) != nil {
			return failure("INVALID_RESPONSE")
		}
		if code := emit(raw, status, nil); code != 0 {
			return code
		}
		if result.WaitTimedOut {
			return 40
		}
		if !*requirePass {
			return 0
		}
		if result.Verdict == "BLOCK" {
			return 20
		}
		if result.Phase != "FINISHED" {
			return 30
		}
		if result.Verdict == "PASS" {
			return 0
		}
		return 10
	default:
		return failure("UNKNOWN_COMMAND")
	}
}

// submitMetadata delivers a file, URL or upload using already-validated descriptor metadata.
func submitMetadata(ctx context.Context, c *http.Client, data, kind string, metadata intakeMetadata) int {
	r := broker.Request{IdempotencyKey: metadata.Key, ExpectedType: metadata.ExpectedType, ExpectedSHA256: metadata.ExpectedHash}
	switch kind {
	case "url":
		if r.ExpectedType == nil || *r.ExpectedType == "" {
			return failure("EXPECTED_TYPE_REQUIRED")
		}
		r.SourceKind, r.URL = "url", metadata.Source
		return emit(call(ctx, c, "POST", "/v1/jobs/url", r))
	case "file":
		rootID, source, err := localInput(data, metadata.Source)
		if err != nil {
			return failure(err.Error())
		}
		r.SourceKind, r.RootID, r.Source = "local", rootID, source
		return emit(call(ctx, c, "POST", "/v1/jobs", r))
	default:
		// stdin はメタデータ再送時に開き直すファイルを持たない。
		r.SourceKind, r.DisplayName = "upload", &metadata.Source
		encoded, _ := json.Marshal(r)
		req, err := http.NewRequestWithContext(ctx, "POST", "http://filegate/v1/uploads", os.Stdin)
		if err != nil {
			return failure("INVALID_ARGUMENT")
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Expect", "100-continue")
		req.Header.Set(api.MetadataHeader, base64.RawURLEncoding.EncodeToString(encoded))
		return emit(receive(c, req))
	}
}

// listPath validates the list filters and encodes the nondefault values.
func listPath(cursor string, limit int, state string) (string, error) {
	if len(cursor) > 256 || limit < 1 || limit > 100 || !broker.ValidListState(state) {
		return "", errors.New("INVALID_ARGUMENT")
	}
	query := url.Values{}
	if state != "all" {
		query.Set("state", state)
	}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	if limit != 100 {
		query.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/jobs"
	if len(query) != 0 {
		path += "?" + query.Encode()
	}
	return path, nil
}

// readURL reads a single bounded URL from an interruptible input stream.
func readURL(ctx context.Context, input io.ReadCloser) (string, error) {
	body, err := readClientInput(ctx, input, 8194)
	if errors.Is(err, errInputInterrupted) {
		input.Close()
		return "", err
	}
	if err != nil || len(body) > 8194 || !utf8.Valid(body) {
		return "", errors.New("INVALID_URL")
	}
	raw := strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r")
	if len(raw) == 0 || len(raw) > 8192 || strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("INVALID_URL")
	}
	return raw, nil
}

// waitJob polls a job until it finishes or the wait expires.
func waitJob(ctx context.Context, client *http.Client, id string, timeout time.Duration) (json.RawMessage, int, error) {
	deadline := time.Now().Add(timeout)
	if timeout == 0 {
		deadline = time.Now().Add(time.Second)
	}
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	var last json.RawMessage
	for {
		requestContext, cancel := context.WithDeadline(ctx, deadline)
		raw, status, err := call(requestContext, client, "GET", "/v1/jobs/"+id, nil)
		cancel()
		if ctx.Err() != nil {
			return interruptedWait(ctx, last)
		}
		if err != nil {
			if len(last) != 0 && !time.Now().Before(deadline) {
				return timedOutJob(last)
			}
			return nil, 0, errors.New("WAIT_STATUS_UNAVAILABLE")
		}
		if status >= 400 {
			return raw, status, nil
		}
		var job broker.Job
		if json.Unmarshal(raw, &job) != nil || job.JobID != id || job.Phase == "" {
			return nil, 0, errors.New("INVALID_RESPONSE")
		}
		if job.Terminal() {
			return raw, status, nil
		}
		last = raw
		if timeout == 0 || !time.Now().Before(deadline) {
			return timedOutJob(last)
		}
		timer := time.NewTimer(min(100*time.Millisecond, time.Until(deadline)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return interruptedWait(ctx, last)
		case <-timer.C:
		}
		if !time.Now().Before(deadline) {
			return timedOutJob(last)
		}
	}
}

// interruptedWait returns a timeout or an interruption using the last known job.
func interruptedWait(ctx context.Context, last json.RawMessage) (json.RawMessage, int, error) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		if len(last) != 0 {
			return timedOutJob(last)
		}
		return nil, 0, errors.New("WAIT_STATUS_UNAVAILABLE")
	}
	return nil, 0, errors.New("WAIT_INTERRUPTED")
}

// timedOutJob annotates the last known result for a job that is still running.
func timedOutJob(raw json.RawMessage) (json.RawMessage, int, error) {
	var result map[string]any
	if json.Unmarshal(raw, &result) != nil {
		return nil, 0, errors.New("INVALID_RESPONSE")
	}
	result["wait_timed_out"], result["job_continues"] = true, true
	result["next_action"] = "WAIT_SAME_JOB"
	reasons, _ := result["reason_codes"].([]any)
	result["reason_codes"] = append(reasons, "WAIT_TIMEOUT")
	body, err := json.Marshal(result)
	return body, http.StatusOK, err
}

// validID checks a job ID before using it in a request path.
func validID(id string) bool {
	return strings.HasPrefix(id, "job_") && !strings.ContainsAny(id, "/?#%\\") && len(id) <= 100
}

// validReleaseID checks a release ID before using it in a request path.
func validReleaseID(id string) bool {
	return strings.HasPrefix(id, "release_") && validDestinationID(id)
}

// validDestinationID checks the length and characters of a destination ID.
func validDestinationID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// splitOptions separates flags and their values from positional arguments.
func splitOptions(args []string, boolean map[string]bool) ([]string, []string, error) {
	var positionals, options []string
	for i := 0; i < len(args); i++ {
		v := args[i]
		if v == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(v, "--") {
			positionals = append(positionals, v)
			continue
		}
		options = append(options, v)
		name := strings.TrimPrefix(v, "--")
		if strings.Contains(name, "=") || boolean[name] {
			continue
		}
		i++
		if i >= len(args) {
			return nil, nil, errors.New("INVALID_ARGUMENT")
		}
		options = append(options, args[i])
	}
	return positionals, options, nil
}
