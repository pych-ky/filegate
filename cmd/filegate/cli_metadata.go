// Metadata entry for submissions.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"filegate.local/filegate/internal/api"
)

type intakeMetadata struct {
	Source       string  `json:"source"`
	Key          string  `json:"idempotency_key"`
	ExpectedType *string `json:"expected_type,omitempty"`
	ExpectedHash *string `json:"expected_sha256,omitempty"`
}

// A separate descriptor keeps names and URLs out of argv without consuming upload bytes.
func readMetadata(ctx context.Context, args []string) (*intakeMetadata, error) {
	found := false
	for _, value := range args {
		if value == "--" {
			break
		}
		if value == "--metadata-fd" || strings.HasPrefix(value, "--metadata-fd=") {
			found = true
			break
		}
	}
	if !found {
		return nil, nil
	}
	invalid := errors.New("INVALID_ARGUMENT")
	if len(args) != 4 || args[0] != "submit" || args[2] != "--metadata-fd" ||
		(args[1] != "file" && args[1] != "url" && args[1] != "upload") {
		return nil, invalid
	}
	fd, err := strconv.Atoi(args[3])
	if err != nil || fd < 0 || fd > 1024 || fd == 1 || fd == 2 || (fd == 0 && args[1] == "upload") {
		return nil, invalid
	}
	input := os.NewFile(uintptr(fd), "metadata")
	if input == nil {
		return nil, invalid
	}
	defer input.Close()
	body, err := readClientInput(ctx, input, 16<<10)
	if errors.Is(err, errInputInterrupted) {
		return nil, err
	}
	var metadata intakeMetadata
	if err != nil || len(body) > 16<<10 || api.DecodeObject(body, &metadata) != nil || metadata.Source == "" || metadata.Key == "" {
		return nil, invalid
	}
	return &metadata, nil
}

var errInputInterrupted = errors.New("INPUT_INTERRUPTED")

// readClientInput reads through one byte past the limit.
func readClientInput(ctx context.Context, input io.ReadCloser, maximum int64) ([]byte, error) {
	type result struct {
		body []byte
		err  error
	}
	received := make(chan result, 1)
	// Read ahead while the caller watches for cancellation.
	go func() {
		body, err := io.ReadAll(io.LimitReader(input, maximum+1))
		received <- result{body, err}
	}()
	select {
	case <-ctx.Done():
		return nil, errInputInterrupted
	case value := <-received:
		return value.body, value.err
	}
}
