// Startup and shutdown of the FileGate service.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filegate.local/filegate/internal/api"
	"filegate.local/filegate/internal/broker"
	"filegate.local/filegate/internal/webui"
)

type rootsFlag map[string]string

// String leaves input roots out of flag help.
func (r rootsFlag) String() string { return "" }

// Set registers an input root by ID with an absolute path.
func (r rootsFlag) Set(value string) error {
	id, path, ok := strings.Cut(value, "=")
	if !ok || id == "" || path == "" {
		return errors.New("INVALID_INPUT_ROOT")
	}
	if _, exists := r[id]; exists {
		return errors.New("DUPLICATE_INPUT_ROOT")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return errors.New("INVALID_INPUT_ROOT")
	}
	r[id] = abs
	return nil
}

// serve opens the broker, local socket, and web UI.
func serve(data string, args []string) (exitCode int) {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	roots := rootsFlag{}
	flags.Var(roots, "input-root", "")
	destinations := rootsFlag{}
	flags.Var(destinations, "release-destination", "")
	vmRunner := flags.String("vm-runner", "", "")
	vmWorkspace := flags.String("vm-workspace", "", "")
	vmProof := flags.String("vm-proof", "", "")
	updateLibrary := flags.String("update-library-sha256", "", "")
	shareNames := flags.Bool("share-names", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return failure("INVALID_ARGUMENT")
	}
	config := broker.Config{DataDir: data, InputRoots: roots, ReleaseDestinations: destinations, ShareNames: *shareNames}
	if *vmRunner != "" || *vmWorkspace != "" || *vmProof != "" {
		config.VM = &broker.VMConfig{RunnerPath: *vmRunner, Workspace: *vmWorkspace, Proof: *vmProof}
	}
	if *updateLibrary != "" {
		config.Update = &broker.UpdateConfig{LibrarySHA256: *updateLibrary}
	}
	b, err := broker.Open(config)
	if err != nil {
		return failure(errorCode(err))
	}
	var closeErr error
	// Close the broker on every exit and report its shutdown error.
	defer func() {
		if err := b.Close(); err != nil {
			closeErr = err
		}
		if closeErr != nil {
			exitCode = failure(errorCode(closeErr))
		}
	}()
	if err := writeClientConfig(data, clientConfig{InputRoots: roots}); err != nil {
		return failure("CONFIGURATION_ERROR")
	}
	socket := filepath.Join(data, "filegate.sock")
	if st, err := os.Lstat(socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return failure("SOCKET_PATH_CONFLICT")
		}
		if err := os.Remove(socket); err != nil {
			return failure("SOCKET_PATH_CONFLICT")
		}
	} else if !os.IsNotExist(err) {
		return failure("SOCKET_PATH_CONFLICT")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return failure("SERVICE_START_FAILED")
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		return failure("SERVICE_START_FAILED")
	}
	ui, err := webui.Start(api.New(b), b.DeleteOriginal)
	if err != nil {
		return failure("UI_START_FAILED")
	}
	// Close the web UI and surface a shutdown failure.
	defer func() {
		if err := ui.Close(); err != nil {
			exitCode = failure("UI_STOP_FAILED")
		}
	}()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 20, MaxReadFrameSize: 16 << 10,
		MaxReceiveBufferPerConnection: 64 << 10, MaxReceiveBufferPerStream: 4 << 10}, Handler: ui.LocalHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 120 * time.Second,
		WriteTimeout: 125 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0)}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopped := make(chan struct{})
	// Stop the broker and HTTP server when a shutdown signal arrives.
	go func() {
		<-ctx.Done()
		closeErr = b.Close()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
		close(stopped)
	}()
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		stop()
		<-stopped
		return failure("SERVICE_FAILED")
	}
	stop()
	<-stopped
	return 0
}

// errorCode converts a broker error to the CLI error code.
func errorCode(err error) string {
	var e *broker.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "INTERNAL_ERROR"
}
