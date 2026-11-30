// URL and streaming upload requests and the shared intake response.
package api

import (
	"encoding/base64"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"filegate.local/filegate/internal/broker"
)

const (
	MetadataHeader   = "FileGate-Metadata"
	maxMetadataBytes = 8 << 10
)

type uploadBody struct {
	io.ReadCloser
	controller *http.ResponseController
	complete   atomic.Bool
	closeOnce  sync.Once
	closeErr   error
}

// Read marks when the upload has reached EOF so Close can distinguish incomplete transfers.
func (body *uploadBody) Read(buffer []byte) (int, error) {
	n, err := body.ReadCloser.Read(buffer)
	if err == io.EOF {
		body.complete.Store(true)
	}
	return n, err
}

// Close releases the upload body and interrupts outstanding reads when necessary.
func (body *uploadBody) Close() error {
	// Apply the read deadline and close the upload once across callers.
	body.closeOnce.Do(func() {
		// キャンセル時にBody.Closeが停止中のReadを待ち続けることを防ぐ。
		if !body.complete.Load() {
			body.closeErr = body.controller.SetReadDeadline(time.Now())
		}
		closeErr := body.ReadCloser.Close()
		if body.closeErr == nil {
			body.closeErr = closeErr
		}
	})
	return body.closeErr
}

// submitURL validates the URL intake request and binds it to the header's idempotency key.
func (h *handler) submitURL(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	var request broker.Request
	if !jsonRequest(w, r, &request) {
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || keys[0] == "" || (request.IdempotencyKey != "" && request.IdempotencyKey != keys[0]) {
		writeError(w, http.StatusBadRequest, "INVALID_IDEMPOTENCY_KEY", nil)
		return
	}
	if request.SourceKind != "" && request.SourceKind != "url" {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_INTAKE", nil)
		return
	}
	request.IdempotencyKey = keys[0]
	request.SourceKind = "url"
	h.submit(w, r, request, nil)
}

// upload validates upload metadata and passes the input stream to the broker.
func (h *handler) upload(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) || !contentType(w, r, "application/octet-stream") {
		return
	}
	metadata := r.Header.Values(MetadataHeader)
	if len(metadata) != 1 || len(metadata[0]) == 0 || len(metadata[0]) > maxMetadataBytes {
		writeError(w, http.StatusBadRequest, "INVALID_METADATA", nil)
		return
	}
	body, err := base64.RawURLEncoding.Strict().DecodeString(metadata[0])
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_METADATA", nil)
		return
	}
	var request broker.Request
	if err := DecodeObject(body, &request); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_METADATA", nil)
		return
	}
	if request.SourceKind != "upload" {
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_INTAKE", nil)
		return
	}
	h.submit(w, r, request, &uploadBody{ReadCloser: r.Body, controller: http.NewResponseController(w)})
}

// submit forwards validated intake to the broker and writes its receipt.
func (h *handler) submit(w http.ResponseWriter, r *http.Request, request broker.Request, body io.Reader) {
	receipt, err := h.broker.Submit(r.Context(), request, body)
	if !brokerError(w, err) {
		writeJSON(w, receipt.HTTPStatus, receipt)
	}
}
