// HTTP routes for creating, checking and aborting releases and managing destinations.
package api

import (
	"net/http"
	"strings"
)

// jobRelease creates a release for the job in the path using the request's idempotency key.
func (h *handler) jobRelease(w http.ResponseWriter, r *http.Request, jobID string) {
	if !method(w, r, http.MethodPost) {
		return
	}
	var request struct {
		DestinationID string `json:"destination_id"`
	}
	if !jsonRequest(w, r, &request) {
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || keys[0] == "" {
		writeError(w, 400, "INVALID_IDEMPOTENCY_KEY", nil)
		return
	}
	receipt, err := h.broker.Release(r.Context(), jobID, request.DestinationID, keys[0])
	if !brokerError(w, err) {
		writeJSON(w, receipt.HTTPStatus, receipt)
	}
}

// releaseState returns the receipt for an existing release or requests its abort.
func (h *handler) releaseState(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/releases/"), "/")
	if parts[0] == "" || len(parts) > 2 {
		writeError(w, 404, "NOT_FOUND", nil)
		return
	}
	if len(parts) == 1 {
		if !method(w, r, http.MethodGet) {
			return
		}
		receipt, err := h.broker.GetRelease(r.Context(), parts[0])
		if !brokerError(w, err) {
			writeJSON(w, 200, receipt)
		}
		return
	}
	if parts[1] != "abort" {
		writeError(w, 404, "NOT_FOUND", nil)
		return
	}
	if !method(w, r, http.MethodPost) || !emptyRequest(w, r) {
		return
	}
	receipt, err := h.broker.AbortRelease(r.Context(), parts[0])
	if !brokerError(w, err) {
		writeJSON(w, receipt.HTTPStatus, receipt)
	}
}

// releaseDestinations lists, rebinds or disables registered release destinations.
func (h *handler) releaseDestinations(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/release-destinations" {
		if !method(w, r, http.MethodGet) {
			return
		}
		destinations, err := h.broker.ReleaseDestinations(r.Context())
		if !brokerError(w, err) {
			writeJSON(w, 200, map[string]any{"schema_version": "4", "destinations": destinations})
		}
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/release-destinations/"), "/")
	if len(parts) != 2 || parts[0] == "" || (parts[1] != "disable" && parts[1] != "rebind") {
		writeError(w, 404, "NOT_FOUND", nil)
		return
	}
	if !method(w, r, http.MethodPost) {
		return
	}
	if parts[1] == "rebind" {
		var request struct {
			Path           string `json:"path"`
			ExpectedSHA256 string `json:"expected_sha256"`
		}
		if !jsonRequest(w, r, &request) {
			return
		}
		destination, err := h.broker.RebindReleaseDestination(r.Context(), parts[0], request.Path, request.ExpectedSHA256)
		if !brokerError(w, err) {
			writeJSON(w, 200, map[string]any{"schema_version": "4", "destination": destination})
		}
		return
	}
	if !emptyRequest(w, r) {
		return
	}
	destination, err := h.broker.DisableReleaseDestination(r.Context(), parts[0])
	if !brokerError(w, err) {
		writeJSON(w, 200, map[string]any{"schema_version": "4", "destination": destination})
	}
}
