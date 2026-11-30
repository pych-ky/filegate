// Paginated HTTP access to the release history of one job.
package api

import "net/http"

// jobReleases returns a page of release receipts for the requested job.
func (h *handler) jobReleases(w http.ResponseWriter, r *http.Request, jobID string) {
	if !method(w, r, http.MethodGet) {
		return
	}
	query, limit, ok := listQuery(r.URL.RawQuery, false)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", nil)
		return
	}
	page, err := h.broker.JobReleases(r.Context(), jobID, query.Get("cursor"), limit)
	if !brokerError(w, err) {
		writeJSON(w, http.StatusOK, page)
	}
}
