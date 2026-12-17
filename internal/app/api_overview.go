package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

// overviewSource is the read-only dashboard data provider. Production uses the
// host collector; tests inject deterministic snapshots without touching the
// real host or external network.
type overviewSource interface {
	Sample(context.Context) (sysinfo.Snapshot, error)
}

func (h *handler) handleOverview(w http.ResponseWriter, r *http.Request) {
	if h.overview == nil {
		h.writeServiceError(w, "collect system overview", errors.New("overview data source is not configured"))
		return
	}
	snapshot, err := h.overview.Sample(r.Context())
	if err != nil {
		// Reuse the panel's generic Chinese error mapping. Internal paths and
		// collector details stay in server logs, never in the HTTP response.
		h.writeServiceError(w, "collect system overview", err)
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
