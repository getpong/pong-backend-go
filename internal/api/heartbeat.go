package api

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/getpong/pong-backend-go/internal/store"
)

// HeartbeatHandler handles the public heartbeat ping endpoint.
type HeartbeatHandler struct {
	store store.APIStore
	// pingLimit is the per-token limit, applied once the token is known to
	// exist and the secret (if any) matched, before anything is written.
	// secretLimit bounds wrong-secret attempts per client and monitor; it is
	// applied before the secret is compared and refunded when it matches.
	// Nil (as in a handler built without the router) means unlimited.
	pingLimit   *rateLimiter
	secretLimit *rateLimiter
}

// NewHeartbeatHandler returns a new HeartbeatHandler.
func NewHeartbeatHandler(s store.APIStore) *HeartbeatHandler {
	return &HeartbeatHandler{store: s}
}

// Ping handles POST /api/v1/heartbeat/{token}.
// This is a PUBLIC endpoint (no auth required).
// It records a ping for the heartbeat monitor holding the token: 200 when
// recorded, 404 when no heartbeat monitor holds the token, 503 with
// Retry-After when storing the ping failed (it may or may not have been
// recorded, e.g. after a failed COMMIT; the client sends it again).
func (h *HeartbeatHandler) Ping(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		respondError(w, http.StatusBadRequest, "missing heartbeat token")
		return
	}

	// Look up the monitor to check for a secret. Only a token no heartbeat
	// monitor holds is a 404: a storage error (e.g. the database busy past
	// its lock timeout) must not tell the client's job its token is wrong.
	monitor, err := h.store.GetMonitorByHeartbeatToken(r.Context(), token)
	if err != nil {
		h.respondLookupError(w, r, 0, err)
		return
	}

	// If a secret is configured, validate the X-Secret header. The per-token
	// limit is charged only after this check, so requests without the secret
	// cannot use up the job's budget; guessing is bounded per client instead.
	if monitor.HeartbeatSecret != "" {
		grant, ok := h.secretLimit.acquire(w, r)
		if !ok {
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Secret")), []byte(monitor.HeartbeatSecret)) != 1 {
			respondError(w, http.StatusUnauthorized, "invalid or missing X-Secret header")
			return
		}
		grant.succeeded()
	}

	if _, ok := h.pingLimit.acquire(w, r); !ok {
		return
	}

	// A ping IS the health signal: the ping time, status "up", the reset of
	// consecutive_fails and the "up" check result are written together, or
	// not at all (then the client is told to retry).
	monitorID, err := h.store.RecordHeartbeatPing(r.Context(), token)
	if err != nil {
		h.respondLookupError(w, r, monitor.ID, err)
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"monitor_id": monitorID,
	})
}

// heartbeatRetryAfterSeconds is the Retry-After of a ping that could not be
// stored. The database already waited its 5 s lock timeout.
const heartbeatRetryAfterSeconds = 5

// respondLookupError answers a ping whose token lookup or write failed: 404
// when no heartbeat monitor holds the token, else 503 with Retry-After (the
// ping may not have been recorded: a failed COMMIT has an unknown outcome;
// the client sends it again). monitorID is the monitor found by the lookup,
// 0 when the lookup itself failed.
func (h *HeartbeatHandler) respondLookupError(w http.ResponseWriter, r *http.Request, monitorID int64, err error) {
	if errors.Is(err, store.ErrMonitorNotFound) {
		respondError(w, http.StatusNotFound, "invalid heartbeat token")
		return
	}
	// The token is a credential and never logged: only the monitor id, when
	// the lookup found it. A client that gave up (or a server shutting down)
	// is not a server error: SQLite's busy wait (up to 5 s) does not react to
	// cancellation, so the request ends with the context's error after the
	// wait.
	attrs := []any{"error", err}
	if monitorID != 0 {
		attrs = append([]any{"monitor_id", monitorID}, attrs...)
	}
	if r.Context().Err() != nil {
		slog.Info("heartbeat ping may not be recorded: request cancelled", attrs...)
	} else {
		slog.Error("heartbeat ping may not be recorded", attrs...)
	}
	w.Header().Set("Retry-After", strconv.Itoa(heartbeatRetryAfterSeconds))
	respondError(w, http.StatusServiceUnavailable, "heartbeat may not have been recorded: temporary server error, send it again later")
}

// PingGet handles GET /api/v1/heartbeat/{token} — same behaviour as Ping
// but accepts GET requests for cron jobs and simple HTTP clients that only
// support GET.
func (h *HeartbeatHandler) PingGet(w http.ResponseWriter, r *http.Request) {
	h.Ping(w, r)
}
