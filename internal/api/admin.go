package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/store"
)

var validPlans = map[string]bool{
	"free": true, "pro": true, "business": true, "selfhosted": true,
}

// AdminHandler handles admin-only endpoints.
type AdminHandler struct {
	store store.APIStore
	// enforcePlanLimits is ENFORCE_PLAN_LIMITS (set by the router): plan
	// changes then raise intervals below the new plan's minimum and report
	// what the user holds against the new limits.
	enforcePlanLimits bool
}

// NewAdminHandler creates a new AdminHandler.
func NewAdminHandler(s store.APIStore) *AdminHandler {
	return &AdminHandler{store: s}
}

// Stats returns high-level platform stats.
func (h *AdminHandler) Stats(w http.ResponseWriter, r *http.Request) {
	stats, err := h.store.UserStats(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to get stats")
		return
	}
	respondJSON(w, http.StatusOK, stats)
}

// ListUsers returns all users.
func (h *AdminHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.store.ListUsers(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list users")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"users": users})
}

// SetPlan changes a user's subscription plan.
func (h *AdminHandler) SetPlan(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	var req struct {
		Plan string `json:"plan"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !validPlans[req.Plan] {
		respondError(w, http.StatusBadRequest, "plan must be free, pro, business, or selfhosted")
		return
	}

	if !h.enforcePlanLimits {
		if err := h.store.SetUserPlan(r.Context(), id, req.Plan); err != nil {
			respondError(w, http.StatusNotFound, "user not found")
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"plan": req.Plan})
		return
	}

	// With plan limits, a downgrade must not leave monitors running faster
	// than the new plan allows: their interval is raised to its minimum in
	// the same transaction (nothing is deleted or paused). Monitors and
	// contacts above the new counts are kept; the user cannot create more,
	// nor resume paused monitors past the limit, until under it. The answer
	// tells the admin where the user stands.
	limits := config.GetPlanLimits(req.Plan)
	raised, err := h.store.SetUserPlanMinInterval(r.Context(), id, req.Plan, limits.MinInterval)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}
	monitors, err1 := h.store.CountMonitors(r.Context(), id)
	contacts, err2 := h.store.CountAlertContacts(r.Context(), id)
	resp := map[string]any{
		"plan":             req.Plan,
		"intervals_raised": raised,
	}
	if err1 == nil && err2 == nil {
		resp["monitors"] = monitors
		resp["max_monitors"] = limits.MaxMonitors
		resp["alert_contacts"] = contacts
		resp["max_alert_contacts"] = limits.MaxContacts
		resp["over_limit"] = (limits.MaxMonitors >= 0 && monitors > limits.MaxMonitors) ||
			(limits.MaxContacts >= 0 && contacts > limits.MaxContacts)
	}
	if raised > 0 || resp["over_limit"] == true {
		slog.Warn("plan change: intervals raised to the new minimum or user above the new limits",
			"user_id", id, "plan", req.Plan, "intervals_raised", raised,
			"monitors", monitors, "max_monitors", limits.MaxMonitors,
			"alert_contacts", contacts, "max_alert_contacts", limits.MaxContacts)
	}
	respondJSON(w, http.StatusOK, resp)
}

// Waitlist returns all waitlist entries.
func (h *AdminHandler) Waitlist(w http.ResponseWriter, r *http.Request) {
	entries, err := h.store.ListWaitlist(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list waitlist")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"waitlist": entries})
}
