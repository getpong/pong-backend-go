package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// StatusPageHandler handles status page CRUD and public view endpoints.
type StatusPageHandler struct {
	store   store.APIStore
	tmpl    *template.Template
	pwdTmpl *template.Template
	// login rate-limits password attempts on the public page. It is applied
	// only once the page is known to exist and to have a password. Nil (as in
	// a handler built without the router) means unlimited.
	login *rateLimiter
	// figures caches each monitor's uptime figures for the public page (see
	// statusFiguresCache). Nil means no caching.
	figures *statusFiguresCache
	// httpsBaseURL is true when BASE_URL is https: session cookies are then
	// always Secure (see isSecureRequest).
	httpsBaseURL bool
}

// maxPasswordFormBytes caps the status page password form body.
const maxPasswordFormBytes = 8 << 10

// NewStatusPageHandler creates a new StatusPageHandler and parses the templates.
// Bounds for the free text of a status page, shown on its public page.
const (
	maxStatusPageNameRunes        = 200
	maxStatusPageDescriptionRunes = 1000
)

func NewStatusPageHandler(s store.APIStore) *StatusPageHandler {
	funcMap := template.FuncMap{
		"lastIdx": func(s []model.DailyUptime) int {
			return len(s) - 1
		},
	}
	tmpl := template.Must(template.New("status.html").Funcs(funcMap).ParseFiles("templates/status.html"))
	pwdTmpl := template.Must(template.ParseFiles("templates/password.html"))
	return &StatusPageHandler{store: s, tmpl: tmpl, pwdTmpl: pwdTmpl,
		figures: newStatusFiguresCache(statusFiguresTTL, maxStatusFiguresEntries, time.Now)}
}

type createStatusPageRequest struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Password    *string `json:"password,omitempty"`
	MonitorIDs  []int64 `json:"monitor_ids,omitempty"`
}

type updateStatusPageRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Password    *string `json:"password,omitempty"` // empty string = remove password
	MonitorIDs  []int64 `json:"monitor_ids,omitempty"`
}

type statusPageData struct {
	Page     model.StatusPage
	Monitors []statusPageMonitor
}

type statusPageMonitor struct {
	Monitor       model.Monitor
	UptimePercent float64
	DailyUptime   []model.DailyUptime
}

type passwordPageData struct {
	Name  string
	Error string
}

// List returns all status pages for the authenticated user.
func (h *StatusPageHandler) List(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	pages, err := h.store.ListStatusPages(r.Context(), userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list status pages")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{"status_pages": pages})
}

// Create adds a new status page for the authenticated user.
func (h *StatusPageHandler) Create(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	var req createStatusPageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" {
		respondError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := validateFreeText("name", req.Name, maxStatusPageNameRunes); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateMultilineText("description", req.Description, maxStatusPageDescriptionRunes); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	var passwordHash string
	if req.Password != nil && *req.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
		passwordHash = string(hash)
	}

	if len(req.MonitorIDs) > 0 {
		owned, err := h.store.VerifyMonitorOwnership(r.Context(), userID, req.MonitorIDs)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to verify monitors")
			return
		}
		if !owned {
			respondError(w, http.StatusNotFound, "one or more monitors not found")
			return
		}
	}

	page := &model.StatusPage{
		UserID:       userID,
		Name:         req.Name,
		Description:  req.Description,
		PasswordHash: passwordHash,
		MonitorIDs:   req.MonitorIDs,
	}

	created, err := h.store.CreateStatusPage(r.Context(), page)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to create status page")
		return
	}

	respondJSON(w, http.StatusCreated, created)
}

// Get returns a single status page by ID for the authenticated user.
func (h *StatusPageHandler) Get(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	page, err := h.store.GetStatusPage(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "status page not found")
		return
	}

	respondJSON(w, http.StatusOK, page)
}

// Update modifies an existing status page for the authenticated user.
func (h *StatusPageHandler) Update(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := h.store.GetStatusPage(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "status page not found")
		return
	}

	var req updateStatusPageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Free text shown on the public page is checked only when the request
	// changes it, so a legacy page stays editable.
	if req.Name != nil && *req.Name != existing.Name {
		if *req.Name == "" {
			respondError(w, http.StatusBadRequest, "name is required")
			return
		}
		if err := validateFreeText("name", *req.Name, maxStatusPageNameRunes); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.Name = *req.Name
	}
	if req.Description != nil && *req.Description != existing.Description {
		if err := validateMultilineText("description", *req.Description, maxStatusPageDescriptionRunes); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.Description = *req.Description
	}
	if req.Password != nil {
		if *req.Password == "" {
			existing.PasswordHash = ""
		} else {
			hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
			if err != nil {
				respondError(w, http.StatusInternalServerError, "failed to hash password")
				return
			}
			existing.PasswordHash = string(hash)
		}
		existing.HasPassword = existing.PasswordHash != ""
	}
	if req.MonitorIDs != nil {
		if len(req.MonitorIDs) > 0 {
			owned, err := h.store.VerifyMonitorOwnership(r.Context(), userID, req.MonitorIDs)
			if err != nil {
				respondError(w, http.StatusInternalServerError, "failed to verify monitors")
				return
			}
			if !owned {
				respondError(w, http.StatusNotFound, "one or more monitors not found")
				return
			}
		}
		existing.MonitorIDs = req.MonitorIDs
	}

	if err := h.store.UpdateStatusPage(r.Context(), existing); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update status page")
		return
	}

	respondJSON(w, http.StatusOK, existing)
}

// Delete removes a status page by ID for the authenticated user.
func (h *StatusPageHandler) Delete(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.store.DeleteStatusPage(r.Context(), id, userID); err != nil {
		respondError(w, http.StatusNotFound, "status page not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// statusPageSessionTTL is how long a status page password session lasts.
const statusPageSessionTTL = 24 * time.Hour

// maxSessionCookieLen bounds the cookie value we are willing to parse:
// up to 20 digits of expiry, a dot and 64 hex chars of MAC.
const maxSessionCookieLen = 96

// sessionCookieName returns the name of the password session cookie for a page.
func sessionCookieName(pageID int64) string {
	return fmt.Sprintf("sp_%d", pageID)
}

// sessionKey derives the HMAC key for a page's session cookies from its bcrypt
// password hash. The hash is never exposed by the API and changes whenever the
// password changes (bcrypt uses a fresh random salt), so every cookie issued
// before a password change or removal stops verifying.
func sessionKey(passwordHash string) []byte {
	k := sha256.Sum256([]byte("pong-statuspage-session:" + passwordHash))
	return k[:]
}

func sessionMAC(passwordHash string, pageID, expiry int64) []byte {
	mac := hmac.New(sha256.New, sessionKey(passwordHash))
	mac.Write([]byte(strconv.FormatInt(pageID, 10) + ":" + strconv.FormatInt(expiry, 10)))
	return mac.Sum(nil)
}

// mintSessionCookieValue returns "<expiryUnix>.<hex(HMAC-SHA256(key, pageID:expiryUnix))>".
func mintSessionCookieValue(page *model.StatusPage, expiry time.Time) string {
	exp := expiry.Unix()
	return strconv.FormatInt(exp, 10) + "." + hex.EncodeToString(sessionMAC(page.PasswordHash, page.ID, exp))
}

// verifySessionCookieValue reports whether value is a valid, unexpired session
// cookie for page. Any malformed input yields false.
func verifySessionCookieValue(page *model.StatusPage, value string, now time.Time) bool {
	if page.PasswordHash == "" || value == "" || len(value) > maxSessionCookieLen {
		return false
	}
	expStr, macHex, ok := strings.Cut(value, ".")
	if !ok || expStr == "" || macHex == "" {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return false
	}
	nowUnix := now.Unix()
	// Expired, or further in the future than we ever issue (one minute of skew allowed).
	if exp <= nowUnix || exp > nowUnix+int64(statusPageSessionTTL/time.Second)+60 {
		return false
	}
	got, err := hex.DecodeString(macHex)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	return hmac.Equal(got, sessionMAC(page.PasswordHash, page.ID, exp))
}

// isSecureRequest reports whether the session cookie must be marked Secure:
// the connection is TLS, the public URL (BASE_URL, httpsBaseURL) is https, or
// any X-Forwarded-Proto entry says https (a TLS-terminating proxy).
//
// It only decides the cookie's Secure attribute, and every input can only add
// it, never remove it. X-Forwarded-Proto is not authenticated (anyone can
// send it, and a proxy that appends instead of overwriting keeps the
// client's value first), but the cookie goes only to the client that sent
// the request, so a forged value can only mark the forger's own cookie Secure
// (over plain HTTP the browser then drops it and the forger is not logged
// in). An entry other than "https" never removes Secure: earlier versions
// read only the first entry, so a client behind an appending proxy got a
// cookie without it on an HTTPS connection by sending "http" itself.
func isSecureRequest(r *http.Request, httpsBaseURL bool) bool {
	if r.TLS != nil || httpsBaseURL {
		return true
	}
	for _, v := range r.Header.Values("X-Forwarded-Proto") {
		for _, proto := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(proto), "https") {
				return true
			}
		}
	}
	return false
}

// isHTTPSURL reports whether u (BASE_URL) uses the https scheme.
func isHTTPSURL(u string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	return err == nil && strings.EqualFold(p.Scheme, "https")
}

// statusPagePath is the public path of a status page, used to scope its cookie.
func statusPagePath(page *model.StatusPage) string {
	return "/status/" + url.PathEscape(page.Token)
}

// hasValidSession reports whether the request carries a valid session cookie
// for a password-protected page. It is the single check guarding every public
// response that exposes protected page data.
func hasValidSession(r *http.Request, page *model.StatusPage) bool {
	c, err := r.Cookie(sessionCookieName(page.ID))
	if err != nil {
		return false
	}
	return verifySessionCookieValue(page, c.Value, time.Now())
}

// PublicView serves the HTML status page for a given token.
func (h *StatusPageHandler) PublicView(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		http.NotFound(w, r)
		return
	}

	page, err := h.store.GetStatusPageByToken(r.Context(), token)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Password protection check.
	if page.PasswordHash != "" {
		if r.Method == http.MethodPost {
			// Login limits: only here, for a real protected page, and
			// before the form is read and bcrypt runs. The owner is known
			// only now, so it is passed in for the per-owner rule.
			grant, ok := h.login.acquireWith(w, r, rateExtra{owner: strconv.FormatInt(page.UserID, 10)})
			if !ok {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxPasswordFormBytes)
			if err := r.ParseForm(); err != nil {
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					// The rest of the body is not read; do not reuse the connection.
					w.Header().Set("Connection", "close")
					statusPageTextError(w, http.StatusRequestEntityTooLarge, "Request too large.")
					return
				}
				statusPageTextError(w, http.StatusBadRequest, "Invalid form.")
				return
			}
			password := r.FormValue("password")
			if err := bcrypt.CompareHashAndPassword([]byte(page.PasswordHash), []byte(password)); err != nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				h.pwdTmpl.ExecuteTemplate(w, "password.html", passwordPageData{
					Name:  page.Name,
					Error: "Incorrect password.",
				})
				return
			}
			// Correct password: forgive this client's earlier typos (only
			// the per-client rule is refunded), set cookie and redirect.
			grant.succeeded()
			expiry := time.Now().Add(statusPageSessionTTL)
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName(page.ID),
				Value:    mintSessionCookieValue(page, expiry),
				Path:     statusPagePath(page),
				HttpOnly: true,
				Secure:   isSecureRequest(r, h.httpsBaseURL),
				SameSite: http.SameSiteLaxMode,
				Expires:  expiry,
				MaxAge:   int(statusPageSessionTTL / time.Second),
			})
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}

		// GET — check cookie.
		if !hasValidSession(r, page) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			h.pwdTmpl.ExecuteTemplate(w, "password.html", passwordPageData{
				Name: page.Name,
			})
			return
		}
	}

	// Render the status page.
	monitors, err := h.store.GetStatusPageMonitors(r.Context(), page.ID)
	if err != nil {
		slog.Error("failed to get status page monitors", "status_page_id", page.ID, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	data := statusPageData{
		Page:     *page,
		Monitors: make([]statusPageMonitor, 0, len(monitors)),
	}

	for _, mon := range monitors {
		f := h.monitorFigures(r, mon.ID, page.UserID)
		data.Monitors = append(data.Monitors, statusPageMonitor{
			Monitor:       mon,
			UptimePercent: f.uptime24h,
			DailyUptime:   f.daily,
		})
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.tmpl.Execute(w, data); err != nil {
		slog.Error("failed to render status page template", "status_page_id", page.ID, "error", err)
	}
}

// monitorFigures returns a monitor's 24-hour uptime and 90-day timeline for
// the public page, from the cache when fresh. A figure that fails is shown as
// before (0%, no timeline) and nothing is cached, so the next view retries.
func (h *StatusPageHandler) monitorFigures(r *http.Request, monitorID, ownerID int64) statusFigures {
	key := statusFiguresKey{monitorID: monitorID, ownerID: ownerID}
	f, ticket, ok := h.figures.get(key)
	if ok {
		return f
	}
	failed := false
	uptime, err := h.store.GetUptimePercentage(r.Context(), monitorID, ownerID, 24)
	if err != nil {
		slog.Warn("failed to get uptime for monitor", "monitor_id", monitorID, "error", err)
		uptime, failed = 0, true
	}
	daily, err := h.store.GetDailyUptime(r.Context(), monitorID, 90)
	if err != nil {
		slog.Warn("failed to get daily uptime for monitor", "monitor_id", monitorID, "error", err)
		daily, failed = nil, true
	}
	f = statusFigures{uptime24h: uptime, daily: daily}
	if !failed {
		h.figures.put(key, f, ticket)
	}
	return f
}

// statusPageTextError writes a small plain-text error for the browser-facing
// status page, in the same style as its rate-limit responses.
func statusPageTextError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(msg + "\n"))
}
